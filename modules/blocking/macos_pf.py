"""Blocks IPs on macOS using pf, the firewall that ships with macOS."""

import ipaddress
import re
import shlex
import subprocess
from typing import Any

# slips keeps all of its rules in this pf anchor (a named group of rules),
# so it never touches the rules of macOS or of other apps
PF_ANCHOR = "com.apple/slips"


class MacOSPF:
    """
    Adds and removes the pf rules that block IPs on macOS.
    pfctl has no way to add or delete one rule, so every change here
    reloads all of slips' rules at once.
    """

    def __init__(self, sudo: str, db: Any) -> None:
        """
        Parameters:
            sudo: "sudo" when slips isn't running as root, empty otherwise.
            db: used to read the blocks saved by earlier runs.
        """
        self.command = [*shlex.split(sudo), "pfctl"]
        self.db = db
        # the IPs that are blocked right now, and how each one is blocked
        self.rules: dict[str, dict[str, Any]] = {}

    def _run(self, *args: str, input_text: str | None = None) -> bool:
        """
        Runs pfctl with the given args.

        Parameters:
            args: args to pass to pfctl.
            input_text: rules to send to pfctl's stdin, if any.

        Returns:
            True if pfctl succeeded.
        """
        result = subprocess.run(
            [*self.command, *args],
            input=input_text,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return result.returncode == 0

    @staticmethod
    def _get_interface(flags: dict[str, Any]) -> str | None:
        """
        Reads the interface to block on. The name ends up in a pf rule,
        so anything that doesn't look like an interface name is refused.

        Parameters:
            flags: the blocking options of one IP.

        Returns:
            The interface name, or None to block on all interfaces.
        """
        interface = flags.get("interface")
        if interface and not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_.-]*", interface
        ):
            raise ValueError("Invalid PF interface")
        return interface

    @staticmethod
    def _get_protocol(flags: dict[str, Any]) -> str | None:
        """
        Reads the protocol to block.

        Parameters:
            flags: the blocking options of one IP.

        Returns:
            tcp, udp, icmp or icmp6, or None to block all protocols.
        """
        protocol = flags.get("protocol")
        if protocol and protocol not in {"tcp", "udp", "icmp", "icmp6"}:
            raise ValueError("Invalid PF protocol")
        return protocol

    @staticmethod
    def _get_ports(
        flags: dict[str, Any], protocol: str | None
    ) -> dict[str, str]:
        """
        Reads the source and destination ports to block. pf only accepts
        ports in tcp and udp rules.

        Parameters:
            flags: the blocking options of one IP.
            protocol: the protocol these ports belong to.

        Returns:
            The given ports only, e.g. {"sport": "80", "dport": "443"}.
        """
        ports: dict[str, str] = {}
        for key in ("sport", "dport"):
            value = flags.get(key)
            if value is not None:
                port = int(value)
                if port < 1 or port > 65535:
                    raise ValueError("Invalid PF port")
                ports[key] = str(port)
        if ports and protocol not in {"tcp", "udp"}:
            raise ValueError("PF ports require TCP or UDP")
        return ports

    @staticmethod
    def _format_rule(
        prefix: str, src: str, dst: str, ports: dict[str, str]
    ) -> str:
        """
        Writes one pf rule that blocks traffic from src to dst.

        Parameters:
            prefix: the start of the rule (action, interface and protocol).
            src: the source IP, or "any".
            dst: the destination IP, or "any".
            ports: the ports to block, as returned by _get_ports().

        Returns:
            The rule, e.g. "block drop quick from 1.2.3.4 to any".
        """
        line = f"{prefix} from {src}"
        if "sport" in ports:
            line += f" port {ports['sport']}"
        line += f" to {dst}"
        if "dport" in ports:
            line += f" port {ports['dport']}"
        return line

    @staticmethod
    def _build_rule_lines(ip: str, flags: dict[str, Any]) -> list[str]:
        """
        Writes the pf rules that block the given IP.
        Raises a ValueError if the IP or any of the flags is invalid.

        Parameters:
            ip: the IP to block.
            flags: what to block. can have from_, to, interface, protocol,
                sport and dport. both directions are blocked if neither
                from_ nor to is given.

        Returns:
            One rule for each blocked direction.
        """
        address = str(ipaddress.ip_address(ip))
        interface = MacOSPF._get_interface(flags)
        protocol = MacOSPF._get_protocol(flags)
        ports = MacOSPF._get_ports(flags, protocol)

        block_from_ip = flags.get("from_")
        block_to_ip = flags.get("to")
        if block_from_ip is None and block_to_ip is None:
            block_from_ip = block_to_ip = True

        prefix = "block drop quick"
        if interface:
            prefix += f" on {interface}"
        if protocol:
            prefix += f" proto {protocol}"

        lines = []
        if block_from_ip:
            lines.append(MacOSPF._format_rule(prefix, address, "any", ports))
        if block_to_ip:
            lines.append(MacOSPF._format_rule(prefix, "any", address, ports))
        return lines

    def _render_rules(self, rules: dict[str, dict[str, Any]]) -> str:
        """
        Parameters:
            rules: the IPs to block, and how to block each one.

        Returns:
            All the rules as text, the way pfctl expects them on stdin.
        """
        lines = [
            line
            for ip, flags in rules.items()
            for line in self._build_rule_lines(ip, flags)
        ]
        return "\n".join(lines) + "\n"

    def _apply(self, rules: dict[str, dict[str, Any]]) -> bool:
        """
        Replaces all of slips' pf rules with the given ones. The rules of
        macOS and of other apps are left alone.

        Parameters:
            rules: every IP slips should be blocking, and how.

        Returns:
            True if pf loaded the rules.
        """
        try:
            rendered = self._render_rules(rules)
        except (TypeError, ValueError):
            return False
        # let pf check the rules first (-n), so a bad rule never replaces
        # the ones that are already loaded
        if not self._run(
            "-n", "-a", PF_ANCHOR, "-f", "-", input_text=rendered
        ):
            return False
        # the rules do nothing unless pf itself is turned on
        if rules and not self._run("-e"):
            return False
        if not self._run("-a", PF_ANCHOR, "-f", "-", input_text=rendered):
            return False
        self.rules = rules
        return True

    def restore(self) -> bool:
        """
        Blocks again the IPs that were blocked when slips last stopped.
        Slips starts with no rules in memory, and pf loses its rules on
        reboot, so the blocks saved in the db are loaded again here.

        Returns:
            True if all saved blocks are back, or there were none.
        """
        states = self.db.get_firewall_block_states()
        if not isinstance(states, dict):
            return True
        rules = {
            ip: state["flags"]
            for ip, state in states.items()
            if isinstance(state, dict) and isinstance(state.get("flags"), dict)
        }
        return self._apply(rules) if rules else True

    def block(self, ip: str, flags: dict[str, Any]) -> bool:
        """
        Blocks the given IP. If it's already blocked, its old rules are
        replaced.

        Parameters:
            ip: the IP to block.
            flags: what to block, see _build_rule_lines().

        Returns:
            True if the IP is now blocked.
        """
        return self._apply({**self.rules, ip: flags})

    def unblock(self, ip: str) -> bool:
        """
        Unblocks the given IP and keeps all other blocks.

        Parameters:
            ip: the IP to unblock.

        Returns:
            True if pf loaded the remaining rules.
        """
        return self._apply(
            {
                blocked: flags
                for blocked, flags in self.rules.items()
                if blocked != ip
            }
        )
