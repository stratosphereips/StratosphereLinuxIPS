# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import platform
import sys
import os
import shutil
import json
import subprocess
from typing import Any, Dict
import time
import ipaddress
import math
from threading import Lock

from slips_files.common.abstracts.imodule import IModule
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import TimeWindow
from .exec_iptables_cmd import (
    LEGACY_SLIPS_COMMENT,
    delete_slips_rules_for_ip,
    exec_iptables_command,
    format_slips_rule_comment,
    sync_slips_rule_comment,
)
from modules.blocking.unblocker import Unblocker
from modules.blocking.recovery import RecoveryMixin
from modules.blocking.macos_pf import MacOSPF
from slips_files.core.helpers.whitelist.blocking_whitelist import (
    BlockingWhitelist,
)

OUTPUT_TO_DEV_NULL = ">/dev/null 2>&1"
# blocks asked for by the p2p module are owned by "p2p-catchup:<id>"
P2P_CATCHUP_OWNER_PREFIX = "p2p-catchup:"
# the longest a block asked for by the p2p module can last
MAX_CATCHUP_BLOCK_SECONDS = 300


class Blocking(IModule, RecoveryMixin):
    """Data should be passed to this module as a json encoded python dict,
    by default this module flushes all slipsBlocking chains before it starts"""

    # Name: short name of the module. Do not use spaces
    name = "blocking"
    description = "Block malicious IPs connecting to this device"
    authors = ["Sebastian Garcia, Alya Gomaa"]

    def init(self) -> None:
        self.blocking_whitelist = BlockingWhitelist(self)
        # whitelisted IPs that were already unblocked, so that
        # _sync_blocking_whitelist() doesn't unblock them on every loop
        self._applied_exemptions: set[str] = set()
        self.sudo = utils.get_sudo_according_to_env()
        self.firewall = (
            "pf"
            if platform.system() == "Darwin"
            else self._determine_linux_firewall()
        )
        self.pf = (
            MacOSPF(self.sudo, self.db) if self.firewall == "pf" else None
        )
        if self.firewall == "iptables":
            self._init_chains_in_firewall()
        self.blocking_log_path = self.get_module_specific_output_path(
            "blocking.log"
        )
        self.blocking_logfile_lock = Lock()
        # clear it
        utils.initialize_logfile(
            self.blocking_log_path,
            getattr(self.args, "is_slips_started_by_an_update", False),
        )
        self.last_closed_tw = None

        self.ap_info: None | Dict[str, str] = self.db.get_ap_info()
        self.is_running_in_ap_mode = True if self.ap_info else False

    def subscribe_to_channels(self):
        self.c1 = self.db.subscribe("new_blocking")
        self.c2 = self.db.subscribe("tw_closed")
        self.channels = {
            "new_blocking": self.c1,
            "tw_closed": self.c2,
        }

    def log(self, text: str):
        """Logs the given text to the blocking log file"""
        with self.blocking_logfile_lock:
            with open(self.blocking_log_path, "a") as f:
                now = time.time()
                human_readable_datetime = utils.convert_ts_format(
                    now, utils.alerts_format
                )
                f.write(f"{human_readable_datetime} - {text}\n")

    def _determine_linux_firewall(self):
        """Returns the currently installed firewall and installs iptables if
        none was found"""

        if shutil.which("iptables"):
            # comes pre installed in docker
            return "iptables"
        else:
            # no firewall installed
            # user doesn't have a firewall
            self.print(
                "iptables is not installed. Blocking module is quitting."
            )
            sys.exit()

    def _get_cmd_output(self, command):
        """Executes a command and returns the output"""
        result = subprocess.run(command.split(), stdout=subprocess.PIPE)
        return result.stdout.decode("utf-8")

    def _init_chains_in_firewall(self):
        """For linux: Adds a chain to iptables or a table to nftables called
        slipsBlocking where all the rules will reside"""

        if self.firewall != "iptables":
            return

        # delete any pre existing slipsBlocking rules that may conflict before
        # adding a new one
        # self.delete_iptables_chain()
        self.print('Executing "sudo iptables -N slipsBlocking"', 6, 0)
        # Add a new chain to iptables
        os.system(
            f"{self.sudo} iptables -N slipsBlocking {OUTPUT_TO_DEV_NULL}"
        )

        # Check if we're already redirecting to slipsBlocking chain
        input_chain_rules = self._get_cmd_output(
            f"{self.sudo} iptables -nvL INPUT"
        )
        output_chain_rules = self._get_cmd_output(
            f"{self.sudo} iptables -nvL OUTPUT"
        )
        forward_chain_rules = self._get_cmd_output(
            f"{self.sudo} iptables -nvL FORWARD"
        )
        # Redirect the traffic from all other chains to slipsBlocking so rules
        # in any pre-existing chains dont override it
        # -I to insert slipsBlocking at the top of the INPUT, OUTPUT and
        # FORWARD chains
        if "slipsBlocking" not in input_chain_rules:
            os.system(
                f"{self.sudo} iptables -I INPUT -j slipsBlocking "
                f"{OUTPUT_TO_DEV_NULL}"
            )
        if "slipsBlocking" not in output_chain_rules:
            os.system(
                f"{self.sudo} iptables -I OUTPUT -j slipsBlocking "
                f"{OUTPUT_TO_DEV_NULL}"
            )
        if "slipsBlocking" not in forward_chain_rules:
            os.system(
                f"{self.sudo} iptables -I FORWARD -j slipsBlocking"
                f" {OUTPUT_TO_DEV_NULL}"
            )

    def _is_ip_already_blocked(self, ip) -> bool:
        """Checks if ip is already blocked or not using iptables"""
        command = f"{self.sudo} iptables -L slipsBlocking -v -n"
        # Execute command
        result = subprocess.run(command.split(), stdout=subprocess.PIPE)
        result = result.stdout.decode("utf-8")
        return ip in result

    def _store_blocked_ip_ts_in_db(
        self, ip_to_block: str, flags: Dict[str, Any]
    ) -> None:
        """Stores the blocking timestamp of the given ip in the db"""
        blocked_at = flags.get("_blocked_at")
        if blocked_at is None:
            self.db.set_blocked_ip(ip_to_block)
        else:
            self.db.set_blocked_ip(ip_to_block, blocked_at)

    def _handle_already_blocked_ip(
        self, ip_to_block: str, flags: Dict[str, Any]
    ) -> bool:
        """
        Updates the db and firewall recovery metadata for an ip that's
        already blocked.
        """
        # ensure the blocked ip has a ts in the db, might be blocked in a
        # previous run so this run doesn't have a ts stored.
        if self.db.get_blocking_timestamp(ip_to_block) is None:
            self._store_blocked_ip_ts_in_db(ip_to_block, flags)

        comment = flags.get("rule_comment", "")
        if comment and not sync_slips_rule_comment(
            self.sudo, ip_to_block, comment
        ):
            self.print(
                f"Unable to update firewall recovery metadata for "
                f"{ip_to_block}.",
                0,
                1,
            )
        return True

    def _build_requested_rules(
        self, ip_to_block: str, flags: Dict[str, Any]
    ) -> list:
        """
        Builds the list of (iptables_flag, options, direction) tuples to
        insert, based on the given flags. By default blocks all traffic
        from and to the given ip, and blocks private IPs on the given
        interface only.
        """
        from_ = flags.get("from_")
        to = flags.get("to")
        dport = flags.get("dport")
        sport = flags.get("sport")
        protocol = flags.get("protocol")
        interface = flags.get("interface")
        # Set the default behaviour to block all traffic from and to an ip
        if from_ is None and to is None:
            from_, to = True, True

        options = {
            "protocol": f"-p {protocol}" if protocol is not None else "",
            "dport": f"--dport {dport}" if dport is not None else "",
            "sport": f"--sport {sport}" if sport is not None else "",
        }
        source_options = dict(options)
        destination_options = dict(options)
        if utils.is_private_ip(ip_to_block) and interface:
            source_options["interface"] = f"-i {interface}"
            destination_options["interface"] = f"-o {interface}"

        requested_rules = []
        if from_:
            requested_rules.append(("-s", source_options, "from"))
        if to:
            requested_rules.append(("-d", destination_options, "to"))
        return requested_rules

    def _rollback_inserted_rules(
        self,
        ip_to_block: str,
        inserted_rules: list,
        comment: str,
    ) -> bool:
        """Deletes previously inserted rules in reverse order"""
        rollback_success = True
        for inserted_flag, inserted_options in reversed(inserted_rules):
            deleted = exec_iptables_command(
                self.sudo,
                action="delete",
                ip_to_block=ip_to_block,
                flag=inserted_flag,
                options=inserted_options,
                comment=comment,
            )
            rollback_success = deleted and rollback_success
        return rollback_success

    def _insert_rules(
        self,
        ip_to_block: str,
        requested_rules: list,
        comment: str,
    ) -> list | None:
        """
        Inserts the given rules in the firewall, rolling back and logging
        an error if any insertion fails.
        Returns the list of inserted rules, or None on failure.
        """
        inserted_rules = []
        for rule_flag, rule_options, direction in requested_rules:
            if exec_iptables_command(
                self.sudo,
                action="insert",
                ip_to_block=ip_to_block,
                flag=rule_flag,
                options=rule_options,
                comment=comment,
            ):
                inserted_rules.append((rule_flag, rule_options))
                continue

            rollback_success = self._rollback_inserted_rules(
                ip_to_block, inserted_rules, comment
            )
            message = f"Unable to block traffic {direction} {ip_to_block}."
            if inserted_rules:
                rollback_result = (
                    "Inserted rules were rolled back."
                    if rollback_success
                    else "Unable to roll back every inserted rule."
                )
                message = f"{message} {rollback_result}"
            self.print(message, 0, 1)
            self.log(message)
            return None

        return inserted_rules

    def _block_ip(self, ip_to_block: str, flags: Dict[str, Any]) -> bool:
        """
        This function adds iptables rules to the user firewall.

        By default this function
        - blocks all traffic from and to the given ip.
        - locks private IPs on the given interface
        - blocks public IPs on all interfaces

        returns true if the ip is successfully blocked
        """

        if not isinstance(
            ip_to_block, str
        ) or self.blocking_whitelist.is_exempt(ip_to_block):
            return False

        if self.firewall == "pf":
            if not self.pf.block(ip_to_block, flags):
                self.print(
                    f"Unable to install PF block for {ip_to_block}.", 0, 1
                )
                return False
            self._store_blocked_ip_ts_in_db(ip_to_block, flags)
            self.log(f"Blocked {ip_to_block} with macOS PF.")
            return True
        if self.firewall != "iptables":
            return False

        if self._is_ip_already_blocked(ip_to_block):
            return self._handle_already_blocked_ip(ip_to_block, flags)

        requested_rules = self._build_requested_rules(ip_to_block, flags)
        comment = flags.get("rule_comment", LEGACY_SLIPS_COMMENT)
        inserted_rules = self._insert_rules(
            ip_to_block, requested_rules, comment
        )
        if not inserted_rules:
            return False

        self._store_blocked_ip_ts_in_db(ip_to_block, flags)
        for _, _, direction in requested_rules:
            message = f"Blocked all traffic {direction}: {ip_to_block}"
            self.print(message)
            self.log(message)
        return True

    def shutdown_gracefully(self):
        requests = getattr(self.unblocker, "requests", {})
        if isinstance(requests, dict):
            for ip, request in list(requests.items()):
                owner = request.get("flags", {}).get("lease_owner", "")
                # blocks asked for by the p2p module shouldn't outlive
                # this run
                if isinstance(owner, str) and owner.startswith(
                    P2P_CATCHUP_OWNER_PREFIX
                ):
                    self.unblocker.release_owned(ip, owner)
        self.unblocker.unblocker_thread.join(30)
        if self.unblocker.unblocker_thread.is_alive():
            self.print("Problem shutting down unblocker thread.")

    def pre_main(self) -> None:
        if self.firewall == "pf":
            if not self.pf.restore():
                self.print("Unable to restore macOS PF blocks.", 0, 1)
        self._sync_blocking_whitelist()
        if self.firewall != "pf":
            self._recover_firewall_rules()
        self.unblocker = Unblocker(
            self.db,
            self.sudo,
            self.should_stop,
            self.logger,
            self.log,
            pf=self.pf,
        )

    def _sync_blocking_whitelist(self) -> None:
        """
        Unblocks the IPs that the user just whitelisted from blocking.
        Without this, an IP that was blocked before the user added the
        rule would stay blocked until its time to unblock.
        """
        exempt_ips = self.blocking_whitelist.get_exempt_ips()
        # only the newly whitelisted IPs need unblocking
        for ip in exempt_ips - self._applied_exemptions:
            removed = (
                self.pf.unblock(ip)
                if self.firewall == "pf"
                else delete_slips_rules_for_ip(self.sudo, ip, {})
            )
            if not removed:
                raise RuntimeError(f"Unable to remove exempt IP block: {ip}")
            self.db.del_blocked_ip(ip)
            self.db.del_firewall_block_state(ip)
            if hasattr(self, "unblocker"):
                self.unblocker.del_request(ip)
        self._applied_exemptions = set(exempt_ips)

    def _get_timewindow_to_block_in(self, evidence_tw: int | None) -> int:
        """
        Return the time window in which the given ip should be blocked
        if there's a lag in slips for any reason, the given timewindow
        might be older than the current tw. use the current instead to
        ensure we're not blocking on an old timewindow

        Parameters:
            evidence_tw: the given evidence time window

        Returns:
            max(cur_tw, given_tw)
        """
        current_twid = int(self.db.get_current_timewindow())
        if evidence_tw is None:
            return current_twid
        return max(current_twid, int(evidence_tw))

    def _is_valid_catchup_request(self, ip: Any, owner: Any) -> bool:
        """
        Checks that a short block asked for by the p2p module is safe to
        act on. The request comes from another module, so nothing in it
        is trusted.

        Parameters:
            ip: the IP the p2p module wants blocked or unblocked.
            owner: who asked for the block, should be "p2p-catchup:<id>".

        Returns:
            False if the owner or the IP is invalid, or if the user
            whitelisted the IP from blocking.
        """
        try:
            address = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        return (
            isinstance(owner, str)
            and owner.startswith(P2P_CATCHUP_OWNER_PREFIX)
            and len(owner) <= 160
            and not address.is_multicast
            and not address.is_loopback
            and not address.is_unspecified
            and not self.blocking_whitelist.is_exempt(ip)
        )

    def _is_blocked_by_someone_else(self, ip: str, owner: str) -> bool:
        """
        Parameters:
            ip: the IP the p2p module wants blocked.
            owner: who is asking for the block.

        Returns:
            True if the IP is already blocked by an alert or by another
            owner. Those blocks must keep their own time to unblock.
        """
        existing_request = self.unblocker.requests.get(ip)
        if existing_request:
            current_owner = existing_request.get("flags", {}).get(
                "lease_owner"
            )
            return current_owner != owner
        return (
            self.db.get_blocking_timestamp(ip) is not None
            or (
                self.firewall == "iptables" and self._is_ip_already_blocked(ip)
            )
            or (self.firewall == "pf" and ip in self.pf.rules)
        )

    def _get_catchup_deadline(self, data: dict[str, Any]) -> float | None:
        """
        Parameters:
            data: the block request sent by the p2p module.

        Returns:
            The time to unblock the IP at, never more than
            MAX_CATCHUP_BLOCK_SECONDS from now. None if the requested
            time is missing, invalid or already passed.
        """
        try:
            deadline = min(
                float(data["lease_until"]),
                time.time() + MAX_CATCHUP_BLOCK_SECONDS,
            )
        except (KeyError, TypeError, ValueError):
            return None
        if not math.isfinite(deadline) or deadline <= time.time():
            return None
        return deadline

    def _build_catchup_unblock_request(
        self, data: dict[str, Any], owner: str, deadline: float
    ) -> dict[str, Any]:
        """
        Parameters:
            data: the block request sent by the p2p module.
            owner: who asked for the block.
            deadline: the time to unblock the IP at.

        Returns:
            The request the unblocker needs to unblock the IP on time.
            Its "flags" are the blocking options of the IP.
        """
        now = time.time()
        flags = {
            "from_": True,
            "to": True,
            "interface": data.get("interface"),
            "lease_owner": owner,
            "_blocked_at": now,
            "_origin_run": "p2p-catchup",
            "rule_comment": format_slips_rule_comment(
                now, deadline, "p2p-catchup"
            ),
        }
        return {
            # this block ends at a fixed time, not at the end of a real
            # timewindow, so the timewindow number is a placeholder
            "tw_to_unblock": TimeWindow(
                number=-1, end_time=utils.convert_ts_format(deadline, "iso")
            ),
            "block_this_ip_for": 0,
            "flags": flags,
        }

    def _handle_catchup_lease(self, data: dict[str, Any]) -> None:
        """
        Handles a short block that the p2p module asked for. Unlike the
        blocks made for alerts, this one has an owner and a fixed end
        time, and only its owner can end it early.
        It never replaces or shortens a block made by anyone else.

        Parameters:
            data: the new_blocking msg. has the ip, lease_owner,
                lease_until, and block=False to end the block early.
        """
        ip, owner = data.get("ip"), data.get("lease_owner")
        if not self._is_valid_catchup_request(ip, owner):
            return
        if data.get("block") is False:
            self.unblocker.release_owned(ip, owner)
            return
        if self._is_blocked_by_someone_else(ip, owner):
            return
        deadline = self._get_catchup_deadline(data)
        if deadline is None:
            return
        request = self._build_catchup_unblock_request(data, owner, deadline)
        if self._block_ip(ip, request["flags"]):
            self.unblocker.register_unblock_request(ip, request)

    def main(self) -> None:
        self._sync_blocking_whitelist()
        if msg := self.get_msg("new_blocking"):
            # message['data'] in the new_blocking channel is a dictionary that contains
            # the ip and the blocking options
            # Example of the data dictionary to block or unblock an ip:
            # (notice you have to specify from,to,dport,sport,protocol or at
            # least 2 of them when unblocking)
            #   blocking_data = {
            #       "ip"       : "0.0.0.0"
            #       "tw"       : 1
            #       "block"    : True to block  - False to unblock
            #       "from"     : True to block traffic from ip (default) - False does nothing
            #       "to"       : True to block traffic to ip  (default)  - False does nothing
            #       "dport"    : Optional destination port number
            #       "sport"    : Optional source port number
            #       "protocol" : Optional protocol
            #   }
            # Example of passing blocking_data to this module:
            #   blocking_data = json.dumps(blocking_data)
            #   self.db.publish('new_blocking', blocking_data )

            data = json.loads(msg["data"])
            if data.get("lease_owner"):
                self._handle_catchup_lease(data)
                return
            ip = data.get("ip")
            if self.blocking_whitelist.is_exempt(ip):
                return
            evidence_tw: int | None = data.get("tw")
            tw = self._get_timewindow_to_block_in(evidence_tw)
            block = data.get("block")

            flags = {
                "from_": data.get("from"),
                "to": data.get("to"),
                "dport": data.get("dport"),
                "sport": data.get("sport"),
                "protocol": data.get("protocol"),
                "interface": data.get("interface"),
            }
            request = self.unblocker.prepare_unblock_request(ip, tw, flags)
            blocking_timestamp = self.db.get_blocking_timestamp(ip)
            blocked_at = blocking_timestamp or time.time()
            run_id = os.path.basename(os.path.normpath(self.parent_output_dir))
            request_flags = request["flags"]
            request_flags["_blocked_at"] = blocked_at
            request_flags["_origin_run"] = run_id
            request_flags["rule_comment"] = format_slips_rule_comment(
                blocked_at,
                request["tw_to_unblock"].end_time,
                run_id,
            )
            if block:
                if not self._block_ip(ip, request_flags):
                    self.print(
                        f"Firewall rule insertion failed for {ip}; "
                        "no unblock request was registered.",
                        0,
                        1,
                    )
                    return
            # Whether this IP was newly blocked or already present, retain its
            # latest deletion deadline and update the iptables comments.
            self.unblocker.register_unblock_request(ip, request)

        if msg := self.get_msg("tw_closed"):
            # this channel receives requests for closed tws for every ip
            # slips sees.
            # if slips saw 3 ips, this channel will receive 3 msgs with tw1
            # as closed. we're not interested in the ips, we just wanna
            # know when slips advances to the next tw.
            profileid_tw = utils.get_msg_payload(msg).split("_")
            twid = profileid_tw[-1]
            if self.last_closed_tw != twid:
                self.last_closed_tw = twid
                self.unblocker.update_requests()
