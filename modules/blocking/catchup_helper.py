# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import ipaddress
import math
import time
from typing import Any, Callable

from modules.blocking.exec_iptables_cmd import format_slips_rule_comment
from modules.blocking.unblocker import Unblocker
from slips_files.common.slips_utils import utils
from slips_files.core.helpers.whitelist.blocking_whitelist import (
    BlockingWhitelist,
)
from slips_files.core.structures.evidence import TimeWindow

# blocks asked for by the p2p module are owned by "p2p-catchup:<id>"
P2P_CATCHUP_OWNER_PREFIX = "p2p-catchup:"
# the longest a block asked for by the p2p module can last
MAX_CATCHUP_BLOCK_SECONDS = 300


class CatchupMixin:
    """
    Handles the short blocks (leases) that the p2p module asks for.
    Unlike the blocks made for alerts, a lease has an owner and a fixed
    end time, and only its owner can end it early.
    """

    def __init__(
        self,
        db,
        blocking_whitelist: BlockingWhitelist,
        unblocker: Unblocker,
        block_ip: Callable[[str, dict[str, Any]], bool],
        is_blocked_in_firewall: Callable[[str], bool],
    ) -> None:
        self.db = db
        self.blocking_whitelist = blocking_whitelist
        self.unblocker = unblocker
        self.block_ip = block_ip
        self.is_blocked_in_firewall = is_blocked_in_firewall

    @staticmethod
    def is_lease_request(data: dict[str, Any]) -> bool:
        """
        Parameters:
            data: a new_blocking msg.

        Returns:
            True if this msg is a lease asked for by the p2p module, not
            a block made for an alert.
        """
        return bool(data.get("lease_owner"))

    def handle_p2p_request(self, data: dict[str, Any]) -> None:
        """
        Starts or ends the lease that the p2p module asked for.
        It never replaces or shortens a block made by anyone else.

        Parameters:
            data: the new_blocking msg. has the ip, lease_owner,
                lease_until, and block=False to end the block early.
        """
        ip, owner = data.get("ip"), data.get("lease_owner")
        if not self._is_valid_request(ip, owner):
            return

        if data.get("block") is False:
            self._unblock(ip, owner)
            return

        if self._is_blocked_by_someone_else(ip, owner):
            return
        deadline = self._get_deadline(data)
        if deadline is None:
            return
        request = self._build_unblock_request(data, owner, deadline)
        if self.block_ip(ip, request["flags"]):
            self.unblocker.register_unblock_request(ip, request)

    def release_all_active_leases(self) -> None:
        """
        Ends all the active leases.

        Used on shutdown because the blocks asked for by the p2p module
        shouldn't outlive this run.
        """
        for ip, request in list(self.unblocker.requests.items()):
            owner = request.get("flags", {}).get("lease_owner", "")
            if isinstance(owner, str) and owner.startswith(
                P2P_CATCHUP_OWNER_PREFIX
            ):
                self._unblock(ip, owner)

    def _unblock(self, ip: str, owner: str) -> bool:
        """
        Unblocks the given IP now, but only if the given owner is the one
        who blocked it. This way the p2p module can end its own leases
        early without touching the blocks made for alerts.

        Parameters:
            ip: the IP to unblock.
            owner: who is asking, e.g. "p2p-catchup:<id>".

        Returns:
            True if the IP was unblocked.
        """
        with self.unblocker.requests_lock:
            request = self.unblocker.requests.get(ip)
            if (
                not request
                or request.get("flags", {}).get("lease_owner") != owner
            ):
                return False
            if not self.unblocker.remove_firewall_block(ip, request["flags"]):
                return False
            self.db.del_blocked_ip(ip)
            self.db.del_firewall_block_state(ip)
            self.unblocker.requests.pop(ip, None)
            return True

    def _is_valid_request(self, ip: Any, owner: Any) -> bool:
        """
        Checks that a lease is safe to act on. The request comes from
        another module, so nothing in it is trusted.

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
            and not self.blocking_whitelist.is_whitelisted_from_blocking(ip)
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
        return self.db.get_blocking_timestamp(
            ip
        ) is not None or self.is_blocked_in_firewall(ip)

    def _get_deadline(self, data: dict[str, Any]) -> float | None:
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

    def _build_unblock_request(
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
