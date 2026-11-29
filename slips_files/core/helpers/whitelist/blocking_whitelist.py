"""Reads the IPs that the user doesn't want Slips to block."""

# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only

import ipaddress
import time
from pathlib import Path
from typing import Any

from slips_files.core.helpers.whitelist.whitelist_parser import WhitelistParser

# how often to check if the whitelist files changed
SECONDS_BETWEEN_FILE_CHECKS = 2


class BlockingWhitelist:
    """
    Keeps track of the IPs that have a "blocking" rule in the whitelist,
    e.g. ip,192.168.1.5,both,blocking
    Slips still detects and alerts on these IPs, but never blocks them
    in the firewall and never ARP poisons them.

    The rules are read from the whitelist files, not from redis, so
    the modules that block can use this without slowing down the
    processing of flows.
    """

    def __init__(self, manager: Any) -> None:
        """
        Parameters:
            manager: the module using this whitelist. its conf, db and
                printer are used to read the whitelist files.
        """
        self.manager = manager
        self.enabled = manager.conf.enable_local_whitelist()
        self.path = manager.conf.local_whitelist_path()
        self._blocking_whitelisted_ips: set[str] = set()
        # what the whitelist files looked like when they were last read
        self._files_state: tuple | None = None
        self._next_file_check = 0.0

    def _get_files_state(self) -> tuple:
        """
        Returns:
            The inode, modification time and size of the whitelist file
            and of the file with the rules added from the web interface
            (None for a missing file). It changes whenever one of the
            files is edited or replaced.
        """
        state = []
        web_path = WhitelistParser.get_web_whitelist_path(self.path)
        for path in (Path(self.path), web_path):
            try:
                stat = path.stat()
                state.append((stat.st_ino, stat.st_mtime_ns, stat.st_size))
            except FileNotFoundError:
                state.append(None)
        return tuple(state)

    def _read_blocking_whitelisted_ips(self) -> set[str]:
        """
        Parses the whitelist files again.

        Returns:
            The IPs that have a "blocking" rule.
        """
        parser = WhitelistParser(self.manager.db, self.manager)
        parser.local_whitelist_path = self.path
        parser.parse()
        return {
            str(ipaddress.ip_address(ip))
            for ip, rule in parser.whitelisted_ips.items()
            if rule["what_to_ignore"] == "blocking"
        }

    def get_blocking_whitelisted_ips(self) -> set[str]:
        """
        The whitelist files are only read again if they changed, and
        they're checked for changes once every
        SECONDS_BETWEEN_FILE_CHECKS at most, because this is called for
        every blocking request.

        Returns:
            The IPs that Slips should never block or ARP poison.
        """
        if not self.enabled:
            return set()
        now = time.monotonic()
        if now < self._next_file_check:
            return self._blocking_whitelisted_ips

        files_state = self._get_files_state()
        if files_state != self._files_state:
            self._blocking_whitelisted_ips = (
                self._read_blocking_whitelisted_ips()
            )
            self._files_state = files_state
        self._next_file_check = now + SECONDS_BETWEEN_FILE_CHECKS
        return self._blocking_whitelisted_ips

    def is_whitelisted_from_blocking(self, ip: str) -> bool:
        """
        Parameters:
            ip: the IP that is about to be blocked or ARP poisoned.

        Returns:
            True if the user whitelisted this IP from blocking.
        """
        try:
            address = str(ipaddress.ip_address(ip))
        except ValueError:
            return False

        return address in self.get_blocking_whitelisted_ips()
