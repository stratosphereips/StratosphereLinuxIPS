# SPDX-License-Identifier: GPL-2.0-only
"""Reverse DNS lookups of the IPs seen by Slips."""

import ipaddress
import socket
import time
from functools import lru_cache
from typing import Any, Awaitable, Callable

import dns.exception
import dns.resolver
import dns.reversename

from modules.ip_info.negative_cache import NegativeCache
from slips_files.common.network_context import (
    was_reverse_dns_looked_up_recently,
)
from slips_files.core.database.database_manager import DBManager


class RDNS:
    """Resolve the reverse DNS name of IPs and remember each outcome."""

    def __init__(self, db: DBManager) -> None:
        """Start with no failed lookups.

        Parameters:
            db: Database manager of the ip_info module.
        """
        self.db = db
        # to avoid repeated failed rdns lookups. we wait 300s before retries.
        self.failed_lookups = NegativeCache()

    def get_ip_family(self, ip: str) -> int:
        """
        returns the family of the IP, AF_INET or AF_INET6
        :param ip: str
        """
        return self._get_ip_family_cached(ip)

    @staticmethod
    @lru_cache(maxsize=1024)
    def _get_ip_family_cached(ip: str) -> int:
        """
        Return the socket address family for an IP-like string.

        :param ip: IP address or IP-like string.
        :return: AF_INET6 when the value contains ':', otherwise AF_INET.
        """
        return socket.AF_INET6 if ":" in ip else socket.AF_INET

    def _save_rdns_result(
        self,
        ip: str,
        status: str,
        hostname: str = "",
        lookup_scope: dict | None = None,
    ) -> dict | bool:
        """Cache a reverse lookup result, including unsuccessful attempts.

        Parameters:
            ip: Address queried using the system resolver.
            status: resolved, no_record, or error.
            hostname: Returned name, when the lookup succeeded.
            lookup_scope: the network, DNS servers and MAC that the lookup
                of a private IP was done for. saved with the result, so the
                name is only used again for the same network and device.

        Returns:
            The resolved name mapping, or False when no name was found.
        """
        now = time.time()
        retry_delay = (
            86400
            if status == "no_record" and ipaddress.ip_address(ip).is_global
            else self.failed_lookups.ttl_seconds
        )
        rdns_info = {"reverse_dns": hostname} if hostname else {}
        self.db.set_ip_info(
            ip,
            {
                **rdns_info,
                "reverse_dns_lookup": {
                    "status": status,
                    "checked_at": now,
                    "retry_after": now + retry_delay,
                    **(
                        {**lookup_scope, "hostname": hostname}
                        if lookup_scope
                        else {}
                    ),
                },
            },
        )
        if hostname:
            self.failed_lookups.remove(ip)
        else:
            self.failed_lookups.add(ip)
        return rdns_info or False

    def _resolve_private_ip_with_its_network_dns(
        self, ip: str, lookup_scope: dict
    ) -> dict | bool:
        """
        Asks the DNS servers of the network of the private IP directly.
        The resolver cache of the OS is not used, because it may have the
        answer of another network that uses the same private IPs.

        Parameters:
            ip: the private IP to look up.
            lookup_scope: the network, DNS servers and MAC of the IP, see
                build_private_ip_reverse_dns_scope().

        Returns:
            {"reverse_dns": name}, or False when there's no name or the
            network changed during the lookup.
        """
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = lookup_scope["dns_servers"]
        try:
            answer = resolver.resolve(
                dns.reversename.from_address(ip), "PTR", lifetime=2
            )
            hostname = str(answer[0].target).rstrip(".")
            status = "resolved"
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            hostname, status = "", "no_record"
        except (dns.exception.DNSException, OSError):
            hostname, status = "", "error"
        # if we changed network or the IP changed device while waiting for
        # the answer, the name is not about the device that uses the IP now
        if self.db.get_private_ip_reverse_dns_scope(ip) != lookup_scope:
            return False
        return self._save_rdns_result(ip, status, hostname, lookup_scope)

    def get_rdns(self, ip: str) -> dict | bool:
        """
        get reverse DNS of an ip
        returns RDNS of the given ip or False if not found
        :param ip: str
        """
        address = ipaddress.ip_address(ip)
        lookup_scope = {}
        if not address.is_global:
            lookup_scope = self.db.get_private_ip_reverse_dns_scope(ip)
            if not lookup_scope:
                return False
        if address.is_global and self.failed_lookups.has(ip):
            return False
        previous_lookup = self.db.get_ip_info(ip, "reverse_dns_lookup")
        if was_reverse_dns_looked_up_recently(
            previous_lookup, address.is_global, lambda: lookup_scope
        ):
            return False
        if lookup_scope:
            return self._resolve_private_ip_with_its_network_dns(
                ip, lookup_scope
            )
        try:
            # works with both ipv4 and ipv6
            reverse_dns: str = socket.gethostbyaddr(ip)[0]
            # if there's no reverse dns record for this ip, reverse_dns will be an ip.
            try:
                # check if the reverse_dns value is a valid IP address
                socket.inet_pton(self.get_ip_family(reverse_dns), reverse_dns)
                # reverse_dns is an ip. there's no reverse dns. don't store
                return self._save_rdns_result(ip, "no_record")
            except socket.error:
                # reverse_dns is a valid hostname, store it
                return self._save_rdns_result(ip, "resolved", reverse_dns)
        except (socket.gaierror, socket.herror) as error:
            is_record_missing = (
                isinstance(error, socket.herror) and error.errno in (1, 4)
            ) or (
                isinstance(error, socket.gaierror)
                and error.errno
                in (
                    socket.EAI_NONAME,
                    getattr(socket, "EAI_NODATA", socket.EAI_NONAME),
                )
            )
            return self._save_rdns_result(
                ip, "no_record" if is_record_missing else "error"
            )
        except OSError:
            return self._save_rdns_result(ip, "error")

    async def get_rdns_async(
        self, ip: str, run_in_executor: Callable[..., Awaitable[Any]]
    ) -> dict | bool:
        """Resolve reverse DNS without blocking the event loop.

        Parameters:
            ip: IP address to resolve.
            run_in_executor: Async helper that runs blocking callables in
                a bounded executor.

        Returns:
            Reverse DNS mapping, or False if not found.
        """
        return await run_in_executor(self.get_rdns, ip)

    def clear_caches(self) -> None:
        """Free the cached address families when the module stops."""
        self._get_ip_family_cached.cache_clear()
