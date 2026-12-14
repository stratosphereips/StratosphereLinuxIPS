# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import time
from typing import List, Dict

import redis

from slips_files.common.abstracts.iwhitelist_analyzer import IWhitelistAnalyzer
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    Direction,
)


class IPAnalyzer(IWhitelistAnalyzer):
    @property
    def name(self):
        return "IP_whitelist_analyzer"

    def init(self):
        self.read_configuration()
        # for debugging
        self.bf_hits = 0
        self.bf_misses = 0
        # see _refresh_ip_rules()
        self._next_whitelist_refresh = time.monotonic() + 2
        self._known_ip_rules: set[str] | None = None

    def _refresh_ip_rules(self) -> None:
        """
        Rebuilds the bloom filter of whitelisted IPs if the IP rules in
        the db changed, so that rules added while slips is running (e.g.
        from the web interface) are used without a restart.
        Does nothing if the rules were checked in the last 2 seconds.
        """
        now = time.monotonic()
        if now < self._next_whitelist_refresh:
            return
        self._next_whitelist_refresh = now + 2
        try:
            rules = set(self.db.get_whitelist("IPs"))
        except redis.RedisError:
            return
        if rules == self._known_ip_rules:
            return
        self.manager.bloom_filters.ips = (
            self.manager.bloom_filters._create_bloom_filter(rules, 0.001)
        )
        self._known_ip_rules = rules

    def read_configuration(self):
        conf = ConfigParser()
        self.enable_local_whitelist: bool = conf.enable_local_whitelist()

    @staticmethod
    def extract_dns_answers(flow) -> List[str]:
        """
        extracts all the ips we can find from the given flow
        """
        return flow.answers if flow.type_ == "dns" else []

    def _get_values_to_look_up(
        self,
        ip: str,
        direction: Direction,
        what_to_ignore: str,
        port: int | str | None,
        dst_port: int | str | None,
    ) -> List[str]:
        """
        An IP can be whitelisted by more than one kind of rule, so each
        of them has to be looked up.

        Parameters:
            ip: the ip to check.
            direction: is the given ip a srcip or a dstip.
            what_to_ignore: 'flows' or 'alerts'.
            port: the port on the same side as the ip, if known.
            dst_port: the destination port, when the ip is the source
                of an evidence.

        Returns:
            The rule values that would whitelist this ip, e.g.
            ["1.2.3.4", "1.2.3.4:80", "*:80", "1.2.3.4->*:443"]
        """
        values = [ip]
        if port is not None and str(port).isdecimal():
            port_number = int(port)
            if 0 <= port_number <= 65535:
                address = f"[{ip}]" if ":" in ip else ip
                values.append(f"{address}:{port_number}")
                values.append(f"*:{port_number}")

        is_src = direction in (Direction.SRC, Direction.SRC.name)
        if what_to_ignore == "alerts" and is_src and dst_port is not None:
            try:
                values.append(
                    self.manager.parser.format_ip_destination_port(
                        ip, dst_port
                    )
                )
            except ValueError:
                pass
        return values

    def _add_evidence_type_keys(
        self, values: List[str], evidence_type: str
    ) -> List[str]:
        """
        Parameters:
            values: the rule values to look up.
            evidence_type: the type of the evidence being checked.

        Returns:
            The keys to look up in the db. Each value is looked up as
            "<value>|<evidence type>" first, for rules limited to this
            evidence type, then as it is, for rules that apply to all
            types.
        """
        keys = []
        for value in values:
            keys.extend(
                f"{value}|{matching_type}"
                for matching_type in self.get_evidence_types_to_match(
                    evidence_type
                )
            )
            keys.append(value)
        return keys

    def is_whitelisted(
        self,
        ip: str,
        direction: Direction,
        what_to_ignore: str,
        port: int | str | None = None,
        evidence_type: str | None = None,
        dst_port: int | str | None = None,
        *,
        use_refreshed_rules: bool = False,
    ) -> bool:
        """
        checks the given IP in the whitelisted IPs read from whitelist.conf
        :param ip: ip to check if whitelisted
        :param direction: is the given ip a srcip or a dstip
        :param what_to_ignore: can be 'flows' or 'alerts'
        :param port: the port on the same side as the ip, if known.
         used to match rules like 1.2.3.4:80 and *:80
        :param evidence_type: only given when checking an evidence. used to
         match rules that are limited to one evidence type
        :param dst_port: the destination port, when the ip is the source of
         an evidence. used to match rules like 1.2.3.4->*:80
        :param use_refreshed_rules: skip Redis lookups for keys absent from
         the periodically refreshed filter when screening every connection.
        """
        if not self.enable_local_whitelist:
            return False

        if not utils.is_valid_ip(ip):
            return False

        self._refresh_ip_rules()

        keys = self._get_values_to_look_up(
            ip, direction, what_to_ignore, port, dst_port
        )
        if evidence_type:
            keys = self._add_evidence_type_keys(keys, evidence_type)

        for key in keys:
            if key not in self.manager.bloom_filters.ips:
                self.bf_hits += 1
                # a rule added from the web interface is in redis before
                # this process rebuilds its bloom filter. for evidence,
                # check redis anyway so the new rule isn't missed until
                # then.
                if use_refreshed_rules or not evidence_type:
                    continue

            ip_info: str | None = self.db.is_whitelisted(key, "IPs")
            if not ip_info:
                self.bf_misses += 1
                continue

            self.bf_hits += 1
            rule: Dict[str, str] = json.loads(ip_info)
            if not self.match.direction(direction, rule["from"]):
                continue
            if self.match.what_to_ignore(
                what_to_ignore, rule["what_to_ignore"]
            ):
                return True

        return False
