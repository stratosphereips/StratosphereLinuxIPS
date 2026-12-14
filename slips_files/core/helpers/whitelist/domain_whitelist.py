# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
from typing import List, Dict, Any
import tldextract

from slips_files.common.abstracts.iwhitelist_analyzer import IWhitelistAnalyzer
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    Direction,
)
from slips_files.core.helpers.whitelist.ip_whitelist import IPAnalyzer


class DomainAnalyzer(IWhitelistAnalyzer):
    @property
    def name(self):
        return "domain_whitelist_analyzer"

    def init(self):
        self.ip_analyzer = IPAnalyzer(self.db)
        self.read_configuration()
        # for debugging
        self.bf_hits = 0
        self.bf_misses = 0

    def read_configuration(self):
        conf = ConfigParser()
        self.enable_online_whitelist: bool = conf.enable_online_whitelist()
        self.enable_local_whitelist: bool = conf.enable_local_whitelist()

    def get_domains_of_ip(self, ip: str) -> List[str]:
        """
        returns the domains of this IP, e.g. the DNS resolution, the SNI, etc.
        """
        domains = []
        if ip_data := self.db.get_ip_info(ip, "SNI"):
            ip_data: List[Dict[str, Any]]
            if sni_info := ip_data[0]:
                domains.append(sni_info.get("server_name", ""))

        try:
            resolution = self.db.get_dns_resolution(ip).get("domains", [])
            domains.extend(iter(resolution))
        except (KeyError, TypeError):
            pass

        return domains

    def get_src_domains_of_flow(self, flow) -> List[str]:
        return self.get_domains_of_ip(flow.saddr)

    def get_dst_domains_of_flow(self, flow) -> List[str]:
        """
        returns the domains of flow depending on the flow type
        for example, HTTP flow have their domains in the host field
        SSL flows have the host in the SNI field
        etc.
        """
        domains: List[str] = []
        if flow.type_ == "ssl":
            domains.append(flow.server_name)
            domains.append(flow.subject.replace("CN=", ""))
        elif flow.type_ == "http":
            domains.append(flow.host)
        elif flow.type_ == "dns":
            domains.append(flow.query)
        domains_in_flow = [domain for domain in domains if domain]
        # the domain named in the flow is what the user whitelists. the
        # domains slips knows for the dst IP are only a fallback, because
        # one IP can serve many unrelated domains
        return domains_in_flow or self.get_domains_of_ip(flow.daddr)

    @staticmethod
    def _remove_port(domain: str) -> str:
        """
        The Host header of http flows can have a port, but whitelist
        rules never do.

        Parameters:
            domain: e.g. example.com:8080

        Returns:
            The domain without its port, e.g. example.com
        """
        if domain.count(":") == 1 and domain.rsplit(":", 1)[1].isdecimal():
            return domain.rsplit(":", 1)[0]
        return domain

    def _get_keys_to_look_up(
        self, domain: str, should_ignore: str, evidence_type: str | None
    ) -> List[str]:
        """
        A rule for example.com also whitelists its subdomains, so
        mail.example.com is looked up as mail.example.com first, then as
        example.com.
        When checking an evidence, each of them is also looked up as
        "<domain>|<evidence type>", for rules limited to that type.

        Parameters:
            domain: the domain to check.
            should_ignore: 'flows' or 'alerts'.
            evidence_type: the type of the evidence being checked, if any.

        Returns:
            The keys to look up in the db, most specific first.
        """
        check_evidence_type_rules = evidence_type and should_ignore == "alerts"
        labels = domain.split(".")
        keys = []
        for index in range(len(labels) - 1):
            parent = ".".join(labels[index:])
            if check_evidence_type_rules:
                keys.extend(
                    f"{parent}|{matching_type}"
                    for matching_type in self.get_evidence_types_to_match(
                        evidence_type
                    )
                )
            keys.append(parent)
        return keys

    def _is_in_local_whitelist(
        self,
        domain: str,
        direction: Direction,
        should_ignore: str,
        evidence_type: str | None,
        *,
        use_refreshed_rules: bool = False,
    ) -> bool:
        """
        Parameters:
            domain: the domain to check.
            direction: is the given domain src or dst domain?
            should_ignore: 'flows' or 'alerts'.
            evidence_type: the type of the evidence being checked, if any.
            use_refreshed_rules: Skip keys absent from the refreshed filter.

        Returns:
            True if a domain rule in the whitelist file matches the
            domain or one of its parent domains.
        """
        self.pickup_newly_added_whitelist_rules("domains", "domains")
        keys = self._get_keys_to_look_up(domain, should_ignore, evidence_type)
        for key in keys:
            if key not in self.manager.bloom_filters.domains:
                self.bf_hits += 1
                # a rule added from the web interface is in redis before
                # this process rebuilds its bloom filter. for evidence,
                # check redis anyway so the new rule isn't missed until
                # then.
                if use_refreshed_rules or not evidence_type:
                    continue
            info = self.db.is_whitelisted(key, "domains")
            if not info:
                self.bf_misses += 1
                continue
            self.bf_hits += 1
            rule = json.loads(info)
            if self.match.direction(direction, rule["from"]) and (
                self.match.what_to_ignore(
                    should_ignore, rule["what_to_ignore"]
                )
            ):
                return True
        return False

    def _is_in_tranco_whitelist(
        self, domain: str, direction: Direction, should_ignore: str
    ) -> bool:
        """
        Slips only ignores alerts to the well known domains of the
        tranco list. their flows, and the alerts they cause as a source,
        are kept.

        Parameters:
            domain: the domain to check.
            direction: is the given domain src or dst domain?
            should_ignore: 'flows' or 'alerts'.

        Returns:
            True if the online whitelist is enabled and it whitelists
            this domain.
        """
        parent_domain = utils.extract_hostname(domain)
        return bool(
            self.enable_online_whitelist
            and parent_domain
            and self.is_domain_in_tranco_list(parent_domain)
            and self.match.what_to_ignore(should_ignore, "alerts")
            and self.match.direction(direction, "dst")
        )

    def is_whitelisted(
        self,
        domain: str,
        direction: Direction,
        should_ignore: str,
        evidence_type: str | None = None,
        *,
        use_refreshed_rules: bool = False,
    ) -> bool:
        """
        Checks the whitelisted domains and tranco whitelisted domains for
        the given domain
        :param domain: domain to check if whitelisted
        :param direction: is the given domain src or dst domain?
        :param should_ignore: which whitelist to check? can be flows or alerts
        :param evidence_type: only given when checking an evidence. used to
         match rules that are limited to one evidence type
        :param use_refreshed_rules: skip Redis lookups for keys absent from
         the periodically refreshed filter when screening every connection.
        """
        # the reason why this function doesnt support the Attacker or
        # Victim as a parameter directly is that we may call it on other
        # values. not just attacker and victim domains.
        if not isinstance(domain, str):
            return False

        try:
            domain = self.manager.parser.normalize_whitelist_domain(
                self._remove_port(domain)
            )
        except ValueError:
            return False

        if self.enable_local_whitelist and self._is_in_local_whitelist(
            domain,
            direction,
            should_ignore,
            evidence_type,
            use_refreshed_rules=use_refreshed_rules,
        ):
            return True

        return self._is_in_tranco_whitelist(domain, direction, should_ignore)

    def is_domain_in_tranco_list(self, domain):
        """
        The Tranco list contains the top 10k known benign domains
        https://tranco-list.eu/list/X5QNN/1000000
        """
        return self.db.is_whitelisted_tranco_domain(domain)

    @staticmethod
    def get_tld(url: str):
        """returns the top level domain from the given url"""
        return tldextract.extract(url).suffix
