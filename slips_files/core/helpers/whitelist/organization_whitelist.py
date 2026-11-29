# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import ipaddress
import json
from typing import (
    Dict,
    List,
    Union,
)

from pybloom_live import BloomFilter

from slips_files.common.abstracts.iwhitelist_analyzer import IWhitelistAnalyzer
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    Direction,
    Attacker,
    Victim,
    IoCType,
)

from slips_files.core.helpers.whitelist.domain_whitelist import DomainAnalyzer
from slips_files.core.helpers.whitelist.ip_whitelist import IPAnalyzer


class OrgAnalyzer(IWhitelistAnalyzer):
    """
    is_part_of_a_whitelisted_org()
    is the one you should mainly use
    from the outside.
     unless you're not checking if a flow/alert is whitelisted,
    (e.g. like in is_well_known_org)
    """

    @property
    def name(self):
        return "organization_whitelist_analyzer"

    def init(self):
        self.ip_analyzer = IPAnalyzer(self.db)
        self.domain_analyzer = DomainAnalyzer(self.db)
        self.org_info_path = "slips_files/organizations_info/"
        self.bloom_filters: Dict[str, Dict[str, BloomFilter]]
        self.bloom_filters = self.manager.bloom_filters.org_filters
        self.read_configuration()
        self.whitelisted_orgs: Dict[str, str] = self.db.get_whitelist(
            "organizations"
        )
        # for debugging
        self.bf_hits = 0
        self.bf_misses = 0

    def read_configuration(self):
        conf = ConfigParser()
        self.enable_local_whitelist: bool = conf.enable_local_whitelist()

    def is_domain_in_org(self, domain: str, org: str) -> bool:
        """
        Checks if the given domains belongs to the given org using
        the hardcoded org domains in organizations_info/org_domains
        """
        try:
            normalized_domain = domain.rstrip(".").lower()
            if not normalized_domain:
                return False

            # the org's list may only have a parent of the given domain,
            # e.g. apple.com for captive.apple.com, so check the parents
            # too
            labels = normalized_domain.split(".")
            domain_and_parents = {
                ".".join(labels[index:]) for index in range(len(labels))
            }
            if not any(
                name in self.bloom_filters[org]["domains"]
                for name in domain_and_parents
            ):
                self.bf_hits += 1
                return False

            if self.db.is_domain_in_org_domains(org, normalized_domain):
                self.bf_hits += 1
                return True

            org_domains: List[str] = self.db.get_org_info(org, "domains")
            normalized_org_domains = [
                org_domain.rstrip(".").lower() for org_domain in org_domains
            ]
            for org_domain in normalized_org_domains:
                # match the org domain itself, its subdomains (xyz.org.com
                # when the org has org.com), and its parent (org.com when
                # the org has xyz.org.com)
                if (
                    normalized_domain == org_domain
                    or normalized_domain.endswith(f".{org_domain}")
                    or org_domain.endswith(f".{normalized_domain}")
                ):
                    self.bf_hits += 1
                    return True

            self.bf_misses += 1

        except (KeyError, TypeError):
            # comes here if the whitelisted org doesn't have domains in
            # slips/organizations_info (not a famous org)
            # and ip doesn't have asn info.
            # so we don't know how to link this ip to the whitelisted org!
            pass
        return False

    def is_ip_in_org(self, ip: str, org):
        """
        Check if the given ip belongs to the given org
        """
        try:
            first_octet: str = utils.get_first_octet(ip)
            if not first_octet:
                return

            if first_octet not in self.bloom_filters[org]["first_octets"]:
                self.bf_hits += 1
                return False

            # organization IPs are sorted in the db by first octet for faster
            # search
            cidrs: List[str]
            if cidrs := self.db.is_ip_in_org_ips(org, first_octet):
                ip_obj = ipaddress.ip_address(ip)
                for cidr in cidrs:
                    if ip_obj in ipaddress.ip_network(cidr):
                        self.bf_hits += 1
                        return True

        except (KeyError, TypeError):
            # comes here if the whitelisted org doesn't have
            # info in slips/organizations_info (not a famous org)
            # and ip doesn't have asn info.
            pass

        self.bf_misses += 1
        return False

    def is_ip_asn_in_org_asn(self, ip: str, org):
        """
        returns true if the ASN of the given IP is listed in
         the ASNs of the given org
        """
        ip_data = self.db.get_asn_info(ip)
        if not ip_data:
            return

        try:
            asn_number = ip_data["number"]
        except KeyError:
            return

        return self._is_asn_in_org(asn_number, org)

    def _is_asn_in_org(self, asn: str, org: str) -> bool:
        """
        returns true if the given ASN is listed in the ASNs of the given org
        """
        if not (asn and asn != "Unknown"):
            return False

        # because all ASN stored in slips organization_info/ are uppercase
        asn: str = asn.upper()
        if org.upper() in asn:
            return True

        if asn not in self.bloom_filters[org]["asns"]:
            self.bf_hits += 1
            return False

        if self.db.is_asn_in_org_asn(org, asn):
            self.bf_hits += 1
            return True
        else:
            # bloom filter FP
            self.bf_misses += 1
            return False

    def is_whitelisted(self, flow) -> bool:
        """checks if the given -flow- is whitelisted. not evidence/alerts."""

        if not self.enable_local_whitelist:
            return False

        flow_dns_answers: List[str] = self.ip_analyzer.extract_dns_answers(
            flow
        )

        for domain in self.domain_analyzer.get_dst_domains_of_flow(flow):
            if self._is_part_of_a_whitelisted_org(
                domain, IoCType.DOMAIN, Direction.DST, "flows"
            ):
                return True

        for domain in self.domain_analyzer.get_src_domains_of_flow(flow):
            if self._is_part_of_a_whitelisted_org(
                domain, IoCType.DOMAIN, Direction.SRC, "flows"
            ):
                return True

        if self._is_part_of_a_whitelisted_org(
            flow.saddr, IoCType.IP, Direction.SRC, "flows"
        ):
            return True

        for ip in [flow.daddr] + flow_dns_answers:
            if self._is_part_of_a_whitelisted_org(
                ip, IoCType.IP, Direction.DST, "flows"
            ):
                return True

    def is_ip_part_of_a_whitelisted_org(self, ip: str, org: str) -> bool:
        """
        returns true if the given ip is a part of the given org
        by checking the ASN of the ip and by checking if the IP is
        part of the hardcoded IPs as part of this org in
        slips_files/organizations_info
        """
        if self.is_ip_asn_in_org_asn(ip, org):
            return True

        # search in the list of organization IPs
        return self.is_ip_in_org(ip, org)

    def _is_part_of_a_whitelisted_org(
        self,
        ioc: str,
        ioc_type: IoCType,
        direction: Direction,
        what_to_ignore: str,
    ) -> bool:
        """
        Handles the checking of whitelisted evidence or alerts
        :param ioc: can be an ip or a domain
        :param ioc_type: type of the given ioc, "DOMAIN" or "IP"
        :param direction: direction of the given ioc, src or dst?
        :param what_to_ignore: can be "flows" or "alerts" or "both"
        """
        if ioc_type == IoCType.IP:
            if utils.is_private_ip(ioc):
                return False

        # pick up org rules added or removed while slips is running
        rules = self.pickup_newly_added_whitelist_rules("organizations")
        if rules is not None:
            self.whitelisted_orgs = rules
        if not self.whitelisted_orgs:
            return False

        for org in self.whitelisted_orgs:
            org_info = json.loads(self.whitelisted_orgs[org])

            dir_from_whitelist = org_info["from"]
            if not self.match.direction(direction, dir_from_whitelist):
                continue

            whitelist_what_to_ignore = org_info["what_to_ignore"]
            if not self.match.what_to_ignore(
                what_to_ignore, whitelist_what_to_ignore
            ):
                continue

            cases = {
                IoCType.DOMAIN: self.is_domain_in_org,
                IoCType.IP: self.is_ip_part_of_a_whitelisted_org,
            }
            if cases[ioc_type](ioc, org):
                return True

        return False

    def is_whitelisted_entity(self, entity: Union[Attacker, Victim]) -> bool:
        """
        Checks if the given attacker/victim has an ip, domain or an ASN that
        belongs to a whitelisted org
        """
        for ip in self.manager.extract_ips_from_entity(entity):
            if self._is_part_of_a_whitelisted_org(
                ip, IoCType.IP, entity.direction, "alerts"
            ):
                return True

        for domain in self.manager.extract_domains_from_entity(entity):
            if self._is_part_of_a_whitelisted_org(
                domain,
                IoCType.DOMAIN,
                Direction.DST,  # domains are always dst
                "alerts",
            ):
                return True

        if entity.AS:
            for org in utils.supported_orgs:
                if org.lower() in entity.AS.get("org", "").lower():
                    return True

                if self._is_asn_in_org(entity.AS.get("number", ""), org):
                    return True

        return False
