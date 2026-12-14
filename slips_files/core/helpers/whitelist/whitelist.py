# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import time
import ipaddress
import json
from collections import OrderedDict
from typing import (
    Any,
    Dict,
    List,
    Union,
    Set,
)

from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.input_type import InputType
from slips_files.common.printer import Printer
from slips_files.core.helpers.bloom_filters_manager import BFManager
from slips_files.core.helpers.whitelist.domain_whitelist import DomainAnalyzer
from slips_files.core.helpers.whitelist.ip_whitelist import IPAnalyzer
from slips_files.core.helpers.whitelist.mac_whitelist import MACAnalyzer
from slips_files.core.helpers.whitelist.matcher import WhitelistMatcher
from slips_files.core.helpers.whitelist.organization_whitelist import (
    OrgAnalyzer,
)
from slips_files.core.helpers.whitelist.whitelist_parser import WhitelistParser
from slips_files.core.output import Output
from slips_files.core.structures.evidence import (
    Evidence,
    EvidenceType,
    Direction,
    Attacker,
    Victim,
    IoCType,
    is_icmp_protocol,
)


class Whitelist:
    name = "whitelist"
    # AirPlay devices ask each other for info over RTSP, not HTTP, so zeek
    # has no http.log line for these requests. zeek-scripts/airplay-info.zeek
    # tags their conns as "airplay-info" instead, so that a uri rule with
    # this value can still match them.
    AIRPLAY_INFO_URI = "/info?txtAirPlay&txtRAOP RTSP/1."

    def __init__(self, logger: Output, db, bloom_filter_manager: BFManager):
        self.printer = Printer(logger, self.name)
        self.name = "whitelist"
        self.db = db
        self.bloom_filters: BFManager = bloom_filter_manager
        self.match = WhitelistMatcher()
        self.parser = WhitelistParser(self.db, self)
        self.ip_analyzer = IPAnalyzer(self.db, whitelist_manager=self)
        self.domain_analyzer = DomainAnalyzer(self.db, whitelist_manager=self)
        self.mac_analyzer = MACAnalyzer(self.db, whitelist_manager=self)
        self.org_analyzer = OrgAnalyzer(self.db, whitelist_manager=self)
        self.read_configuration()
        self._filter_slips_own_traffic = (
            self.db.get_input_type() == InputType.INTERFACE
        )
        self._own_source_cache: OrderedDict[str, tuple[bool, float]] = (
            OrderedDict()
        )
        # a local copy of the uri rules, see _get_uri_rules()
        self._uri_rules: Dict[str, Dict[str, str]] = {}
        self._uri_rules_refresh_at = 0.0

    def read_configuration(self):
        conf = ConfigParser()
        self.enable_local_whitelist: bool = conf.enable_local_whitelist()

    def update(self):
        """
        parses the local whitelist specified in the slips.yaml
        and stores the parsed results in the db and in bloom filters
        """
        self.parser.parse()
        self.db.set_whitelist("IPs", self.parser.whitelisted_ips)
        self.db.set_whitelist("domains", self.parser.whitelisted_domains)
        self.db.set_whitelist("organizations", self.parser.whitelisted_orgs)
        self.db.set_whitelist("macs", self.parser.whitelisted_mac)
        self.db.set_whitelist("uris", self.parser.whitelisted_uris)
        self._uri_rules_refresh_at = 0.0

    def _get_uri_rules(self) -> Dict[str, Dict[str, str]]:
        """
        This is called for every http and conn flow, so the rules are
        kept in memory and only read again from the db once every 2
        seconds.

        Returns:
            The uri rules of the whitelist, e.g.
            {"/health": {"from": "both", "what_to_ignore": "flows"}}
        """
        now = time.monotonic()
        if now >= self._uri_rules_refresh_at:
            rules: Dict[str, Dict[str, str]] = {}
            for value, details in self.db.get_whitelist("uris").items():
                try:
                    parsed = json.loads(details)
                except (TypeError, ValueError):
                    continue
                if isinstance(parsed, dict):
                    rules[str(value)] = parsed
            self._uri_rules = rules
            self._uri_rules_refresh_at = now + 2
        return self._uri_rules

    def _matches_whitelisted_uri(self, flow: Any) -> bool:
        """
        Checks http flows by their uri, and conn flows by the
        "airplay-info" tag (see AIRPLAY_INFO_URI).

        Parameters:
            flow: a conn or http flow.

        Returns:
            True if a uri rule says this flow should be ignored.
        """
        flow_type = str(getattr(flow, "type_", ""))
        if flow_type not in {"http", "conn"}:
            return False
        uri = str(getattr(flow, "uri", "")) if flow_type == "http" else ""
        services = str(getattr(flow, "appproto", "")).split(",")
        is_airplay_info_request = "airplay-info" in services
        if not uri and not is_airplay_info_request:
            return False
        return any(
            rule.get("what_to_ignore") in {"flows", "both"}
            and (
                uri == value
                or (is_airplay_info_request and value == self.AIRPLAY_INFO_URI)
            )
            for value, rule in self._get_uri_rules().items()
        )

    def _check_if_whitelisted_domains_of_flow(self, flow) -> bool:
        dst_domains_to_check: List[str] = (
            self.domain_analyzer.get_dst_domains_of_flow(flow)
        )

        src_domains_to_check: List[str] = (
            self.domain_analyzer.get_src_domains_of_flow(flow)
        )

        for domain in dst_domains_to_check:
            if self.domain_analyzer.is_whitelisted(
                domain, Direction.DST, "flows"
            ):
                return True

        for domain in src_domains_to_check:
            if self.domain_analyzer.is_whitelisted(
                domain, Direction.SRC, "flows"
            ):
                return True
        return False

    def _flow_contains_whitelisted_ip(self, flow) -> bool:
        """
        Returns True if any of the flow ips are whitelisted.
        checks the saddr, the daddr, and the dns answer
        """
        if self.ip_analyzer.is_whitelisted(
            flow.saddr, Direction.SRC, "flows", getattr(flow, "sport", None)
        ):
            return True

        if self.ip_analyzer.is_whitelisted(
            flow.daddr, Direction.DST, "flows", getattr(flow, "dport", None)
        ):
            return True

        for answer in self.ip_analyzer.extract_dns_answers(flow):
            if self.ip_analyzer.is_whitelisted(answer, Direction.DST, "flows"):
                return True
        return False

    def _flow_contains_whitelisted_mac(self, flow) -> bool:
        """
        Returns True if any of the flow MAC addresses are whitelisted.
        checks the MAC of the saddr, and the daddr
        """
        if self.mac_analyzer.profile_has_whitelisted_mac(
            flow.saddr, Direction.SRC, "flows"
        ):
            return True

        if self.mac_analyzer.profile_has_whitelisted_mac(
            flow.daddr, Direction.DST, "flows"
        ):
            return True

        # try to get the mac address of the current flow
        src_mac: str = flow.smac if hasattr(flow, "smac") else False
        if self.mac_analyzer.is_whitelisted(src_mac, Direction.SRC, "flows"):
            return True

        dst_mac = flow.dmac if hasattr(flow, "dmac") else False
        if self.mac_analyzer.is_whitelisted(dst_mac, Direction.DST, "flows"):
            return True
        return False

    def is_whitelisted_flow(self, flow) -> bool:
        """
        Checks if the src IP, dst IP, domain, dns answer, or organization
         of this flow is whitelisted.
        """
        if self._is_slips_own_flow(flow):
            return True

        if self._matches_whitelisted_uri(flow):
            return True

        if self._check_if_whitelisted_domains_of_flow(flow):
            return True

        if self._flow_contains_whitelisted_ip(flow):
            return True

        if self._flow_contains_whitelisted_mac(flow):
            return True

        if self.match.is_ignored_flow_type(flow.type_):
            return False

        return self.org_analyzer.is_whitelisted(flow)

    def _is_slips_own_flow(self, flow: Any) -> bool:
        """Exclude a live flow only when its exact tuple came from Slips.

        Parameters:
            flow: Parsed connection or protocol flow.

        Returns:
            True only for a module-owned socket in this live run.
        """
        if not self._filter_slips_own_traffic:
            return False

        proto = str(getattr(flow, "proto", "")).lower()
        src_port = getattr(flow, "sport", None)
        dst_port = getattr(flow, "dport", None)

        if proto not in ("tcp", "udp") or src_port is None or dst_port is None:
            return False

        try:
            src_ip = str(ipaddress.ip_address(str(flow.saddr)))
            dst_ip = str(ipaddress.ip_address(str(flow.daddr)))
        except ValueError:
            return False
        now = time.monotonic()
        cached = self._own_source_cache.get(src_ip)
        if cached is None or cached[1] <= now:
            own_source = (
                self.db.is_slips_own_source_ip(self.db.main_pid, src_ip)
                is True
            )
            self._own_source_cache[src_ip] = (
                own_source,
                now + (60 if own_source else 2),
            )
            if len(self._own_source_cache) > 1024:
                self._own_source_cache.popitem(last=False)
        else:
            own_source = cached[0]
            self._own_source_cache.move_to_end(src_ip)

        if not own_source:
            return False

        return (
            self.db.is_slips_own_connection(
                self.db.main_pid,
                proto,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            )
            is True
        )

    def is_whitelisted_evidence(self, evidence: Evidence) -> bool:
        """
        Checks if an evidence is whitelisted
        """
        if self._is_whitelisted_entity(evidence, "attacker"):
            return True

        if self._is_whitelisted_entity(evidence, "victim"):
            return True
        return False

    def extract_ips_from_entity(
        self, entity: Union[Attacker, Victim]
    ) -> Set[str]:
        """extracts all the ips it can from the given attacker/victim"""
        # check the IPs that belong to this domain
        entity_ip = (
            [entity.value]
            if entity.ioc_type in (IoCType.IP, IoCType.IP.name)
            else []
        )
        resolutions: List[str] = (
            entity.DNS_resolution if entity.DNS_resolution else []
        )
        unique_ips = set(entity_ip + resolutions)
        return unique_ips

    def extract_domains_from_entity(
        self, entity: Union[Attacker, Victim]
    ) -> Set[str]:
        """extracts all the domains it can from the given attacker/victim"""
        # check the rest of the domains that belong to this domain/IP
        queries = entity.queries if entity.queries else []
        # entities of type ips and domains both can have cnames
        cnames = entity.CNAME if entity.CNAME else []
        sni = [entity.SNI] if entity.SNI else []
        entity_domain = (
            [entity.value]
            if entity.ioc_type in (IoCType.DOMAIN, IoCType.DOMAIN.name)
            else []
        )
        unique_domains = set(sni + queries + cnames + entity_domain)
        return unique_domains

    def _is_whitelisted_entity(
        self, evidence: Evidence, entity_type: str
    ) -> bool:
        """
        checks the attacker or victim entities of the given evidence for
        whitelisted ips/domains/SNIs etc.
        :param entity_type: either 'victim' or 'attacker'
        """
        entity: Union[Attacker, Victim]
        entity = getattr(evidence, entity_type, None)
        if not entity:
            return False

        return self.is_whitelisted_evidence_endpoint(
            entity,
            evidence.evidence_type,
            src_port=evidence.src_port,
            dst_port=evidence.dst_port,
            uses_icmp=is_icmp_protocol(getattr(evidence, "proto", None)),
        )

    def is_whitelisted_evidence_endpoint(
        self,
        endpoint: Attacker | Victim,
        evidence_type: EvidenceType,
        *,
        src_port: int | str | None = None,
        dst_port: int | str | None = None,
        uses_icmp: bool = False,
        use_refreshed_rules: bool = False,
    ) -> bool:
        """Check evidence rules before a detector includes an endpoint.

        Parameters:
            endpoint: Source or destination, with any observed names.
            evidence_type: Detection type the endpoint would contribute to.
            src_port: Observed source port, if known.
            dst_port: Observed destination port, if known.
            uses_icmp: Whether the transport uses ICMP type and code.
            use_refreshed_rules: Use periodically refreshed rule filters for
                frequent checks before aggregation.

        Returns:
            Whether an evidence or alert whitelist rule matches the endpoint.
        """
        what_to_ignore = "alerts"
        is_src = endpoint.direction in (Direction.SRC, Direction.SRC.name)
        is_ip_entity = endpoint.ioc_type in (IoCType.IP, IoCType.IP.name)
        port = src_port if is_src else dst_port

        for ip in self.extract_ips_from_entity(endpoint):
            # The ports belong to the endpoint's own IP,
            # not to the IPs its domain resolves to
            is_endpoint_ip = is_ip_entity and ip == endpoint.value
            # needed by rules like 1.2.3.4->*:902. icmp has no ports
            destination = (
                {"dst_port": dst_port}
                if is_src and is_endpoint_ip and not uses_icmp
                else {}
            )
            if self.ip_analyzer.is_whitelisted(
                ip,
                endpoint.direction,
                what_to_ignore,
                port if is_endpoint_ip else None,
                evidence_type.name,
                use_refreshed_rules=use_refreshed_rules,
                **destination,
            ):
                return True

        for domain in self.extract_domains_from_entity(endpoint):
            if self.domain_analyzer.is_whitelisted(
                domain,
                endpoint.direction,
                what_to_ignore,
                evidence_type.name,
                use_refreshed_rules=use_refreshed_rules,
            ):
                return True

        if self.mac_analyzer.profile_has_whitelisted_mac(
            endpoint.value, endpoint.direction, what_to_ignore
        ):
            return True

        if self.org_analyzer.is_whitelisted_entity(endpoint):
            return True

        return False

    def get_bloom_filters_stats(self) -> Dict[str, float]:
        """
        returns the bloom filters stats
        """
        total_hits = 0
        total_misses = 0

        for helper in (
            self.ip_analyzer,
            self.domain_analyzer,
            self.mac_analyzer,
            self.org_analyzer,
        ):
            total_hits += helper.bf_hits
            total_misses += helper.bf_misses

        # Bloom filters cannot produce false negatives:D
        return (
            f"Number of times bloom filter was acuurate (TN + TP):"
            f" {total_hits}, FPs: {total_misses}"
        )
