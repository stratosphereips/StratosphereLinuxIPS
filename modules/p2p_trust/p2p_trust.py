# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import errno
import ipaddress
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import netifaces
import psutil
import time
from pathlib import Path
from typing import Dict, Optional
import json
import base64
import hashlib

from modules.p2p_trust.catchup_exchanger import (
    CatchupExchanger,
    build_network_id_from_gateway,
    summarize_catchup_message,
)
from modules.p2p_trust.catchup_incidents_keeper import CatchupIncidentsKeeper
from modules.p2p_trust.catchup_settings import CatchupSettings

from slips_files.common.ips import IPV4_LOCALHOST, LOCALHOST_HOSTNAME
from slips_files.common.style import green
from slips_files.common.mac import normalize_mac, classify_mac
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.common.abstracts.imodule import IModule
from slips_files.core.database.redis_db.redis_auth import (
    get_redis_auth_conf_path,
)
import modules.p2p_trust.trust.base_model as reputation_model
import modules.p2p_trust.utils.utils as p2p_utils
from modules.p2p_trust.trust.observation_record_builder import (
    build_observation_record,
)
from modules.p2p_trust.trust.report_validation_settings import (
    LOCAL_REPUTATION_HALF_LIFE_SECONDS,
)
from modules.p2p_trust.trust.report_validator import ReportValidator
from slips_files.core.database.sqlite_db.host_profiles import HostProfileStore
from modules.supported_module_names import Modules
from modules.p2p_trust.utils.go_director import GoDirector
from slips_files.core.structures.evidence import (
    dict_to_evidence,
    Evidence,
    ProfileID,
    TimeWindow,
    Attacker,
    ThreatLevel,
    EvidenceType,
    IoCType,
    Direction,
)

LOCALHOST = IPV4_LOCALHOST

# the mDNS group name that peers use to find each other. peers with a
# different name never find each other
RENDEZVOUS = "slips"

# the only message types pigeon puts in the p2p_gopy channel
MESSAGE_TYPES_SENT_BY_PIGEON = ("peer_update", "connection_update", "go_data")

# how often we look for new reviews (verdicts) given in the web interface
SECONDS_BETWEEN_WEB_REVIEW_CHECKS = 5
# how often we store the trust of each connected peer in the trust db
SECONDS_BETWEEN_PEER_TRUST_SAMPLES = 60
# how often past evidence of slips is copied to the catch-up db
SECONDS_BETWEEN_CATCHUP_IMPORTS = 1
# sleep of the main loop, so an idle module doesn't use a whole cpu core
MAIN_LOOP_SLEEP_SECONDS = 0.05
# a blame is forwarded to the blocking module when this much of the peers
# agree with it, even if blame_threshold is not reached
MIN_PEER_SUPPORT_TO_FORWARD_BLAME = 0.85

# -- blocks requested by catch-up (local_p2p.catch_up.protection) --
# a catch-up block lasts this long. it is also how old the local evidence
# and the last incident of a peer can be to still count.
# same value as PROTECTION_FRESHNESS_SECONDS in catchup_incidents_keeper.py
CATCHUP_BLOCK_SECONDS = 300
# max blocks catch-up can keep active at the same time in 1 network.
# same value as the LIMIT of get_active_protection_requests() in
# catchup_incidents_keeper.py
MAX_ACTIVE_CATCHUP_BLOCKS = 32
# only this many of the configured peer_ids are used. same value as the
# limit in get_fresh_incidents_of_target() in catchup_incidents_keeper.py
MAX_PEERS_ALLOWED_TO_SUPPORT_A_BLOCK = 64
# our own evidence is enough for a catch-up block when it is at least this
# malicious, this confident, and comes from one of these detection methods
MIN_LOCAL_SCORE_FOR_CATCHUP_BLOCK = 0.8
MIN_LOCAL_CONFIDENCE_FOR_CATCHUP_BLOCK = 0.9
DETECTION_METHODS_TRUSTED_FOR_CATCHUP_BLOCK = {
    "SIGNATURE",
    "INTEGRITY",
    "HONEYPOT",
}
# without local evidence, this many peers and this many different detector
# families have to report the same target
MIN_PEERS_FOR_CATCHUP_BLOCK = 2
MIN_DETECTOR_FAMILIES_FOR_CATCHUP_BLOCK = 2
# a mac of a real network card (not broadcast, multicast, empty ...)
MAC_TYPES_OF_A_REAL_DEVICE = {
    "locally_administered",
    "universally_administered",
}


def validate_slips_data(message_data: str) -> (str, int):
    """
    Check that message received from p2p_data_request channel has correct
    format:  json serialized {
                    'ip': str(saddr),
                    'profileid' : str(profileid),
                    'twid' :  str(twid),
                    'proto' : str(proto),
                    'ip_state' : 'srcip',
                    'stime': starttime,
                    'uid': uid,
                    'cache_age': cache_age
                }

    If the message is correct, the two values are
     returned as a tuple (str, int).
    If not, (None, None) is returned.
    :param message_data: data from slips request channel
    :return: the received msg or None tuple
    """

    try:
        message_data = json.loads(message_data)
        ip_address = message_data.get("ip")
        # time_since_cached = int(message_data.get('cache_age', 0))
        return message_data if p2p_utils.is_unicast_ip(ip_address) else None
    except ValueError:
        # message has wrong format
        print(
            f"The message received from p2p_data_request channel"
            f" has incorrect format: {message_data}"
        )
        return None


class Trust(IModule):
    name = "p2p_trust"
    description = "Enables sharing detection data with other Slips instances"
    authors = ["Dita", "Alya Gomaa"]
    pigeon_port = 6668
    rename_with_port = False
    # slips_update_channel = "ip_info_change"
    p2p_data_request_channel = "p2p_data_request"
    gopy_channel_raw = "p2p_gopy"
    pygo_channel_raw = "p2p_pygo"
    # weight given to Slips' own local opinion of an IP, vs. the
    # network's, when deciding whether to act on a peer's blame report.
    # 1 means the network's blame is ignored completely, 0 means only
    # the network's opinion matters.
    ips_weight = 0.5
    # the minimum combined (local + network) opinion an IP has to reach
    # before a blame report is forwarded to the blocking module. Uses
    # the same 0 (benign) to 1 (malicious) scale as evidence threat
    # levels.
    blame_threshold = 0.5
    start_pigeon = True
    active_p2p_connection_ttl = 300
    p2p_connection_heartbeat_interval = 60
    pigeon_socket_scan_interval = 5
    local_ip_check_interval = 5
    max_bootstrap_peers = 50
    report_min_interval = 300
    report_cache_limit = 4096
    # or make sure the binary is in $PATH
    pigeon_binary_dir = Path.cwd() / "p2p4slips"
    pigeon_binary = pigeon_binary_dir / "p2p4slips"
    pigeon_key_file = "pigeon.keys"
    rename_redis_ip_info = False
    override_p2p = False

    def init(self, *args, **kwargs):
        self.read_configuration()
        self.db.clear_peer_trust()
        # pigeon generate keys and stores them in the following dir, if this
        # is placed in the <output> dir,
        # when restarting slips, it will look for the old keys in the new
        # output dir! so it wont find them and will
        # generate new keys, and therefore new peerid!
        # store the keys in slips main dir so they don't change every run
        self.p2p_trust_runtime_dir = self.db.get_p2p_trust_dir()
        self.sql_db_name = self.db.get_p2p_trust_db_path()

        self.port = self.p2p_listen_port
        self.host = self.get_local_IP()
        self.last_local_ip_check = time.monotonic()
        str_port = str(self.port) if self.rename_with_port else ""

        self.gopy_channel = self.gopy_channel_raw + str_port
        self.pygo_channel = self.pygo_channel_raw + str_port
        # old pigeon binaries don't add the slips version to their msgs.
        # only the channel pigeon uses to talk to us accepts msgs
        # without a version.
        self.unversioned_channels = frozenset({self.gopy_channel})
        self.storage_name = self.db.constants.IPS_INFO
        if self.rename_redis_ip_info:
            self.storage_name += str(self.port)

        # todo don't duplicate this dict, move it to slips_utils
        # all evidence slips detects has threat levels of strings
        # each string should have a corresponding int value to be able to calculate
        # the accumulated threat level and alert
        self.threat_levels = {
            "info": 0,
            "low": 0.2,
            "medium": 0.5,
            "high": 0.8,
            "critical": 1,
        }

        # flag to ensure slips prints multiaddress only once
        self.mutliaddress_printed = False
        self.last_log_rotation_time = time.time()
        self.rotation_period = 86400  # 1 day in seconds
        self.last_report_compaction_time = 0
        self.report_compaction_interval = 5
        self.report_compaction_batch_size = 1000
        self.last_sent_evidence_reports: dict[tuple[str, float], float] = {}
        self.last_p2p_connection_heartbeat_time = 0

    def subscribe_to_channels(self):
        self.c1 = self.db.subscribe("report_to_peers")
        # channel to send msgs to whenever slips needs
        # info from other peers about an ip
        self.c2 = self.db.subscribe(self.p2p_data_request_channel)
        # this channel receives peers requests/updates
        self.c3 = self.db.subscribe(self.gopy_channel)
        self.c_alert = self.db.subscribe("new_alert")
        self.channels = {
            "report_to_peers": self.c1,
            self.p2p_data_request_channel: self.c2,
            self.gopy_channel: self.c3,
            "new_alert": self.c_alert,
        }

    def _init_log_files(self):
        # should be called after reading configs
        self.pigeon_logfile_raw = self.get_module_specific_output_path(
            "p2p.log"
        )
        self.p2p_reports_logfile = self.get_module_specific_output_path(
            "p2p_reports.log"
        )
        if self.create_p2p_logfile:
            self.setup_pigeon_logfile_rotation()

    def setup_pigeon_logfile_rotation(self):
        str_port = str(self.port) if self.rename_with_port else ""
        self.pigeon_logfile = self.pigeon_logfile_raw + str_port
        self.print(f"Storing p2p in {self.pigeon_logfile}")

    def read_configuration(self):
        conf = ConfigParser()
        self.create_p2p_logfile: bool = conf.create_p2p_logfile()
        self.p2p_listen_port: int = conf.p2p_listen_port()

    def get_local_IP(self) -> str:
        """
        Returns the IPv4 of the interface slips is monitoring (-i). when
        slips is not given an interface, the interface of the default
        route is used.
        Doesn't need internet access. Raises ValueError when no IPv4 is
        found.
        """
        interface = self.args.interface
        if not interface:
            default_gateway = (
                netifaces.gateways().get("default", {}).get(netifaces.AF_INET)
            )
            # default_gateway is (gateway ip, interface name, ...)
            interface = default_gateway[1] if default_gateway else None
        if interface:
            for address in netifaces.ifaddresses(interface).get(
                netifaces.AF_INET, []
            ):
                if address.get("addr"):
                    return address["addr"]
        raise ValueError(
            "Local P2P requires an interface with an IPv4 address."
        )

    def _configure(self):
        self.trust_db = self.db.trust_db
        self.catchup = self._create_catchup_exchanger()
        self.report_validator = ReportValidator(
            Path(self.db.get_p2p_trust_dir()) / "report_validation.sqlite",
            ConfigParser().read_configuration(
                "local_p2p", "report_agreement", {}
            ),
        )
        self.trust_db.execute("DELETE FROM opinion_cache")
        self.reputation_model = reputation_model.BaseModel(
            self.logger,
            self.trust_db,
            self.db,
            self.report_validator,
            self._get_network_id,
        )

        self.go_director = GoDirector(
            self.logger,
            self.trust_db,
            self.db,
            self.storage_name,
            override_p2p=self.override_p2p,
            report_func=self.evaluate_blame_report,
            request_func=self.respond_to_message_request,
            blame_evaluator=self.evaluate_blame_report,
            gopy_channel=self.gopy_channel,
            pygo_channel=self.pygo_channel,
            p2p_reports_logfile=self.p2p_reports_logfile,
            is_slips_started_by_an_update=getattr(
                self.args, "is_slips_started_by_an_update", False
            ),
            report_validator=self.report_validator,
            get_network_id=self._get_network_id,
            catchup=self.catchup,
        )

    def _create_catchup_exchanger(self) -> CatchupExchanger | None:
        """
        Reads local_p2p.catch_up from the config and returns the
        CatchupExchanger that talks to the peers, or None when catch-up is
        disabled.
        Also sets self.catchup_protection_config, the "protection" part
        of that config (when catch-up is allowed to ask for a block).
        """
        catchup_config = ConfigParser().read_configuration(
            "local_p2p", "catch_up", {}
        )
        settings = CatchupSettings.from_config(catchup_config)
        self.catchup_protection_config = (
            catchup_config.get("protection", {})
            if isinstance(catchup_config, dict)
            else {}
        )
        if not settings.enabled:
            return None
        return CatchupExchanger(
            CatchupIncidentsKeeper(
                Path(self.db.get_p2p_trust_dir()) / "catchup.sqlite",
                settings,
            ),
            self._get_catchup_network_id,
            self._get_own_peer_id,
            self._send_catchup_message,
            self._record_imported_catchup_incident,
            self._release_catchup_blocks_of_network,
        )

    def _get_own_peer_id(self) -> str:
        """
        Returns our own peer id, the part after /p2p/ in our multiaddress.
        Returns "" until pigeon starts and stores the multiaddress.
        """
        multiaddress = str(self.db.get_multiaddr() or "")
        return (
            multiaddress.rsplit("/p2p/", 1)[-1].strip()
            if "/p2p/" in multiaddress
            else ""
        )

    def _get_catchup_network_id(self) -> str:
        """
        Returns the id catch-up uses for the network we are in now,
        "gateway:<mac of the router>|<subnet>".
        Returns "" when we are not connected to a network.
        """
        network_state = self.db.get_network_state(
            getattr(self.args, "interface", "")
        )
        return (
            build_network_id_from_gateway(network_state)
            if isinstance(network_state, dict)
            else ""
        )

    def _send_catchup_message(self, peer_id: str, message: dict) -> None:
        """
        Sends a catch-up message to 1 peer through pigeon, and stores a
        short summary of it for the p2p graph of the web interface.
        """
        encoded_message = base64.b64encode(
            json.dumps(message, allow_nan=False).encode()
        ).decode()
        self.db.publish(
            self.pygo_channel,
            json.dumps({"recipient": peer_id, "message": encoded_message}),
        )
        self.db.record_p2p_message(
            "sent",
            {
                **summarize_catchup_message(message),
                "peer": peer_id,
            },
        )

    def _record_imported_catchup_incident(
        self, sender_peer_id: str, incident: dict
    ) -> None:
        """
        Called for every catch-up incident we accept from a peer.
        Stores it for the p2p graph of the web interface, then checks if
        its target should be blocked.

        sender_peer_id is the peer that sent us the incident. the peer
        that detected it is incident["author"].
        """
        self.db.record_p2p_message(
            "received",
            {
                "message_type": "catchup",
                "peer": sender_peer_id,
                "target": incident["target"],
                "origin_peer": incident["author"],
                "observed_at": incident["last_seen"],
                "incident": incident["incident"],
                "state": incident["state"],
                "reported_detections": [
                    {
                        "evidence_type": incident.get("evidence_type", ""),
                        "description": incident.get("description", ""),
                        "module": incident.get("module", ""),
                        "observed_at": incident["last_seen"],
                    }
                ],
            },
        )
        self._block_or_unblock_target_of_incident(incident)

    def _release_catchup_blocks_of_network(self, network_id: str) -> None:
        """
        Called when we move to another network. Asks the blocking module
        to remove the blocks that catch-up asked for in the network we
        left. Blocks made by the rest of slips are not touched.
        """
        keeper = self.catchup.incidents_keeper
        for block_request in keeper.get_active_protection_requests(network_id):
            self._release_catchup_block(
                network_id, block_request["target"], block_request["owner"]
            )

    def _block_or_unblock_target_of_incident(self, incident: dict) -> None:
        """
        Asks the blocking module to block the target of this catch-up
        incident for up to 5 minutes when there is enough support for it
        (see _has_enough_support_to_block()), and takes back a block we
        asked for earlier when the support is gone.

        A peer alone can never cause a block, and we never block our own
        IPs or the gateway.
        """
        if not self._is_catchup_blocking_enabled():
            return
        target = incident["target"]
        network_id = self._get_catchup_network_id()
        if self._is_own_ip_or_gateway(target):
            return

        has_local_evidence = self._has_strong_local_evidence_of(target)
        allowed_peer_ids = self._get_peers_allowed_to_support_a_block()
        supporting_incidents = self._get_incidents_supporting_a_block(
            network_id, target, has_local_evidence, allowed_peer_ids
        )
        has_enough_support = self._has_enough_support_to_block(
            supporting_incidents, has_local_evidence, allowed_peer_ids
        )
        keeper = self.catchup.incidents_keeper
        is_blocked_by_catchup = self._is_block_request_active(
            keeper.get_protection_request(network_id, target)
        )
        lease_owner = (
            "p2p-catchup:"
            + hashlib.sha256(f"{network_id}|{target}".encode()).hexdigest()
        )
        if not has_enough_support:
            if is_blocked_by_catchup:
                self._release_catchup_block(network_id, target, lease_owner)
            return

        if not is_blocked_by_catchup and self._is_catchup_block_limit_reached(
            network_id
        ):
            return
        self._request_catchup_block(
            network_id, target, lease_owner, supporting_incidents
        )

    def _is_catchup_blocking_enabled(self) -> bool:
        """
        True when catch-up is running, local_p2p.catch_up.protection is
        enabled and the blocking module is running.
        """
        catchup = getattr(self, "catchup", None)
        config = getattr(self, "catchup_protection_config", {})
        if not isinstance(catchup, CatchupExchanger) or not isinstance(
            config, dict
        ):
            return False
        if config.get("enabled", True) is not True:
            return False
        return bool(self.db.get_pid_of(Modules.BLOCKING))

    def _is_own_ip_or_gateway(self, ip: str) -> bool:
        if ip in utils.get_own_ips(ret="List", include_public=False):
            return True
        network_state = (
            self.db.get_network_state(getattr(self.args, "interface", ""))
            or {}
        )
        return ip == network_state.get("gateway_ip")

    def _has_strong_local_evidence_of(self, target: str) -> bool:
        """
        True when our own detectors saw this IP doing something very
        malicious in the last 5 minutes: score >= 0.8, confidence >= 0.9
        and a detection method we trust (signature, integrity or
        honeypot).
        """
        score, confidence, provenance = (
            self.report_validator.get_local_opinion_of_target(
                f"{self._get_network_id()}|{target}",
                max_age=CATCHUP_BLOCK_SECONDS,
            )
        )
        if score is None:
            return False
        is_method_trusted = any(
            detector_info.get("method")
            in DETECTION_METHODS_TRUSTED_FOR_CATCHUP_BLOCK
            for detector_info in provenance
        )
        return (
            score >= MIN_LOCAL_SCORE_FOR_CATCHUP_BLOCK
            and confidence >= MIN_LOCAL_CONFIDENCE_FOR_CATCHUP_BLOCK
            and is_method_trusted
        )

    def _get_peers_allowed_to_support_a_block(self) -> set[str]:
        """
        Returns the peer ids in local_p2p.catch_up.protection.peer_ids.
        Incidents of these peers can cause a block without evidence of
        our own. Only the first 64 are used.
        """
        peer_ids = getattr(self, "catchup_protection_config", {}).get(
            "peer_ids", []
        )
        if not isinstance(peer_ids, list):
            return set()
        return set(peer_ids[:MAX_PEERS_ALLOWED_TO_SUPPORT_A_BLOCK])

    def _get_incidents_supporting_a_block(
        self,
        network_id: str,
        target: str,
        has_local_evidence: bool,
        allowed_peer_ids: set[str],
    ) -> list[dict]:
        """
        Returns the fresh and strong incidents about target that count as
        support for blocking it. With local evidence the incidents of any
        peer count, without it only the ones of the allowed peers.

        Private IPs are given to different devices over time. so for a
        private target we only keep the incidents about the device (mac)
        that has this IP now.
        """
        incidents = (
            self.catchup.incidents_keeper.get_fresh_incidents_of_target(
                network_id,
                target,
                None if has_local_evidence else sorted(allowed_peer_ids),
            )
        )
        if not ipaddress.ip_address(target).is_private:
            return incidents
        mac = normalize_mac(
            self.db.get_mac_addr_from_profile(f"profile_{target}")
        )
        return [
            incident
            for incident in incidents
            if classify_mac(mac) in MAC_TYPES_OF_A_REAL_DEVICE
            and normalize_mac(incident.get("target_mac")) == mac
        ]

    def _has_enough_support_to_block(
        self,
        supporting_incidents: list[dict],
        has_local_evidence: bool,
        allowed_peer_ids: set[str],
    ) -> bool:
        """
        A target can be blocked when there are supporting incidents and
        one of these is true:
        - our own detectors have strong evidence about it
        - at least 2 allowed peers reported it, with detectors of at
          least 2 different families. 2 peers running the same detector
          can be wrong in the same way.
        """
        from modules.p2p_trust.trust.detector_info_builder import (
            get_detector_family,
        )

        incidents_of_allowed_peers = [
            incident
            for incident in supporting_incidents
            if incident["author"] in allowed_peer_ids
        ]
        reporting_peer_ids = {
            incident["author"] for incident in incidents_of_allowed_peers
        }
        detector_families = {
            get_detector_family(
                incident.get("evidence_type", ""), incident.get("module", "")
            )
            for incident in incidents_of_allowed_peers
        }
        if not supporting_incidents:
            return False
        if has_local_evidence:
            return True
        return (
            len(reporting_peer_ids) >= MIN_PEERS_FOR_CATCHUP_BLOCK
            and len(detector_families)
            >= MIN_DETECTOR_FAMILIES_FOR_CATCHUP_BLOCK
        )

    @staticmethod
    def _is_block_request_active(block_request: dict) -> bool:
        """
        block_request is what the keeper stored the last time catch-up
        asked for a block of a target, {} when it never did.
        True when that block was not released and did not expire yet.
        """
        return (
            block_request.get("state") == "requested"
            and block_request.get("expires", 0) > time.time()
        )

    def _is_catchup_block_limit_reached(self, network_id: str) -> bool:
        active_block_requests = (
            self.catchup.incidents_keeper.get_active_protection_requests(
                network_id
            )
        )
        return len(active_block_requests) >= MAX_ACTIVE_CATCHUP_BLOCKS

    def _release_catchup_block(
        self, network_id: str, target: str, lease_owner: str
    ) -> None:
        """
        Asks the blocking module to remove the block that catch-up asked
        for. lease_owner tells the blocking module which block is ours, so
        a block of the same IP made by the rest of slips stays.
        """
        self.db.publish(
            "new_blocking",
            json.dumps(
                {"ip": target, "block": False, "lease_owner": lease_owner}
            ),
        )
        self.catchup.incidents_keeper.store_protection_request(
            network_id, target, lease_owner, time.time(), "release requested"
        )

    def _request_catchup_block(
        self,
        network_id: str,
        target: str,
        lease_owner: str,
        supporting_incidents: list[dict],
    ) -> None:
        """
        Asks the blocking module to block target in both directions. The
        block ends by itself 5 minutes after the last supporting incident
        was seen, and never later than 5 minutes from now.
        """
        last_incident_time = max(
            incident["last_seen"] for incident in supporting_incidents
        )
        block_until = min(
            time.time() + CATCHUP_BLOCK_SECONDS,
            last_incident_time + CATCHUP_BLOCK_SECONDS,
        )
        self.db.publish(
            "new_blocking",
            json.dumps(
                {
                    "ip": target,
                    "block": True,
                    "from": True,
                    "to": True,
                    "lease_owner": lease_owner,
                    "lease_until": block_until,
                    "interface": utils.get_interface_of_ip(
                        target, self.db, self.args
                    ),
                }
            ),
        )
        self.catchup.incidents_keeper.store_protection_request(
            network_id, target, lease_owner, block_until, "requested"
        )

    def _get_network_id(self) -> str:
        """
        Returns the id of the network we are in now,
        "gateway:<mac of the router>". The same private IP in 2 networks
        is 2 different hosts, so what we know about an IP is stored per
        network id.
        When the router is not known, an id that is only used by this run
        of slips is returned.
        """
        interface = getattr(self.args, "interface", "")
        network_state = self.db.get_network_state(interface)
        return HostProfileStore.build_network_id(
            network_state if isinstance(network_state, dict) else {},
            f"{self.parent_output_dir}:{self.db.main_pid}",
        )

    def _build_observation_of_reviewed_evidence(self, evidence: dict) -> dict:
        """
        Turns an evidence that an analyst reviewed in the web interface
        into an observation record of the ReportValidator.

        The evidence can be old, and we may be in another network today.
        Evidence of our own detectors that doesn't say where it was seen
        gets the network its IP was in at that time, taken from the host
        profiles db. When that is not known the record keeps the id of
        this run.

        evidence is the evidence dict as stored in the flows sqlite db.
        """
        observation = build_observation_record(
            evidence, f"run:{self.parent_output_dir}:{self.db.main_pid}"
        )
        if not observation:
            return observation
        if evidence.get("detection_provenance") or evidence.get("peer_report"):
            return observation

        network_id = self.db.get_network_of_observation(
            observation["target"],
            observation["observed_at"],
        ).get("network_id")
        # a comma means the IP was seen in more than 1 network at that time
        if network_id and "," not in network_id:
            observation["network_id"] = network_id
            observation["target_key"] = f"{network_id}|{observation['target']}"
        return observation

    def _apply_web_review_feedback(self) -> None:
        """
        Every 5 seconds, gives the ReportValidator the reviews (verdicts
        like false positive) that analysts saved in the web interface.

        When there are new reviews, or we moved to another network, the
        cached opinions of the network are deleted because they were
        computed without them.
        """
        validator = getattr(self, "report_validator", None)
        now = time.monotonic()
        if not isinstance(validator, ReportValidator):
            return
        if (
            now - getattr(self, "last_web_review_check", 0)
            < SECONDS_BETWEEN_WEB_REVIEW_CHECKS
        ):
            return
        self.last_web_review_check = now
        try:
            validator.apply_queued_web_reviews(self.db.sqlite.get_db_path())
            validator.import_saved_web_reviews(
                self.db.sqlite.get_db_path(),
                self._build_observation_of_reviewed_evidence,
            )
            reviews_and_network = (
                validator.get_feedback_revision(),
                self._get_network_id(),
            )
            if reviews_and_network != getattr(
                self, "last_reviews_and_network", None
            ):
                self._forget_opinions_made_before_reviews(validator)
                self.last_reviews_and_network = reviews_and_network
            validator.delete_old_unreviewed_observations()
        except (sqlite3.Error, OSError) as error:
            self.print(f"P2P feedback will be retried: {error}", 0, 1)

    def _forget_opinions_made_before_reviews(
        self, validator: ReportValidator
    ) -> None:
        """
        Deletes the cached network opinions, and tells catch-up about the
        reviews so it stops sharing incidents that were reviewed as wrong.
        """
        self.trust_db.execute("DELETE FROM opinion_cache")
        catchup = getattr(self, "catchup", None)
        if isinstance(catchup, CatchupExchanger):
            catchup.apply_reviews(validator)

    def _should_rebuild_pigeon_binary(self) -> bool:
        """
        Check whether the p2p binary should be rebuilt after a Slips update.

        Returns:
            True when Slips was started by the update manager and local p2p
            is enabled, otherwise False.
        """
        return bool(
            self.start_pigeon
            and getattr(self.args, "is_slips_started_by_an_update", False)
            and self.conf.use_local_p2p()
        )

    def _rebuild_pigeon_binary_after_slips_update(self) -> bool:
        """
        Rebuild the p2p4slips binary after a live Slips update when needed.

        Returns:
            True when no rebuild is needed or the rebuild succeeds,
            otherwise False.
        """
        if not self._should_rebuild_pigeon_binary():
            return True

        return self._build_pigeon_binary("after Slips update")

    def _build_pigeon_binary(self, reason: str) -> bool:
        """
        Rebuild the p2p4slips binary.

        Parameters:
            reason: Human-readable reason included in log messages.

        Returns:
            True when the rebuild succeeds, otherwise False.
        """
        self.print(f"Rebuilding p2p4slips {reason}. This can take some time.")
        try:
            subprocess.run(
                ["go", "build", "-buildvcs=false"],
                cwd=self.pigeon_binary_dir,
                check=True,
                capture_output=True,
                text=True,
            )
        except OSError as error:
            self.print(
                f"Warning: Failed to rebuild p2p4slips {reason}. "
                f"Error: {error}"
            )
            return False
        except subprocess.CalledProcessError as error:
            error_output = (error.stderr or error.stdout or str(error)).strip()
            self.print(
                f"Warning: Failed to rebuild p2p4slips {reason}. "
                f"Error: {error_output}"
            )
            return False

        self.print(f"Done rebuilding p2p4slips {reason}.")
        return True

    def extract_confidence(self, evidence: Evidence) -> Optional[float]:
        """
        returns the confidence of the given evidence or None if no
        confidence was found
        """
        confidence: float = evidence.confidence

        if confidence:
            return confidence

        attacker_ip: str = evidence.attacker.value
        self.print(
            f"IP {attacker_ip} doesn't have a confidence. "
            f"not sharing to the network.",
            0,
            2,
        )
        return

    def extract_threat_level(
        self, evidence: Evidence
    ) -> Optional[ThreatLevel]:
        """
        returns the confidence of the given evidence or None if no
        confidence was found
        """
        threat_level: ThreatLevel = evidence.threat_level

        if threat_level:
            return threat_level

        attacker_ip: str = evidence.attacker.value
        self.print(
            f"IP {attacker_ip} doesn't have a threat_level. "
            f"not sharing to the network.",
            0,
            2,
        )

        return

    def should_share(self, evidence: Evidence) -> bool:
        """
        decides whether to report the given evidence to other
        peers
        """
        own_ips = utils.get_own_ips(ret="List", include_public=False)
        if evidence.attacker.value in own_ips:
            return False

        if evidence.evidence_type in {
            EvidenceType.P2P_REPORT,
            EvidenceType.MALICIOUS_IP_FROM_P2P_NETWORK,
        }:
            # we shouldn't re-share evidence reported by other peers
            return False

        if evidence.attacker.ioc_type != IoCType.IP.name:
            # we only share ips with other peers.
            return False

        if not p2p_utils.is_unicast_ip(evidence.attacker.value):
            return False

        confidence = self.extract_confidence(evidence)
        if not confidence:
            return False

        threat_level: ThreatLevel = self.extract_threat_level(evidence)
        if not threat_level or threat_level.value <= 0:
            return False

        return True

    def new_evidence_callback(self, msg: Dict[str, str]):
        """
        Called for every evidence slips generates (a msg in the
        report_to_peers channel).
        Stores the evidence for catch-up and for the ReportValidator, then
        reports the attacker to the other peers when should_share() says
        so and the same report was not sent in the last
        report_min_interval seconds.
        """
        try:
            evidence: Dict[str, str] = json.loads(msg["data"])
        except json.decoder.JSONDecodeError:
            return
        evidence: Evidence = dict_to_evidence(evidence)
        self._store_evidence_as_catchup_incident(evidence)
        observation, provenance = self._store_evidence_as_local_observation(
            evidence
        )

        if not self.should_share(evidence):
            return

        network_id = observation["network_id"] if observation else ""
        report_key = (
            evidence.attacker.value,
            evidence.threat_level.value,
            evidence.evidence_type.name,
            provenance[0]["rule_version"] if provenance else "legacy",
            network_id,
        )
        now = time.monotonic()
        if self._was_report_sent_recently(report_key, now):
            return
        self._remember_sent_report(report_key, now)
        self._report_evidence_to_peers(evidence, provenance, network_id)

    def _store_evidence_as_catchup_incident(self, evidence: Evidence) -> None:
        """
        Stores our evidence in the catch-up db, so peers that join the
        network later can ask for it. Does nothing when catch-up is
        disabled.
        When the attacker is in our local network its mac is stored too,
        because another device can have the same IP later.
        """
        catchup = getattr(self, "catchup", None)
        if not isinstance(catchup, CatchupExchanger):
            return
        evidence_dict = utils.to_dict(evidence)
        attacker_ip = evidence.attacker.value
        network_state = (
            self.db.get_network_state(getattr(self.args, "interface", ""))
            or {}
        )
        try:
            if ipaddress.ip_address(attacker_ip) in ipaddress.ip_network(
                network_state.get("local_network", "")
            ):
                evidence_dict["target_mac"] = normalize_mac(
                    self.db.get_mac_addr_from_profile(f"profile_{attacker_ip}")
                )
        except ValueError:
            # the attacker is not an IP, or the local network is unknown
            pass
        try:
            catchup.incidents_keeper.store_own_evidence_as_incident(
                evidence_dict,
                self._get_catchup_network_id(),
                self._get_own_peer_id(),
            )
        except (sqlite3.Error, OSError, ValueError) as error:
            self.print(f"P2P catch-up observation deferred: {error}", 0, 1)

    def _store_evidence_as_local_observation(
        self, evidence: Evidence
    ) -> tuple[dict, list[dict]]:
        """
        Stores our evidence in the ReportValidator, which later compares
        it with what the peers report.

        Returns (observation, provenance):
        - observation: the record that was built for the evidence. empty
          when there is no ReportValidator or the evidence can't be used.
        - provenance: [info about the detector that made the evidence],
          sent to the peers with our report. [] when the evidence was not
          made by a slips module.
        """
        validator = getattr(self, "report_validator", None)
        if not isinstance(validator, ReportValidator):
            return {}, []
        observation = build_observation_record(
            utils.to_dict(evidence), self._get_network_id()
        )
        provenance = []
        if observation and not observation.get("peer_id"):
            validator.store_local_observation(observation)
            slips_modules = {module.value for module in Modules}
            if observation["provenance"].get("module") in slips_modules:
                provenance = [observation["provenance"]]
        return observation, provenance

    def _was_report_sent_recently(self, report_key: tuple, now: float) -> bool:
        """
        True when we sent the same report (same attacker, threat level,
        evidence type, detector version and network) to the peers less
        than report_min_interval seconds ago.
        now is time.monotonic().
        """
        sent_reports = getattr(self, "last_sent_evidence_reports", None)
        if sent_reports is None:
            sent_reports = self.last_sent_evidence_reports = {}
        last_sent = sent_reports.get(report_key, -self.report_min_interval)
        return now - last_sent < self.report_min_interval

    def _remember_sent_report(self, report_key: tuple, now: float) -> None:
        """
        Saves when this report was sent. Only the last report_cache_limit
        reports are remembered, the oldest one is dropped first.
        """
        sent_reports = self.last_sent_evidence_reports
        # pop first so the key moves to the end of the dict (the newest)
        sent_reports.pop(report_key, None)
        sent_reports[report_key] = now
        if len(sent_reports) > self.report_cache_limit:
            sent_reports.pop(next(iter(sent_reports)))

    def _report_evidence_to_peers(
        self, evidence: Evidence, provenance: list[dict], network_id: str
    ) -> None:
        """
        Sends the attacker, threat level and confidence of the evidence
        to all peers.
        The confidence is lowered when analysts reviewed evidence of the
        same detector as false positives in this network.
        """
        confidence = evidence.confidence
        if provenance:
            confidence *= self.report_validator.get_detector_weight(
                provenance[0]["evidence_type"],
                provenance[0]["rule_version"],
                network_id + "|",
            )
        arguments = [
            evidence.attacker.value,
            evidence.threat_level.value,
            confidence,
            "*",
            self.pygo_channel,
            self.db,
        ]
        if provenance:
            arguments.append(provenance)
        p2p_utils.send_evaluation_to_go(*arguments)

    def new_alert_callback(self, msg: Dict[str, str]) -> None:
        """
        Called for every alert of slips (a msg in the new_alert channel).
        Sends a blame about the alerted IP to all peers, with the score
        and confidence slips has for it.
        """
        try:
            alert = json.loads(msg["data"])
            ip = str(alert["profile"]["ip"])
            last_evidence_type = alert["last_evidence"]["evidence_type"]
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            return
        if not self._should_blame_alerted_ip(ip, last_evidence_type):
            return
        score, confidence = p2p_utils.get_ip_info_from_slips(ip, self.db)
        if score is None or confidence is None or score <= 0:
            return
        provenance = []
        validator = getattr(self, "report_validator", None)
        if isinstance(validator, ReportValidator):
            score, confidence, provenance = (
                self._get_local_opinion_of_alerted_ip(alert, ip)
            )
            if score is None or confidence is None:
                return
        arguments = [
            ip,
            min(1.0, max(0.0, score)),
            min(1.0, max(0.0, confidence)),
            self.pygo_channel,
            self.db,
        ]
        if provenance:
            arguments.append(provenance)
        p2p_utils.send_blame_to_go(*arguments)

    @staticmethod
    def _should_blame_alerted_ip(ip: str, last_evidence_type: str) -> bool:
        """
        We don't blame our own IPs, or IPs that can't be an attacker
        (multicast, broadcast ...). An alert that was completed by a
        report of the peers is not sent back to them either.
        """
        if last_evidence_type in (
            EvidenceType.P2P_REPORT.name,
            EvidenceType.MALICIOUS_IP_FROM_P2P_NETWORK.name,
        ):
            return False
        if not p2p_utils.is_unicast_ip(ip):
            return False
        return ip not in utils.get_own_ips(ret="List", include_public=False)

    def _get_local_opinion_of_alerted_ip(
        self, alert: dict, ip: str
    ) -> tuple[float | None, float | None, list[dict]]:
        """
        Stores every evidence of the alert in the ReportValidator, then
        returns what our own detectors say about the IP as
        (score, confidence, provenance).
        Returns (None, None, []) when no evidence of ours can be used, for
        example when all of it was reviewed as a false positive.
        """
        validator = self.report_validator
        evidence_of_alert = self.db.get_evidence_of_alert(
            str(alert.get("id", ""))
        )
        for evidence in evidence_of_alert:
            observation = build_observation_record(
                evidence, self._get_network_id()
            )
            if observation and not observation.get("peer_id"):
                validator.store_local_observation(observation)
        return validator.get_local_opinion_of_target(
            f"{self._get_network_id()}|{ip}"
        )

    def gopy_callback(self, msg: Dict):
        """
        this function is called whenever slips receives peers requests/updates
        happens when a msg is sent in the gopy_channel.
        """
        # try:
        data: str = msg["data"]
        data: dict = json.loads(data)
        self.go_director.handle_gopy_data(data)
        # except Exception as e:
        #     self.printer.print(f'Exception in gopy_callback: {e} ', 0, 1)

    def is_msg_version_compatible(self, message: dict, channel: str) -> bool:
        """
        Msgs of old pigeon binaries (the gopy channel) don't have the
        slips version in them, so for this channel we only check that the
        msg looks like one that pigeon sends. Msgs of all other channels get the usual version
        check of IModule.
        """
        if message and channel == self.gopy_channel:
            try:
                pigeon_message = json.loads(message["data"])
            except (KeyError, TypeError, ValueError):
                return False
            return self._is_valid_pigeon_message(pigeon_message)
        return super().is_msg_version_compatible(message, channel)

    @staticmethod
    def _is_valid_pigeon_message(pigeon_message) -> bool:
        return (
            isinstance(pigeon_message, dict)
            and pigeon_message.get("message_type")
            in MESSAGE_TYPES_SENT_BY_PIGEON
            and isinstance(pigeon_message.get("message_contents"), dict)
        )

    # def update_callback(self, msg: Dict):
    #     try:
    #         data = msg["data"]
    #         self.print(f"IP info was updated in slips for ip: {data}")
    #         self.handle_update(data)
    #     except Exception as e:
    #         self.printer.print(f"Exception {e} in update_callback")

    def data_request_callback(self, msg: Dict):
        try:
            # ignore subscribe msgs (first 2 msgs sent in redis channel)
            if msg and not isinstance(msg["data"], int):
                self.handle_data_request(msg["data"])
        except Exception as e:
            self.print(
                f"Exception: {e} .. msg: {msg} in " f"data_request_callback()",
                0,
                1,
            )

    def set_evidence_malicious_ip(
        self, ip_info: dict, threat_level: float, confidence: float
    ) -> None:
        """
        Set an evidence for a malicious IP met in the timewindow
        ip_info format is json serialized {
                     'ip': the source/dst ip
                     'profileid' : profile where the alert was generated.
                        It includes the src ip
                     'twid' : name of the timewindow when it happened.
                     'proto' : protocol
                     'ip_state' : is basically the answer to "which one is the
                                   blacklisted IP"?'can be 'srcip' or
                                    'dstip',
                     'stime': Exact time when the evidence happened
                     'uid': Zeek uid of the flow that generated the evidence,
                     'cache_age': How old is the info about this ip
                 }
        :param threat_level: the threat level we learned form the network
        :param confidence: how confident the network opinion is about this opinion
        """
        attacker_ip: str = ip_info.get("ip")
        peers_that_replied: str = self._describe_peers_that_replied(
            attacker_ip, ip_info.get("report_after_id")
        )
        profileid = ip_info.get("profileid")
        saddr = profileid.split("_")[-1]

        threat_level: str = utils.threat_level_to_string(threat_level)
        threat_level: ThreatLevel = ThreatLevel[threat_level.upper()]
        twid_int = int(ip_info.get("twid").replace("timewindow", ""))

        if "src" in ip_info.get("ip_state"):
            description = (
                f"Connection from blacklisted IP {attacker_ip} "
                f"to {saddr} Source: Slips P2P network.{peers_that_replied}"
            )
        else:
            description = (
                f"Connection to blacklisted IP {attacker_ip} "
                f"from {saddr} Source: Slips P2P network.{peers_that_replied}"
            )

        evidence = Evidence(
            evidence_type=EvidenceType.MALICIOUS_IP_FROM_P2P_NETWORK,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=attacker_ip,
            ),
            threat_level=threat_level,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=attacker_ip),
            timewindow=TimeWindow(number=twid_int),
            uid=[ip_info.get("uid")],
            timestamp=str(ip_info.get("stime")),
        )
        self.db.set_evidence(evidence)

    def _describe_peers_that_replied(
        self, ip: str, report_after_id: int | None
    ) -> str:
        """
        Returns the sentence of the evidence description that says which
        peers answered our question about this ip, with the IP of each
        peer when we know it.
        Only reports stored after report_after_id are used, these are the
        answers to this question and not older reports.
        """
        peer_ids = sorted(
            self.trust_db.get_reporter_peerids_for_ip(ip, report_after_id)
        )
        if not peer_ids:
            return " No peer reply was recorded for this lookup."
        peers = []
        for peer_id in peer_ids:
            _last_seen, peer_ip = self.trust_db.get_ip_of_peer(peer_id)
            peers.append(f"{peer_id} ({peer_ip})" if peer_ip else peer_id)
        return (
            f" Replied to this lookup, peer{'s' if len(peer_ids) != 1 else ''}: "
            f"{', '.join(peers)}."
        )

    def handle_data_request(self, message_data: str) -> None:
        """
        Process the request from Slips, ask the network and
        process the network response.

        Three `arguments` are expected in the redis channel:
            ip_address: str,
            cache_age: int [seconds]
        The return value is sent to the redis channel
         `p2p_data_response` in the format:
            ip_address: str,
            timestamp: int [time of assembling the response],
            network_opinion: float,
            network_confidence: float,
            network_competence: float,
            network_trust: float

        This method will check if any data not older than `cache_age`
        is saved in cache. If yes, this data is returned.
        If not, the database is checked.
        An ASK query is sent to the network and responses
        are collected and saved into the redis database.

        :param message_data: The data received from the redis
         channel `p2p_data_response`
        :return: None, the result is saved into the redis
            database under key `p2p4slips`
        """
        # make sure that IP address is valid
        # and cache age is a valid timestamp from the past
        ip_info = validate_slips_data(message_data)
        if ip_info is None:
            # IP address is not valid, aborting
            # print(f"DEBUGGING: IP address is not valid:
            # {ip_info}, not asking the network")
            return
        # ip_info is {
        #             'ip': str(saddr),
        #             'profileid' : str(profileid),
        #             'twid' :  str(twid),
        #             'proto' : str(proto),
        #             'ip_state' : 'srcip',
        #             'stime': starttime,
        #             'uid': uid,
        #             'cache_age': cache_age
        #         }
        ip_address = ip_info.get("ip")
        cache_age = ip_info.get("cache_age")
        # if data is in cache and is recent enough,
        # nothing happens and Slips should just check the database
        (
            cached_score,
            cached_confidence,
            cached_network_score,
            cached_timestamp,
        ) = self.trust_db.get_cached_network_opinion("ip", ip_address)
        if (
            cached_score is not None
            and time.time() - cached_timestamp < cache_age
        ):
            # cached value is ok, do nothing
            # print("DEBUGGING:  cached value is ok, not asking the network.")
            return

        # since cached value is old, ask the peers

        # TODO: in some cases, it is not necessary to wait, specify
        #  that and implement it
        #       I do not remember writing this comment. I have no idea
        #       in which cases there is no need to wait? Maybe
        #       when everybody responds asap?
        report_after_id = self.trust_db.get_latest_report_id()
        p2p_utils.send_request_to_go(ip_address, self.pygo_channel, self.db)
        self.print(
            f"[Slips -> The Network] request about {ip_address}",
            log_to_logfiles_only=True,
        )

        # go will send a reply in no longer than 10s (or whatever the
        # timeout there is set to). The reply will be
        # processed by an independent process in this module and
        # database will be updated accordingly
        time.sleep(2)

        # get data from db, processed by the trust model
        # this score and confidence are the network's opinion
        (
            combined_score,
            combined_confidence,
        ) = self.reputation_model.get_opinion_on_ip(
            ip_address, report_after_id
        )

        ip_info["report_after_id"] = report_after_id

        self.process_network_response(
            ip_address,
            combined_score,
            combined_confidence,
            ip_info,
        )

    def process_network_response(
        self,
        ip,
        combined_score,
        combined_confidence,
        ip_info,
    ):
        """
        stores the reported score and confidence about the ip and adds an
        evidence if necessary like when the peers report a malicious ip
        """
        if not p2p_utils.is_unicast_ip(ip):
            return
        # no data in db - this happens when testing,
        # if there is not enough data on peers
        if combined_score is None or combined_confidence is None:
            self.print(
                f"No data received from the network about {ip}\n",
                0,
                2,
                log_to_logfiles_only=True,
            )
            return

        self.print(
            f"The Network shared some data about {ip}, "
            f"Shared data: score={combined_score}, "
            f"confidence={combined_confidence} saving it now!\n",
            0,
            2,
            log_to_logfiles_only=True,
        )

        if combined_score * combined_confidence > 0:
            self.set_evidence_malicious_ip(
                ip_info, combined_score, combined_confidence
            )

    def respond_to_message_request(self, key, reporter):
        # todo do you mean another peer is asking me about
        #  an ip? yes. in override mode
        """
        Handle data request from a peer (in overriding p2p mode) (set to false by defualt)
        :param key: The ip requested by the peer
        :param reporter: The peer that sent the request
        return a json response

        """
        pass

    def _does_pigeon_support_flag(self, flag: str) -> bool:
        """
        The pigeon binary on disk can be older than this slips and not
        know some of the flags we pass to it. This looks for the given
        flag (e.g. "-slips-version") in the output of "p2p4slips -help".
        Returns False too when the binary can't be run.
        """
        try:
            result = subprocess.run(
                [str(self.pigeon_binary), "-help"],
                capture_output=True,
                check=False,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return flag in f"{result.stdout}\n{result.stderr}"

    def _get_pigeon_command(self) -> list[str]:
        """
        Returns the command that starts pigeon, as a list for Popen.
        Flags that the pigeon binary on disk doesn't know are left out.
        """
        params = {
            "-port": str(self.port),
            "-host": "0.0.0.0",
            "-rendezvous": RENDEZVOUS,
            "-key-file": self.pigeon_key_file,
            "-peerstore-file": "pigeon.peerstore.json",
            "--redis-db": f"{LOCALHOST_HOSTNAME}:{self.redis_port}",
            "-redis-auth-conf": get_redis_auth_conf_path(),
            "-redis-channel-pygo": self.pygo_channel_raw,
            "-redis-channel-gopy": self.gopy_channel_raw,
        }
        if self._does_pigeon_support_flag("-slips-version"):
            params["-slips-version"] = self.slips_version
        else:
            self.print(
                "Warning: The installed p2p4slips binary does not support "
                "-slips-version; starting in legacy compatibility mode."
            )

        bootstrap_peers = self._get_bootstrap_peer_addresses()
        if bootstrap_peers and self._does_pigeon_support_flag(
            "-bootstrap-peers"
        ):
            params["-bootstrap-peers"] = ",".join(bootstrap_peers)

        command = [str(self.pigeon_binary)] + [
            utils.sanitize(item) for pair in params.items() for item in pair
        ]
        if self._does_pigeon_support_flag("-catchup-enabled"):
            is_catchup_enabled = isinstance(
                getattr(self, "catchup", None), CatchupExchanger
            )
            command.append(
                f"-catchup-enabled={str(is_catchup_enabled).lower()}"
            )
        return command

    def _get_bootstrap_peer_addresses(self) -> list[str]:
        """
        Returns the multiaddresses of the peers we talked to lately that
        are in one of our local subnets, at most max_bootstrap_peers.
        Pigeon connects to them when it starts instead of waiting to
        discover them again.
        """
        trust_db = getattr(self, "trust_db", None)
        if trust_db is None:
            return []

        try:
            subnets = self._get_local_subnets()
        except (OSError, ValueError):
            subnets = set()

        # peer id -> multiaddress
        addresses: dict[str, str] = {}
        # first the peers whose port we know, then the peers we only know
        # the IP of. for those we guess they listen on the same port as us
        try:
            known_addresses = trust_db.get_recent_peer_addresses(
                self.max_bootstrap_peers
            )
        except (AttributeError, TypeError):
            known_addresses = []
        if isinstance(known_addresses, (list, tuple)):
            for peer_id, address, port, _timestamp in known_addresses:
                self._add_bootstrap_address(
                    addresses, str(peer_id), str(address), port, subnets
                )

        try:
            known_ips = trust_db.get_recent_peer_ips(self.max_bootstrap_peers)
        except (AttributeError, TypeError):
            known_ips = []
        if isinstance(known_ips, (list, tuple)):
            for peer_id, address, _timestamp in known_ips:
                self._add_bootstrap_address(
                    addresses, str(peer_id), str(address), self.port, subnets
                )

        return list(addresses.values())[: self.max_bootstrap_peers]

    def _add_bootstrap_address(
        self,
        addresses: dict[str, str],
        peer_id: str,
        address: str,
        port: int,
        subnets: set[ipaddress.IPv4Network],
    ) -> None:
        """
        Adds the multiaddress of the peer to the given addresses dict
        {peer id: multiaddress}.
        Nothing is added when the peer is already there, the IPv4 or port
        is not valid, the IP is our own, or the IP is not in any of the
        given subnets (an empty subnets set accepts every IP).
        """
        if peer_id in addresses:
            return
        try:
            peer_ip = ipaddress.IPv4Address(address)
            peer_port = int(port)
        except (ipaddress.AddressValueError, TypeError, ValueError):
            return
        if peer_port < 1 or peer_port > 65535:
            return
        if subnets and not any(peer_ip in subnet for subnet in subnets):
            return
        if address == getattr(self, "host", ""):
            return
        addresses[peer_id] = f"/ip4/{peer_ip}/tcp/{peer_port}/p2p/{peer_id}"

    def _get_local_subnets(self) -> set[ipaddress.IPv4Network]:
        """
        Returns the IPv4 subnets this machine is connected to, 1 for each
        address of each interface. Loopback and link-local (169.254.x.x)
        addresses are skipped.
        """
        subnets = set()
        for interface in netifaces.interfaces():
            if interface == "lo0":
                continue
            for entry in netifaces.ifaddresses(interface).get(
                netifaces.AF_INET, []
            ):
                address, netmask = entry.get("addr"), entry.get("netmask")
                if not address or not netmask:
                    continue
                local_ip = ipaddress.IPv4Address(address)
                if local_ip.is_loopback or local_ip.is_link_local:
                    continue
                subnets.add(
                    ipaddress.ip_network(f"{address}/{netmask}", strict=False)
                )
        return subnets

    def evaluate_blame_report(
        self, reporter: str, report_time: int, data: dict
    ) -> None:
        """
        Decide whether a peer's "blame" (a request to block an IP)
        should be forwarded to the blocking module.

        - Implements the trust model from the original Dovecot/Omega-Trust
        thesis (Hollmannova, 2020): a single peer's report is never enough
        on its own to trigger a block.

        - called only after a "blame" message has been validated and stored in the
        trust db like any other report, so it already counts towards
        the network's opinion on this IP.


        We combine Slips' own local opinion of the IP with the
        network's trust-weighted opinion (Omega-score * Omega-confidence,
        aggregated over every peer that has reported on this IP so
        far, weighted by how much we trust each reporter):
            prediction = ips_weight * local_opinion
                         + (1 - ips_weight) * network_opinion
        and only forward the blame to the blocking pipeline if that
        combined prediction reaches blame_threshold.

        :param reporter: The peer that sent the report
        :param report_time: Time of receiving the report, provided by the go part
        :param data: Report data
        """
        if data.get("message_type") != "blame":
            return

        key = data["key"]
        if not p2p_utils.is_unicast_ip(key):
            return

        # the network's trust-weighted opinion on this IP, aggregated
        # over every peer that reported on it so far (not just this
        # one reporter)
        network_score, network_confidence = (
            self.reputation_model.get_opinion_on_ip(key)
        )
        if network_score is None or network_confidence is None:
            self.print(
                f"No aggregated network opinion on {key} yet. "
                f"Not forwarding this blame report.",
                0,
                2,
                log_to_logfiles_only=True,
            )
            return
        network_opinion = network_score * network_confidence

        local_score, local_confidence = p2p_utils.get_ip_info_from_slips(
            key, self.db
        )
        local_opinion = (
            0 if local_score is None else local_score * local_confidence
        )
        validator = getattr(self, "report_validator", None)
        if isinstance(validator, ReportValidator):
            local_opinion, network_opinion = (
                self._get_opinions_using_report_validator(key, network_opinion)
            )

        prediction = (
            self.ips_weight * local_opinion
            + (1 - self.ips_weight) * network_opinion
        )

        peer_support = self._get_peer_support_of_blame(key)
        if (
            prediction < self.blame_threshold
            and peer_support < MIN_PEER_SUPPORT_TO_FORWARD_BLAME
        ):
            self.print(
                f"Blame report about {key} from {reporter} doesn't meet "
                f"the blame_threshold ({prediction} < "
                f"{self.blame_threshold}). Not blocking it.",
                0,
                2,
                log_to_logfiles_only=True,
            )
            return

        self.print(
            f"Blame report about {key} confirmed by the network "
            f"(prediction={prediction}, independent blame support="
            f"{peer_support}). Forwarding {key} to the blocking "
            f"module.",
            0,
            2,
            log_to_logfiles_only=True,
        )
        # give the report to evidenceProcess to decide whether to block or not
        self.db.publish("new_blame", json.dumps(data))

    def _get_opinions_using_report_validator(
        self, ip: str, network_opinion: float
    ) -> tuple[float, float]:
        """
        Returns (local opinion, network opinion) about the ip, both are
        score * confidence.

        - the local opinion is what our own evidence in the
          ReportValidator says, so evidence that was reviewed as a false
          positive doesn't count. 0 when there is none.
        - the network opinion is returned as given, except when the
          peers used the same detector family as our own evidence and no
          analyst confirmed an evidence of that family yet. The same
          detector can be wrong in the same way on every peer, so then
          only the other families count: the network opinion becomes
          their average score * their average confidence, or 0 when
          there are no other families.
        """
        target = f"{self._get_network_id()}|{ip}"
        local_score, local_confidence, provenance = (
            self.report_validator.get_local_opinion_of_target(target)
        )
        local_opinion = (
            0 if local_score is None else local_score * local_confidence
        )
        # filled by the get_opinion_on_ip() call of evaluate_blame_report
        peer_agreement = getattr(
            self.reputation_model, "last_corroboration", {}
        )
        is_agreement_about_this_ip = (
            isinstance(peer_agreement, dict)
            and peer_agreement.get("target") == target
        )
        if not is_agreement_about_this_ip or not provenance:
            return local_opinion, network_opinion

        our_family = provenance[0].get("family")
        family_opinions = peer_agreement.get("families", {})
        if our_family not in family_opinions or family_opinions[
            our_family
        ].get("validated"):
            return local_opinion, network_opinion

        return local_opinion, self._get_network_opinion_without_family(
            family_opinions, our_family
        )

    @staticmethod
    def _get_network_opinion_without_family(
        family_opinions: dict, family_to_skip: str
    ) -> float:
        """
        Returns average score * average confidence of all the detector
        families the peers reported except the given one, 0 when no
        other family is left.
        family_opinions is {family: {"score": .., "confidence": ..}}
        """
        opinions = [
            opinion
            for family, opinion in family_opinions.items()
            if family != family_to_skip
        ]
        if not opinions:
            return 0
        return (
            sum(opinion["score"] for opinion in opinions)
            * sum(opinion["confidence"] for opinion in opinions)
            / len(opinions) ** 2
        )

    def _get_peer_support_of_blame(self, ip: str) -> float:
        """
        Returns how much the peers back up the blame of this ip, from 0
        to 1. It is the "support" that the last get_opinion_on_ip() call
        computed.
        Returns 0 when the ReportValidator is not used, or that call was
        about another ip.
        """
        validator = getattr(self, "report_validator", None)
        peer_agreement = getattr(
            self.reputation_model, "last_corroboration", {}
        )
        if not isinstance(peer_agreement, dict) or not isinstance(
            validator, ReportValidator
        ):
            return 0
        if peer_agreement.get("target") != f"{self._get_network_id()}|{ip}":
            return 0
        return float(peer_agreement.get("support", 0))

    def _rebuild_pigeon_if_too_old(self) -> bool:
        """
        The pigeon binary on disk can be older than this slips. This
        rebuilds it when it doesn't know the flags we need.

        Returns False when p2p can't start with this binary.
        When only catch-up is not supported and the rebuild fails,
        catch-up is turned off and True is returned, because the rest of
        p2p still works.
        """
        if not self._does_pigeon_support_flag("-local-dial-version"):
            if not self._build_pigeon_binary(
                "for local-network peer dialing"
            ) or not self._does_pigeon_support_flag("-local-dial-version"):
                self.print(
                    "P2P needs the updated Pigeon dial policy; update the "
                    "p2p4slips submodule, rebuild, and restart Slips.",
                    0,
                    1,
                )
                return False

        if isinstance(
            getattr(self, "catchup", None), CatchupExchanger
        ) and not self._does_pigeon_support_flag("-catchup-version"):
            if not self._build_pigeon_binary(
                "for authenticated network catch-up"
            ):
                self.print(
                    "Network catch-up needs the updated Pigeon binary; "
                    "live P2P remains available.",
                    0,
                    1,
                )
                self.catchup = None
                self.go_director.catchup = None
        return True

    def _build_missing_pigeon_binary(self) -> bool:
        """
        Builds pigeon when its binary doesn't exist. That's only possible if
        the p2p4slips submodule was downloaded, if not, this tells the user
        how to get it.

        Returns:
            True if the binary exists now.
        """
        if not (Path(self.pigeon_binary_dir) / "go.mod").is_file():
            self.print(
                "Pigeon is missing. From the Slips checkout, run "
                "'git submodule update --init p2p4slips' and "
                "'go -C p2p4slips build -buildvcs=false', then restart Slips.",
                0,
                1,
            )
            return False

        if not self._build_pigeon_binary("because the executable is missing"):
            return False

        return bool(shutil.which(self.pigeon_binary))

    def _start_pigeon(self) -> None:
        """
        Start the p2p4slips process when local p2p is enabled.

        Returns:
            None.
        """
        self.pigeon = None
        if not self.start_pigeon:
            return

        if not self._rebuild_pigeon_binary_after_slips_update():
            return

        if not shutil.which(self.pigeon_binary):
            if not self._build_missing_pigeon_binary():
                return

        if not self._rebuild_pigeon_if_too_old():
            return

        executable = self._get_pigeon_command()

        if self.create_p2p_logfile:
            pigeon_log_path = self.pigeon_logfile
        else:
            pigeon_log_path = os.devnull
        outfile = open(pigeon_log_path, "+w")

        try:
            self.pigeon = subprocess.Popen(
                executable,
                cwd=self.p2p_trust_runtime_dir,
                stdout=outfile,
                stderr=subprocess.STDOUT,
            )
        except OSError as error:
            if error.errno != errno.ENOEXEC:
                self.print(
                    f"Warning: Failed to start p2p4slips. Error: {error}"
                )
                return

            self.print(
                "Warning: p2p4slips binary is not executable on this "
                "system. Trying to rebuild it locally."
            )
            if not self._build_pigeon_binary("for this system"):
                return

            try:
                executable = self._get_pigeon_command()
                self.pigeon = subprocess.Popen(
                    executable,
                    cwd=self.p2p_trust_runtime_dir,
                    stdout=outfile,
                    stderr=subprocess.STDOUT,
                )
            except OSError as retry_error:
                self.print(
                    "Warning: Failed to start p2p4slips after rebuilding. "
                    f"Error: {retry_error}"
                )
                return

        time.sleep(0.1)
        return_code = self.pigeon.poll()
        if return_code is not None:
            self.print(
                "Warning: p2p4slips exited during startup with return code "
                f"{return_code}. Check {pigeon_log_path}."
            )
            self.pigeon = None
            return

        self.print(f"P2P is listening on {self.host} port {self.port}.")

    def _record_pigeon_connections(self) -> None:
        """
        Tells the db which connections are the ones of pigeon, so slips
        doesn't analyze its own p2p traffic.
        """
        for connection in self._scan_open_connections_of_pigeon():
            endpoints = self._get_endpoints_of_connection(connection)
            if endpoints is None:
                continue
            protocol, local_ip, local_port, remote_ip, remote_port = endpoints
            # zeek can see either side as the source of the flow, so
            # store the connection in both directions
            self.db.record_slips_own_connection(
                self.db.main_pid,
                protocol,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
            )
            self.db.record_slips_own_connection(
                self.db.main_pid,
                protocol,
                remote_ip,
                remote_port,
                local_ip,
                local_port,
            )

    def _scan_open_connections_of_pigeon(self) -> list:
        """
        Returns the tcp and udp connections the pigeon process has open
        now (psutil connections).
        Returns [] when pigeon is not running, and when the last scan was
        less than pigeon_socket_scan_interval seconds ago.
        """
        pigeon = getattr(self, "pigeon", None)
        if pigeon is None or pigeon.poll() is not None:
            return []
        if not isinstance(getattr(pigeon, "pid", None), int):
            return []
        now = time.monotonic()
        if now - getattr(self, "_last_pigeon_socket_scan", 0) < (
            self.pigeon_socket_scan_interval
        ):
            return []
        self._last_pigeon_socket_scan = now
        try:
            return psutil.Process(pigeon.pid).net_connections(kind="inet")
        except (psutil.Error, OSError):
            return []

    @staticmethod
    def _get_endpoints_of_connection(connection) -> tuple | None:
        """
        Returns (protocol, local ip, local port, remote ip, remote port)
        of a psutil connection, protocol is "tcp" or "udp".
        Returns None for the connections we don't record: the ones not
        connected to anyone, of another protocol, with a bad IP, or to
        localhost (like the connection of pigeon to redis).
        """
        if not connection.laddr or not connection.raddr:
            return None
        protocol = {socket.SOCK_STREAM: "tcp", socket.SOCK_DGRAM: "udp"}.get(
            connection.type, ""
        )
        if not protocol:
            return None
        local_ip, local_port = connection.laddr[:2]
        remote_ip, remote_port = connection.raddr[:2]
        try:
            local_ip = str(ipaddress.ip_address(local_ip))
            remote_ip = str(ipaddress.ip_address(remote_ip))
        except ValueError:
            return None
        if ipaddress.ip_address(remote_ip).is_loopback:
            return None
        return protocol, local_ip, local_port, remote_ip, remote_port

    def shutdown_gracefully(self) -> None:
        """
        Stops pigeon and waits for it to exit, then forgets the connected
        peers and closes the trust db.
        """
        self._stop_pigeon()
        self.db.clear_authenticated_p2p_connections()
        self.db.store_connected_peers([])
        if hasattr(self, "trust_db"):
            self.trust_db.__del__()

    def _stop_pigeon(self) -> None:
        """
        Stop the p2p4slips child and wait until it has exited.

        This method is idempotent so it can run during both normal cleanup and
        the final safeguard around an unexpected module exit.
        """
        pigeon = getattr(self, "pigeon", None)
        if pigeon is None:
            return

        if pigeon.poll() is None:
            pigeon.send_signal(signal.SIGINT)
            try:
                pigeon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.print(
                    "Warning: p2p4slips did not stop after SIGINT; "
                    "terminating it."
                )
                pigeon.terminate()
                try:
                    pigeon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.print(
                        "Warning: p2p4slips did not terminate; killing it."
                    )
                    pigeon.kill()
                    pigeon.wait()

        self.pigeon = None

    def _get_monitored_networks(self) -> tuple[tuple[str, str, str], ...]:
        """
        Returns (interface, subnet, mac of the gateway) for each
        interface slips monitors that is connected now (the one of -i, or
        the ones of the access point mode).
        It changes when we move to another network. It doesn't change
        when only our own IP or the dns server changes.
        """
        interface = getattr(self.args, "interface", None)
        interfaces = [interface] if isinstance(interface, str) else []
        access_point = getattr(self.args, "access_point", None)
        if not interfaces and isinstance(access_point, str):
            interfaces = access_point.split(",")
        networks = []
        for interface in interfaces:
            network_state = self.db.get_network_state(interface.strip())
            if not isinstance(network_state, dict):
                continue
            if not network_state.get("connected"):
                continue
            networks.append(
                (
                    interface.strip(),
                    network_state.get("local_network", ""),
                    network_state.get("gateway_mac", ""),
                )
            )
        return tuple(sorted(networks))

    def _restart_pigeon_if_network_changed(self) -> None:
        """
        Every local_ip_check_interval seconds, checks if our IP or the
        network we are in changed (wifi and ethernet can change while
        slips is running) and restarts pigeon if so.

        Pigeon keeps using and announcing (mDNS) the address it had when
        it started, so it can't find the peers of the new network without
        a restart.
        Also starts pigeon when it is not running.
        """
        now = time.monotonic()
        if (
            now - getattr(self, "last_local_ip_check", 0)
            < self.local_ip_check_interval
        ):
            return
        self.last_local_ip_check = now

        if not hasattr(self, "host"):
            return

        try:
            current_ip = self.get_local_IP()
        except (OSError, ValueError):
            return

        monitored_networks = self._get_monitored_networks()
        previous_networks = getattr(
            self, "_networks_pigeon_started_in", monitored_networks
        )
        self._networks_pigeon_started_in = monitored_networks
        has_network_changed = (
            current_ip != self.host or monitored_networks != previous_networks
        )
        is_pigeon_running = getattr(self, "pigeon", None) is not None
        if not has_network_changed and is_pigeon_running:
            return

        if has_network_changed:
            self._stop_pigeon_of_previous_network(current_ip)
        self._start_pigeon()

    def _stop_pigeon_of_previous_network(self, current_ip: str) -> None:
        """
        Stops pigeon and forgets the peers of the network we left.
        current_ip is our IP in the new network.
        """
        self.print(
            f"Monitored network changed (IP {self.host} -> "
            f"{current_ip}); restarting Pigeon to reconnect to local peers."
        )
        self._stop_pigeon()
        self.db.clear_authenticated_p2p_connections()
        self.db.store_connected_peers([])
        self.host = current_ip
        self.mutliaddress_printed = False

    def run(self) -> None:
        """Run p2p_trust and guarantee its Go child cannot be orphaned."""
        try:
            super().run()
        finally:
            self._stop_pigeon()

    def pre_main(self):
        utils.drop_root_privs_permanently()
        self._init_log_files()
        self._configure()
        self._networks_pigeon_started_in = self._get_monitored_networks()
        self.db.clear_authenticated_p2p_connections()
        self.db.store_connected_peers([])
        self._start_pigeon()
        # check if it was possible to start up pigeon
        if self.start_pigeon and self.pigeon is None:
            self.print(
                "Module was supposed to start up pigeon but it was not"
                " possible to start pigeon! Exiting..."
            )
            return 1

        # should call self.update_callback
        # self.c4 = self.db.subscribe(self.slips_update_channel)

    def should_stop(self) -> bool:
        """
        Unlike other modules, p2p stops as soon as slips starts shutting
        down. It doesn't wait until the msgs left in its channels are
        handled.
        """
        return self.termination_event.is_set()

    def _store_peer_trust_samples(self, now: float) -> None:
        """
        Once a minute, stores the trust we have in every connected peer
        in the trust db. This history is what the web interface shows,
        and it is stored here so it has no holes when nobody has the web
        interface open.
        now is a unix timestamp.
        """
        if (
            now - getattr(self, "_last_peer_trust_sample_time", 0)
            < SECONDS_BETWEEN_PEER_TRUST_SAMPLES
        ):
            return
        self._last_peer_trust_sample_time = now
        network_id = self._get_network_id()
        samples = []
        sampled_peer_ids = set()
        connections = sorted(
            self.db.get_authenticated_p2p_connections(),
            key=lambda connection: str(connection.get("remote_ip") or ""),
        )
        for connection in connections:
            peer_id = connection.get("peer_id")
            # a peer can have many connections, 1 sample is enough
            if (
                peer_id in sampled_peer_ids
                or not self._is_connection_of_online_peer(connection)
            ):
                continue
            sampled_peer_ids.add(peer_id)
            sample = self._get_trust_sample_of_peer(
                peer_id, connection.get("remote_ip"), network_id
            )
            if sample:
                samples.append(sample)
        self.trust_db.store_peer_trust_samples(
            samples,
            now,
            ConfigParser().detection_history_policy()["active_days"],
        )

    @staticmethod
    def _is_connection_of_online_peer(connection: dict) -> bool:
        return (
            bool(connection.get("peer_id"))
            and connection.get("connected") is not False
            and p2p_utils.is_unicast_ip(connection.get("remote_ip"))
        )

    def _get_trust_sample_of_peer(
        self, peer_id: str, ip: str, network_id: str
    ) -> tuple[str, str, str, float, float] | None:
        """
        Computes the trust we have in the peer now.
        Returns (peer id, ip, network id, trust, reliability), or None
        when pigeon didn't tell us the reliability of the peer yet.
        """
        reliability = self.trust_db.get_reporter_reliability(peer_id)
        if reliability is None:
            return None
        score, confidence = self.trust_db.get_reporter_reputation(ip)
        agreement_credit = 0.0
        validator = getattr(self, "report_validator", None)
        if isinstance(validator, ReportValidator):
            # what our own detectors say about the IP of the peer
            score, confidence, _ = validator.get_local_opinion_of_target(
                f"{network_id}|{ip}",
                max_age=None,
                decay_half_life=LOCAL_REPUTATION_HALF_LIFE_SECONDS,
            )
            agreement_credit = (
                validator.get_agreement_trust_adjustment_of_peer(peer_id)[
                    "adjustment"
                ]
            )
        # slips never saw this IP: not benign, not malicious, not sure
        score = 0.5 if score is None else score
        confidence = 0.0 if confidence is None else confidence
        trust = self.reputation_model.compute_peer_trust(
            reliability,
            score,
            confidence,
            agreement_credit=agreement_credit,
        )
        return peer_id, ip, network_id, trust, reliability

    def _run_catchup_step(self) -> None:
        """
        Does a small part of the catch-up work, called in every loop of
        main(). Copies evidence slips already had to the catch-up db (at
        most once a second), then exchanges the next msgs with the peers.
        Does nothing when catch-up is disabled.
        """
        catchup = getattr(self, "catchup", None)
        if not isinstance(catchup, CatchupExchanger):
            return
        try:
            if (
                time.monotonic() - getattr(self, "last_catchup_import_time", 0)
                >= SECONDS_BETWEEN_CATCHUP_IMPORTS
            ):
                catchup.import_own_past_observations(self.report_validator)
                self.last_catchup_import_time = time.monotonic()
            catchup.run_one_transfer_step()
        except (sqlite3.Error, OSError, ValueError) as error:
            self.print(f"P2P catch-up deferred: {error}", 0, 1)

    def _keep_open_p2p_connections_in_db(self, now: float) -> None:
        """
        Pigeon only tells us when a connection to a peer opens or closes,
        and the connections stored in redis expire. So every
        p2p_connection_heartbeat_interval seconds we give the open ones
        active_p2p_connection_ttl more seconds.
        """
        if now - getattr(
            self, "last_p2p_connection_heartbeat_time", 0
        ) < getattr(self, "p2p_connection_heartbeat_interval", 60):
            return
        self.db.refresh_authenticated_p2p_connections(
            getattr(self, "active_p2p_connection_ttl", 300)
        )
        self.last_p2p_connection_heartbeat_time = now

    def _compact_old_reports(self, now: float) -> None:
        """
        Every report_compaction_interval seconds, sums up a batch of old
        peer reports so the reports table of the trust db doesn't grow
        forever. When the db is locked we just try again next time.
        """
        if now - getattr(self, "last_report_compaction_time", now) < getattr(
            self, "report_compaction_interval", 5
        ):
            return
        try:
            self.trust_db.compact_reports(
                getattr(self, "report_compaction_batch_size", 1000)
            )
        except sqlite3.OperationalError as error:
            if "locked" not in str(error).lower():
                raise
            self.print(f"Deferring P2P report compaction: {error}", 0, 1)
        self.last_report_compaction_time = now

    def main(self):
        self._apply_web_review_feedback()
        if self.create_p2p_logfile:
            # rotates p2p.log file every 1 day
            now = time.time()
            if now - self.last_log_rotation_time >= self.rotation_period:
                open(self.pigeon_logfile, "w").close()
                self.last_log_rotation_time = now

        if msg := self.get_msg("report_to_peers"):
            self.new_evidence_callback(msg)

        if msg := self.get_msg("new_alert"):
            self.new_alert_callback(msg)

        if msg := self.get_msg(self.p2p_data_request_channel):
            self.data_request_callback(msg)

        if msg := self.get_msg(self.gopy_channel):
            try:
                self.gopy_callback(msg)
            except Exception as error:
                self.print(
                    "Warning: Ignoring malformed p2p_gopy message after "
                    f"processing failed: {error}",
                    0,
                    1,
                )

        self._restart_pigeon_if_network_changed()
        self._record_pigeon_connections()
        self._run_catchup_step()

        if self.pigeon is None:
            self.termination_event.wait(MAIN_LOOP_SLEEP_SECONDS)
            return

        ret_code = self.pigeon.poll()
        if ret_code is not None:
            self.print(
                f"Pigeon process suddenly terminated with "
                f"return code {ret_code}. Stopping module."
            )
            return 1

        try:
            if not self.mutliaddress_printed:
                # give the pigeon time to put the multiaddr in the db
                time.sleep(2)
                multiaddr = self.db.get_multiaddr()
                self.print(f"You Multiaddress is: {green(multiaddr)}\n")
                self.mutliaddress_printed = True

        except Exception:
            pass

        now = time.time()
        try:
            self._store_peer_trust_samples(now)
        except sqlite3.OperationalError as error:
            self.print(f"Deferring P2P trust sampling: {error}", 0, 1)
        self._keep_open_p2p_connections_in_db(now)
        self._compact_old_reports(now)

        # get_msg() doesn't block, so sleep a bit between the loops
        self.termination_event.wait(MAIN_LOOP_SLEEP_SECONDS)
