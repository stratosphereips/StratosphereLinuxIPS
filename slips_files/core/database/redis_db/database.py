# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import shutil
import socket

from slips_files.common.output_paths import (
    get_databases_dir_path_inside_output_dir,
    get_redis_logs_path_inside_output_dir,
)
from slips_files.common.printer import Printer
from slips_files.common.network_context import (
    build_private_ip_reverse_dns_scope,
    is_lookup_in_reverse_dns_scope,
)
from slips_files.common.slips_utils import utils
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.input_type import (
    InputType,
    FOREVER_GROWING_INPUT_TYPES,
)
from slips_files.core.database.redis_db.constants import (
    Constants,
    Channels,
)
from slips_files.core.database.redis_db.publisher import Publisher
from slips_files.core.database.redis_db.scan_detections_db import (
    ScanDetectionsHandler,
)
from slips_files.core.database.redis_db.flow_tracker_db import FlowTracker
from slips_files.core.database.redis_db.ioc_handler import IoCHandler
from slips_files.core.database.redis_db.alert_handler import AlertHandler
from slips_files.core.database.redis_db.profile_handler import ProfileHandler
from slips_files.core.database.redis_db.p2p_handler import P2PHandler
from slips_files.core.database.redis_db.cleanup_mixin import CleanupMixin
from slips_files.core.database.redis_db.redis_auth import (
    ensure_redis_password,
    get_redis_auth_conf_path,
    try_connect_with_and_without_password,
    NO_PASSWORD_NEEDED_MARKERS,
)

import os
import redis
import shlex
import time
import json
from itertools import islice
import subprocess
import ipaddress
import sys
import validators
from typing import (
    List,
    Dict,
    Optional,
    Tuple,
    Any,
    Set,
)

from slips_files.common.ips import IPV4_ANY, IPV4_LOCALHOST, LOCALHOST_HOSTNAME
from slips_files.common.mac import classify_mac
from slips_files.core.structures.risk_weights import RiskWeight

RUNNING_IN_DOCKER = os.environ.get("IS_IN_A_DOCKER_CONTAINER", False)
LOCALHOST = IPV4_LOCALHOST
VERSION = utils.get_current_version()
MAX_NETWORK_STATES_TO_READ = 32


class RedisDB(
    # these are all Mixin classes
    IoCHandler,
    AlertHandler,
    ProfileHandler,
    P2PHandler,
    CleanupMixin,
    FlowTracker,
    ScanDetectionsHandler,
    Publisher,
):
    name = "redis_db"
    # this db is a singelton per port. meaning no 2 instances
    # should be created for the same port at the same time
    _obj = None
    _port = None
    constants = Constants()
    channels = Channels()
    # Stores instances per port
    instances = {}
    supported_channels = {
        "evidence_added",
        "new_ip",
        "new_flow",
        "new_dns",
        "new_http",
        "new_ssl",
        "new_profile",
        "give_threat_intelligence",
        "new_letters",
        "ip_info_change",
        "tw_closed",
        "core_messages",
        "new_blocking",
        "new_ssh",
        "new_notice",
        "new_url",
        "new_downloaded_file",
        "new_service",
        "new_arp",
        "new_MAC",
        "new_smtp",
        "new_blame",
        "new_alert",
        "new_dhcp",
        "new_weird",
        "new_software",
        "new_tunnel",
        "new_login",
        "new_smb",
        "new_packet_timing",
        "p2p_data_request",
        "remove_old_files",
        "export_evidence",
        "p2p_gopy",
        "report_to_peers",
        "check_jarm_hash",
        "control_channel",
        "new_module_flow",
        "cpu_profile",
        "memory_profile",
        "fides2network",
        "network2fides",
        "fides2slips",
        "slips2fides",
        "iris_internal",
        "new_zeek_fields_line",
        "llm_request",
        "llm_response",
        "new_window_flows_labeled",
    }

    separator = "_"
    normal_label = "benign"
    malicious_label = "malicious"
    sudo = "sudo "
    if RUNNING_IN_DOCKER:
        sudo = ""
    # flag to know if we found the gateway MAC using the most seen MAC method
    _gateway_MAC_found = False
    _conf_file_template = "config/redis.conf.template"
    _conf_file = "config/redis.conf"
    # Importing the database must not launch an untracked public-IP request.
    # Assigned interface addresses still cover direct public-IP interfaces.
    our_ips: List[str] = utils.get_own_ips(ret="List", include_public=False)
    # to make sure we only detect and store the user's localnet once
    is_localnet_set = False
    # in case of redis ConnectionErrors, this is how long we'll wait in
    # seconds before retrying.
    # this increases between retries, capped at two seconds
    backoff = 0.1
    # try to reconnect to redis this amount of times in case of connection
    # errors before terminating
    max_retries = 150
    # to keep track of connection retries. once it reaches max_retries,
    # slips will terminate
    connection_retry = 0

    starttime_of_first_tw = None

    def __new__(
        cls,
        logger,
        redis_port,
        output_dir,
        start_redis_server=True,
        flush_db=True,
    ):
        """
        treat the db as a singleton per port
        meaning every port will have exactly 1 single obj of this db
        at any given time
        """
        cls.redis_port = redis_port
        cls.output_dir = output_dir
        cls.flush_db = flush_db
        # start the redis server using cli if it's not started?
        cls.start_server = start_redis_server
        cls.logger = logger
        cls.printer = Printer(logger, cls.name)
        cls.conf = ConfigParser()
        cls.args = cls.conf.get_args()

        if cls.args.killall:
            connected, err = cls.connect_to_redis_server()
            if not connected:
                raise RuntimeError(
                    f"Failed to connect to the redis server "
                    f"on port {cls.redis_port}: {err}"
                )

            cls.instances[cls.redis_port] = super().__new__(cls)
            super().__init__(cls)

        elif cls.redis_port not in cls.instances and not cls.args.killall:
            cls._read_configuration()
            cls._setup_config_file()
            initialized, err = cls.init_redis_server()
            if not initialized:
                raise RuntimeError(
                    f"Failed to connect to the redis server "
                    f"on port {cls.redis_port}: {err}"
                )

            cls.instances[cls.redis_port] = super().__new__(cls)
            super().__init__(cls)

            # By default the slips internal time is
            # 0 until we receive something
            if not cls.get_slips_start_time():
                cls.set_slips_internal_time(0)
                cls._set_slips_start_time()

        return cls.instances[cls.redis_port]

    def __init__(self, *args, **kwargs):
        self.call_mixins_setup()
        self._init_ttls()
        self.set_new_incoming_flows(True)
        if (
            self.logger
            and not self.flush_db
            and self.args.is_slips_started_by_an_update
        ):
            self.print(
                "Continuing on previous data stored in redis.",
                log_to_logfiles_only=True,
            )

    @classmethod
    def _get_conf_file_path(cls, redis_port: Optional[int] = None) -> str:
        """
        Return a per-run redis config path to avoid parallel overwrite.
        """
        redis_port = redis_port or cls.redis_port
        output_dir = os.fspath(cls.output_dir or "output")
        os.makedirs(output_dir, exist_ok=True)
        return get_redis_logs_path_inside_output_dir(
            cls.output_dir, f"redis-server-port-{redis_port}.conf"
        )

    @classmethod
    def _get_pid_file_path(cls, redis_port: Optional[int] = None) -> str:
        """Get the path of the PID file of the Redis server on a port.

        It is placed next to the Redis logs, in a dir we can write to.

        Parameters:
            redis_port: Redis port. Defaults to this instance's port.

        Returns:
            Absolute path of the PID file (Redis changes its working dir later).
        """
        port = cls.redis_port if redis_port is None else redis_port
        return cls._absolute_path(
            get_redis_logs_path_inside_output_dir(
                cls.output_dir, f"redis-server-port-{port}.pid"
            )
        )

    @staticmethod
    def _absolute_path(path: str) -> str:
        return os.path.abspath(os.fspath(path))

    def _init_ttls(self):
        """sets the default and extended ttls for redis keys based on
        whether we're analysing files or interface"""

        # ok why is the deafult ttl different in intrface and pcaps/files?
        # because in files/pcaps slips parses hours of traffic in
        # minutes, so maybe 10 hours worth of traffic are parsed in 10
        # minutes. we don't wanna keep track of these 10hrs of traffic in
        # RAM until the end of the tw width which is 1h by default! we want
        # to delete them after a while to make  room for  more traffic.
        # if delete more often in pcaps, redis runs out of RAM real quick.
        if self.is_running_non_stop():
            # default ttl is 2 tws. anything before that will be deleted from
            # the db to save RAM
            self.default_ttl = int(2 * self.conf.get_tw_width_in_seconds())
            # 2 days by fefault if the tw is 1h
            self.extended_ttl = int(48 * self.conf.get_tw_width_in_seconds())
        else:
            # remember that this TTL is wall-clock time and in seconds. so 10
            # mins is enough for slips to completely get over a timewindow,
            # do all the detections and forget about it.
            # 10 mins
            self.default_ttl = 10 * 60
            # 20 mins
            self.extended_ttl = 60 * 60

    def call_mixins_setup(self):
        """calls setup() on all mixins"""
        for cls in type(self).__mro__:
            setup = getattr(cls, "setup", None)
            if callable(setup):
                setup(self)

    @classmethod
    def _setup_config_file(cls) -> None:
        """Fill the Redis config template with this run's paths and options."""
        cls._conf_file = cls._get_conf_file_path()
        shutil.copy(cls._conf_file_template, cls._conf_file)

        template_options = {}
        with open(cls._conf_file, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if " " in line:
                    key, value = line.split(None, 1)
                    template_options[key] = value

        # `include` must come first so nothing in the template can override
        # the shared requirepass. never write requirepass directly into
        # this per-run conf file: it lives inside the user's -o output dir,
        # which gets shared/archived, unlike the permissioned auth conf.
        ensure_redis_password()
        cls._options = {"include": get_redis_auth_conf_path()}
        cls._options.update(template_options)

        # because slips may use different redis ports at the same time,
        # logs should be port specific
        logfile = cls._absolute_path(
            get_redis_logs_path_inside_output_dir(
                cls.output_dir, f"redis-server-port-{cls.redis_port}.log"
            )
        )
        cls._options.update(
            {"logfile": logfile, "pidfile": cls._get_pid_file_path()}
        )
        cls._options.update(
            {
                # manual SAVE writes the .rdb file to <output_dir>/databases
                "dir": cls._absolute_path(
                    get_databases_dir_path_inside_output_dir(cls.output_dir)
                ),
                "dbfilename": "dump.rdb",
            }
        )

        with open(cls._conf_file, "w") as f:
            for option, val in cls._options.items():
                f.write(f"{option} {val}\n")

    @classmethod
    def _read_configuration(cls):
        conf = ConfigParser()
        # Should we delete the previously stored data in the DB when we start?
        # By default False. Meaning we don't DELETE the DB by default.
        cls.config_flush_db: bool = conf.delete_prev_db()
        cls.default_evidence_signal: str = conf.evidence_signal_default()
        cls.evidence_signal_overrides: dict = conf.evidence_signal_overrides()
        cls.width = conf.get_tw_width_in_seconds()
        cls.client_ips: List[str] = conf.client_ips()

    @classmethod
    def set_slips_internal_time(cls, timestamp):
        """
        slips internal time is the timestamp of the last tw update done in
        slips
        it is updated each time slips detects a new modification in any
        timewindow
        metadata_manager.py checks for new tw modifications every 5s and
        updates this value accordingly
        """
        cls.r.set(cls.constants.SLIPS_INTERNAL_TIME, timestamp)

    @classmethod
    def get_slips_start_time(cls) -> str:
        """get the time slips started in unix format"""
        return cls.r.get(cls.constants.SLIPS_START_TIME)

    def incr_current_timewindow(self) -> None:
        self.r.incr(self.constants.CURRENT_TIMEWINDOW)
        self._set_max_seen_risk_weight(None, RiskWeight.LOW)

    @classmethod
    def get_current_timewindow(cls) -> Optional[str]:
        return cls.r.get(cls.constants.CURRENT_TIMEWINDOW)

    @classmethod
    def _should_flush_db(cls) -> bool:
        """
        these are the cases that we DO NOT flush the db when we
            connect to it, because we need to use it
            -d means Read an analysed file (rdb) from disk.
            -cb clears the blocking chain
        """
        will_need_the_db_later = "-cb" in sys.argv or "-d" in sys.argv
        if will_need_the_db_later:
            return False

        if getattr(cls.args, "keep_history", False) is True:
            # Old detections are kept in the SQLite db of the run. Redis db 0
            # holds the state of the current run (processes, timewindows),
            # so it has to start empty even if deletePrevdb is off.
            return cls.flush_db

        return cls.config_flush_db and cls.flush_db

    @classmethod
    def init_redis_server(cls) -> Tuple[bool, str]:
        """
        starts the redis server, connects to it, and adjusts redis
        options.
        Returns a tuple of (connection status, error message).
        """
        try:
            if cls.start_server:
                # starts the redis server using cli.
                # we don't need that when using -k
                cls._start_redis_server()
                all_good, err = cls._confirm_redis_is_listening()
                if not all_good:
                    return False, err

            connected, err = cls.connect_to_redis_server()
            if not connected:
                return False, err

            if cls._should_flush_db():
                # when stopping the daemon, don't flush bc we need to get
                # the PIDS to close slips files
                cls.r.flushdb()
                cls.r.delete(cls.constants.ZEEK_FILES)

            # Set the memory limits of the output buffer,
            # For normal clients: no limits
            # for pub-sub 4GB maximum buffer size and 2GB for soft limit
            # The original values were 50MB for maxmem and 8MB for soft limit.
            cls.change_redis_limits(cls.r)
            cls.change_redis_limits(cls.rcache)

            return True, ""
        except RuntimeError as err:
            return False, str(err)

        except redis.exceptions.ConnectionError as ex:
            return False, (
                f"Redis ConnectionError: "
                f"Can't connect to redis on port "
                f"{cls.redis_port}: {ex}"
            )

    @staticmethod
    def _connect(port: int, db: int) -> redis.StrictRedis:
        # set health_check_interval to avoid redis ConnectionReset errors:
        # if the connection is idle for more than health_check_interval seconds,
        # a round trip PING/PONG will be attempted before next redis cmd.
        # If the PING/PONG fails, the connection will re-established

        # retry_on_timeout=True after the command times out, it will be
        # retried once, if the retry is successful, it will return
        # normally; if it fails, an exception will be thrown

        return try_connect_with_and_without_password(
            redis.StrictRedis,
            host=LOCALHOST,
            port=port,
            db=db,
            decode_responses=True,
            health_check_interval=10,
            socket_connect_timeout=5,
            socket_keepalive=True,
            retry_on_timeout=True,
        )

    @classmethod
    def _confirm_redis_is_listening(cls, timeout: float = 5.0) -> (bool, str):
        """
        Polls the redis port to confirm Redis is really listening
        :param timeout: how long to keep polling before raising runtime error
        """
        start = time.time()
        while time.time() - start < timeout:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                try:
                    sock.connect((LOCALHOST, cls.redis_port))
                    return True, ""  # Redis is up
                except (ConnectionRefusedError, OSError):
                    time.sleep(0.2)

        # If we reach here, port never opened
        return False, (
            f"_confirm_redis_is_listening: Redis failed to start on {cls.redis_port}"
        )

    @classmethod
    def _start_redis_server(cls) -> bool:
        safe_conf_file = utils.validate_safe_path(
            cls._conf_file, must_exist=True
        )
        logfile = cls._options.get("logfile")
        if logfile:
            os.makedirs(os.path.dirname(logfile), exist_ok=True)

        safe_port = utils.validate_port(cls.redis_port)
        cmd = [
            "redis-server",
            safe_conf_file,
            "--port",
            str(safe_port),
            "--bind",
            LOCALHOST,
            "--daemonize",
            "yes",
        ]

        cls.printer.print(
            f"Redis command: {shlex.join(cmd)}",
            log_to_logfiles_only=True,
        )
        process = subprocess.Popen(
            cmd,
            cwd=os.getcwd(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stdout, stderr = process.communicate()
        stderr = stderr.decode("utf-8")
        stdout = stdout.decode("utf-8")

        # Check for a specific line indicating a successful start
        # if the redis server is already in use, the return code will be 0
        # but we dont care because we checked it in main before starting
        # the DBManager()
        if process.returncode != 0:
            if utils.is_port_in_use(cls.redis_port):
                return True
            str_cmd = " ".join(cmd)
            raise RuntimeError(
                f"database._start_redis_server: "
                f"Redis did not start properly using: "
                f"{str_cmd}.\n{stderr}\n{stdout}"
            )

        return True

    @classmethod
    def connect_to_redis_server(cls) -> Tuple[bool, str]:
        """
        Connects to the given port and Sets r and rcache
        Returns a tuple of (bool, error message).
        """
        backoff = 0.5
        last_err = "database.connect_to_redis_server: connection refused"
        for attempt in range(3):
            try:
                # db 0 changes everytime we run slips
                cls.r = cls._connect(cls.redis_port, 0)
                # port 6379 db 0 is cache, delete it using -cc flag
                cls.rcache = cls._connect(6379, 1)

                # the connection to redis is only established
                # when you try to execute a command on the server.
                # so make sure it's established first
                cls.r.client_list()
                return True, ""
            except redis.ConnectionError as e:
                last_err = f"database.connect_to_redis_server: {e}"
                if attempt < 2:
                    time.sleep(backoff)
                    backoff *= 2
            except Exception as e:
                return False, f"database.connect_to_redis_server: {e}"

        return False, last_err

    @classmethod
    def change_redis_limits(cls, client: redis.StrictRedis):
        """
        changes redis soft and hard limits to fix redis closing/resetting
        the connections
        When a client cannot receive data fast enough, its output buffer grows
        , Redis disconnects clients with oversized buffers.
        """
        # maximum buffer size for pub/sub clients:  = 4294967296 Bytes = 4GBs,
        # when msgs in queue reach this limit, Redis will
        # close the client connection as soon as possible.

        # soft limit for pub/sub clients: 2147483648 Bytes = 2GB over 10 mins,
        # means if the client has an output buffer bigger than 2GB
        # for, continuously, 10 mins, the connection gets closed.
        # format is client hard_limit soft_limit
        client.config_set(
            "client-output-buffer-limit",
            "normal 0 0 0 slave 268435456 67108864 60 pubsub 4294967296 2147483648 600",
        )

    @classmethod
    def _set_slips_start_time(cls):
        """store the time slips started (datetime obj)"""
        now = time.time()
        cls.r.set(cls.constants.SLIPS_START_TIME, now)

    def ping(self):
        self.r.ping()
        self.rcache.ping()

    def _add_version_to_msg(self, msg):
        if isinstance(msg, str):
            try:
                msg = json.loads(msg)
                msg.update({"version": VERSION})
                msg = json.dumps(msg)
            except json.decoder.JSONDecodeError:
                # the msg is 1 str
                msg = {
                    "text": msg,
                    "version": VERSION,
                }
                msg = json.dumps(msg)
        elif isinstance(msg, dict):
            msg.update({"version": VERSION})
        return msg

    def publish(self, channel, msg, pipeline=None, add_version: bool = True):
        """
        Publish a msg in the given channel.

        :param channel: name of the channel to publish to
        :param msg: str or dict to publish
        :param pipeline: if given, the publish is added to this pipeline
            instead of being sent right away, and the pipeline is returned
        :param add_version: if True, slips' version is added to the msg.
            Pass False for msgs of external protocols (e.g. Iris) that have
            their own "version" field, so it's not overwritten.
        """
        if add_version:
            msg = self._add_version_to_msg(msg)

        # keeps track of how many msgs were published in the given channel
        if pipeline is not None:
            pipeline.hincrby(
                self.constants.MSGS_PUBLISHED_AT_RUNTIME, channel, 1
            )
            pipeline.publish(channel, msg)
            return pipeline
        else:
            self.r.hincrby(
                self.constants.MSGS_PUBLISHED_AT_RUNTIME, channel, 1
            )
            self.r.publish(channel, msg)

    def get_msgs_published_in_channel(self, channel: str) -> int | None:
        """returns the number of msgs published in a channel"""
        return self.r.hget(self.constants.MSGS_PUBLISHED_AT_RUNTIME, channel)

    def subscribe(self, channel: str, ignore_subscribe_messages=True):
        """Subscribe to channel"""
        # For when a TW is modified
        if channel not in self.supported_channels:
            return False

        self.pubsub = self.r.pubsub()
        self.pubsub.subscribe(
            channel, ignore_subscribe_messages=ignore_subscribe_messages
        )
        return self.pubsub

    def unsubscribe(self, channel_obj: Optional[redis.client.PubSub]):
        if channel_obj is None:
            return

        try:
            channel_obj.unsubscribe()
        finally:
            channel_obj.close()

    def publish_stop(self):
        """
        Publish stop command to terminate slips
        to shutdown slips gracefully, this function should only be used by slips.py
        """
        self.print("Sending the stop signal to all listeners", 0, 3)
        self.r.publish(self.channels.CONTROL_CHANNEL, "stop_slips")

    def get_message(self, channel_obj: redis.client.PubSub, timeout=0.0000001):
        """
        Wrapper for redis' get_message() that handles
        redis.exceptions.ConnectionError.

        On each connection error it sleeps for a while (doubling each
        time, max 2s) and returns None, so the caller simply polls again.
        notice: there has to be a timeout or the channel will wait forever
        and never receive a new msg.

        :param channel_obj: PubSub obj of the channel
        :param timeout: max seconds to wait for a msg
        :return: the msg, or None if there's no msg yet or redis is
            unreachable
        :raises RuntimeError: when redis is still unreachable after
            max_retries consecutive retries
        """
        try:
            msg = channel_obj.get_message(timeout=timeout)
            # redis is reachable again, reset the retry state
            self.connection_retry = 0
            self.backoff = 0.1
            if msg:
                self._track_flow_processing_rate(msg)
            return msg
        except redis.exceptions.ConnectionError as ex:
            # the retry state is kept in this process, not in redis,
            # because redis is the thing that's down.
            self.connection_retry += 1
            if self.connection_retry == 1:
                self.print(f"Redis connection lost; retrying: {ex}", 0, 1)
            if self.connection_retry >= self.max_retries:
                raise RuntimeError(
                    f"Redis unavailable after {self.max_retries} retries"
                ) from None
            delay = min(self.backoff, 2.0)
            time.sleep(delay)
            self.backoff = min(delay * 2, 2.0)
            return None

    def print(self, *args, **kwargs):
        return self.printer.print(*args, **kwargs)

    def get_ip_info(self, ip: str, info_type: str) -> Optional[dict | list]:
        """
        Return information about this IP from IPsInfo key
        :param info_type: can be "DNS_resolution", "geocountry", "SNI",
        "asn", "reverse_dns", "threat_level", "score", "confidence",
        "VirusTotal",  "threatintelligence", "is_doh_server"
        """
        key = f"{self.constants.IPS_INFO}:{info_type}"
        data = self.rcache.hget(key, ip)
        if not data:
            return

        try:
            data = json.loads(data)
        except (json.decoder.JSONDecodeError, TypeError):
            pass
        if (
            info_type == "reverse_dns"
            and not ipaddress.ip_address(ip).is_global
        ):
            if not self._is_private_reverse_dns_name_of_current_device(
                ip, data
            ):
                return None
        return data

    def _is_private_reverse_dns_name_of_current_device(
        self, ip: str, reverse_dns_name: Any
    ) -> bool:
        """
        The cached name of a private IP may be about a device of another
        network that used the same IP.

        Parameters:
            ip: the private IP.
            reverse_dns_name: the name cached for the IP.

        Returns:
            True if the name was looked up in the current network of the IP
            and for the device that uses the IP now.
        """
        lookup = self.get_ip_info(ip, "reverse_dns_lookup")
        if not is_lookup_in_reverse_dns_scope(
            lookup, self.get_private_ip_reverse_dns_scope(ip)
        ):
            return False
        return lookup.get("hostname") == reverse_dns_name

    def get_private_ip_reverse_dns_scope(self, ip: str) -> dict:
        """
        Parameters:
            ip: the private IP to look up.

        Returns:
            the network, DNS servers and MAC to tie the lookup of this IP
            to, see build_private_ip_reverse_dns_scope(). empty when the IP
            isn't in exactly 1 connected network or its MAC is unknown.
        """
        device_mac = self.get_mac_addr_from_profile(f"profile_{ip}") or ""
        return build_private_ip_reverse_dns_scope(
            ip, self._get_network_states(), device_mac
        )

    def _get_network_states(self) -> List[dict]:
        """
        Returns:
            the saved state of each connected network, one per interface.
            only the first MAX_NETWORK_STATES_TO_READ are read, to keep the
            scope lookup cheap.
        """
        saved_states = self.r.hgetall(self.constants.NETWORK_STATES).values()
        return [
            json.loads(state)
            for state in islice(saved_states, MAX_NETWORK_STATES_TO_READ)
        ]

    def set_new_ip(self, ip: str):
        self.publish("new_ip", ip)

    def get_slips_internal_time(self):
        #  SLIPS_INTERNAL_TIME is the ts of the last tw
        #  modification detected by slips
        return self.r.get(self.constants.SLIPS_INTERNAL_TIME) or 0

    def set_ap_info(self, interfaces: Dict[str, str]):
        """the main slips instance call this func for the modules to be
        aware that slips is running as an access point"""
        return self.r.set(
            self.constants.IS_RUNNING_AS_AP, json.dumps(interfaces)
        )

    def get_ap_info(self) -> Dict[str, str] | None:
        """returns both AP interfaces or None if slips is not
        running in AP mode
        returns a dict with {"wifi_interface": <wifi>,
        "ethernet_interface": <eth0>}
        or None if slips is not running as an AP
        """
        ap_info = self.r.get(self.constants.IS_RUNNING_AS_AP)
        if not ap_info:
            return None
        return json.loads(ap_info)

    def get_redis_keys_len(self) -> int:
        """returns the length of all keys in the db"""
        return self.r.dbsize()

    def set_cyst_enabled(self):
        return self.r.set(self.constants.IS_CYST_ENABLED, "yes")

    def is_cyst_enabled(self):
        return self.r.get(self.constants.IS_CYST_ENABLED)

    def get_equivalent_tws(self, hrs: float) -> int:
        """
        How many tws correspond to the given hours?
        for example if the tw width is 1h, and hrs is 24, this function returns 24
        """
        return int(hrs * 3600 / self.width)

    def set_local_network(self, cidr, interface):
        """
        set the local network used in the db
        """
        self.r.hset(self.constants.LOCAL_NETWORK, interface, cidr)

    def get_local_network(self, interface):
        return self.r.hget(self.constants.LOCAL_NETWORK, interface)

    def get_network_state(self, interface: str) -> dict | None:
        """Read current live network settings for one interface.

        Parameters:
            interface: Monitored interface name.

        Returns:
            Current settings, or None before first collection.
        """
        value = self.r.hget(self.constants.NETWORK_STATES, interface)
        return json.loads(value) if value else None

    def replace_network_state(self, interface: str, state: dict) -> None:
        """Replace current live addressing and service data together.

        Parameters:
            interface: Monitored interface name.
            state: Collected settings, including its change version.
        """
        states = {
            name: json.loads(value)
            for name, value in self.r.hgetall(
                self.constants.NETWORK_STATES
            ).items()
        }
        previous = states.get(interface, {})
        states[interface] = state
        configured_dns = {
            address
            for item in states.values()
            for address in item.get("dns_servers", [])
        }
        with self.r.pipeline(transaction=True) as pipe:
            pipe.hset(
                self.constants.NETWORK_STATES, interface, json.dumps(state)
            )
            if state.get("local_network"):
                pipe.hset(
                    self.constants.LOCAL_NETWORK,
                    interface,
                    state["local_network"],
                )
            else:
                pipe.hdel(self.constants.LOCAL_NETWORK, interface)
            gateway = {
                key: value
                for key, value in (
                    ("IP", state.get("gateway_ip")),
                    ("MAC", state.get("gateway_mac")),
                )
                if value
            }
            if gateway:
                pipe.hset(
                    self.constants.DEFAULT_GATEWAY,
                    interface,
                    json.dumps(gateway),
                )
            else:
                pipe.hdel(self.constants.DEFAULT_GATEWAY, interface)
            host_key = f"host_ip_{interface}"
            pipe.delete(host_key)
            if state.get("host_ip"):
                pipe.zadd(host_key, {state["host_ip"]: state["version"]})
            # Traffic-observed resolvers belong to the old network. They can
            # be learned again; configured resolvers of all live links stay.
            network_changed = any(
                previous.get(key) != state.get(key)
                for key in (
                    "host_ip",
                    "local_network",
                    "gateway_ip",
                    "gateway_mac",
                    "dns_servers",
                )
            )
            if network_changed:
                pipe.delete(self.constants.OFFICIAL_DNS_SERVERS)
            if configured_dns:
                pipe.sadd(self.constants.OFFICIAL_DNS_SERVERS, *configured_dns)
            pipe.execute()

    def get_total_recognized_localnets(self):
        """
        when slips is running using 2 interfaces, Slips recognizes 2 diff
        localnets, so this function is expected to return 2
        """
        return self.r.hlen(self.constants.LOCAL_NETWORK)

    def get_used_port(self) -> int:
        return int(self.r.config_get(self.constants.REDIS_USED_PORT)["port"])

    def get_label_count(self, label):
        """
        :param label: malicious or normal
        """
        return self.r.zscore(self.constants.LABELS, label)

    def get_enabled_modules(self) -> List[str]:
        """
        Returns a list of the loaded/enabled modules
        """
        return self.r.hkeys(self.constants.PIDS)

    @staticmethod
    def _empty_available_llm_backends() -> dict:
        return {"default_backend": "", "backends": {}}

    def set_available_llm_backends(self, registry: dict):
        normalized = self._normalize_available_llm_backends_registry(registry)
        self.r.set(
            self.constants.AVAILABLE_LLM_BACKENDS, json.dumps(normalized)
        )

    def get_available_llm_backends(self) -> dict:
        if registry := self.r.get(self.constants.AVAILABLE_LLM_BACKENDS):
            try:
                registry = json.loads(registry)
            except json.JSONDecodeError:
                return self._empty_available_llm_backends()
            return self._normalize_available_llm_backends_registry(registry)

        return self._empty_available_llm_backends()

    def reset_pending_llm_request_counts(self):
        """
        Clear requester-level in-flight LLM request counters.

        The shared LLM service owns this key and resets it on startup and
        shutdown so stale counts from earlier runs do not block modules.
        """
        self.r.delete(self.constants.PENDING_LLM_REQUESTS_BY_REQUESTER)

    def increment_pending_llm_request_count(self, requester: str):
        """
        Increment the in-flight shared-LLM request count for one requester.

        :param requester: Caller module name.
        :return: New counter value or 0 when requester is empty.
        """
        requester = str(requester or "").strip()
        if not requester:
            return 0
        return self.r.hincrby(
            self.constants.PENDING_LLM_REQUESTS_BY_REQUESTER,
            requester,
            1,
        )

    def decrement_pending_llm_request_count(self, requester: str):
        """
        Decrement the in-flight shared-LLM request count for one requester.

        :param requester: Caller module name.
        :return: Updated non-negative counter value.
        """
        requester = str(requester or "").strip()
        if not requester:
            return 0

        key = self.constants.PENDING_LLM_REQUESTS_BY_REQUESTER
        value = self.r.hincrby(key, requester, -1)
        if value <= 0:
            self.r.hdel(key, requester)
            return 0
        return value

    def save_web_explanation(
        self, explanation_id: str, explanation: dict
    ) -> None:
        """
        Saves the LLM reply to an explanation asked from the web
        interface, for 7 days, and marks it as no longer pending.

        Parameters:
            explanation_id: sha256 of what was asked to be explained.
            explanation: the reply, with its success, text, error and
                backend.
        """
        self.r.setex(
            f"web:explain:result:{explanation_id}",
            7 * 86400,
            json.dumps(explanation),
        )
        self.r.delete(f"web:explain:pending:{explanation_id}")

    def get_pending_llm_request_count(self, requester: str) -> int:
        """
        Return the in-flight shared-LLM request count for one requester.

        :param requester: Caller module name.
        :return: Non-negative count.
        """
        requester = str(requester or "").strip()
        if not requester:
            return 0
        value = self.r.hget(
            self.constants.PENDING_LLM_REQUESTS_BY_REQUESTER,
            requester,
        )
        try:
            return max(0, int(value or 0))
        except (TypeError, ValueError):
            return 0

    def _normalize_available_llm_backends_registry(
        self, registry: dict
    ) -> dict:
        if not isinstance(registry, dict):
            return self._empty_available_llm_backends()

        backends = registry.get("backends")
        if not isinstance(backends, dict):
            backends = {}

        normalized_backends = {}
        for alias, metadata in backends.items():
            if not isinstance(alias, str) or not alias.strip():
                continue
            if not isinstance(metadata, dict):
                continue

            provider = str(metadata.get("provider", "")).strip()
            model = str(metadata.get("model", "")).strip()
            if not provider or not model:
                continue

            normalized_backends[alias.strip()] = {
                "provider": provider,
                "model": model,
            }

        default_backend = str(registry.get("default_backend", "")).strip()
        if default_backend not in normalized_backends:
            default_backend = ""

        return {
            "default_backend": default_backend,
            "backends": normalized_backends,
        }

    def get_disabled_modules(self) -> List[str]:
        if disabled_modules := self.r.hget(
            self.constants.ANALYSIS, "disabled_modules"
        ):
            return json.loads(disabled_modules)
        else:
            return []

    def set_input_metadata(self, info: dict):
        """
        sets name, size, analysis dates, and zeek_dir in the db
        """
        for info, val in info.items():
            self.r.hset(self.constants.ANALYSIS, info, val)

    def get_zeek_output_dir(self):
        """
        gets zeek output dir from the db
        """
        return self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_ZEEK_DIR
        )

    def get_input_file(self):
        """
        gets zeek output dir from the db
        """
        return self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_NAME
        )

    def get_commit(self):
        """
        gets the currently used commit from the db
        """
        return self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_COMMIT
        )

    def client_setname(self, name: str):
        name = utils.sanitize(name)
        name = name.replace(" ", "_")
        return self.r.client_setname(name)

    def get_zeek_version(self):
        """
        gets the currently used zeek_version from the db
        """
        return self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_ZEEK_VERSION
        )

    def get_branch(self):
        """
        gets the currently used branch from the db
        """
        return self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_BRANCH
        )

    def get_evidence_detection_threshold(self):
        """
        gets the currently used evidence_detection_threshold from the db
        """
        return self.r.hget(
            self.constants.ANALYSIS, "evidence_detection_threshold"
        )

    def get_input_type(self) -> InputType | None:
        """
        gets input type from the db
        """
        input = self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_INPUT_TYPE
        )
        return InputType.coerce(input)

    def record_slips_own_connection(
        self,
        run_id: int,
        proto: str,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
    ) -> None:
        """Keep one module-owned socket tuple for a bounded live interval.

        Parameters:
            run_id: Main Slips process ID, separating retained Redis runs.
            proto: TCP or UDP transport.
            src_ip: Local socket address.
            src_port: Local socket port.
            dst_ip: Remote socket address.
            dst_port: Remote socket port.
        """
        key = (
            f"{self.constants.SLIPS_OWN_CONNECTION_PREFIX}{run_id}:"
            f"{proto}|{src_ip}|{src_port}|{dst_ip}|{dst_port}"
        )
        sources = f"{self.constants.SLIPS_OWN_SOURCE_PREFIX}{run_id}"
        ttl = self.constants.SLIPS_OWN_CONNECTION_TTL
        pipe = self.r.pipeline(transaction=False)
        pipe.set(key, "1", ex=ttl)
        pipe.sadd(sources, src_ip)
        pipe.expire(sources, ttl)
        pipe.execute()

    def is_slips_own_source_ip(self, run_id: int, ip: str) -> bool:
        """Check whether a Slips module recently opened a socket from an IP.

        Parameters:
            run_id: Main Slips process ID.
            ip: Flow source address.

        Returns:
            True when a tracked socket used this source IP.
        """
        return bool(
            self.r.sismember(
                f"{self.constants.SLIPS_OWN_SOURCE_PREFIX}{run_id}", ip
            )
        )

    def is_slips_own_connection(
        self,
        run_id: int,
        proto: str,
        src_ip: str,
        src_port: int | str,
        dst_ip: str,
        dst_port: int | str,
    ) -> bool:
        """Match a captured flow to one exact Slips-owned socket tuple.

        Parameters:
            run_id: Main Slips process ID.
            proto: TCP or UDP transport.
            src_ip: Flow source IP.
            src_port: Flow source port.
            dst_ip: Flow destination IP.
            dst_port: Flow destination port.

        Returns:
            True when the full tuple was registered by a Slips process.
        """
        key = (
            f"{self.constants.SLIPS_OWN_CONNECTION_PREFIX}{run_id}:"
            f"{str(proto).lower()}|{src_ip}|{src_port}|{dst_ip}|{dst_port}"
        )
        return bool(self.r.exists(key))

    def get_interface(self) -> str:
        return self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_INTERFACE
        )

    def get_output_dir(self):
        """
        returns the currently used output dir
        """
        return self.r.hget(
            self.constants.ANALYSIS, self.constants.ANALYSIS_OUTPUT_DIR
        )

    def belongs_to_run(
        self, output_dir: str, main_pid: int | None = None
    ) -> bool:
        """
        Check whether Redis belongs to the requested Slips run.
        # A process from a completed/replaced run must never publish evidence
        # into the Redis database now owned by another run.
        Parameters:
            output_dir: Output directory owned by the caller.
            main_pid: Original coordinator PID; reused output paths alone
                cannot authorize a worker from an earlier run.

        Returns:
            True when the output directory and supplied coordinator agree.
        """
        redis_output_dir = self.get_output_dir()
        if not redis_output_dir:
            return False
        same_output = os.path.normpath(
            str(redis_output_dir)
        ) == os.path.normpath(os.fspath(output_dir))
        if not same_output or main_pid is None:
            return same_output
        owner = self.r.hget(self.constants.PIDS, "main")
        return owner is not None and str(owner) == str(main_pid)

    def set_ip_info(self, ip: str, to_store: Dict[str, Any]):
        """
        Store information for this IP
        We receive a dictionary, such as {'geocountry': 'rumania'} to
        store for this IP.
        If it was not there before we store it. If it was there before, we
        overwrite it
        """
        for info_type, info_val in to_store.items():
            # info_type can be "DNS_resolution", "geocountry", "SNI",
            # "asn", "reverse_dns", "threat_level", "score", "confidence",
            # "VirusTotal", "threatintelligence"
            if isinstance(info_val, dict) or isinstance(info_val, list):
                info_val = json.dumps(info_val)

            key = f"{self.constants.IPS_INFO}:{info_type}"
            self.rcache.hset(key, ip, info_val)
            self.rcache.hexpire(key, self.default_ttl, ip, nx=True)

    def get_redis_pid(self):
        """returns the pid of the current redis server"""
        return int(self.r.info()["process_id"])

    def get_cache_redis_pid(self) -> int:
        """
        Returns the pid of the redis server that has the cache db. The web
        interface uses it to plot the cpu and memory of that server.
        """
        return int(self.rcache.info("server")["process_id"])

    def get_dns_resolution(self, ip: str):
        """
        IF this IP was resolved by slips
        returns a dict with {ts: .. ,
                            'domains': .. ,
                            'uid':...,
                            'resolved-by':.. }
        If not resolved, returns {}
        this function is called for every IP in the timeline view
        checks for the reolution in self.constants.DNS_RESOLUTION
        """
        if ip_info := self.r.hget(self.constants.DNS_RESOLUTION, ip):
            ip_info = json.loads(ip_info)
            # return a dict with 'ts' 'uid' 'domains' about this IP
            return ip_info
        return {}

    def is_ip_resolved(self, ip, hrs):
        """
        checks self.constants.DNS_RESOLUTION for the ip's resolutions
        :param hrs: float, how many hours to look back for resolutions
        """
        ip_info = self.get_dns_resolution(ip)
        if ip_info == {}:
            return False

        # these are the tws this ip was resolved in
        tws_where_ip_was_resolved = ip_info["timewindows"]

        # IP is resolved, was it resolved in the past x hrs?
        tws_to_search: int = self.get_equivalent_tws(hrs)

        for tw_number in range(tws_to_search):
            if f"timewindow{tw_number}" in tws_where_ip_was_resolved:
                return True
        return False

    def delete_dns_resolution(self, ip):
        self.r.hdel(self.constants.DNS_RESOLUTION, ip)

    def should_store_resolution(
        self, query: str, answers: list, qtype_name: str
    ) -> bool:
        """
        only stores queries of type A or AAAA
        """
        # don't store queries ending with arpa as dns resolutions,
        # they're reverse dns
        # only store type A and AAAA for ipv4 and ipv6
        if (
            qtype_name not in ["AAAA", "A"]
            or answers == "-"
            or query.endswith("arpa")
        ):
            return False

        # sometimes adservers are resolved to 0.0.0.0 or "127.0.0.1" to
        # block the domain.
        # don't store this as a valid dns resolution
        if query != LOCALHOST_HOSTNAME:
            for answer in answers:
                if answer in (LOCALHOST, IPV4_ANY):
                    return False

        return True

    def is_cname(self, answer) -> bool:
        """checks if the given answer is a CNAME"""
        return (
            not validators.ipv6(answer)
            and not validators.ipv4(answer)
            and not self.is_txt_record(answer)
        )

    def is_txt_record(self, answer):
        return "TXT" in answer

    def set_dns_resolution(
        self,
        query: str,
        answers: list,
        ts: float,
        uid: str,
        qtype_name: str,
        srcip: str,
        twid: str,
    ):
        """
        Cache DNS answers of type A and AAAA
        1- For each ip in the answer, store the domain
           in DNSresolution as {ip: {ts: .. , 'domains': .. , 'uid':... }}
        2- For each CNAME, store the ip

        :param srcip: ip that performed the dns query
        """
        if not self.should_store_resolution(query, answers, qtype_name):
            return
        # List of IPs to associate with the given domain
        ips_to_add = []
        cnames = []

        for answer in answers:
            if self.is_txt_record(answer):
                continue

            if self.is_cname(answer):
                cnames.append(answer)
                continue

            # get stored DNS resolution from our db
            ip_info_from_db = self.get_dns_resolution(answer)
            if ip_info_from_db == {}:
                resolved_by = [srcip]
                # list of cached domains in the db, in this case theres none
                domains = []
                timewindows = [twid]
            else:
                # we have info about this domain in DNSresolution in the db
                # keep track of all srcips that resolved this domain
                resolved_by = ip_info_from_db.get("resolved-by", [])
                if srcip not in resolved_by:
                    resolved_by.append(srcip)

                # timewindows in which this odmain was resolved
                timewindows = ip_info_from_db.get("timewindows", [])
                if twid not in timewindows:
                    timewindows.append(twid)

                # we'll be appending the current answer
                # to these cached domains
                domains = ip_info_from_db.get("domains", [])
            # if the domain(query) we have isn't already in
            # DNSresolution in the db, add it
            if query not in domains:
                domains.append(query)

            # domains should be a list, not a string!,
            # so don't use json.dumps(domains) here
            ip_info = {
                "ts": ts,
                "uid": uid,
                "domains": domains,
                "resolved-by": resolved_by,
                "timewindows": timewindows,
            }
            ip_info = json.dumps(ip_info)
            # we store ALL dns resolutions seen since starting slips
            # store with the IP as the key
            self.r.hset(self.constants.DNS_RESOLUTION, answer, ip_info)
            self.r.hexpire(
                self.constants.DNS_RESOLUTION,
                self.default_ttl,
                answer,
                nx=True,
            )
            self.set_ip_info(answer, {"DNS_resolution": domains})
            # these ips will be associated with the query in our db
            if not utils.is_ignored_ip(answer):
                ips_to_add.append(answer)

        # For each CNAME in the answer
        # store it in DomainsInfo in the cache db for the UI
        # and in CNAMEsInfo in the main db  (used for detecting dns
        # without resolution)
        if ips_to_add:
            domaindata = {"IPs": ips_to_add}
            # if an ip came in the DNS answer along with the last seen CNAME
            try:
                # store this CNAME in the db
                domaindata["CNAME"] = cnames
            except NameError:
                # no CNAME came with this query
                pass
            self.set_info_for_domains(query, domaindata, mode="add")
            self.set_domain_resolution(query, ips_to_add)

    def set_domain_resolution(self, domain, ips):
        """
        stores all the resolved domains with their ips in the db
        stored as {Domain: [IP, IP, IP]} in the db
        """
        self.r.hset(self.constants.DOMAINS_RESOLVED, domain, json.dumps(ips))
        self.r.hexpire(
            self.constants.DOMAINS_RESOLVED, self.default_ttl, domain, nx=True
        )

    def set_slips_mode(self, slips_mode):
        """
        function to store the current mode (daemonized/interactive)
        in the db
        """
        self.r.set(self.constants.MODE, slips_mode)

    def get_slips_mode(self) -> str | None:
        """
        Read the mode slips is running in, as stored by set_slips_mode().

        Returns:
            The mode (daemonized/interactive), or None if it was never set.
        """
        return self.r.get(self.constants.MODE)

    def get_modified_ips_in_the_last_tw(self):
        """
        this number is updated in the db every 5s by slips.py
        used for printing running stats in slips.py or outputprocess
        """
        if modified_ips := self.r.hget(
            self.constants.ANALYSIS, "modified_ips_in_the_last_tw"
        ):
            return modified_ips
        else:
            return 0

    def is_connection_error_logged(self):
        return bool(self.r.get(self.constants.LOGGED_CONNECTION_ERR))

    def mark_connection_error_as_logged(self):
        """
        When redis connection error occurs, to prevent
        every module from logging it to slips.log and the console,
        set this variable in the db
        """
        self.r.set(self.constants.LOGGED_CONNECTION_ERR, "True")

    def was_ip_seen_in_connlog_before(self, ip) -> bool:
        """
        returns true if this is not the first flow slip sees of the given ip
        """
        # we store every source address seen in a conn.log flow in this key
        # if the source address is not stored in this key, it means we may
        # have seen it but not in conn.log yet

        # if the ip's not in the following key, then its the first flow
        # seen of this ip
        return (
            self.r.zscore(self.constants.SRCIPS_SEEN_IN_CONN_LOG, ip)
            is not None
        )

    def mark_srcip_as_seen_in_connlog(self, ip):
        """
        Marks the given ip as seen in conn.log
        keeps track of private ipv4 only.
        if an ip is not present in this set, it means we may
         have seen it but not in conn.log
        """
        self.zadd_but_keep_n_entries(
            self.constants.SRCIPS_SEEN_IN_CONN_LOG,
            {ip: time.time()},
            max_entries=30,
        )

    def _is_gw_mac(self, mac_addr: str, interface: str) -> bool:
        """
        Check if the given MAC is the gateway MAC of the given interface.

        Compares against the gateway MAC stored in the db (by any process),
        ignoring the letter case.

        :param mac_addr: MAC to check
        :param interface: interface whose gateway MAC is compared
        :return: True if mac_addr is the stored gateway MAC
        """
        if not validators.mac_address(mac_addr):
            return False

        return (
            str(self.get_gateway_mac(interface) or "").lower()
            == mac_addr.lower()
        )

    def _determine_gw_mac(self, ip: str, mac: str, interface: str) -> bool:
        """Infer a missing gateway from an Ethernet hop to a public IP.

        Parameters:
            ip: Endpoint address observed through the hop.
            mac: Observed unicast Ethernet address.
            interface: Capture interface receiving the gateway information.

        Returns:
            Whether a previously unknown gateway MAC was stored.
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if (
            not ip_obj.is_global
            or ip_obj.is_multicast
            or classify_mac(mac)
            not in {"locally_administered", "universally_administered"}
            or self.get_gateway_mac(interface)
        ):
            return False
        self.set_default_gateway(self.constants.MAC, mac, interface)
        self._gateway_MAC_found = True
        return True

    def get_ip_of_mac(self, mac_addr: str):
        """
        Returns the IP associated with the given MAC in our database
        """
        return self.r.hget(self.constants.MAC, mac_addr)

    def get_modified_tw(self):
        """Return all the list of modified tw"""
        data = self.r.zrange(
            self.constants.MODIFIED_TIMEWINDOWS, 0, -1, withscores=True
        )
        return data or []

    def get_field_separator(self):
        """Return the field separator"""
        return self.separator

    def store_tranco_whitelisted_domains(
        self,
        domains: List[str],
        limit: Optional[int] = None,
    ) -> None:
        """
        Store ordered tranco domains in the db.

        Parameters:
            domains: Ordered Tranco domains to store. they must be ordered.
            limit: Optional maximum number of domains to store.
        """
        if limit is not None:
            if limit <= 0:
                return
            domains = domains[:limit]

        with self.rcache.pipeline() as pipe:
            pipe.delete(self.constants.TRANCO_WHITELISTED_DOMAINS)
            if domains:
                pipe.zadd(
                    self.constants.TRANCO_WHITELISTED_DOMAINS,
                    {domain: rank for rank, domain in enumerate(domains)},
                )
            pipe.execute()

    def get_tranco_top_domains(self, limit: Optional[int] = None) -> List[str]:
        end = -1 if limit is None or limit <= 0 else limit - 1
        try:
            return (
                self.rcache.zrange(
                    self.constants.TRANCO_WHITELISTED_DOMAINS, 0, end
                )
                or []
            )
        except redis.ResponseError as error:
            if "WRONGTYPE" not in str(error):
                raise
            self.rcache.delete(self.constants.TRANCO_WHITELISTED_DOMAINS)
            return []

    def is_whitelisted_tranco_domain(self, domain: str) -> bool:
        try:
            return (
                self.rcache.zscore(
                    self.constants.TRANCO_WHITELISTED_DOMAINS, domain
                )
                is not None
            )
        except redis.ResponseError as error:
            if "WRONGTYPE" not in str(error):
                raise
            self.rcache.delete(self.constants.TRANCO_WHITELISTED_DOMAINS)
            return False

    def get_asn_info(self, ip: str) -> Optional[Dict[str, str]]:
        """
        returns asn info about the given IP
        returns a dict with "number" and "org" keys
        """
        return self.get_ip_info(ip, "asn")

    def get_rdns_info(self, ip: str) -> Optional[str]:
        """
        returns rdns info about the given IP
        returns a str with the rdns or none
        """
        return self.get_ip_info(ip, "reverse_dns")

    def get_sni_info(self, ip: str) -> Optional[str]:
        """
        returns sni info about the given IP
        returns the server name or none
        """
        sni = self.get_ip_info(ip, "SNI")
        if not sni:
            return
        sni = sni[0] if isinstance(sni, list) else sni
        return sni.get("server_name")

    def get_ip_identification(
        self, ip: str, get_ti_data=True
    ) -> Dict[str, str]:
        """
        Return the identification of this IP based
        on the AS, rDNS, and SNI of the IP.

        :param ip: The IP address to retrieve information for.
        :param get_ti_data: do we want to get info about this IP from out
        TI lists?
        :return: string containing AS, rDNS, and SNI of the IP.
        """
        id = {
            "AS": self.get_asn_info(ip),
            "rDNS": self.get_rdns_info(ip),
            "SNI": self.get_sni_info(ip),
        }

        if get_ti_data:
            ti = self.get_ip_info(ip, "threatintelligence")
            if ti:
                src = ti.get("source")
                if src:
                    id.update({"TI": src})

        if domains := self.get_ip_info(ip, "DNS_resolution"):
            domains: List[str]
            id.update({"queries": domains})

        return id

    def get_multiaddr(self):
        """
        this can only be called when p2p is enabled,
        this value is set by p2p pigeon in the db
        """
        return self.r.get(self.constants.MULTICAST_ADDRESS)

    def get_labels(self):
        """
        Return the amount of each label so far in the DB
        Used to know how many labels are available during training
        """
        return self.r.zrange(self.constants.LABELS, 0, -1, withscores=True)

    def set_port_info(self, portproto: str, name):
        """
        Save in the DB a port with its description
        :param portproto: portnumber + / + protocol
        """
        self.rcache.hset(self.constants.PORT_INFO, portproto, name)

    def get_port_info(self, portproto: str):
        """
        Retrieve the name of a port
        :param portproto: portnumber + / + protocol
        """
        return self.rcache.hget(self.constants.PORT_INFO, portproto)

    def set_ftp_port(self, port):
        """
        Stores the used ftp port in our main db (not the cache like set_port_info)
        """
        self.r.lpush(self.constants.USED_FTP_PORTS, str(port))
        self.r.expire(self.constants.USED_FTP_PORTS, self.default_ttl)

    def is_ftp_port(self, port):
        # get all used ftp ports
        used_ftp_ports = self.r.lrange(self.constants.USED_FTP_PORTS, 0, -1)
        # check if the given port is used as ftp port
        return str(port) in used_ftp_ports

    def set_organization_of_port(self, organization, ip: str, portproto: str):
        """
        Save in the DB a port with its organization and the ip/
        range used by this organization
        :param portproto: portnumber + / + protocol.lower()
        :param ip: can be a single org ip, or a range or ''
        """
        if org_info := self.get_organization_of_port(portproto):
            # this port and proto was used with another
            # organization, append to it
            org_info = json.loads(org_info)
            org_info["ip"].append(ip)
            org_info["org_name"].append(organization)
        else:
            org_info = {"org_name": [organization], "ip": [ip]}

        org_info = json.dumps(org_info)
        self.rcache.hset(
            self.constants.ORGANIZATIONS_PORTS, portproto, org_info
        )

    def set_organizations_of_ports(self, entries: list) -> None:
        """
        Bulk version of set_organization_of_port().
        Saves many (organization, ip, portproto) entries in a single
        round trip to the db instead of 1 hget + 1 hset per entry.
        :param entries: list of (organization, ip, portproto) tuples
        """
        if not entries:
            return

        cached: dict = self.rcache.hgetall(self.constants.ORGANIZATIONS_PORTS)
        updated: dict = {}
        for organization, ip, portproto in entries:
            raw = updated.get(portproto) or cached.get(portproto)
            if raw:
                org_info = json.loads(raw)
                org_info["ip"].append(ip)
                org_info["org_name"].append(organization)
            else:
                org_info = {"org_name": [organization], "ip": [ip]}
            updated[portproto] = json.dumps(org_info)

        self.rcache.hset(self.constants.ORGANIZATIONS_PORTS, mapping=updated)

    def get_organization_of_port(self, portproto: str):
        """
        Retrieve the organization info that uses this port
        :param portproto: portnumber.lower() + / + protocol
        """
        # this key is used to store the ports the are known to be used
        #  by certain organizations
        return self.rcache.hget(
            self.constants.ORGANIZATIONS_PORTS, portproto.lower()
        )

    def add_zeek_file(self, filename, interface):
        """Add an entry to the list of zeek files"""
        self.r.hset(self.constants.ZEEK_FILES, filename, interface)

    def get_all_zeek_files(self) -> set:
        """Return all entries from the list of zeek files"""
        return self.r.hgetall(self.constants.ZEEK_FILES)

    def _get_gw_info(self, interface: str) -> Dict[str, str] | None:
        """
        gets the gw of the given interface, when slips is runnuning on a
        file, it uses "default" as the interface
        """
        if not interface:
            interface = "default"

        gw_info: str = self.r.hget(self.constants.DEFAULT_GATEWAY, interface)
        if gw_info:
            gw_info: Dict[str, str] = json.loads(gw_info)
            return gw_info

    def get_gateway_ip(self, interface: str) -> str | None:
        if gw_info := self._get_gw_info(interface):
            return gw_info.get("IP")

    def get_gateway_mac(self, interface):
        if gw_info := self._get_gw_info(interface):
            return gw_info.get(self.constants.MAC)

    def get_gateway_mac_vendor(self, interface):
        if gw_info := self._get_gw_info(interface):
            return gw_info.get("Vendor")

    def set_default_gateway(
        self, address_type: str, address: str, interface: str
    ):
        """
        :param address_type: can either be 'IP' or 'MAC'
        :param address: can be ip or mac, but always is a str
        :param interface: which interface is the given address the GW to?
        """
        # make sure the IP or mac aren't already set before re-setting
        if (
            (address_type == "IP" and not self.get_gateway_ip(interface))
            or (
                address_type == self.constants.MAC
                and not self.get_gateway_mac(interface)
            )
            or (
                address_type == "Vendor"
                and not self.get_gateway_mac_vendor(interface)
            )
        ):
            # merge with the stored info so setting one field (e.g. the
            # MAC) doesn't delete the others (e.g. the IP)
            gw_info = self._get_gw_info(interface) or {}
            gw_info[address_type] = address
            self.r.hset(
                self.constants.DEFAULT_GATEWAY,
                interface,
                json.dumps(gw_info),
            )

    def get_domain_resolution(self, domain) -> List[str]:
        """
        Returns the IPs resolved by this domain
        """
        ips = self.r.hget(self.constants.DOMAINS_RESOLVED, domain)
        return json.loads(ips) if ips else []

    def get_all_dns_resolutions(self):
        dns_resolutions = self.r.hgetall(self.constants.DNS_RESOLUTION)
        return dns_resolutions or []

    def is_running_non_stop(self) -> bool:
        """
        Slips runs non-stop in case of an interface or a growing zeek dir,
        in these 2 cases, it only stops on ctrl+c
        """
        input: InputType | None = self.get_input_type()
        if input in FOREVER_GROWING_INPUT_TYPES or self.args.growing:
            return True
        return False

    def set_passive_dns(self, ip, data):
        """
        Save in DB passive DNS from virus total
        """
        if data:
            data = json.dumps(data)
            self.rcache.hset(self.constants.PASSIVE_DNS, ip, data)
            self.rcache.hexpire(
                self.constants.PASSIVE_DNS, self.default_ttl, ip
            )

    def get_passive_dns(self, ip):
        """
        Gets passive DNS from the db
        """
        if data := self.rcache.hget(self.constants.PASSIVE_DNS, ip):
            return json.loads(data)
        else:
            return False

    def get_reconnections_for_tw(self, profileid, twid):
        """Get the reconnections for this TW for this Profile"""
        data = self.r.hget(f"{profileid}_{twid}", self.constants.RECONNECTIONS)
        data = json.loads(data) if data else {}
        return data

    def set_reconnections(self, profileid, twid, data):
        """Set the reconnections for this TW for this Profile"""
        data = json.dumps(data)
        self.r.hset(
            f"{profileid}_{twid}", self.constants.RECONNECTIONS, str(data)
        )

    def get_host_ip(self, interface) -> Optional[str]:
        """returns the latest added host ip
        :param interface: can be an actual interface or "default"
        """
        key = f"host_ip_{interface}"
        host_ip: List[str] = self.r.zrevrange(key, 0, 0, withscores=False)
        return host_ip[0] if host_ip else None

    def set_host_ip(self, ip, interface: str):
        """Store the IP address of the host in a db.
        There can be more than one"""
        # stored them in a sorted set to be able to retrieve the latest one
        # of them as the host ip
        key = f"host_ip_{interface}"
        host_ips_added = self.r.zcard(key)
        self.zadd_but_keep_n_entries(
            key, {ip: host_ips_added + 1}, max_entries=10
        )

    def get_wifi_interface(self):
        """
        return sthe wifi interface if running as an AP, and the user
        supplied interfcae if not.
        """
        if ap_info := self.get_ap_info():
            return ap_info["wifi_interface"]

        return self.get_interface()

    def get_all_host_ips(self) -> List[str]:
        """returns the latest added host ip of all interfaces"""
        ip_keys = self.r.scan_iter(match=self.constants.HOST_IP_SCAN_PATTERN)

        all_ips: List[str] = []
        for key in ip_keys:
            host_ip_list: List[bytes] = self.r.zrevrange(
                key, 0, 0, withscores=False
            )
            if host_ip_list:
                # Decode the bytes to a string before appending
                latest_ip: str = host_ip_list[0]
                all_ips.append(latest_ip)
        return all_ips

    def set_asn_cache(self, org: str, asn_range: str, asn_number: str) -> None:
        """
        Stores the range of asn in cached_asn hash
        """

        range_info = {asn_range: {"org": org}}
        if asn_number:
            range_info[asn_range].update({"number": f"AS{asn_number}"})

        first_octet = utils.get_first_octet(asn_range)
        if not first_octet:
            return

        # this is how we store ASNs; sorted by first octet
        """
        {
            '192' : {
                '192.168.1.0/x': {'number': 'AS123', 'org':'Test'},
                '192.168.1.0/x': {'number': 'AS123', 'org':'Test'},
            },
            '10': {
                '10.0.0.0/x': {'number': 'AS123', 'org':'Test'},
            }

        }
        """
        if cached_asn := self.get_asn_cache(first_octet=first_octet):
            # we already have a cached asn of a range that
            # starts with the same first octet
            cached_asn: dict = json.loads(cached_asn)
            cached_asn.update(range_info)
            self.rcache.hset(
                self.constants.CACHED_ASN, first_octet, json.dumps(cached_asn)
            )
        else:
            # first time storing a range starting with the same first octet
            self.rcache.hset(
                self.constants.CACHED_ASN, first_octet, json.dumps(range_info)
            )
        self.rcache.hexpire(
            self.constants.CACHED_ASN, self.default_ttl, first_octet, nx=True
        )

    def get_asn_cache(self, first_octet=False):
        """
         cached ASNs are sorted by first octet
        Returns cached asn of ip if present, or False.
        """
        if first_octet:
            return self.rcache.hget(self.constants.CACHED_ASN, first_octet)

        return self.rcache.hgetall(self.constants.CACHED_ASN)

    def store_pid(self, process: str, pid: int):
        """
        Stores each started process or module with it's PID
        :param pid: int
        :param process: module name, str
        """
        self.r.hset(self.constants.PIDS, process, pid)

    def get_pids(self) -> dict:
        """returns a dict with module names as keys and PIDs as values"""
        return self.r.hgetall(self.constants.PIDS)

    def get_pid_of(self, module_name: str):
        pid = self.r.hget(self.constants.PIDS, module_name)
        return int(pid) if pid else None

    def store_core_module_flows_per_second(self, module, fps):
        self.r.hset(
            self.constants.CORE_MODULE_NUMBER_OF_PROCESSED_FLOWS_PER_SECOND,
            module,
            fps,
        )

    def get_core_module_flows_per_second(self, module):
        return self.r.hget(
            self.constants.CORE_MODULE_NUMBER_OF_PROCESSED_FLOWS_PER_SECOND,
            module,
        )

    def increment_flows_per_minute(self, module: str, minute_ts: int) -> int:
        key = f"{self.constants.FLOWS_PER_MINUTE}:{module}"
        return self.r.hincrby(key, minute_ts, 1)

    def get_flows_per_minute(self, module: str, minute_ts: int) -> int:
        key = f"{self.constants.FLOWS_PER_MINUTE}:{module}"
        value = self.r.hget(key, minute_ts)
        return int(value) if value else 0

    def record_flows_per_minute_module(self, module: str):
        self.r.sadd(self.constants.FLOWS_PER_MINUTE_MODULES, module)

    def get_flows_per_minute_modules(self) -> List[str]:
        return list(self.r.smembers(self.constants.FLOWS_PER_MINUTE_MODULES))

    def get_last_logged_flows_per_minute(self) -> Optional[int]:
        value = self.r.get(self.constants.FLOWS_PER_MINUTE_LAST_LOGGED)
        return int(value) if value is not None else None

    def set_last_logged_flows_per_minute(self, minute_ts: int):
        self.r.set(self.constants.FLOWS_PER_MINUTE_LAST_LOGGED, minute_ts)

    def try_acquire_flows_per_minute_log_lock(self, ttl_seconds: int = 10):
        return self.r.set(
            self.constants.FLOWS_PER_MINUTE_LOG_LOCK,
            "1",
            nx=True,
            ex=ttl_seconds,
        )

    def release_flows_per_minute_log_lock(self):
        self.r.delete(self.constants.FLOWS_PER_MINUTE_LOG_LOCK)

    def get_name_of_module_at(self, given_pid):
        """returns the name of the module that has the given pid"""
        for name, pid in self.get_pids().items():
            if int(given_pid) == int(pid):
                return name

    def set_org_cidrs(self, org, org_ips: Dict[str, List[str]]):
        """
        stores CIDRs of an org in the db
        :param org: supported orgs are ('google', 'microsoft',
        'apple', 'facebook', 'twitter')
        :param org_ips: A dict with the first octet of a cidr,
        and the full cidr as keys.
        something like  {
                '2401': ['2401:fa00::/42', '2401:fa00:4::/48']
                '70': ['70.32.128.0/19','70.32.136.0/24']
            }
        """
        key = f"{org}_IPs"
        if isinstance(org_ips, dict):
            serializable = {str(k): json.dumps(v) for k, v in org_ips.items()}
            self.rcache.hset(key, mapping=serializable)

    def set_org_info(self, org, org_info: List[str], info_type: str):
        """
        store ASN or domains of an org in the db
        :param org: supported orgs are ('google', 'microsoft',
        'apple', 'facebook', 'twitter')
        : param org_info: a list of asns or ips or domains
        :param info_type: supported types are 'asn' or 'domains'
        NOTE: this function doesnt store org IPs, pls use set_org_ips()
        instead
        """
        # info will be stored in redis SETs like 'facebook_asn',
        # 'twitter_ips', etc.
        key = f"{org}_{info_type}"
        if isinstance(org_info, list):
            self.rcache.sadd(key, *org_info)

    def store_tor_nodes(self, nodes: Set[str]):
        if not nodes:
            return

        self.rcache.sadd(self.constants.TOR_NODES, *nodes)

    def is_tor_node(self, ip: str) -> bool:
        """
        Check whether an IP is stored in the Tor nodes set.

        Parameters:
        ip: IP address to check.

        Return:
        bool: True if the IP is stored as a Tor node.
        """
        return bool(self.rcache.sismember(self.constants.TOR_NODES, ip))

    def get_org_info(self, org, info_type: str) -> List[str]:
        """
        Returns the ASN or domains of an org from the db

        :param org: supported orgs are ('google', 'microsoft', 'apple',
         'facebook', 'twitter')
        :param info_type: supported types are 'asn' or 'domains'

        returns a List[str] of the required info
        PS: All ASNs returned by this function are uppercase
        """
        key = f"{org}_{info_type}"
        return self.rcache.smembers(key)

    def is_domain_in_org_domains(self, org: str, domain: str) -> bool:
        """
        checks if the given domain is in the org's domains set
        :param org: supported orgs are ('google', 'microsoft', 'apple',
         'facebook', 'twitter')
        :param domain: domain to check
        :return: True if the domain is in the org's domains set, False otherwise
        """
        key = f"{org}_domains"
        return True if self.rcache.sismember(key, domain) else False

    def is_asn_in_org_asn(self, org: str, asn: str) -> bool:
        """
        checks if the given asn is in the org's asns set
        :param org: supported orgs are ('google', 'microsoft', 'apple',
         'facebook', 'twitter')
        :param asn: asn to check
        :return: True if the asn is in the org's asns set, False otherwise
        """
        key = f"{org}_asn"
        return True if self.rcache.sismember(key, asn) else False

    def get_org_cidrs_by_first_octet(
        self, org: str, first_octet: str
    ) -> List[str] | None:
        """
        Get the cidrs of the given org that start with the given octet.

        The cidrs are read from the cache db, where the org ranges
        are stored.

        :param org: supported orgs are ('google', 'microsoft', 'apple',
            'facebook', 'twitter')
        :param first_octet: first octet of an IPv4, or first segment of
            an IPv6
        :return: list of cidrs, or None if there are none or the cached
            value is invalid
        """
        key = f"{org}_IPs"
        cached = self.rcache.hget(key, first_octet)
        if not cached:
            return None
        try:
            ranges = json.loads(cached)
        except (TypeError, ValueError):
            return None
        if not isinstance(ranges, list) or not all(
            isinstance(network, str) for network in ranges
        ):
            return None
        return ranges

    def get_org_ips(self, org: str) -> Dict[str, str]:
        """
        returns Dict[str, str]
            keys are subnet first octets
            values are serialized list of cidrs
            e.g {
                '2401': ['2401:fa00::/42', '2401:fa00:4::/48']
                '70': ['70.32.128.0/19','70.32.136.0/24']
            }
        """
        key = f"{org}_IPs"
        org_info = self.rcache.hgetall(key)
        return org_info if org_info else {}

    def set_whitelist(self, type_, whitelist_dict: Dict[str, Dict[str, str]]):
        """
        Store the whitelist_dict in the given key
        :param type_: supported types are IPs, domains, macs and organizations
        :param whitelist_dict: the dict of IPs,macs,  domains or orgs to store
        """
        key = f"{self.constants.WHITELIST}_{type_}"
        # Pre-serialize all values
        data = {ioc: json.dumps(info) for ioc, info in whitelist_dict.items()}
        # Send all at once
        if data:
            self.r.hset(key, mapping=data)

    def get_whitelist(self, key: str) -> dict:
        """
        Return ALL the whitelisted IoCs of key type
        Whitelist supports different keys like : "IPs", "domains",
        "organizations" or "macs"
        """
        key = f"{self.constants.WHITELIST}_{key}"
        if whitelist := self.r.hgetall(key):
            return whitelist
        else:
            return {}

    def is_whitelisted(self, ioc: str, type_: str) -> str | None:
        """
        Check if a given ioc (IP, domain, or MAC) is whitelisted.

        :param ioc: The ioc to check; IP address, domain, or MAC
        :param type_: The type of ioc to check. Supported types: 'IPs',
        'domains', 'macs'.
        :return: a serialized dict with the whitelist info of the given ioc
        :raises ValueError: If the provided type_ is not supported.
        """
        valid_types = {"IPs", "domains", "macs"}
        if type_ not in valid_types:
            raise ValueError(
                f"Unsupported whitelist type: {type_}. Must be one of {valid_types}."
            )

        key = f"{self.constants.WHITELIST}_{type_}"
        return self.r.hget(key, ioc)

    def has_cached_whitelist(self) -> bool:
        return bool(self.r.exists(self.constants.WHITELIST))

    def is_dhcp_server(self, ip: str) -> bool:
        # make sure it's a valid ip
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            # not a valid ip skip
            return False
        dhcp_servers = self.r.lrange(self.constants.DHCP_SERVERS, 0, -1)
        return ip in dhcp_servers

    def store_dhcp_server(self, server_addr):
        """
        Store all seen DHCP servers in the database.
        """
        if self.is_dhcp_server(server_addr):
            # already in the db
            return

        self.r.lpush(self.constants.DHCP_SERVERS, server_addr)
        max = 20
        # delete anything older than the most recent 20 servers
        self.r.ltrim(self.constants.DHCP_SERVERS, 0, max - 1)

    def is_official_dns_server(self, ip: str) -> bool:
        """
        Check whether the given IP is one of the detected DNS servers.
        """
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return False

        return bool(self.r.sismember(self.constants.OFFICIAL_DNS_SERVERS, ip))

    def store_official_dns_server(self, server_addr: str):
        try:
            ipaddress.ip_address(server_addr)
        except ValueError:
            return

        self.r.sadd(self.constants.OFFICIAL_DNS_SERVERS, server_addr)

    def _get_redis_dump_path_from_redis_config(self) -> str:
        """
        Return the dump file path configured in the running Redis server.

        Return:
        Path Redis writes when SAVE is executed.
        """
        redis_dir = self.r.config_get("dir").get("dir", os.getcwd())
        dbfilename = self.r.config_get("dbfilename").get(
            "dbfilename", "dump.rdb"
        )
        return os.path.join(redis_dir, dbfilename)

    def _save_rdb_with_redis_cli(self, backup_rdb: str) -> bool:
        """
        Save Redis to an RDB with redis-cli
        Parameters:
        backup_rdb: Path where redis-cli should write the RDB file.

        Return:
        True if redis-cli created the requested RDB file, False otherwise.
        """
        safe_port = utils.validate_port(self.redis_port)
        command = [
            "redis-cli",
            "-h",
            LOCALHOST,
            "-p",
            str(safe_port),
            "--rdb",
            backup_rdb,
        ]

        # REDISCLI_AUTH (rather than a -a CLI arg) keeps the password out
        # of the process list. Every redis-server slips itself starts
        # requires it; fall back to no auth for the rare pre-existing
        # server started before slips supported auth.
        env = dict(os.environ, REDISCLI_AUTH=ensure_redis_password())
        result = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
        )
        if result.returncode != 0:
            stderr = result.stderr.decode(errors="ignore").lower()
            if any(m in stderr for m in NO_PASSWORD_NEEDED_MARKERS):
                result = subprocess.run(
                    command, stdout=subprocess.PIPE, stderr=subprocess.PIPE
                )

        return result.returncode == 0 and os.path.exists(backup_rdb)

    def save(self, backup_file: str) -> bool:
        """
        Saves the redis db to disk.
        If you -s the same file twice the old backup will be overwritten.

        Parameters:
        backup_file: Path without extension where the Redis dump should be saved.
        it should be the path+name of the file you want to save the db in

        Return:
        True if the Redis dump was saved to the path, False otherwise.
        """
        safe_backup_file = utils.validate_safe_path(backup_file)
        safe_backup_rdb = f"{safe_backup_file}.rdb"
        safe_backup_dir = os.path.dirname(safe_backup_rdb) or "."
        os.makedirs(safe_backup_dir, exist_ok=True)

        if self._save_rdb_with_redis_cli(safe_backup_rdb):
            return True

        # Redis writes to the configured dir/dbfilename pair.
        try:
            self.r.save()
        except redis.RedisError as e:
            self.print(f"Error Saving: SAVE command failed: {e}")
            return False

        redis_db_path = self._get_redis_dump_path_from_redis_config()

        if os.path.exists(redis_db_path):
            if os.path.abspath(redis_db_path) != os.path.abspath(
                safe_backup_rdb
            ):
                shutil.copy2(redis_db_path, safe_backup_rdb)
                os.remove(redis_db_path)

            return True

        self.print(
            f"Error Saving: Cannot find the redis database directory {redis_db_path}"
        )
        return False

    def load(self, backup_file: str) -> bool:
        """
        Load the db from disk to the db on port 32850
        backup_file should be the full path of the .rdb
        """

        # do not use self.print here! the output queue isn't initialized yet
        def is_valid_rdb_file():
            safe_backup_file = utils.validate_safe_path(
                backup_file, must_exist=True
            )
            if not os.path.exists(safe_backup_file):
                print("{} doesn't exist.".format(safe_backup_file))
                return False

            # Check if valid .rdb file
            result = subprocess.run(
                ["file", safe_backup_file], stdout=subprocess.PIPE
            )
            file_type = result.stdout.decode("utf-8")
            if "Redis" not in file_type:
                print(
                    f"{safe_backup_file} is not a valid redis database file."
                )
                return False
            return True

        if not is_valid_rdb_file():
            return False

        try:
            safe_backup_file = utils.validate_safe_path(
                backup_file, must_exist=True
            )
            RedisDB._conf_file = RedisDB._get_conf_file_path(32850)
            RedisDB._options.update(
                {
                    "dbfilename": os.path.basename(safe_backup_file),
                    "dir": os.path.dirname(safe_backup_file),
                    "port": 32850,
                    "pidfile": RedisDB._get_pid_file_path(32850),
                }
            )

            with open(RedisDB._conf_file, "w") as f:
                for option, val in RedisDB._options.items():
                    f.write(f"{option} {val}\n")
            # Stop the server first in order for redis to load another db
            os.system(f"{self.sudo}service redis-server stop")

            # Start the server again, but make sure it's flushed
            # and doesnt have any keys
            os.system(f"redis-server {RedisDB._conf_file} > /dev/null 2>&1")
            return True
        except Exception:
            self.print(f"Error loading the database {backup_file}.")
            return False

    def set_last_warden_poll_time(self, time):
        """
        :param time: epoch
        """
        self.r.hset(
            self.constants.WARDEN_INFO, self.constants.WARDEN_POLL, time
        )

    def get_last_warden_poll_time(self):
        """
        returns epoch time of last poll
        """
        time = self.r.hget(
            self.constants.WARDEN_INFO, self.constants.WARDEN_POLL
        )
        time = float(time) if time else float("-inf")
        return time

    @staticmethod
    def start_profiling():
        print("-" * 30 + " Started profiling")
        import cProfile

        profile = cProfile.Profile()
        profile.enable()
        return profile

    @staticmethod
    def end_profiling(profile):
        import pstats
        import io

        profile.disable()
        s = io.StringIO()
        sortby = pstats.SortKey.CUMULATIVE
        ps = pstats.Stats(profile, stream=s).sort_stats(sortby)
        ps.print_stats()
        print(s.getvalue())
        print("-" * 30 + " Done profiling")

    def store_blame_report(self, ip, network_evaluation):
        """
        :param network_evaluation: a dict with {'score': ..,
        'confidence': .., 'ts': ..} taken from a blame report
        """
        self.rcache.hset(
            self.constants.P2P_RECEIVED_BLAME_REPORTS, ip, network_evaluation
        )
        self.rcache.expire(
            self.constants.P2P_RECEIVED_BLAME_REPORTS,
            self.default_ttl,
            nx=True,
        )

    def store_zeek_path(self, path):
        """used to store the path of zeek log
        files slips is currently using"""
        self.r.set(self.constants.ZEEK_PATH, path)

    def get_zeek_path(self) -> str:
        """return the path of zeek log files slips is currently using"""
        return self.r.get(self.constants.ZEEK_PATH)

    def increment_processed_flows(self):
        """processed by the profiler only"""
        return self.r.incr(self.constants.PROCESSED_FLOWS_BY_PROFILER, 1)

    def get_flow_analyzed_by_the_profiler_so_far(self) -> int:
        """processed by the profiler only"""
        processed_flows = self.r.get(
            self.constants.PROCESSED_FLOWS_BY_PROFILER
        )
        if not processed_flows:
            return 0
        return int(processed_flows)

    def increment_profiler_workers_started(self) -> int:
        """increments the number of profiler workers started"""
        return self.r.incr(self.constants.PROFILER_WORKERS_STARTED, 1)

    def decrement_profiler_workers_started(self) -> int:
        return self.r.incr(self.constants.PROFILER_WORKERS_STARTED, -1)

    def get_profiler_workers_started(self) -> int:
        """returns number of profiler workers started so far"""
        count = self.r.get(self.constants.PROFILER_WORKERS_STARTED)
        if not count:
            return 0
        return int(count)

    def increment_modules_started_count(self) -> int:
        """
        atomically increments and returns the number of detection
        modules that finished starting so far, used to show live
        startup progress since each module announces itself from its
        own process
        """
        return self.r.incr(self.constants.MODULES_STARTED_COUNT, 1)

    def store_std_file(self, **kwargs):
        """
        available args are
            std_files = {
                    'stderr': ,
                    'stdout': ,
                    'stdin': ,
                    'pidfile': ,
                    'logsfile': ,
                }
        """
        for file_type, path in kwargs.items():
            self.r.set(file_type, path)

    def get_stdfile(self, file_type):
        return self.r.get(file_type)

    def incr_msgs_received_in_channel(self, module: str, channel: str):
        """increments the number of msgs received by a module in the given
        channel by 1"""
        self.r.hincrby(f"{module}_msgs_received_at_runtime", channel, 1)

    def get_msgs_received_at_runtime(self, module: str) -> Dict[str, int]:
        """
        returns a list of channels this module is subscribed to, and how
        many msgs were received on each one
        :returns: {channel_name: number_of_msgs, ...}
        """
        return self.r.hgetall(f"{module}_msgs_received_at_runtime")
