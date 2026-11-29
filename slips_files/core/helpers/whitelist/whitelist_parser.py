# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import ipaddress
import fcntl
import os
import shutil
import tempfile
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Iterator, TextIO, List, Dict, Optional
import validators

from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import EvidenceType


def get_whitelist_backup_path(local_path: str) -> Path:
    """
    Parameters:
        local_path: path of the whitelist.

    Returns:
        Path of the backup copy of the whitelist. It sits next to the
        whitelist, e.g. config/whitelist.conf.bak
    """
    path = Path(local_path)
    return path.with_name(path.name + ".bak")


def _copy_file_safely(source: Path, destination: Path) -> None:
    """
    Copies source to destination. The copy is written to a temp file
    first and then renamed, so if slips is killed halfway the destination
    is never left half written.

    Parameters:
        source: the file to copy.
        destination: where to copy it to. Replaced if it exists.
    """
    with tempfile.NamedTemporaryFile(
        dir=destination.parent, delete=False
    ) as handle:
        temporary = Path(handle.name)
    try:
        shutil.copy2(source, temporary)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def backup_local_whitelist(path: Path) -> None:
    """
    Copies the whole whitelist to its backup file, replacing the old
    backup.

    Parameters:
        path: path of an existing whitelist.
    """
    _copy_file_safely(path, get_whitelist_backup_path(str(path)))


def read_web_managed_lines(path: Path) -> set[str]:
    """
    Reads the rules that were added from the web interface. They are
    kept in their own section of the whitelist, between a "Begin" and an
    "End" comment. Comments and disabled rules are skipped.

    Parameters:
        path: the whitelist, or its backup copy.

    Returns:
        The rule lines, or an empty set if the file has no such section.
    """
    lines = path.read_text(encoding="utf-8").splitlines()
    start = "; Begin rules added from the Slips web interface"
    end = "; End rules added from the Slips web interface"
    if start not in lines or end not in lines:
        return set()
    first = lines.index(start) + 1
    last = lines.index(end, first)
    return {
        line.strip()
        for line in lines[first:last]
        if line.strip() and not line.lstrip().startswith((";", "#"))
    }


def _has_lost_web_rules(path: Path, backup: Path) -> bool:
    """
    Parameters:
        path: path of the whitelist.
        backup: path of its backup copy.

    Returns:
        True if the backup has rules added from the web interface that
        are no longer in the whitelist.
    """
    return backup.is_file() and bool(
        read_web_managed_lines(backup) - read_web_managed_lines(path)
    )


@contextmanager
def _lock_whitelist(path: Path) -> Iterator[None]:
    """
    Holds the lock of the given whitelist until the with block ends, so
    that two processes never back it up or restore it at the same time.

    Parameters:
        path: path of the whitelist.
    """
    lock_path = path.with_name(path.name + ".lock")
    with lock_path.open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def restore_whitelist_file_from_backup(local_path: str) -> Path:
    """Bring back a deleted whitelist so Slips never runs without it.

    Slips keeps a backup copy next to your whitelist, named
    <whitelist file>.bak (e.g. config/whitelist.conf.bak). It is saved when
    Slips shuts down, and used here to restore the file if it's missing.
    Slips stops with an error if the whitelist and its backup are both gone,
    or if the backup has web-interface rules the whitelist lost.

    Parameters:
        local_path: Path configured for the local whitelist.

    Returns:
        Existing or restored whitelist path.
    """
    path = Path(local_path)
    backup = get_whitelist_backup_path(local_path)
    with _lock_whitelist(path):
        if not path.exists():
            if not backup.is_file():
                raise FileNotFoundError(
                    f"Configured local whitelist {path} is missing and "
                    f"there is no recovery copy at {backup}. "
                    "Slips will not start without its whitelist."
                )
            _copy_file_safely(backup, path)
        if not path.is_file():
            raise ValueError(
                f"Configured local whitelist {path} is not a file"
            )
        if _has_lost_web_rules(path, backup):
            raise ValueError(
                f"Configured local whitelist {path} has lost web-managed "
                f"rules preserved in {backup}. Restore those rules before "
                "starting Slips; the backup has not been overwritten."
            )
    return path


def backup_whitelist_file(local_path: str) -> Optional[Path]:
    """Save a backup copy of your whitelist, so it can be restored if deleted.

    Called when Slips shuts down. The copy is saved next to the whitelist,
    named <whitelist file>.bak (e.g. config/whitelist.conf.bak). It is not
    saved if the whitelist file is missing, or if the existing backup holds
    web-interface rules the whitelist lost, so those rules are never erased.

    Parameters:
        local_path: Path configured for the local whitelist.

    Returns:
        Path of the backup, or None if there was no whitelist to back up.
    """
    path = Path(local_path)
    if not path.is_file():
        return None
    backup = get_whitelist_backup_path(local_path)
    with _lock_whitelist(path):
        if _has_lost_web_rules(path, backup):
            raise ValueError(
                f"Configured local whitelist {path} has lost web-managed "
                f"rules preserved in {backup}. The backup was not "
                "overwritten."
            )
        backup_local_whitelist(path)
    return backup


class WhitelistParser:
    """Parses the whitelist in config/whitelist.conf"""

    def __init__(self, db, manager):
        self.db = db
        # to have access to the print function
        self.manager = manager
        self.read_configuration()
        self.whitelisted_ips = {}
        self.whitelisted_domains = {}
        self.whitelisted_orgs = {}
        self.whitelisted_mac = {}
        self.whitelisted_uris = {}
        self.org_info_path = "slips_files/organizations_info/"

    def get_dict_for_storing_data(self, data_type: str):
        """
        returns the appropriate dict for storing the given data type
        """
        storage = {
            "ip": self.whitelisted_ips,
            "domain": self.whitelisted_domains,
            "org": self.whitelisted_orgs,
            "organization": self.whitelisted_orgs,
            "mac": self.whitelisted_mac,
            "uri": self.whitelisted_uris,
        }
        return storage[data_type]

    def read_configuration(self):
        conf = ConfigParser()
        self.local_whitelist_path = conf.local_whitelist_path()

    @staticmethod
    @lru_cache(maxsize=4096)
    def normalize_whitelist_domain(value: str) -> str:
        """
        Cleans up a domain so that the same domain is always written the same
        way in the whitelist, e.g. "Example.COM." becomes "example.com".
        The domain is never shortened to its parent domain, so
        mail.example.com stays mail.example.com.
        Raises a ValueError if the given value isn't a valid domain.

        Parameters:
            value: a domain, without http://, a port or a path.

        Returns:
            The domain in lowercase ASCII.
        """
        if not isinstance(value, str):
            raise ValueError("Enter a domain or HTTP host name")
        try:
            domain = value.strip().rstrip(".").encode("idna").decode().lower()
        except UnicodeError as error:
            raise ValueError("Invalid domain name") from error

        if len(domain) > 253 or not validators.domain(domain):
            raise ValueError("Enter a domain without a scheme, port or path")
        return domain

    @staticmethod
    def split_ip_destination_port(value: str) -> tuple[str, str]:
        """
        Splits a rule like 192.168.1.5->*:902 (this source IP connecting to
        port 902 of any destination) into its IP and its port.
        Values that don't have "->" are returned as they are.
        Raises a ValueError if the IP or the port is invalid.

        Parameters:
            value: the IoCValue of an ip rule in the whitelist.

        Returns:
            The source IP and the destination port. The port is "" if the
            value has no "->".
        """
        if "->" not in value:
            return value, ""
        source, separator, port = value.partition("->*:")
        if (
            not separator
            or not port.isdecimal()
            or not 1 <= int(port) <= 65535
        ):
            raise ValueError(
                "Use source-IP->*:port with a port from 1 to 65535"
            )
        if str(int(port)) != port:
            raise ValueError(
                "Destination port must be a whole number without leading zeros"
            )
        if source.startswith("[") and source.endswith("]"):
            source = source[1:-1]
        if "%" in source:
            raise ValueError("Source IP must not include an interface zone")
        return str(ipaddress.ip_address(source)), port

    @staticmethod
    def format_ip_destination_port(source_ip: str, dst_port: int | str) -> str:
        """
        Does the opposite of split_ip_destination_port().
        The rule is always written the same way, so the value stored when
        the whitelist is read matches the value looked up for each evidence.
        Raises a ValueError if the IP or the port is invalid.

        Parameters:
            source_ip: one IPv4 or IPv6 address.
            dst_port: a port from 1 to 65535.

        Returns:
            e.g. 192.168.1.5->*:902 or [2001:db8::1]->*:902
        """
        address = ipaddress.ip_address(source_ip)
        port = str(dst_port)
        if (
            not port.isdecimal()
            or not 1 <= int(port) <= 65535
            or "%" in str(address)
        ):
            raise ValueError(
                "Use an individual source IP and a destination port "
                "from 1 to 65535"
            )
        source = f"[{address}]" if address.version == 6 else str(address)
        return f"{source}->*:{int(port)}"

    @staticmethod
    def get_rule_key(value: str, rule: Dict[str, str]) -> str:
        """
        A rule that has an EvidenceType is stored as "<value>|<EvidenceType>",
        so it doesn't replace the rule of the same IP or domain that applies
        to all evidence types.

        Parameters:
            value: the whitelisted IP or domain.
            rule: the details of the rule.

        Returns:
            The key this rule is stored under.
        """
        evidence_type = rule.get("evidence_type")
        return f"{value}|{evidence_type}" if evidence_type else value

    @staticmethod
    def get_web_whitelist_path(local_path: str) -> Path:
        """
        Parameters:
            local_path: path of the whitelist.

        Returns:
            Path of the file that has the rules added from the web
            interface. It sits next to the whitelist,
            e.g. config/whitelist.conf.web.conf
        """
        path = Path(local_path)
        return path.with_name(path.name + ".web.conf")

    def open_whitelist_for_reading(self) -> Optional[TextIO]:
        """
        Opens the whitelist. If the file was deleted, it's restored from
        its backup copy first.

        Returns:
            The open whitelist file.
        """
        path = restore_whitelist_file_from_backup(self.local_whitelist_path)
        return path.open(encoding="utf-8")

    def remove_entry_from_cache_db(
        self, entry_to_remove: Dict[str, str]
    ) -> bool:
        """
        :param entry_to_remove: the line that was commented using # in the db,
        meaning it should be removed from the database
        it should be the output of self.parse_line()
        its a dict with the following keys {
               type": ..
            "data": ..
            "from": ..
            "what_to_ignore" : ..}
        """
        try:
            cache: Dict[str, dict] = self.get_dict_for_storing_data(
                entry_to_remove.get("type", "")
            )
        except KeyError:
            return False
        # rules are stored under their cleaned up value, so this one has
        # to be cleaned up the same way to find it
        key = entry_to_remove["data"]
        if entry_to_remove.get("type") == "domain":
            try:
                key = self.normalize_whitelist_domain(key)
            except ValueError:
                return False
        if entry_to_remove.get("type") == "ip":
            try:
                source, port = self.split_ip_destination_port(key)
            except ValueError:
                return False
            if port:
                key = self.format_ip_destination_port(source, port)
        if entry_to_remove.get("evidence_type"):
            key += f"|{entry_to_remove['evidence_type']}"
        if key not in cache:
            return False

        # we do have it stored in the cache, we should remove it
        cached_entry: Dict[str, str] = cache[key]
        if (
            cached_entry["from"] == entry_to_remove["from"]
            and cached_entry["what_to_ignore"]
            == entry_to_remove["what_to_ignore"]
        ):
            cache.pop(key)
        return True

    def update_whitelisted_domains(
        self, domain: str, info: Dict[str, str]
    ) -> None:
        """
        Adds a domain rule. Only the given domain is stored, so
        whitelisting mail.example.com doesn't whitelist example.com too.
        Invalid domains are ignored.

        Parameters:
            domain: the domain to whitelist.
            info: the direction, what to ignore, and the evidence type
                of the rule if it has one.
        """
        try:
            domain = self.normalize_whitelist_domain(domain)
        except ValueError:
            return
        self.whitelisted_domains[self.get_rule_key(domain, info)] = info

    def update_whitelisted_orgs(self, org: str, info: Dict[str, str]):
        if org not in utils.supported_orgs:
            return

        try:
            # org already whitelisted, update info
            self.whitelisted_orgs[org]["from"] = info["from"]
            self.whitelisted_orgs[org]["what_to_ignore"] = info[
                "what_to_ignore"
            ]
        except KeyError:
            # first time seeing this org
            self.whitelisted_orgs[org] = info

    def update_whitelisted_mac_addresses(self, mac: str, info: Dict[str, str]):
        if not validators.mac_address(mac):
            return
        self.whitelisted_mac[mac.lower().replace("-", ":")] = info

    def update_whitelisted_uris(self, uri: str, info: Dict[str, str]) -> None:
        """
        Adds a uri rule. uri rules can only ignore flows, not alerts.
        The uri has to start with /, be 256 characters at most, and have
        no commas or newlines. Anything else is ignored.

        Parameters:
            uri: the path exactly as zeek logs it, e.g. /health
            info: the direction and what to ignore.
        """
        if (
            uri.startswith("/")
            and len(uri) <= 256
            and not any(char in uri for char in ("\r", "\n", ","))
            and info.get("what_to_ignore") in {"flows", "both"}
        ):
            self.whitelisted_uris[uri] = info

    def _store_src_ip_to_dst_port_rule(
        self, source: str, dst_port: str, info: Dict[str, str]
    ) -> None:
        """
        Adds a rule like 192.168.1.5->*:902, which matches a source IP
        connecting to one destination port. These rules can only be used
        with the src direction and to ignore alerts.

        Parameters:
            source: the source IP of the rule.
            dst_port: the destination port of the rule.
            info: the direction, what to ignore, and the evidence type
                of the rule if it has one.
        """
        if info.get("from") != "src" or info.get("what_to_ignore") != "alerts":
            self.manager.printer.print(
                "Source-to-destination-port rules require src,alerts.",
                1,
                0,
            )
            return
        value = self.format_ip_destination_port(source, dst_port)
        self.whitelisted_ips[self.get_rule_key(value, info)] = {
            **info,
            "dst_port": dst_port,
        }

    @staticmethod
    def _is_valid_ip_with_port(value: str) -> bool:
        """
        Parameters:
            value: the IoCValue of an ip rule in the whitelist.

        Returns:
            True if the value is 1.2.3.4:80, [2001:db8::1]:80 or *:80,
            with a port from 0 to 65535 and no leading zeros.
        """
        if value.startswith("["):
            address, separator, port = value[1:].partition("]:")
            is_valid_address = separator and validators.ipv6(address)
        else:
            address, separator, port = value.rpartition(":")
            is_valid_address = separator and (
                address == "*" or validators.ipv4(address)
            )

        if not is_valid_address or not port.isdecimal():
            return False
        return 0 <= int(port) <= 65535 and str(int(port)) == port

    def update_whitelisted_ips(self, ip: str, info: Dict[str, str]) -> None:
        """
        Adds an ip rule. Invalid values are ignored.

        Parameters:
            ip: one of
                1.2.3.4               this IP, on any port
                1.2.3.4:80            this IP and this port together
                *:80                  any IP on this port
                1.2.3.4->*:80         this source IP connecting to this
                                      destination port
            info: the direction, what to ignore, and the evidence type
                of the rule if it has one.
        """
        try:
            source, dst_port = self.split_ip_destination_port(ip)
        except ValueError:
            return
        if dst_port:
            self._store_src_ip_to_dst_port_rule(source, dst_port, info)
            return

        is_ip_without_port = validators.ipv6(ip) or validators.ipv4(ip)
        if is_ip_without_port or self._is_valid_ip_with_port(ip):
            self.whitelisted_ips[self.get_rule_key(ip, info)] = info

    def parse_line(self, line: str) -> Dict[str, str]:
        """
        Splits one line of the whitelist into its columns.

        Parameters:
            line: e.g. "ip,1.2.3.4,both,alerts" or
                "ip,1.2.3.4,both,alerts,ARP_SCAN"

        Returns:
            The columns of the rule, or {} if a column is missing.
            evidence_type is "" for lines that don't have one.
        """
        # line should be:
        # "type","domain/ip/organization/mac","from","what_to_ignore"
        line: List = [part.strip() for part in line.rstrip("\n").split(",")]
        try:
            return {
                "type": (line[0]).lower(),
                "data": line[1],
                "from": line[2],
                "what_to_ignore": line[3],
                "evidence_type": line[4].upper() if len(line) > 4 else "",
            }
        except IndexError:
            # line is missing a column, ignore it.
            # TODO raise an exception and handle it in whitelist.py
            return {}

    @staticmethod
    def _is_valid_blocking_rule(parsed_line: Dict[str, str]) -> bool:
        """
        A "blocking" rule stops slips from blocking one IP. Blocking is
        done per IP, so the rule can't have a port, a direction or an
        evidence type, and can't be a domain, a mac or an organization.

        Parameters:
            parsed_line: output dict of self.parse_line

        Returns:
            True if the rule is one IP, in both directions, with no
            evidence type.
        """
        try:
            ipaddress.ip_address(parsed_line["data"])
            is_ip = True
        except ValueError:
            is_ip = False
        return (
            parsed_line["type"] == "ip"
            and is_ip
            and parsed_line["from"] == "both"
            and not parsed_line.get("evidence_type")
        )

    @staticmethod
    def _is_valid_evidence_type_rule(
        entry_type: str, evidence_type: str, what_to_ignore: str
    ) -> bool:
        """
        Parameters:
            entry_type: the IoCType column of the rule.
            evidence_type: the EvidenceType column of the rule.
            what_to_ignore: the IgnoreType column of the rule.

        Returns:
            True if the evidence type exists in slips and the rule is an
            ip or domain rule that ignores alerts. Only these rules can
            be limited to one evidence type.
        """
        return (
            entry_type in {"ip", "domain"}
            and evidence_type in EvidenceType.__members__
            and what_to_ignore == "alerts"
        )

    def call_handler(self, parsed_line: Dict[str, str]):
        """
        calls the appropriate handler based on the type of data in the
        given line. invalid rules are reported and skipped.
        :param parsed_line: output dict of self.parse_line
        should have the following keys {
            type": ..
            "data": ..
            "from": ..
            "what_to_ignore" : ..
            "evidence_type": ..}
        """
        handlers = {
            "ip": self.update_whitelisted_ips,
            "domain": self.update_whitelisted_domains,
            "organization": self.update_whitelisted_orgs,
            "mac": self.update_whitelisted_mac_addresses,
            "uri": self.update_whitelisted_uris,
        }

        entry_type = parsed_line["type"]
        is_blocking_rule = parsed_line["what_to_ignore"] == "blocking"
        if is_blocking_rule and not self._is_valid_blocking_rule(parsed_line):
            self.manager.printer.print(
                "Blocking whitelist rules require an IP address, "
                "both directions and no evidence type.",
                1,
                0,
            )
            return
        if entry_type not in handlers:
            self.manager.printer.print(
                f"{parsed_line['data']} is not a valid" f" {entry_type}.", 1, 0
            )
            return

        entry_details = {
            "from": parsed_line["from"],
            "what_to_ignore": parsed_line["what_to_ignore"],
        }
        evidence_type = parsed_line.get("evidence_type", "")
        if evidence_type:
            if not self._is_valid_evidence_type_rule(
                entry_type, evidence_type, entry_details["what_to_ignore"]
            ):
                self.manager.printer.print(
                    "Invalid evidence-scoped whitelist rule.", 1, 0
                )
                return
            entry_details["evidence_type"] = evidence_type
        handlers[entry_type](parsed_line["data"], entry_details)

    def load_org_asn(self, org) -> Optional[List[str]]:
        """
        Reads the specified org's asn from slips_files/organizations_info
         and stores the info in the database
        org: 'google', 'facebook', 'twitter', etc...
        returns a list containing the org's asn
        """
        asn_info_file = os.path.join(self.org_info_path, f"{org}_asn")
        try:
            org_asn_file = open(asn_info_file)
        except (FileNotFoundError, IOError):
            return

        org_asn = []
        while line := org_asn_file.readline():
            line = line.replace("\n", "").strip()
            org_asn.append(line.upper())
        org_asn_file.close()
        self.db.set_org_info(org, org_asn, "asn")
        return org_asn

    def load_org_domains(self, org):
        """
        Reads the specified org's domains from
        slips_files/organizations_info
        and stores the info in the database
        org: 'google', 'facebook', 'twitter', etc...
        returns a list containing the org's domains
        """
        domain_info_file = os.path.join(self.org_info_path, f"{org}_domains")
        try:
            domain_info = open(domain_info_file)
        except (FileNotFoundError, IOError):
            return False

        domains = []
        while line := domain_info.readline():
            # each line will be something like this: 34.64.0.0/10
            line = line.replace("\n", "").strip()
            domains.append(line.lower())
        domain_info.close()

        self.db.set_org_info(org, domains, "domains")
        return domains

    def is_valid_network(self, network: str) -> bool:
        try:
            ipaddress.ip_network(network)
            return True
        except ValueError:
            return False

    def load_org_ips(self, org) -> Optional[Dict[str, List[str]]]:
        """
        Reads the specified org's info from slips_files/organizations_info
        and stores the info in the database
        :param org: has to be a supported org.
         'google', 'facebook', 'twitter', etc...
        returns a dict of this organization's subnets
        """
        if org not in utils.supported_orgs:
            return

        org_info_file = os.path.join(self.org_info_path, f"{org}_ip_ranges")
        try:
            org_info = open(org_info_file)
        except (FileNotFoundError, IOError):
            # there's no slips_files/organizations_info/{org}_ip_ranges
            # for this org
            return

        org_subnets = {}
        # Each line of the file contains an ip range,
        # for example: 34.64.0.0/10
        while line := org_info.readline():
            line = line.replace("\n", "").strip()

            if not self.is_valid_network(line):
                continue

            first_octet = utils.get_first_octet(line)
            if not first_octet:
                continue

            try:
                org_subnets[first_octet].append(line)
            except KeyError:
                org_subnets[first_octet] = [line]

        org_info.close()

        self.db.set_org_cidrs(org, org_subnets)
        return org_subnets

    def _open_whitelist_files(self) -> List[Optional[TextIO]]:
        """
        Returns:
            The open whitelist, followed by the open file of the rules
            added from the web interface, if that file exists.
        """
        files = [self.open_whitelist_for_reading()]
        try:
            files.append(
                self.get_web_whitelist_path(self.local_whitelist_path).open(
                    encoding="utf-8"
                )
            )
        except FileNotFoundError:
            pass
        return files

    def _parse_whitelist_file(self, whitelist: TextIO) -> None:
        """
        Reads the rules of one whitelist file, then closes it.
        Lines that start with ; are comments. Lines that start with #
        are disabled rules, which are removed if they were stored before.

        Parameters:
            whitelist: an open whitelist file.
        """
        with whitelist:
            for line_number, line in enumerate(whitelist, start=1):
                line = line.strip()
                if line.startswith(('"IoCType"', ";")):
                    continue
                if line.startswith("#"):
                    self.remove_entry_from_cache_db(self.parse_line(line[1:]))
                    continue
                try:
                    parsed_line: Dict[str, str] = self.parse_line(line)
                    if not parsed_line:
                        continue
                except Exception:
                    self.manager.printer.print(
                        f"Line {line_number} in whitelist.conf is invalid."
                        f" Skipping."
                    )
                    continue
                self.call_handler(parsed_line)

    def parse(self) -> bool:
        """
        Reads the rules of the whitelist given in slips.yaml, then the
        rules that were added from the web interface.

        Returns:
            True if there was a whitelist file to read.
        """
        found = False
        for whitelist in self._open_whitelist_files():
            if not whitelist:
                continue
            found = True
            self._parse_whitelist_file(whitelist)
        return found
