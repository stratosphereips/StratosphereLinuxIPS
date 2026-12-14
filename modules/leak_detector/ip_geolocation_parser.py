# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import ipaddress
import json
import math
from urllib.parse import urlsplit

IP_GEOLOCATION_HOSTS = {"ip-api.com", "pro.ip-api.com"}
# max length of the hex body tshark gives us, a real reply is much smaller
MAX_REPLY_BODY_LENGTH = 65536


class IPGeolocationReplyParser:
    """
    tells if a packet is the reply of ip-api.com, the online service that
    returns the location of an ip.

    Why we need it:
    - yara only sees coordinates in the pcap, it can't tell a location lookup
    apart from a device sending its gps location
    - a lookup reply gets its own info evidence, not a leaked location one

    How we use it:
    - leak_detector gives parse_reply() the tshark layers of every packet that
    matched a yara rule
    - it returns the queried ip and coordinates, or None for any other packet
    """

    @staticmethod
    def get_lookup_host(http_layer: dict) -> str | None:
        """
        checks the url that this reply answers

        Parameters:
            http_layer: the http layer of a reply dissected by tshark.

        Return:
            the geolocation service host, or None if it's another url.
        """
        try:
            request_url = urlsplit(
                str(http_layer.get("http.response_for.uri") or "")
            )
            host = request_url.hostname
        except ValueError:
            return None

        if (
            request_url.scheme not in {"http", "https"}
            or host not in IP_GEOLOCATION_HOSTS
            or not (
                request_url.path == "/json"
                or request_url.path.startswith("/json/")
            )
        ):
            return None
        return host

    @staticmethod
    def read_location_from_body(http_layer: dict) -> dict | None:
        """
        decodes the json body of the reply and validates the location in it

        Parameters:
            http_layer: the http layer of a reply dissected by tshark.

        Return:
            dict with query_ip, latitude and longitude, or None if the lookup
            failed or the body is not valid.
        """
        hex_body = http_layer.get("http.file_data", "")
        if (
            not isinstance(hex_body, str)
            or len(hex_body) > MAX_REPLY_BODY_LENGTH
        ):
            return None

        try:
            reply = json.loads(
                bytes.fromhex(hex_body.replace(":", "")).decode()
            )
            if not isinstance(reply, dict) or reply.get("status") != "success":
                return None
            query_ip = str(ipaddress.ip_address(reply["query"]))
            latitude, longitude = float(reply["lat"]), float(reply["lon"])
            if not (
                math.isfinite(latitude)
                and math.isfinite(longitude)
                and -90 <= latitude <= 90
                and -180 <= longitude <= 180
            ):
                return None
        except (ValueError, KeyError, TypeError, UnicodeError):
            return None

        return {
            "query_ip": query_ip,
            "latitude": latitude,
            "longitude": longitude,
        }

    @classmethod
    def parse_reply(cls, packet_layers: dict) -> dict | None:
        """
        reads the location from a packet, if it's a geolocation reply

        Parameters:
            packet_layers: protocol layers of the packet, as tshark gives them.

        Return:
            dict with host, query_ip, latitude and longitude, or None.
        """
        http_layer = packet_layers.get("http", {})
        if (
            not isinstance(http_layer, dict)
            or str(http_layer.get("http.response")) != "1"
        ):
            return None

        host = cls.get_lookup_host(http_layer)
        if host is None:
            return None

        location = cls.read_location_from_body(http_layer)
        if location is None:
            return None
        return {"host": host, **location}
