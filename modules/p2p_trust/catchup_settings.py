"""Reads the limits of the p2p catch-up from the local_p2p.catch_up section
of slips.yaml."""

from dataclasses import dataclass, fields
from typing import Any

# the highest value we accept for each setting, whatever the config says.
MAX_SETTING_VALUES = {
    "max_peers": 16,
    "parallel_pages": 4,
    "page_records": 50,
    "page_bytes": 65536,
    "record_bytes": 8192,
    "history_days": 30,
    "max_records": 100000,
    "max_store_mib": 512,
}
# used for the settings that are not in MAX_SETTING_VALUES
DEFAULT_MAX_SETTING_VALUE = 86400
# a page smaller than this can't fit a few full size records
MIN_PAGE_BYTES = 32768


@dataclass(frozen=True)
class CatchupSettings:
    """
    The limits of the p2p catch-up: how much we store, how much we send to
    1 peer and how old an incident can be.

    Why we need it:
        - a peer that was offline can ask for days of incidents. without
          limits 1 peer can fill our disk or use all of our bandwidth.
        - the config is written by the user, so every value is checked and
          capped here once instead of in every place that uses it.

    How we use it:
        - P2PTrust calls CatchupSettings.from_config() with the
          local_p2p.catch_up section of slips.yaml.
        - the same object is given to CatchupIncidentsKeeper, and
          CatchupExchanger reads it from the keeper.
        - a missing or wrong value falls back to the default below.
    """

    enabled: bool = True
    # an incident is "fresh" (still a valid warning) for this long after
    # it was last seen
    fresh_minutes: int = 15
    # incidents seen in the last recent_hours are sent before older ones
    recent_hours: int = 24
    # we don't store, accept or send incidents older than this
    history_days: int = 7
    # how many connected peers we ask for incidents
    max_peers: int = 3
    # how many peers we can be receiving pages from at the same time
    parallel_pages: int = 2
    # limits of 1 page
    page_records: int = 50
    page_bytes: int = 65536
    # max size of 1 incident as json
    record_bytes: int = 8192
    # how fast we send and ask for pages
    transfer_kib_per_second: int = 64
    # we stop a transfer with 1 peer after receiving this much
    initial_transfer_mib: int = 2
    # limits of the sqlite db
    max_records: int = 10000
    max_store_mib: int = 64
    # a peer that reconnects sooner than this is not asked again yet
    reconnect_cooldown_seconds: int = 60

    @classmethod
    def from_config(cls, config: Any) -> "CatchupSettings":
        """
        config is the local_p2p.catch_up dict of slips.yaml. anything that
        is not a dict is treated as an empty config.
        """
        config = config if isinstance(config, dict) else {}
        values = {}
        for field in fields(cls):
            value = config.get(field.name, field.default)
            if field.name == "enabled":
                values[field.name] = value is True
                continue
            values[field.name] = cls._limit_setting_value(
                field.name, value, field.default
            )
        values["page_bytes"] = max(MIN_PAGE_BYTES, values["page_bytes"])
        return cls(**values)

    @staticmethod
    def _limit_setting_value(name: str, value: Any, default: int) -> int:
        """
        Returns the value as an int between 1 and the max allowed for this
        setting, or the default when it is not a number.
        """
        max_value = MAX_SETTING_VALUES.get(name, DEFAULT_MAX_SETTING_VALUE)
        try:
            return min(max_value, max(1, int(value)))
        except (ValueError, TypeError, OverflowError):
            return default
