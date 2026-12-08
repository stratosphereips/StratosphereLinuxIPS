"""The limits of the p2p catch-up. only "enabled" and "history_days" can be
changed in the local_p2p.catch_up section of slips.yaml."""

from dataclasses import dataclass
from typing import Any

# the most days of history a user can ask for
MAX_HISTORY_DAYS = 30


@dataclass(frozen=True)
class CatchupSettings:
    """
    The limits of the p2p catch-up: how much we store, how much we send to
    1 peer and how old an incident can be.

    Why we need it:
        - a peer that was offline can ask for days of incidents. without
          limits 1 peer can fill our disk or use all of our bandwidth.
        - the config is written by the user, so what they can change is
          checked and capped here once instead of in every place that uses
          it.

    How we use it:
        - P2PTrust calls CatchupSettings.from_config() with the
          local_p2p.catch_up section of slips.yaml.
        - the same object is given to CatchupIncidentsKeeper, and
          CatchupExchanger reads it from the keeper.
        - the user can only change enabled and history_days. the other
          limits are technical and fixed to the values below.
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
        return cls(
            enabled=config.get("enabled", cls.enabled) is True,
            history_days=cls._limit_history_days(
                config.get("history_days", cls.history_days)
            ),
        )

    @classmethod
    def _limit_history_days(cls, value: Any) -> int:
        """
        Returns the value as an int between 1 and MAX_HISTORY_DAYS, or the
        default when it is not a number.
        """
        try:
            return min(MAX_HISTORY_DAYS, max(1, int(value)))
        except (ValueError, TypeError, OverflowError):
            return cls.history_days
