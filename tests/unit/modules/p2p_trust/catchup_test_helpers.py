"""Helpers shared by the unit tests of the p2p catch-up."""

import time
from pathlib import Path

from modules.p2p_trust.catchup_incidents_keeper import CatchupIncidentsKeeper
from modules.p2p_trust.catchup_settings import CatchupSettings

NETWORK_ID = "gateway:aa"


def build_incident(author: str = "origin", **changed_fields) -> dict:
    """Returns a valid incident of the given author seen 5 seconds ago."""
    now = time.time()
    return {
        "network": NETWORK_ID,
        "author": author,
        "incident": "scan",
        "revision": 1,
        "state": "observed",
        "target": "192.0.2.50",
        "first_seen": now - 10,
        "last_seen": now - 5,
        "expires": now + 60,
        "confidence": 0.95,
        "threat": 3,
        "evidence_type": "HORIZONTAL_PORT_SCAN",
        **changed_fields,
    }


def create_incidents_keeper(
    tmp_path: Path, settings: CatchupSettings | None = None
) -> CatchupIncidentsKeeper:
    """Returns a keeper with an empty db in tmp_path."""
    return CatchupIncidentsKeeper(
        tmp_path / "catchup.sqlite", settings or CatchupSettings()
    )
