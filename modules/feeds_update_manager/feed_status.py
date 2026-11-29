"""
Keeps a small status record of each TI feed: when it was last downloaded,
how many entries were loaded from it, its last error, etc.
"""

import time
from typing import Any


def record_feed_status(db: Any, source: str, **fields: Any) -> None:
    """
    Updates the given fields in the status of a feed. The fields that
    aren't given keep their old values, so things like the e-tag and the
    number of loaded entries aren't lost on every update.

    Parameters:
        db: the slips database manager.
        source: the link or name of the feed.
        fields: the fields to set, e.g. status="error", error="..."
    """
    previous = db.get_ti_feed_info(source)
    info = dict(previous) if isinstance(previous, dict) else {}
    info.update(fields)
    db.set_ti_feed_info(source, info)


def mark_feed_as_loaded(
    db: Any, source: str, counts: dict[str, int], **fields: Any
) -> None:
    """
    Marks a feed as loaded without errors, and stores how many entries
    were loaded from it.

    Parameters:
        db: the slips database manager.
        source: the link or name of the feed.
        counts: how many entries of each kind were loaded,
            e.g. {"ips": 120, "domains": 30}
        fields: any other fields to set in the status of the feed.
    """
    now = time.time()
    record_feed_status(
        db,
        source,
        counts=counts,
        loaded_at=now,
        checked_at=now,
        status="ready",
        error="",
        **fields,
    )
