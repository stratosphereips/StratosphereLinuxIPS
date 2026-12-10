"""Check file rotation, retention limits and persistent web log streams."""

import os
from pathlib import Path

import pytest

from tests.module_factory import ModuleFactory
from slips_files.common.log_rotation import (
    RotatingTextLog,
    expire_rotated_logs,
    rotate_log,
    trim_oversized_log,
)


@pytest.mark.parametrize(
    "enabled,size,rotated",
    [
        (True, 1024 * 1024, True),
        (True, 20, False),
        (False, 1024 * 1024, False),
    ],
)
def test_rotation_preserves_full_log_and_active_permissions(
    tmp_path: Path, enabled: bool, size: int, rotated: bool
) -> None:
    """Keep the full old file and reopen a new active log with matching permissions.

    Parameters:
        tmp_path: Isolated output directory.
        enabled: Whether rotation is enabled.
        size: Active file size.
        rotated: Expected rotation decision.
    """
    _factory = ModuleFactory()
    path = tmp_path / "slips.log"
    path.write_bytes(b"x" * size)
    path.chmod(0o640)
    policy = {
        "enabled": enabled,
        "log_max_size_mb": 1,
        "archive_retention_days": 30,
        "log_backup_count": 2,
    }
    assert rotate_log(path, policy) is rotated
    assert path.stat().st_mode & 0o777 == 0o640
    segments = list((tmp_path / "rotated").glob("slips.log.*"))
    assert len(segments) == int(rotated)
    if rotated:
        assert segments[0].read_bytes() == b"x" * size
        assert path.read_bytes() == b""


@pytest.mark.parametrize("enabled,expected", [(True, 2), (False, 0)])
@pytest.mark.parametrize("log_path", ["alerts/alerts.json", "anomaly_detection_https/anomaly_detection_https.log", "t_cell/t_cell.log", "t_cell/t_cell_trace.jsonl"])
def test_quiet_segments_expire_by_age_and_count(
    tmp_path: Path, enabled: bool, expected: int, log_path: str
) -> None:
    """Enforce retention even without another write to the active log.

    Parameters:
        tmp_path: Isolated output directory.
        enabled: Whether retention is enabled.
        expected: Number of expired files.
        log_path: Run-owned log whose quiet rotated segments must expire.
    """
    _factory = ModuleFactory()
    active = tmp_path / log_path
    directory = active.parent / "rotated"
    directory.mkdir(parents=True)
    now = 2_000_000_000.0
    for index, days in enumerate((1, 2, 31)):
        path = directory / f"{active.name}.{index}"
        path.write_text("record\n")
        os.utime(path, (now - days * 86400, now - days * 86400))
    policy = {
        "enabled": enabled,
        "archive_retention_days": 30,
        "log_backup_count": 1,
    }
    assert expire_rotated_logs(tmp_path, policy, now) == expected


def test_web_stream_keeps_writing_after_rotation(tmp_path: Path) -> None:
    """Keep web access records and tracebacks in the active file after rotation.

    Parameters:
        tmp_path: Isolated web log directory.
    """
    _factory = ModuleFactory()
    policy = {
        "enabled": True,
        "log_max_size_mb": 1,
        "archive_retention_days": 30,
        "log_backup_count": 2,
    }
    path = tmp_path / "web_interface" / "server.log"
    stream = RotatingTextLog(path, policy)
    assert stream.writable()
    assert stream.write("x" * 1024 * 1024) == 1024 * 1024
    stream.flush()
    print("traceback continuation", file=stream, flush=True)
    assert path.read_text() == "traceback continuation\n"
    assert len(list((path.parent / "rotated").iterdir())) == 1


@pytest.mark.parametrize("enabled", [True, False])
def test_adopting_legacy_log_keeps_newest_complete_lines(tmp_path: Path, enabled: bool) -> None:
    """Discard old oversized diagnostics without splitting the retained final record.

    Parameters:
        tmp_path: Isolated log directory.
        enabled: Whether shared log rotation is enabled.
    """
    _factory = ModuleFactory()
    path = tmp_path / "t_cell.log"
    original = b"old\n" * (1024 * 1024) + "newest ünicode record\n".encode()
    path.write_bytes(original)
    policy = {"enabled": enabled, "log_max_size_mb": 1}
    trim_oversized_log(path, policy)
    if enabled:
        assert path.stat().st_size <= 1024 * 1024
        assert path.read_text().endswith("newest ünicode record\n")
        assert not path.read_text().startswith("ld\n")
    else:
        assert path.read_bytes() == original
