"""Unit tests of CatchupSettings, the limits of the p2p catch-up."""

import pytest

from modules.p2p_trust.catchup_settings import CatchupSettings
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "config,expected_settings",
    [
        pytest.param(None, CatchupSettings(), id="no_config"),
        pytest.param(
            {"enabled": False}, CatchupSettings(enabled=False), id="disabled"
        ),
        pytest.param(
            {"history_days": 10},
            CatchupSettings(history_days=10),
            id="history_days",
        ),
        pytest.param(
            {"history_days": 999},
            CatchupSettings(history_days=30),
            id="too_many_days",
        ),
        pytest.param(
            {"history_days": "bad"}, CatchupSettings(), id="not_a_number"
        ),
        # the technical limits are fixed, the config can't change them
        pytest.param(
            {"max_peers": 10, "page_records": 1, "fresh_minutes": 60},
            CatchupSettings(),
            id="fixed_limits",
        ),
    ],
)
def test_from_config_reads_only_the_user_settings(
    config: object, expected_settings: CatchupSettings
) -> None:
    """
    The user can only change enabled and history_days, which stays under its
    max.
    """
    _factory = ModuleFactory()

    assert CatchupSettings.from_config(config) == expected_settings
