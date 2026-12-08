"""Unit tests of CatchupSettings, the limits of the p2p catch-up."""

import pytest

from modules.p2p_trust.catchup_settings import CatchupSettings
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "config",
    [
        pytest.param({}, id="empty_config"),
        pytest.param({"enabled": False}, id="disabled"),
        pytest.param(
            {"max_peers": 10000, "page_bytes": 999999}, id="values_too_big"
        ),
        pytest.param({"history_days": "bad"}, id="not_a_number"),
    ],
)
def test_from_config_caps_values_and_ignores_bad_ones(config: dict) -> None:
    """
    Whatever the user writes in the config, the limits stay under their max.
    """
    _factory = ModuleFactory()

    settings = CatchupSettings.from_config(config)

    assert settings.max_peers <= 16
    assert settings.page_bytes <= 65536
    assert settings.history_days <= 30
    assert settings.enabled is config.get("enabled", True)
