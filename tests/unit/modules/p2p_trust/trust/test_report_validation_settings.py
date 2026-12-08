"""Tests of how the local_p2p settings used for peer reports are read."""

import pytest

from modules.p2p_trust.trust.report_validation_settings import (
    PeerAgreementSettings,
    get_local_reputation_half_life_seconds,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "configured_hours,expected_seconds",
    [
        (24, 86400),
        ("48", 172800),
        (0.5, 1800),
        (None, 86400),
        (0, 86400),
        (-1, 86400),
        (True, 86400),
        ("bad", 86400),
        (float("nan"), 86400),
        (float("inf"), 86400),
        # overflows to inf when turned into seconds
        (1e308, 86400),
    ],
)
def test_half_life_falls_back_to_24_hours_on_bad_config(
    configured_hours: object, expected_seconds: float
) -> None:
    """
    Anything that is not a positive, finite number of hours gives the 24 hours
    default.
    """
    _factory = ModuleFactory()
    assert (
        get_local_reputation_half_life_seconds(configured_hours)
        == expected_seconds
    )


@pytest.mark.parametrize(
    "config,expected_settings",
    [
        (None, PeerAgreementSettings()),
        ({"enabled": False}, PeerAgreementSettings(enabled=False)),
        (
            {
                "min_peers": 3,
                "min_confidence": 0.9,
                "window_seconds": 60,
                "trust_credit": 0.01,
            },
            PeerAgreementSettings(
                min_peers=3,
                min_confidence=0.9,
                window_seconds=60,
                trust_credit=0.01,
            ),
        ),
        # every value here is out of its allowed range
        (
            {
                "min_peers": 1,
                "min_confidence": float("nan"),
                "window_seconds": -1,
                "trust_credit": 1,
            },
            PeerAgreementSettings(),
        ),
    ],
)
def test_agreement_settings_keep_defaults_for_bad_values(
    config: object, expected_settings: PeerAgreementSettings
) -> None:
    """
    A user can't lower min_peers below 2 or raise the credit above the limit,
    bad values keep the default.
    """
    _factory = ModuleFactory()
    assert PeerAgreementSettings.from_config(config) == expected_settings
