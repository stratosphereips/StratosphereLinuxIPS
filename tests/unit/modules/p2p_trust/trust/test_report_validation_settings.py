"""Tests of how the local_p2p settings used for peer reports are read."""

import pytest

from modules.p2p_trust.trust.report_validation_settings import (
    PeerAgreementSettings,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "config,expected_settings",
    [
        (None, PeerAgreementSettings()),
        ({"enabled": False}, PeerAgreementSettings(enabled=False)),
        ({"enabled": "bad"}, PeerAgreementSettings()),
        # the numbers are fixed, the config can't change them
        (
            {"min_peers": 5, "min_confidence": 0.1, "trust_credit": 1},
            PeerAgreementSettings(),
        ),
    ],
)
def test_agreement_settings_read_only_enabled(
    config: object, expected_settings: PeerAgreementSettings
) -> None:
    """
    A user can only turn the agreement learning on or off.
    """
    _factory = ModuleFactory()
    assert PeerAgreementSettings.from_config(config) == expected_settings
