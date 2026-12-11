# SPDX-License-Identifier: GPL-2.0-only
"""
The settings used when checking the reports of peers, and the fixed numbers
that more than one file of this folder needs.
"""

from dataclasses import dataclass

# earned trust counts half as much after 30 days
TRUST_CREDIT_HALF_LIFE_SECONDS = 30 * 86400
# what we think of a reporting peer counts half as much after 24 hours
LOCAL_REPUTATION_HALF_LIFE_SECONDS = 86400


@dataclass(frozen=True)
class PeerAgreementSettings:
    """
    The rules for raising the trust of peers that agree with our own
    detections.

    Why we need it:
        - when our own detection and enough peers say the same thing about
          an IP, we raise the trust of those peers a little. these fields
          say how many peers are enough, how sure everyone has to be, how
          close in time the detections have to be, and how much trust a
          peer gains.
        - the user can turn this off, the numbers are technical and fixed.

    How we use it:
        - ReportValidator builds 1 in __init__() with from_config()
          and keeps it in self.agreement.
        - it is frozen, nothing changes it while slips is running.
        - min_peers counts the reporter too.
    """

    enabled: bool = True
    min_peers: int = 2
    min_confidence: float = 0.8
    window_seconds: float = 3600
    trust_credit: float = 0.025

    @classmethod
    def from_config(cls, value: object) -> "PeerAgreementSettings":
        """
        value is whatever the user put in local_p2p.report_agreement. only
        "enabled" is read from it, anything that is not a bool keeps the
        default.
        """
        enabled = value.get("enabled") if isinstance(value, dict) else None
        if not isinstance(enabled, bool):
            return cls()
        return cls(enabled=enabled)
