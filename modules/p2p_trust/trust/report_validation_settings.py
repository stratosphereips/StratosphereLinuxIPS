# SPDX-License-Identifier: GPL-2.0-only
"""
The local_p2p settings that are used when checking the reports of peers,
and the fixed numbers that more than one file of this folder needs.
"""

import math
from dataclasses import dataclass

# earned trust counts half as much after 30 days
TRUST_CREDIT_HALF_LIFE_SECONDS = 30 * 86400
# default of local_p2p.local_reputation_half_life_hours (24 hours)
LOCAL_REPUTATION_HALF_LIFE_SECONDS = 86400


def read_number_between(
    raw: object, lowest: float, highest: float
) -> float | None:
    """
    Returns raw as a float when it is a number in [lowest, highest].
    returns None for anything else (bools, text that is not a number, nan,
    inf, out of range).
    """
    if isinstance(raw, bool):
        return None
    try:
        number = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number) or not lowest <= number <= highest:
        return None
    return number


@dataclass(frozen=True)
class PeerAgreementSettings:
    """
    The local_p2p.report_agreement settings of slips.yaml, checked and with
    defaults filled in.

    Why we need it:
        - when our own detection and enough peers say the same thing about
          an IP, we raise the trust of those peers a little. these settings
          say how many peers are enough, how sure everyone has to be, how
          close in time the detections have to be, and how much trust a
          peer gains.
        - the config is written by the user, so a wrong value (text, nan,
          out of range) must fall back to the default instead of crashing
          the p2p module or giving peers too much trust.

    How we use it:
        - ReportValidator builds 1 in __init__() with from_config()
          and keeps it in self.agreement.
        - it is frozen, nothing changes it while slips is running.
        - the fields have the same names as the config keys. min_peers
          counts the reporter too and is never below 2, trust_credit is
          never above 0.05.
    """

    enabled: bool = True
    min_peers: int = 2
    min_confidence: float = 0.8
    window_seconds: float = 3600
    trust_credit: float = 0.025

    @classmethod
    def from_config(cls, value: object) -> "PeerAgreementSettings":
        """
        value is whatever the user put in local_p2p.report_agreement.
        every setting that is missing, of the wrong type or out of its
        allowed range keeps its default.
        """
        if not isinstance(value, dict):
            return cls()
        fields = {}
        if isinstance(value.get("enabled"), bool):
            fields["enabled"] = value["enabled"]
        for name, lowest, highest in (
            ("min_peers", 2, 50),
            ("min_confidence", 0, 1),
            ("window_seconds", 1, 86400),
            ("trust_credit", 0, 0.05),
        ):
            number = read_number_between(value.get(name), lowest, highest)
            if number is None:
                continue
            if name == "min_peers":
                # 2.5 peers makes no sense
                if not number.is_integer():
                    continue
                number = int(number)
            fields[name] = number
        return cls(**fields)


def get_local_reputation_half_life_seconds(hours: object) -> float:
    """
    hours is local_p2p.local_reputation_half_life_hours from the config.
    returns it in seconds. after this long, what we think of a reporting
    peer counts half as much.
    falls back to 24 hours when hours is not a positive number.
    """
    try:
        value = float(hours) * 3600
        if not isinstance(hours, bool) and math.isfinite(value) and value > 0:
            return value
    except (TypeError, ValueError, OverflowError):
        pass
    return LOCAL_REPUTATION_HALF_LIFE_SECONDS
