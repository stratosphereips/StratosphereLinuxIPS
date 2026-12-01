"""Writes what the ARP scan detector reports: descriptions and facts."""

from typing import Any

from slips_files.common.scan_progress import ConfirmedScan

from .scan_records import (
    ARPFinding,
    ARPRequest,
    BurstStats,
    SenderRecentRequests,
)
from .scan_settings import ARPScanSettings

# how many flow uids are attached to one evidence
MAX_UIDS_PER_EVIDENCE = 20


def build_facts(
    settings: ARPScanSettings,
    recent_requests: SenderRecentRequests,
    stats: BurstStats,
) -> dict[str, Any]:
    """
    Collects the numbers behind a decision, stored with the evidence.

    Parameters:
        settings: the arp scan limits.
        recent_requests: the sender's recent requests being reported.
        stats: the numbers of its burst.

    Returns:
        the facts.
    """
    return {
        "version": 1,
        "window_seconds": settings.scan_window_seconds,
        "targets": stats.targets,
        "sampled_flows": stats.targets > MAX_UIDS_PER_EVIDENCE,
        "familiar_targets": stats.familiar,
        "unfamiliar_targets": stats.unfamiliar,
        "known_on_network": stats.known_on_network,
        "source_has_prior_contacts": stats.source_has_history,
        "replied_targets": stats.replied,
        "used_targets": stats.used,
        "ordered_ratio": round(stats.adjacent_step_ratio, 3),
        "source_mac": recent_requests.source_mac,
        "network_id": recent_requests.network_id,
        "truncated": recent_requests.truncated,
        "min_unfamiliar_targets": settings.scan_min_unfamiliar_targets,
        "min_unfamiliar_ratio": settings.scan_min_unfamiliar_ratio,
        "broad_targets": settings.scan_broad_targets,
        "ordered_min_ratio": settings.scan_ordered_ratio,
    }


def describe_burst(
    settings: ARPScanSettings,
    stats: BurstStats,
    is_scan: bool,
    confidence: float,
) -> str:
    """
    Writes the evidence description: what was seen and why it counts.

    Parameters:
        settings: the arp scan limits.
        stats: the numbers of the burst.
        is_scan: False for an info-only discovery.
        confidence: how sure the detector is.

    Returns:
        the description.
    """
    if not is_scan:
        title = "Broad ARP neighbour discovery (informational)"
        reason = (
            "the count is large, but there is insufficient evidence of "
            "scanning"
        )
    else:
        if confidence == 1.0:
            title = "ARP scan pattern confirmed"
        else:
            title = "Possible ARP scan"
        if stats.adjacent_step_ratio >= settings.scan_ordered_ratio:
            reason = "unfamiliar targets and an ordered address sweep"
        else:
            reason = "unfamiliar targets and a large search"
    if stats.source_has_history:
        history = "available"
    else:
        history = "unavailable"
    return (
        f"{title}: {stats.targets} distinct target IPs within "
        f"{settings.scan_window_seconds:g} seconds. "
        f"{stats.familiar} familiar and {stats.unfamiliar} unfamiliar to "
        f"this source before the burst; "
        f"{stats.known_on_network} previously observed on this network; "
        f"prior source communication history {history}; "
        f"{stats.replied} observed replying, {stats.used} with observed "
        f"two-way application traffic; "
        f"{stats.adjacent_step_ratio:.0%} adjacent address steps. "
        f"Reason: {reason}."
    )


def build_burst_finding(
    settings: ARPScanSettings,
    recent_requests: SenderRecentRequests,
    stats: BurstStats,
    is_scan: bool,
    confidence: float,
) -> ARPFinding:
    """
    Builds the finding of a burst, with the uids of its latest requests.

    Parameters:
        settings: the arp scan limits.
        recent_requests: the sender's recent requests being reported.
        stats: the numbers of its burst.
        is_scan: False for an info-only discovery.
        confidence: how sure the detector is.

    Returns:
        the finding.
    """
    latest_targets = list(recent_requests.targets.values())[
        -MAX_UIDS_PER_EVIDENCE:
    ]
    return ARPFinding(
        profileid=recent_requests.profileid,
        twid=recent_requests.twid,
        interface=recent_requests.interface,
        timestamp=recent_requests.last_seen,
        uids=tuple(target.uid for target in latest_targets),
        scan=is_scan,
        confidence=round(confidence, 2),
        description=describe_burst(settings, stats, is_scan, confidence),
        facts=build_facts(settings, recent_requests, stats),
    )


def build_continuation_finding(
    request: ARPRequest, progress: ConfirmedScan, count: int
) -> ARPFinding:
    """
    Builds the finding of a confirmed scan that reached the next milestone.

    Parameters:
        request: the request that reached the milestone.
        progress: the running count of the confirmed scan.
        count: roughly how many different IPs were scanned so far.

    Returns:
        the finding.
    """
    duration = request.timestamp - progress.first_flow_time
    return ARPFinding(
        profileid=request.profileid,
        twid=request.twid,
        interface=request.interface,
        timestamp=request.timestamp,
        uids=tuple(progress.uid_per_recent_target.values()),
        scan=True,
        confidence=1.0,
        description=(
            "Continuing previously confirmed ARP scan: approximately "
            f"{count} distinct unfamiliar target IPs over {duration:g} "
            "seconds."
        ),
        facts={
            "version": 1,
            "continuation": True,
            "approximate": True,
            "targets": count,
            "window_seconds": duration,
            "source_mac": request.src_mac,
            "network_id": request.network_id,
        },
    )
