"""Built-in profiles for resource-conscious Slips runs."""

from modules.supported_module_names import Modules

LITE = "lite"
ML_LITE = "ml-lite"
LIGHT_PROFILES = (LITE, ML_LITE)
LITE_LIVE_WORKERS_PER_STAGE = 1

LIVE_MODULES = {
    Modules.ARP,
    Modules.BRUTE_FORCE_DETECTOR,
    Modules.FLOW_ALERTS,
    Modules.NETWORK_DISCOVERY,
    Modules.P2P_TRUST,
    Modules.WEB_INTERFACE,
}
PCAP_MODULES = (LIVE_MODULES - {Modules.P2P_TRUST}) | {
    Modules.BEACON_DETECTOR,
    Modules.CONN_ANALYZER,
    Modules.HTTP_ANALYZER,
    Modules.LEAK_DETECTOR,
    Modules.SMB_ANALYZER,
}
ML_AD_MODULES = {
    Modules.ML_LINEAR_MODEL,
    Modules.ML_ONLINE_MODEL,
    Modules.ANOMALY_DETECTION_HTTPS,
    Modules.ANOMALY_DETECTION_SERVICES,
}
CORE_MODULES = {
    Modules.MAIN,
    Modules.INPUT,
    Modules.PROFILER,
    Modules.PROFILER_WORKER,
    Modules.EVIDENCE_HANDLER,
    Modules.EVIDENCE_HANDLER_WORKER,
}


def get_run_profile() -> tuple[str | None, bool]:
    """Read the profile and interface before applying configuration.

    Returns:
        Selected profile and whether it uses the lightweight live settings.
    """
    from slips_files.common.parsers.arg_parser import create_run_profile_parser

    profile_arguments, _ = create_run_profile_parser().parse_known_args()
    return (
        profile_arguments.profile,
        profile_arguments.profile in LIGHT_PROFILES
        and bool(profile_arguments.interface),
    )


def apply_lite_profile(
    configuration: dict, live: bool, profile: str = LITE
) -> dict:
    """Select lightweight detectors while preserving user detector settings.

    Parameters:
        configuration: Settings read from the user's configuration file.
        live: Whether Slips captures from a live interface.
        profile: Lite, or ML Lite to include ML and anomaly detectors.

    Returns:
        Effective settings for this run, leaving the input unchanged.
    """
    enabled_modules = LIVE_MODULES if live else PCAP_MODULES
    if profile == ML_LITE:
        enabled_modules = enabled_modules | ML_AD_MODULES
    disabled_modules = set(
        (configuration.get("modules") or {}).get("disable") or []
    )
    disabled_modules.update(
        supported_module.value
        for supported_module in Modules
        if supported_module not in enabled_modules | CORE_MODULES
    )

    p2p_settings = configuration.get("local_p2p") or {}
    beacon_settings = configuration.get(Modules.BEACON_DETECTOR.value) or {}
    legacy_beacon_settings = configuration.get("beaconing") or {}
    packet_timing_settings = beacon_settings.get(
        "packet_timing", legacy_beacon_settings.get("packet_timing")
    )
    profile_overrides = {
        "modules": {"disable": sorted(disabled_modules)},
        "update": {"auto_update_slips": False},
        "web_interface": {"enabled": False},
        "global_p2p": {"use_global_p2p": False},
        "local_p2p": {
            "use_p2p": live
            and Modules.P2P_TRUST.value not in disabled_modules,
            "query_on_flow": False,
            "catch_up": {
                **(p2p_settings.get("catch_up") or {}),
                "enabled": False,
            },
            "report_agreement": {
                **(p2p_settings.get("report_agreement") or {}),
                "enabled": False,
            },
        },
        Modules.BEACON_DETECTOR.value: {
            "model_file": "",
            "packet_timing": {
                **(packet_timing_settings or {}),
                "enabled": False,
            },
        },
    }
    if profile == ML_LITE:
        for excluded_module in (
            Modules.T_CELL,
            Modules.LLM_PROXY,
            Modules.ALERT_SUMMARY,
            Modules.REGEX_GENERATOR,
        ):
            profile_overrides[excluded_module.value] = {"enabled": False}
        for ml_module in (Modules.ML_LINEAR_MODEL, Modules.ML_ONLINE_MODEL):
            profile_overrides[ml_module.value] = {
                "create_performance_metrics_log_files": False
            }
    if live:
        profile_overrides["flow_retention"] = {
            "enabled": True,
            "ordinary_hours": 1,
            "size_min_age_minutes": 15,
            "linked_days": 3,
            "max_size_mb": 128,
        }

    return configuration | {
        section_name: {
            **(configuration.get(section_name) or {}),
            **section_overrides,
        }
        for section_name, section_overrides in profile_overrides.items()
    }
