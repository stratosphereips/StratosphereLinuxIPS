"""Built-in profiles for resource-conscious Slips runs."""

from modules.supported_module_names import Modules

LITE = "lite"
ML_LITE = "ml-lite"
LITE_PROFILES = (LITE, ML_LITE)
# live captures start with this many profiler workers and evidence workers
LITE_LIVE_WORKERS_PER_STAGE = 1

# the only detection modules the lite profile runs on a live interface
LITE_LIVE_CAPTURE_MODULES = {
    Modules.ARP,
    Modules.BRUTE_FORCE_DETECTOR,
    Modules.FLOW_ALERTS,
    Modules.NETWORK_DISCOVERY,
    Modules.P2P_TRUST,
    Modules.WEB_INTERFACE,
}
# a pcap has no peers to talk to, and can afford the heavier detectors
LITE_PCAP_MODULES = (LITE_LIVE_CAPTURE_MODULES - {Modules.P2P_TRUST}) | {
    Modules.BEACON_DETECTOR,
    Modules.CONN_ANALYZER,
    Modules.HTTP_ANALYZER,
    Modules.LEAK_DETECTOR,
    Modules.SMB_ANALYZER,
}
# the extra modules that ml-lite runs on top of the lite ones
ML_AND_ANOMALY_DETECTION_MODULES = {
    Modules.ML_LINEAR_MODEL,
    Modules.ML_ONLINE_MODEL,
    Modules.HTTPS_ANOMALY_DETECTOR,
    Modules.SERVICE_ANOMALY_DETECTOR,
}
# ml-lite also sets "enabled: false" in their own config sections, because
# other parts of slips read that flag directly instead of the disabled list
ML_LITE_FORCED_OFF_MODULES = (
    Modules.T_CELL,
    Modules.LLM_PROXY,
    Modules.ALERT_SUMMARY,
    Modules.REGEX_GENERATOR,
)
# slips can't run without these, so a profile never disables them
ALWAYS_ENABLED_MODULES = {
    Modules.MAIN,
    Modules.INPUT,
    Modules.PROFILER,
    Modules.PROFILER_WORKER,
    Modules.EVIDENCE_HANDLER,
    Modules.EVIDENCE_HANDLER_WORKER,
}


def get_run_profile() -> tuple[str | None, bool]:
    """
    Reads the profile from the command line. This is needed before the full
    argument parsing, because the profile changes the config.

    Returns:
        The profile name or None, and True if it's used on a live interface.
    """
    from slips_files.common.parsers.arg_parser import create_run_profile_parser

    args, _ = create_run_profile_parser().parse_known_args()
    is_lite_live_capture = args.profile in LITE_PROFILES and bool(
        args.interface
    )
    return args.profile, is_lite_live_capture


def apply_lite_profile(
    config: dict, is_live_capture: bool, profile_name: str = LITE
) -> dict:
    """
    Puts the lite settings on top of the user's config. Settings the profile
    doesn't touch are kept. The user's file isn't modified.

    Parameters:
        config: what was read from the user's config file.
        is_live_capture: True for a live interface, False for a pcap.
        profile_name: lite, or ml-lite to also run the ML and anomaly
            detection modules.

    Returns:
        The config to use for this run.
    """
    overrides = _build_lite_settings(config, is_live_capture, profile_name)
    return config | {
        section: {**(config.get(section) or {}), **values}
        for section, values in overrides.items()
    }


def _find_modules_to_disable(
    config: dict, is_live_capture: bool, profile_name: str
) -> list[str]:
    """
    Returns the modules the user disabled, plus the ones lite doesn't run.

    Parameters:
        config: what was read from the user's config file.
        is_live_capture: True for a live interface, False for a pcap.
        profile_name: lite, or ml-lite to also run the ML and anomaly
            detection modules.
    """
    lite_modules = (
        LITE_LIVE_CAPTURE_MODULES if is_live_capture else LITE_PCAP_MODULES
    )
    if profile_name == ML_LITE:
        lite_modules = lite_modules | ML_AND_ANOMALY_DETECTION_MODULES
    disabled = set((config.get("modules") or {}).get("disable") or [])
    disabled.update(
        module.value
        for module in Modules
        if module not in lite_modules | ALWAYS_ENABLED_MODULES
    )
    return sorted(disabled)


def _build_lite_settings(
    config: dict, is_live_capture: bool, profile_name: str
) -> dict:
    """
    Builds the settings the lite profile forces, grouped by config section.

    Parameters:
        config: what was read from the user's config file.
        is_live_capture: True for a live interface, False for a pcap.
        profile_name: lite, or ml-lite to also run the ML and anomaly
            detection modules.
    """
    disabled_modules = _find_modules_to_disable(
        config, is_live_capture, profile_name
    )
    local_p2p = config.get("local_p2p") or {}
    beacon_settings = config.get(Modules.BEACON_DETECTOR.value) or {}
    settings = {
        "modules": {"disable": disabled_modules},
        "update": {"auto_update_slips": False},
        "web_interface": {"enabled": False},
        "global_p2p": {"use_global_p2p": False},
        "local_p2p": {
            "use_p2p": is_live_capture
            and Modules.P2P_TRUST.value not in disabled_modules,
            "query_on_flow": False,
            "catch_up": {
                **(local_p2p.get("catch_up") or {}),
                "enabled": False,
            },
            "report_agreement": {
                **(local_p2p.get("report_agreement") or {}),
                "enabled": False,
            },
        },
        Modules.BEACON_DETECTOR.value: {
            "model_file": "",
            "packet_timing": {
                **(beacon_settings.get("packet_timing") or {}),
                "enabled": False,
            },
        },
    }
    if profile_name == ML_LITE:
        settings.update(_build_ml_lite_settings())
    if is_live_capture:
        # keep much less flow history, to save disk space
        settings["flow_retention"] = {
            "enabled": True,
            "ordinary_hours": 1,
            "size_min_age_minutes": 15,
            "linked_days": 3,
            "max_size_mb": 128,
        }
    return settings


def _build_ml_lite_settings() -> dict:
    """
    Builds the extra settings ml-lite forces, grouped by config section.
    It keeps the heavy modules off and stops the ML modules from writing
    their performance metrics to disk.
    """
    settings = {
        module.value: {"enabled": False}
        for module in ML_LITE_FORCED_OFF_MODULES
    }
    for ml_module in (Modules.ML_LINEAR_MODEL, Modules.ML_ONLINE_MODEL):
        settings[ml_module.value] = {
            "create_performance_metrics_log_files": False
        }
    return settings
