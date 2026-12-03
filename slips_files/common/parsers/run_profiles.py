"""Built-in profiles for resource-conscious Slips runs."""

from argparse import ArgumentParser

from modules.supported_module_names import Modules

LITE = "lite"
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
CORE_MODULES = {
    Modules.MAIN,
    Modules.INPUT,
    Modules.PROFILER,
    Modules.PROFILER_WORKER,
    Modules.EVIDENCE_HANDLER,
    Modules.EVIDENCE_HANDLER_WORKER,
}


def add_run_profile_argument(parser: ArgumentParser) -> None:
    """Add the profile selector to a command-line parser.

    Parameters:
        parser: Parser for the startup command or early configuration read.
    """
    parser.add_argument(
        "--profile",
        choices=(LITE,),
        metavar="lite",
        help="Reduce resource use for PCAPs (-f) and live capture (-i).",
    )


def get_run_profile() -> tuple[str | None, bool]:
    """Read the profile and interface selection before applying config.

    Returns:
        The selected profile and whether it is for live capture.
    """
    parser = ArgumentParser(add_help=False, allow_abbrev=False)
    add_run_profile_argument(parser)
    parser.add_argument("-i", "--interface")
    parser.add_argument("-im", "--input-module")
    args, _ = parser.parse_known_args()
    return args.profile, args.profile == LITE and bool(args.interface)


def apply_lite_profile(config: dict, live: bool) -> dict:
    """Apply Lite settings for the input while retaining unrelated settings.

    Parameters:
        config: Configuration read from the user's file.
        live: Whether Slips is capturing from a live interface.

    Returns:
        A new effective configuration for this run.
    """
    enabled = LIVE_MODULES if live else PCAP_MODULES
    disabled = set((config.get("modules") or {}).get("disable") or [])
    disabled.update(
        mod.value for mod in Modules if mod not in enabled | CORE_MODULES
    )

    local_p2p = config.get("local_p2p") or {}
    beacon_detector = config.get(Modules.BEACON_DETECTOR.value) or {}
    # the section name used before the module was renamed
    old_beaconing = config.get("beaconing") or {}
    packet_timing = beacon_detector.get(
        "packet_timing", old_beaconing.get("packet_timing")
    )
    overrides = {
        "modules": {"disable": sorted(disabled)},
        "parameters": {"analysis_direction": "out"},
        "update": {"auto_update_slips": False},
        "web_interface": {"enabled": False},
        "global_p2p": {"use_global_p2p": False},
        "local_p2p": {
            "use_p2p": live and Modules.P2P_TRUST.value not in disabled,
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
                **(packet_timing or {}),
                "enabled": False,
            },
        },
    }
    if live:
        overrides["flow_retention"] = {
            "enabled": True,
            "ordinary_hours": 1,
            "size_min_age_minutes": 15,
            "linked_days": 3,
            "max_size_mb": 128,
        }

    return config | {
        section: {**(config.get(section) or {}), **values}
        for section, values in overrides.items()
    }
