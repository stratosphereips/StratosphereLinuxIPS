"""Built-in profiles for resource-conscious Slips runs."""

from argparse import ArgumentParser

from modules.supported_module_names import Modules

LITE_PCAP = "lite-pcap"
LITE_LIVE = "lite-live"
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
    Modules.BEACONING,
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
        choices=(LITE_PCAP, LITE_LIVE),
        metavar="{lite-pcap,lite-live}",
        help="Use Lite PCAP with -f or Lite Live with -i and LAN P2P.",
    )


def get_run_profile() -> str | None:
    """Read the selected profile before the full configuration is parsed.

    Returns:
        The profile name, or None for a standard run.
    """
    parser = ArgumentParser(add_help=False, allow_abbrev=False)
    add_run_profile_argument(parser)
    return parser.parse_known_args()[0].profile


def apply_run_profile(config: dict, profile: str) -> dict:
    """Apply the selected profile while retaining unrelated settings.

    Parameters:
        config: Configuration read from the user's file.
        profile: Name of the selected Lite profile.

    Returns:
        A new effective configuration for this run.
    """
    live = profile == LITE_LIVE
    enabled = LIVE_MODULES if live else PCAP_MODULES
    disabled = set((config.get("modules") or {}).get("disable") or [])
    disabled.update(
        mod.value for mod in Modules if mod not in enabled | CORE_MODULES
    )

    local_p2p = config.get("local_p2p") or {}
    beaconing = config.get(Modules.BEACONING.value) or {}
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
        Modules.BEACONING.value: {
            "model_file": "",
            "packet_timing": {
                **(beaconing.get("packet_timing") or {}),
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
