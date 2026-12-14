"""The settings of the lite profile (--profile lite)."""

from modules.supported_module_names import Modules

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
# live captures keep much less flow history, to save disk space
LITE_LIVE_FLOW_RETENTION = {
    "enabled": True,
    "ordinary_hours": 1,
    "size_min_age_minutes": 15,
    "linked_days": 3,
    "max_size_mb": 128,
}


class LiteProfile:
    """
    The modules and settings slips uses when it's started with
    "--profile lite".

    Why we need it:
    - slips with all its modules is too heavy for small devices like a
    raspberry pi, so lite only runs a few modules and turns off the
    settings that cost a lot of CPU, memory or disk.

    How we use it:
    - run_profiles.py asks it which modules to run and which settings to
    force, and puts the answer on top of the user's config.
    - other lite profiles (e.g. ml-lite) inherit from it and add their own
    modules and settings.
    """

    name = "lite"

    def get_modules_to_run(self, is_live_capture: bool) -> set[Modules]:
        """
        Returns the detection modules this profile runs.

        Parameters:
            is_live_capture: True for a live interface, False for a pcap.
        """
        if is_live_capture:
            return LITE_LIVE_CAPTURE_MODULES
        return LITE_PCAP_MODULES

    def build_settings(
        self, config: dict, is_live_capture: bool, disabled_modules: list[str]
    ) -> dict:
        """
        Builds the settings this profile forces, grouped by config section.

        Parameters:
            config: what was read from the user's config file.
            is_live_capture: True for a live interface, False for a pcap.
            disabled_modules: the modules that won't run, needed because
                local p2p is only used when the p2p module runs.
        """
        local_p2p = config.get("local_p2p") or {}
        beacon_settings = config.get(Modules.BEACON_DETECTOR.value) or {}
        settings = {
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
        if is_live_capture:
            settings["flow_retention"] = dict(LITE_LIVE_FLOW_RETENTION)
        return settings
