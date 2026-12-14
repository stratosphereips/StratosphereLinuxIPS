"""
The logic shared by all the built-in run profiles (--profile). Each profile
has its own file in this directory with its modules and settings.
"""

from modules.supported_module_names import Modules
from slips_files.run_profiles.lite_profile import LiteProfile
from slips_files.run_profiles.ml_lite_profile import MLLiteProfile

LITE = LiteProfile.name
ML_LITE = MLLiteProfile.name
# to add a profile, create its file in this directory and add it here
RUN_PROFILES = {LITE: LiteProfile(), ML_LITE: MLLiteProfile()}

LITE_PROFILES = (LITE, ML_LITE)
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


def apply_run_profile(
    config: dict, is_live_capture: bool, profile_name: str
) -> dict:
    """
    Puts the profile's settings on top of the user's config. Settings the
    profile doesn't touch are kept. The user's file isn't modified.

    Parameters:
        config: what was read from the user's config file.
        is_live_capture: True for a live interface, False for a pcap.
        profile_name: one of the names in RUN_PROFILES.

    Returns:
        The config to use for this run.
    """
    run_profile = RUN_PROFILES[profile_name]
    disabled_modules = _find_modules_to_disable(
        config, run_profile.get_modules_to_run(is_live_capture)
    )
    profile_settings = run_profile.build_settings(
        config, is_live_capture, disabled_modules
    )
    profile_settings["modules"] = {"disable": disabled_modules}
    return config | {
        section: {**(config.get(section) or {}), **values}
        for section, values in profile_settings.items()
    }


def _find_modules_to_disable(
    config: dict, modules_to_run: set[Modules]
) -> list[str]:
    """
    Returns the modules the user disabled, plus the ones the profile
    doesn't run.

    Parameters:
        config: what was read from the user's config file.
        modules_to_run: the detection modules the profile runs.
    """
    disabled = set((config.get("modules") or {}).get("disable") or [])
    disabled.update(
        module.value
        for module in Modules
        if module not in modules_to_run | ALWAYS_ENABLED_MODULES
    )
    return sorted(disabled)
