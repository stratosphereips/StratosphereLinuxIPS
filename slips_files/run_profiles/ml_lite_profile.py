"""The settings of the ml-lite profile (--profile ml-lite)."""

from modules.supported_module_names import Modules
from slips_files.run_profiles.lite_profile import LiteProfile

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
# their performance metrics files are only useful when training models
ML_MODULES_WRITING_METRICS_FILES = (
    Modules.ML_LINEAR_MODEL,
    Modules.ML_ONLINE_MODEL,
)


class MLLiteProfile(LiteProfile):
    """
    The modules and settings slips uses when it's started with
    "--profile ml-lite".

    Why we need it:
    - lite turns off every ML module, but some users want the ML and
    anomaly detections without paying for the rest of slips. ml-lite is
    lite plus those modules.

    How we use it:
    - the same way as LiteProfile. it only adds the ML and anomaly
    detection modules to the ones lite runs, keeps the heavy modules off
    and stops the ML modules from writing their metrics to disk.
    """

    name = "ml-lite"

    def get_modules_to_run(self, is_live_capture: bool) -> set[Modules]:
        """
        Returns the lite modules, plus the ML and anomaly detection ones.

        Parameters:
            is_live_capture: True for a live interface, False for a pcap.
        """
        lite_modules = super().get_modules_to_run(is_live_capture)
        return lite_modules | ML_AND_ANOMALY_DETECTION_MODULES

    def build_settings(
        self, config: dict, is_live_capture: bool, disabled_modules: list[str]
    ) -> dict:
        """
        Builds the lite settings, plus the ones only ml-lite forces. It
        keeps the heavy modules off and stops the ML modules from writing
        their performance metrics to disk.

        Parameters:
            config: what was read from the user's config file.
            is_live_capture: True for a live interface, False for a pcap.
            disabled_modules: the modules that won't run.
        """
        settings = super().build_settings(
            config, is_live_capture, disabled_modules
        )
        for heavy_module in ML_LITE_FORCED_OFF_MODULES:
            settings[heavy_module.value] = {"enabled": False}
        for ml_module in ML_MODULES_WRITING_METRICS_FILES:
            settings[ml_module.value] = {
                "create_performance_metrics_log_files": False
            }
        return settings
