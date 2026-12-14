# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import pytest

from modules.supported_module_names import Modules
from slips_files.run_profiles.ml_lite_profile import (
    ML_AND_ANOMALY_DETECTION_MODULES,
    ML_LITE_FORCED_OFF_MODULES,
)
from slips_files.run_profiles.run_profiles import (
    ML_LITE,
    apply_run_profile,
)


@pytest.mark.parametrize("live", [False, True])
def test_ml_lite_runs_ml_modules_and_keeps_heavy_modules_off(live: bool) -> None:
    """Heavy modules stay off under ml-lite even if the user's config enables them."""
    user_config = {
        module.value: {"enabled": True} for module in ML_LITE_FORCED_OFF_MODULES
    }
    profile_config = apply_run_profile(user_config, live, ML_LITE)

    disabled_modules = set(profile_config["modules"]["disable"])
    for module in ML_AND_ANOMALY_DETECTION_MODULES:
        assert module.value not in disabled_modules
    assert Modules.RNN_CC_DETECTION.value in disabled_modules
    for module in ML_LITE_FORCED_OFF_MODULES:
        assert module.value in disabled_modules
        assert profile_config[module.value]["enabled"] is False
    assert user_config[Modules.T_CELL.value]["enabled"] is True


@pytest.mark.parametrize("live", [False, True])
def test_ml_lite_keeps_user_ml_settings_and_disabled_modules(live: bool) -> None:
    """ml-lite doesn't re-enable modules the user turned off or drop their ML settings."""
    user_config = {
        "modules": {"disable": [Modules.ML_ONLINE_MODEL.value]},
        Modules.ML_LINEAR_MODEL.value: {
            "model_load_path": "models/linear.bin",
            "create_performance_metrics_log_files": True,
        },
        Modules.HTTPS_ANOMALY_DETECTOR.value: {"training_hours": 4},
        Modules.SERVICE_ANOMALY_DETECTOR.value: {"enabled": False},
    }
    profile_config = apply_run_profile(user_config, live, ML_LITE)

    linear_model_settings = profile_config[Modules.ML_LINEAR_MODEL.value]
    assert Modules.ML_ONLINE_MODEL.value in profile_config["modules"]["disable"]
    assert linear_model_settings["model_load_path"] == "models/linear.bin"
    assert not linear_model_settings["create_performance_metrics_log_files"]
    assert profile_config[Modules.HTTPS_ANOMALY_DETECTOR.value]["training_hours"] == 4
    assert profile_config[Modules.SERVICE_ANOMALY_DETECTOR.value]["enabled"] is False
