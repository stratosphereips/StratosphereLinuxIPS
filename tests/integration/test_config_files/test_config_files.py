# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
This file tests generated config files other than slips' default config/slips.yaml.
"""

import os
import shutil
from pathlib import Path
from typing import Callable

import pytest
from tests.common_test_utils import (
    is_evidence_present,
    create_output_dir,
    allocate_started_redis_port,
    assert_no_errors,
    check_for_text,
    get_total_analyzed_ips_from_output,
    get_label_count_from_output_db,
    run_slips,
    get_slips_test_command,
    modify_yaml_config,
    skip_if_missing_runtime_dependencies,
)

alerts_file = "alerts.log"
CONFIG_FILES_DIR = Path("output/integration/config_files")


@pytest.mark.parametrize(
    "pcap_path, expected_profiles, output_dir",
    [
        (
            "dataset/test7-malicious.pcap",
            290,
            "test_configuration_file/",
        )
    ],
)
def test_conf_file(
    pcap_path: str,
    expected_profiles: int,
    output_dir: str,
    integration_port_factory: Callable[[str], int],
) -> None:
    """
    Test a generated config file with broad analysis and metadata enabled.
    """
    skip_if_missing_runtime_dependencies(
        python_modules=("termcolor",),
        binaries=("redis-server",),
        require_zeek_or_bro=True,
    )
    output_dir = create_output_dir(output_dir)
    redis_port = allocate_started_redis_port(
        integration_port_factory, output_dir
    )
    CONFIG_FILES_DIR.mkdir(parents=True, exist_ok=True)
    config_file = modify_yaml_config(
        output_filename=f"config_test_{redis_port}.yaml",
        output_dir=CONFIG_FILES_DIR,
        changes={
            "DisabledAlerts": {
                "disabled_detections": ["ConnectionWithoutDNS"]
            },
            "detection": {"evidence_detection_threshold": 0.1},
            "parameters": {
                "analysis_direction": "all",
                "delete_zeek_files": True,
                "store_zeek_files_in_the_output_dir": False,
                "label": "malicious",
                "time_window_width": "only_one_tw",
                "store_a_copy_of_zeek_files": True,
            },
            "modules": {
                "disable": [
                    "template",
                    "ensembling",
                    "feeds_update_manager",
                ]
            },
            "web_interface": {"enabled": False},
        },
    )
    success = False
    try:
        output_file = os.path.join(output_dir, "slips_output.txt")
        command = get_slips_test_command(
            f"-t -e 1 -f {pcap_path} -o {output_dir} -c {config_file} "
            f"-P {redis_port}"
        )
        command = f"{command} > {output_file} 2>&1"
        print("running slips ...")
        # this function returns when slips is done
        # this specific test needs more than the default 300s timeout
        # under CI's parallel pytest-xdist workers, otherwise it gets
        # killed mid-run before its graceful shutdown (and zeek files
        # cleanup) can happen
        run_slips(command, timeout=800)
        print("Slip is done, checking for errors in the output dir.")
        assert_no_errors(output_dir)
        print("Comparing profiles with expected profiles")
        profiles = get_total_analyzed_ips_from_output(output_dir)
        # expected_profiles is more than 50 because we're using direction = all
        assert profiles > expected_profiles
        print("Checking for a random evidence")
        log_file = output_dir / "alerts" / alerts_file

        # testing disabled_detections param in the configuration file
        disabled_evidence = "a connection without DNS resolution"
        assert is_evidence_present(log_file, disabled_evidence) is False
        print("Testing time_window_width param.")
        # testing time_window_width param in the configuration file
        assert check_for_text(
            "115740 days 17 hrs 46 mins 39 seconds", output_dir
        )

        print("Make sure slips didn't delete zeek files.")
        # test delete_zeek_files param
        assert "zeek_files_test7-malicious" not in os.listdir()
        print("Test storing a copy of zeek files.")
        # test store_a_copy_of_zeek_files
        assert "zeek_files" in os.listdir(output_dir)
        print("Checking metadata directory")
        # test metadata_dir
        assert "metadata" in os.listdir(output_dir)
        metadata_path = os.path.join(output_dir, "metadata")
        for file in (config_file.name, "whitelist.conf", "info.txt"):
            print(f"checking if {file} in the metadata path {metadata_path}")
            assert file in os.listdir(metadata_path)

        print("Checking malicious label count")
        # test label=malicious
        assert get_label_count_from_output_db(output_dir, "malicious") > 370
        # test disable
        for module in ["template"]:
            print(f"Checking if {module} is disabled")
            assert check_for_text(module, output_dir)
        success = True
    finally:
        if success:
            config_file.unlink(missing_ok=True)
            shutil.rmtree(output_dir)


@pytest.mark.parametrize(
    "pcap_path, expected_profiles, output_dir",
    [
        (
            "dataset/test8-malicious.pcap ",
            1,
            "pcap_test_conf2/",
        )
    ],
)
def test_conf_file2(
    pcap_path: str,
    expected_profiles: int,
    output_dir: str,
    integration_port_factory: Callable[[str], int],
) -> None:
    """
    Test a generated config file with metadata disabled.
    """
    skip_if_missing_runtime_dependencies(
        python_modules=("termcolor",),
        binaries=("redis-server",),
        require_zeek_or_bro=True,
    )
    output_dir = create_output_dir(output_dir)
    redis_port = allocate_started_redis_port(
        integration_port_factory, output_dir
    )
    CONFIG_FILES_DIR.mkdir(parents=True, exist_ok=True)
    config_file = modify_yaml_config(
        output_filename=f"config_test2_{redis_port}.yaml",
        output_dir=CONFIG_FILES_DIR,
        changes={
            "detection": {"evidence_detection_threshold": 0.1},
            "parameters": {
                "metadata_dir": False,
                "store_zeek_files_in_the_output_dir": False,
            },
            "modules": {
                "disable": [
                    "template",
                    "ensembling",
                    "feeds_update_manager",
                ]
            },
            "web_interface": {"enabled": False},
        },
    )

    success = False
    try:
        output_file = os.path.join(output_dir, "slips_output.txt")
        command = get_slips_test_command(
            f"-t -e 1 -f {pcap_path} -o {output_dir} -c {config_file} "
            f"-P {redis_port}"
        )
        command = f"{command} > {output_file} 2>&1"
        print("running slips ...")
        run_slips(command)
        print("Slip is done, checking for errors in the output dir.")
        assert_no_errors(output_dir)
        success = True
    finally:
        if success:
            config_file.unlink(missing_ok=True)
            shutil.rmtree(output_dir)
