# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from tests.common_test_utils import (
    run_slips,
    is_evidence_present,
    create_output_dir,
    allocate_started_redis_port,
    assert_no_errors,
    get_total_analyzed_ips_from_output,
    get_slips_test_command,
    create_config_without_ti_update,
    skip_if_missing_runtime_dependencies,
)
import pytest
import shutil
import os

alerts_file = "alerts.log"


@pytest.mark.parametrize(
    "pcap_path, expected_profiles, output_dir, expected_evidence",
    [
        (
            "dataset/test8-malicious.pcap",
            3,
            "test8/",
            "ARP scan pattern confirmed",
        ),
    ],
)
def test_pcap(
    pcap_path,
    expected_profiles,
    output_dir,
    expected_evidence,
    integration_port_factory,
    tmp_path,
):
    skip_if_missing_runtime_dependencies(
        python_modules=("termcolor",), binaries=("redis-server",)
    )
    output_dir = create_output_dir(output_dir)
    redis_port = allocate_started_redis_port(
        integration_port_factory, output_dir
    )
    success = False
    try:
        output_file = os.path.join(output_dir, "slips_output.txt")
        config_file = create_config_without_ti_update(tmp_path)
        command = get_slips_test_command(
            f"-e 1 -t -f {pcap_path} -o {output_dir} "
            f"-c {config_file} -P {redis_port}"
        )
        command = f"{command} > {output_file} 2>&1"
        # this function returns when slips is done
        run_slips(command)
        assert_no_errors(output_dir)

        profiles = get_total_analyzed_ips_from_output(output_dir)
        assert profiles > expected_profiles

        log_file = output_dir / "alerts" / alerts_file
        assert is_evidence_present(log_file, expected_evidence) is True
        success = True
    finally:
        if success:
            shutil.rmtree(output_dir)
