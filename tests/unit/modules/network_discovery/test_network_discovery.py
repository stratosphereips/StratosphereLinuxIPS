# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import pytest
from unittest.mock import (
    Mock,
    patch,
)

from tests.module_factory import ModuleFactory
from tests.unit.modules.network_discovery.test_dhcp_scan import (
    dhcp_request,
)
from tests.unit.modules.network_discovery.test_horizontal_portscans import (
    conn,
)


@pytest.mark.parametrize(
    "scan_type,dropped_count_attribute,setting_in_warning",
    [
        (
            "horizontal",
            "dropped_due_to_memory_limit",
            "horizontal_max_source_port_pairs",
        ),
        (
            "vertical",
            "dropped_due_to_memory_limit",
            "vertical_max_source_destination_pairs",
        ),
    ],
)
def test_memory_limit_warning_is_printed_once_a_minute(
    scan_type: str, dropped_count_attribute: str, setting_in_warning: str
) -> None:
    """
    When a port scan detector drops what it follows because it's full, the
    user is told which settings to raise, but not on every flow.
    """
    module = ModuleFactory().create_network_discovery_obj()
    new_flow = dict(
        data=json.dumps(
            dict(
                profileid="profile_192.168.1.2",
                twid="timewindow0",
                flow=conn(0),
            )
        )
    )
    # each main() reads the 4 channels, only new_flow has a msg
    module.get_msg = Mock(side_effect=[new_flow, None, None, None] * 2)
    module.horizontal_ps.check = Mock()
    module.vertical_ps.check = Mock()
    module.print = Mock()
    detector = getattr(module, f"{scan_type}_ps").detector

    with patch(
        "modules.network_discovery.network_discovery.time.monotonic"
    ) as clock:
        clock.return_value = 0
        setattr(detector, dropped_count_attribute, 4)
        module.main()
        # more is dropped a second later
        clock.return_value = 1
        setattr(detector, dropped_count_attribute, 8)
        module.main()

    warnings = [
        call.args[0]
        for call in module.print.call_args_list
        if setting_in_warning in call.args[0]
    ]
    assert len(warnings) == 1
    assert warnings[0].startswith(f"The {scan_type} port scan detection")
    # the flows are still checked
    assert module.vertical_ps.check.call_count == 2


def test_closed_timewindow_is_forgotten_by_the_dhcp_scan() -> None:
    """
    The DHCP requests counted in a timewindow are dropped when it closes,
    the ones of other timewindows are kept.
    """
    module = ModuleFactory().create_network_discovery_obj()
    for twid in ("timewindow1", "timewindow2"):
        module.dhcp_scan.check("profile_192.0.2.1", twid, dhcp_request(0))

    module.cleanup_cache_dicts(["profile", "192.0.2.1", "timewindow1"])

    remaining_timewindows = [
        client[3] for client in module.dhcp_scan.requests_of_clients
    ]
    assert remaining_timewindows == ["timewindow2"]
