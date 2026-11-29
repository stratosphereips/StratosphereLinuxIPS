# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Unit test for modules/blocking/catchup_helper.py"""

import time

import pytest

from slips_files.common.slips_utils import utils
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize("already_owned", [False, True])
def test_handle_p2p_request_lease_is_short_and_does_not_take_other_blocks(
    already_owned: bool,
) -> None:
    """Clamp lease duration and preserve unrelated Slips firewall ownership."""
    helper = ModuleFactory().create_catchup_helper_obj()
    if already_owned:
        helper.unblocker.requests = {"8.8.4.4": {"flags": {}}}

    helper.handle_p2p_request(
        {
            "ip": "8.8.4.4",
            "block": True,
            "lease_owner": "p2p-catchup:test",
            "lease_until": time.time() + 86400,
        }
    )

    assert helper.block_ip.called is not already_owned
    if not already_owned:
        request = helper.unblocker.register_unblock_request.call_args.args[1]
        deadline = float(
            utils.convert_ts_format(
                request["tw_to_unblock"].end_time, "unixtimestamp"
            )
        )
        assert 0 < deadline - time.time() <= 300


@pytest.mark.parametrize(
    "owner,matches", [("p2p-catchup:a", True), ("p2p-catchup:b", False)]
)
def test_handle_p2p_request_early_end_does_not_remove_another_decision(
    owner: str, matches: bool
) -> None:
    """Only the decision owning an active request may revoke its firewall rules."""
    helper = ModuleFactory().create_catchup_helper_obj()
    helper.unblocker.requests = {
        "8.8.4.4": {"flags": {"lease_owner": "p2p-catchup:a"}}
    }

    helper.handle_p2p_request(
        {"ip": "8.8.4.4", "block": False, "lease_owner": owner}
    )

    assert helper.unblocker.remove_firewall_block.called is matches
    assert ("8.8.4.4" not in helper.unblocker.requests) is matches


def test_release_all_active_leases_releases_only_catchup_owned_requests() -> None:
    """Normal firewall shutdown removes temporary catch-up blocks without removing local blocks."""
    helper = ModuleFactory().create_catchup_helper_obj()
    helper.unblocker.requests = {
        "8.8.4.4": {"flags": {"lease_owner": "p2p-catchup:a"}},
        "8.8.8.8": {"flags": {}},
    }

    helper.release_all_active_leases()

    assert list(helper.unblocker.requests) == ["8.8.8.8"]
