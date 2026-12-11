"""Check that slow generated patterns cannot stop evidence matching."""

import time
from unittest.mock import Mock

import pytest

from modules.t_cell.regex_matcher import RegexMatcher
from modules.t_cell.t_cell import AntigenCandidate
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "pattern,value",
    [
        (r"(a+)+$", "a" * 100 + "!"),
        (
            r"(?:[\w-]{1,32})*(?:[\w.]{1,255})\.php[\w-]{3,12}$",
            "/time/1/current?cup2key=" + "a" * 100,
        ),
    ],
)
def test_slow_pattern_does_not_prevent_later_matches(
    pattern: str, value: str,
) -> None:
    """Skip a stalled pattern and still recognize another accepted pattern.

    Parameters:
        pattern: Backtracking pattern that cannot finish on the input.
        value: Evidence value that triggers the slow search.
    """
    t_cell = ModuleFactory().create_t_cell_obj()
    warn_about_slow_pattern = Mock()
    t_cell.regex_matcher = RegexMatcher(warn_about_slow_pattern)
    t_cell.db.get_generated_regexes.return_value = [
        {"regex": pattern, "regex_hash": "slow", "created_at": 1},
        {"regex": r".+", "regex_hash": "matching", "created_at": 2},
    ]

    start = time.monotonic()
    match = t_cell._find_best_regex_match(
        AntigenCandidate(regex_type="uri", value=value)
    )
    assert time.monotonic() - start < 1
    assert match.regex_hash == "matching"
    warn_about_slow_pattern.assert_called_once()

    # Later evidence bypasses the slow pattern, without another warning.
    t_cell._find_best_regex_match(
        AntigenCandidate(regex_type="uri", value=value)
    )
    warn_about_slow_pattern.assert_called_once()
