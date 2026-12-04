"""Keep a generated pattern from blocking the T-cell evidence worker."""

import re
from collections import OrderedDict
from typing import Callable

from modules.regex_generator.match_strength import (
    compute_match_strength,
    measure_regex_specificity,
)
from modules.regex_generator.regex_errors import _SignalTimeout

MATCH_TIMEOUT_SECONDS = 0.01
MAX_TIMED_OUT_PATTERNS = 256


class RegexMatcher:
    """Score matches within a deadline and remember patterns that time out."""

    def __init__(self, report_timeout: Callable[[str], None]) -> None:
        """Keep bounded worker-local state for timed-out patterns.

        Parameters:
            report_timeout: Write a warning when a pattern first times out.
        """
        self.report_timeout = report_timeout
        self.timed_out_patterns: OrderedDict[str, None] = OrderedDict()

    def score_regex(
        self, pattern: str, value: str
    ) -> tuple[float, float, float] | None:
        """Score a match without letting backtracking stall the worker.

        The deadline covers both the initial search and the scan used to
        measure match strength. Remember timeouts so later evidence can
        bypass the same pattern.

        Parameters:
            pattern: Accepted generated regex, including older stored patterns.
            value: Extracted evidence value to match.

        Returns:
            Match strength, specificity, and negative wildcard penalty, or
            None when the pattern fails, is invalid, or takes too long.
        """
        if pattern in self.timed_out_patterns:
            self.timed_out_patterns.move_to_end(pattern)
            return None
        try:
            with _SignalTimeout(MATCH_TIMEOUT_SECONDS):
                compiled = re.compile(pattern)
                if not compiled.search(value):
                    return None
                features = measure_regex_specificity(pattern)
                strength = compute_match_strength(
                    compiled, value, regex_features=features
                )
                return (
                    strength,
                    float(features.get("specificity_ratio", 0.0)),
                    -float(features.get("wildcard_penalty", 1.0)),
                )
        except re.error:
            return None
        except TimeoutError:
            self.timed_out_patterns[pattern] = None
            if len(self.timed_out_patterns) > MAX_TIMED_OUT_PATTERNS:
                self.timed_out_patterns.popitem(last=False)
            self.report_timeout(
                "Skipped a generated regex that exceeded the 10 ms matching "
                f"limit. T-cell will skip it for later evidence: {pattern}"
            )
            return None
