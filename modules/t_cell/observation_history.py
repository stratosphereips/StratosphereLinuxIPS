"""Share observation reads between cells responding to the same evidence."""

from collections import defaultdict
from functools import cached_property
from math import fsum

from slips_files.core.database.sqlite_db.t_cell_db import TCellStorage


class ObservationWindow:
    """Index the observations shared by all cells evaluating an event."""

    def __init__(self, observations: list[dict]) -> None:
        """Store the danger contribution of each observation.

        Parameters:
            observations: Scoring rows with unique SQLite observation IDs.
        """
        self.observations = observations
        self.danger_by_id = {
            row["id"]: float(row["threat_level_value"])
            * float(row["confidence"])
            for row in observations
        }
        self.total_danger = fsum(self.danger_by_id.values())

    @cached_property
    def related_ids(
        self,
    ) -> tuple[dict[tuple[str, str], set[int]], dict[str, set[int]]]:
        """Index antigen values and matched regexes for the related PAMP count."""
        antigen_ids = defaultdict(set)
        regex_ids = defaultdict(set)
        for observation in self.observations:
            observation_id = observation["id"]
            for antigen in observation["antigens"]:
                antigen_ids[
                    antigen.get("regex_type"), antigen.get("value")
                ].add(observation_id)
            for match in observation["matched_regexes"]:
                regex_hash = match.get("regex_hash")
                if regex_hash:
                    regex_ids[regex_hash].add(observation_id)
        return antigen_ids, regex_ids

    def count_related(
        self,
        regex_type: str,
        antigen_value: str,
        regex_hash: str,
        excluded_ids: set[int],
    ) -> int:
        """Count an observation once if either relation matches.

        Parameters:
            regex_type: Kind of the candidate antigen.
            antigen_value: Exact value of the candidate antigen.
            regex_hash: Accepted pattern associated with the cell.
            excluded_ids: Observations already used by this cell.

        Returns:
            Number of related observations that are still eligible.
        """
        antigen_ids, regex_ids = self.related_ids
        same_antigen = antigen_ids.get((regex_type, antigen_value), set())
        same_regex = regex_ids.get(regex_hash, set())
        overlap = len(same_antigen & same_regex)
        excluded_count = sum(
            observation_id in same_antigen or observation_id in same_regex
            for observation_id in excluded_ids
        )
        return len(same_antigen) + len(same_regex) - overlap - excluded_count

    def sum_danger(self, excluded_ids: set[int]) -> float:
        """Subtract just the contributions consumed by the current cell.

        Parameters:
            excluded_ids: Observations already used by this cell.

        Returns:
            Sum of threat times confidence for eligible observations.
        """
        return max(
            0.0,
            self.total_danger
            - fsum(
                self.danger_by_id.get(observation_id, 0.0)
                for observation_id in excluded_ids
            ),
        )


class ObservationHistory:
    """Read one profile's scoring windows until the current event is finished."""

    def __init__(
        self, storage: TCellStorage, profile_ip: str, observation_id: int
    ) -> None:
        """Keep history local to one event so the next event sees new matches.

        Parameters:
            storage: T-cell observation store.
            profile_ip: Responsible IP shared by the cells under evaluation.
            observation_id: Observation that triggered this evaluation.
        """
        self.storage = storage
        self.profile_ip = profile_ip
        self.observation_id = observation_id
        self._windows: dict[tuple[float, float | None, str], list[dict]] = {}
        self._scoring_windows: dict[
            tuple[float, float | None, str], ObservationWindow
        ] = {}

    @cached_property
    def current_observation(self) -> dict:
        """Return the triggering observation when scoring or tracing needs it."""
        return self.storage.get_observation(self.observation_id) or {}

    def read_window(
        self,
        since_ts: float,
        evidence_signal: str,
        until_ts: float | None = None,
    ) -> list[dict]:
        """Read each scoring window once across all cells and decision traces.

        Parameters:
            since_ts: Inclusive start of the window.
            evidence_signal: PAMP or DAMP.
            until_ts: Exclusive end of the previous context window, if set.

        Returns:
            Observations from newest to oldest, shared read-only by callers.
        """
        window_key = (since_ts, until_ts, evidence_signal)
        if window_key not in self._windows:
            self._windows[window_key] = self.storage.get_recent_observations(
                self.profile_ip,
                since_ts,
                until_ts=until_ts,
                evidence_signal=evidence_signal,
                scoring_only=True,
            )
        return self._windows[window_key]

    def get_scoring_window(
        self,
        since_ts: float,
        evidence_signal: str,
        until_ts: float | None = None,
    ) -> ObservationWindow:
        """Build the scoring information once for each window in this event.

        Parameters:
            since_ts: Inclusive start time.
            evidence_signal: PAMP or DAMP.
            until_ts: Exclusive end time, when present.

        Returns:
            Shared danger totals and related observation indexes.
        """
        window_key = (since_ts, until_ts, evidence_signal)
        if window_key not in self._scoring_windows:
            self._scoring_windows[window_key] = ObservationWindow(
                self.read_window(since_ts, evidence_signal, until_ts)
            )
        return self._scoring_windows[window_key]
