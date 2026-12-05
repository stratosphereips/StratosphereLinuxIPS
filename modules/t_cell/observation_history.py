"""Share observation reads between cells responding to the same evidence."""

from functools import cached_property

from slips_files.core.database.sqlite_db.t_cell_db import TCellStorage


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
