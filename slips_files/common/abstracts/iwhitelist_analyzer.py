# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from abc import ABC, abstractmethod
import time

import redis

from slips_files.core.database.database_manager import DBManager
from slips_files.core.helpers.whitelist.matcher import WhitelistMatcher


class IWhitelistAnalyzer(ABC):
    """
    Every whitelist supported type (e.g. IPs, domains, MACs, etc)
    has its own analyser  this is the
    interface for it.

    """

    @property
    @abstractmethod
    def name(self) -> str:
        pass

    def __init__(self, db: DBManager, whitelist_manager=None, **kwargs):
        self.db = db
        # the file that manages all analyzers
        self.manager = whitelist_manager
        self.match = WhitelistMatcher()
        # see refresh_rules()
        self._next_rules_refresh = time.monotonic() + 2
        self._known_rules: set[str] | None = None
        self.init(**kwargs)

    @staticmethod
    def get_evidence_types_to_match(evidence_type: str) -> tuple[str, ...]:
        """
        INCOMPATIBLE_CN is the old name of TLS_PROVIDER_IMPERSONATION, so
        a rule written for one of them has to match the other too.

        Parameters:
            evidence_type: the type of the evidence being checked.

        Returns:
            The evidence types whose rules apply to this evidence.
        """
        tls_impersonation_names = (
            "TLS_PROVIDER_IMPERSONATION",
            "INCOMPATIBLE_CN",
        )
        if evidence_type in tls_impersonation_names:
            return tls_impersonation_names
        return (evidence_type,)

    def pickup_newly_added_whitelist_rules(
        self, kind: str, filter_name: str = ""
    ) -> dict | None:
        """
        Reads the whitelist rules again from the db, so that rules added
        or removed while slips is running (e.g. from the web interface)
        are used without a restart.

        Each process has its own copy of the rules, which is why each
        analyzer has to do this.

        Does nothing if the rules were read in the last 2 seconds.

        Parameters:
            kind: which rules to read: "IPs", "domains", "macs" or
                "organizations".
            filter_name: name of the bloom filter to rebuild when the
                rules change, e.g. "domains". leave empty to skip that.

        Returns:
            The rules, or None if it's too early to read them again or
            redis can't be reached.
        """
        now = time.monotonic()
        if now < self._next_rules_refresh:
            return None
        self._next_rules_refresh = now + 2
        try:
            rules = self.db.get_whitelist(kind)
        except redis.RedisError:
            return None

        keys = set(rules)
        if filter_name and keys != self._known_rules:
            filters = self.manager.bloom_filters
            setattr(
                filters, filter_name, filters._create_bloom_filter(keys, 0.001)
            )
        self._known_rules = keys
        return rules

    @abstractmethod
    def init(self):
        """
        the goal of this is to have one common __init__() above for all
        whitelist analyzers, which is the one in this file, and a different
        init() per helper
        this init will have access to all keyword args passes when
        initializing the module
        """

    @abstractmethod
    def is_whitelisted(self, *args): ...
