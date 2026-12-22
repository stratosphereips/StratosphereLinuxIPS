# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import asyncio
import contextlib
import multiprocessing
import threading
from asyncio import Task
from typing import Dict, Optional

from exclusiveprocess import (
    Lock,
    CannotAcquireLock,
)

from modules.feeds_update_manager.feed_config_mixin import FeedConfigMixin
from modules.feeds_update_manager.feed_update_policy_mixin import (
    FeedUpdatePolicyMixin,
)
from modules.feeds_update_manager.fingerprint_feed_parser_mixin import (
    FingerprintFeedParserMixin,
)
from modules.feeds_update_manager.local_feed_updater_mixin import (
    LocalFeedUpdaterMixin,
)
from modules.feeds_update_manager.remote_feed_updater_mixin import (
    RemoteFeedUpdaterMixin,
)
from modules.feeds_update_manager.ti_feed_parser_mixin import (
    TIFeedParserMixin,
)
from modules.feeds_update_manager.whitelist_updater_mixin import (
    WhitelistUpdaterMixin,
)
from slips_files.common.timer_manager import PeriodicUpdateTimer
from slips_files.common.abstracts.imodule import IModule
from slips_files.core.helpers.whitelist.whitelist import Whitelist


class FeedsUpdateManager(
    FeedConfigMixin,
    FeedUpdatePolicyMixin,
    FingerprintFeedParserMixin,
    LocalFeedUpdaterMixin,
    RemoteFeedUpdaterMixin,
    TIFeedParserMixin,
    WhitelistUpdaterMixin,
    IModule,
):

    name = "feeds_update_manager"

    description = "Update Threat Intelligence feeds"

    authors = ["Kamila Babayeva", "Alya Gomaa"]

    def init(self):
        self.read_configuration()
        self.update_timer = PeriodicUpdateTimer(
            (
                self.update_period,
                self.mac_db_update_period,
                self.online_whitelist_update_period,
            ),
            self.update_ti_files,
        )
        self.loaded_ti_files = 0
        # don't store iocs older than 1 week
        self.max_days_to_keep_ti_files = 7
        self.org_info_path = "slips_files/organizations_info/"
        self.path_to_mac_db = "databases/macaddress-db.json"
        # if any keyword of the following is present in a line
        # then this line should be ignored by slips
        # either a not supported ioc type or a header line etc.
        # make sure the header keywords are lowercase because
        # we convert lines to lowercase when comparing
        self.header_keywords = (
            "type",
            "first_seen_utc",
            "ip_v4",
            '"domain"',
            '#"type"',
            "#fields",
            "number",
            "atom_type",
            "attacker",
            "score",
        )
        self.ignored_IoCs = ("email", "url", "file_hash", "file")
        # store the streamed responses of the mac db and tranco whitelist
        # until they're consumed
        self.responses = {}

    def subscribe_to_channels(self):
        self.channels = {}

    def log(self, text):
        """
        sends the text to output process to log it to slips.log without
         printing to the cli
        """
        self.print(text, verbose=0, debug=1, log_to_logfiles_only=True)

    def _handle_task_exception(self, task: asyncio.Task) -> None:
        """Report a failed feed task after it has left its exception handler.

        Parameters:
            task: Completed feed update task.
        """
        try:
            exception = task.exception()
        except asyncio.CancelledError:
            return  # Task was cancelled, not an error
        if exception:
            self.print(f"Unhandled exception in task: {exception}")
            self.print_traceback(exception)

    async def update(self) -> bool:
        """
        Main function. It tries to update the TI files from a remote server
        we update different types of files remote TI files, remote JA3 feeds,
         RiskIQ domains and local slips files
        """
        self._register_feed_sources()
        if self.update_period <= 0:
            # User does not want to update the malicious IP list.
            self.print(
                "Not Updating the remote file of malicious IPs and domains. "
                "update period is <= 0.",
                0,
                1,
            )
            return False

        try:
            self.log("Checking if we need to download TI files.")

            if self._should_update_mac_db():
                self.update_mac_db()

            if self.should_update_online_whitelist():
                self._update_online_whitelist()

            ############### Update remote TI files ################
            feeds = (
                self.url_feeds,
                self.ja3_feeds,
                self.ssl_feeds,
                self.tor_nodes_feeds,
            )
            # Check if the remote file is newer than our own
            # For each file that we should update`
            files_to_download: Dict[str, Dict[str, str]] = {}
            for feed in feeds:
                files_to_download.update(feed)

            # before updating any feeds, make sure that the cached feeds
            # are not using any feed that is not given in the config of
            # this run (self.url_feeds, self.ja3_feeds, self.ssl_feeds)
            self._delete_unused_cached_remote_feeds()

            # should_update() does a blocking network request (through
            # download_file()) to check each feed's e-tag. Running it
            # in a thread per feed lets those checks actually overlap -
            # calling it directly in this loop would block the event
            # loop for every feed in turn, serializing ~45 requests
            # (each with its own retries) even though update_ti_file()
            # below is scheduled as if downloads were concurrent.
            should_update_gather = asyncio.gather(
                *(
                    asyncio.to_thread(
                        self.should_update,
                        file_to_download,
                        self.update_period,
                    )
                    for file_to_download in files_to_download
                )
            )
            should_update_results = await self._await_or_stop(
                should_update_gather
            )
            if should_update_results is None:
                # shutdown was requested while checking which feeds need
                # updating; the already-launched checks are left to
                # finish on their own (each is bounded by its own
                # retry/timeout), but we don't wait on them or start
                # any downloads.
                return False

            tasks = []
            for file_to_download, needs_update in zip(
                files_to_download, should_update_results
            ):
                if needs_update:
                    task = asyncio.create_task(
                        self.update_ti_file(file_to_download)
                    )
                    task.add_done_callback(self._handle_task_exception)
                    tasks.append(task)
            #######################################################
            # in case of risk_iq files, we don't have a link for them in
            # ti_files, We update these files using their API
            # check if we have a username and api key and a week has passed
            # since we last updated
            if self.should_update("riskiq_domains", self.riskiq_update_period):
                self.update_riskiq_feed()

            # wait for all TI files to update
            if tasks:
                result = await self._await_or_stop(
                    asyncio.gather(*tasks, return_exceptions=True)
                )
                if result is None:
                    # shutdown was requested while feeds were still
                    # downloading/parsing; stop waiting instead of
                    # blocking Slips' shutdown for the remaining feeds.
                    return False

            self.db.set_loaded_ti_files(self.loaded_ti_files)
            self.loaded_ti_files = 0
        except KeyboardInterrupt:
            return False

    async def _await_or_stop(self, future):
        """
        Await the given future, but return None early (without
        cancelling the future's already-launched work, which is bounded
        by its own retries/timeouts) if a shutdown is requested first.
        This keeps Slips responsive to SIGTERM instead of blocking
        shutdown for however long the full TI feed update takes.
        """
        termination_task = asyncio.create_task(
            asyncio.to_thread(self.termination_event.wait)
        )
        done, _ = await asyncio.wait(
            {future, termination_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if future in done:
            termination_task.cancel()
            return future.result()
        # future is left running/cancelled in the background; retrieve
        # its eventual result/exception so asyncio doesn't log
        # "exception was never retrieved" once it settles.
        future.add_done_callback(self._suppress_future_exception)
        return None

    @staticmethod
    def _suppress_future_exception(future):
        with contextlib.suppress(BaseException):
            future.exception()

    async def update_ti_files(self):
        """
        Update TI files and store them in database before slips starts
        """
        # create_task is used to run update() function
        # concurrently instead of serially
        self.update_finished: Task = asyncio.create_task(self.update())
        self.update_finished.add_done_callback(self._handle_task_exception)

        await self.update_finished
        self.print(
            f"{self.db.get_loaded_ti_feeds_number()} "
            f"TI files successfully loaded."
        )

    def _init_whitelist(self):
        self.whitelist = Whitelist(self.logger, self.db, self.bloom_filters)

    @classmethod
    def _build_startup_instance(
        cls, logger, output_dir, redis_port, args, conf, pid, bloom_filters_man
    ) -> "FeedsUpdateManager":
        """
        Build the instance used by the startup update.

        Returns:
            A set up FeedsUpdateManager with a dummy termination event. It
            is used in this process, so nothing else would call _setup().
        """
        update_manager = cls(
            logger,
            output_dir,
            redis_port,
            multiprocessing.Event(),
            args,
            conf,
            pid,
            bloom_filters_man,
        )
        update_manager._setup()
        return update_manager

    @staticmethod
    def _update_ports_info_in_background(
        update_manager: "FeedsUpdateManager",
    ) -> threading.Thread:
        """
        Updates local ports info (ports_used_by_specific_orgs.csv and
        services.csv) in a background thread.

        we're running it in a separate thread in order to avoid blocking
        the startup of the rest f the modules until this function is done.
        it takes 18+ seconds
        Uses its own lock name (instead of "slips_ports_and_orgs") since
        it now runs concurrently with the org files/whitelist update of
        this same process.

        Returns:
            The started thread, so callers that need to wait for it
            (e.g. tests) can join() it.
        """

        def _run():
            try:
                with Lock(name="slips_ports_info"):
                    update_manager.update_ports_info()
            except CannotAcquireLock:
                # another instance of slips is updating ports info
                return

        thread = threading.Thread(
            target=_run, name="ports-info-updater", daemon=True
        )
        thread.start()
        return thread

    @classmethod
    def run_startup_update(
        cls,
        logger,
        output_dir: str,
        redis_port: int,
        args,
        conf,
        pid: int,
        bloom_filters_man=None,
        local_files: bool = False,
        ti_feeds: bool = False,
    ) -> Optional[threading.Thread]:
        """
        Run the feeds update manager in the current process, before slips
        starts the rest of the modules.
        this is triggered by the startup_mixin.

        Parameters:
            logger: the logger to use for printing.
            output_dir: slips output dir.
            redis_port: the port of the redis db slips is using.
            args: slips args.
            conf: slips config.
            pid: pid of the process starting the update.
            bloom_filters_man: shared bloom filters manager.
            local_files: Whether to update local ports and org files.
            ti_feeds: Whether to update remote threat-intel feeds.

        Returns:
            The background thread updating local ports info, if one was
            started, so callers that need to wait for it can join() it.
            Callers that don't care (e.g. normal slips startup) can just
            ignore the return value and let it finish on its own.
        """
        ports_info_thread: Optional[threading.Thread] = None
        update_manager = cls._build_startup_instance(
            logger,
            output_dir,
            redis_port,
            args,
            conf,
            pid,
            bloom_filters_man,
        )
        update_manager._init_whitelist()
        if local_files:
            # each slips run has its own redis db, so each run has to load
            # the whitelist. it's done before taking the lock below, which
            # another running slips may be holding.
            update_manager.update_local_whitelist()

        try:
            # only one instance of slips should be able to update orgs
            # at a time
            # so this function will only be allowed to run from 1 slips
            # instance.
            with Lock(name="slips_ports_and_orgs"):
                if local_files:
                    ports_info_thread = cls._update_ports_info_in_background(
                        update_manager
                    )
                    update_manager.update_org_files()

                if ti_feeds:
                    update_manager.print("Updating TI feeds")
                    asyncio.run(update_manager.update_ti_files())
        except CannotAcquireLock:
            # another instance of slips is updating ports and orgs
            return ports_info_thread

        return ports_info_thread

    def shutdown_gracefully(self):
        # terminating the timer for the process to be killed
        self.update_timer.cancel()
        return True

    def pre_main(self):
        """this method runs only once"""
        try:
            # only one instance of slips should be able to update TI files at a time
            # so this function will only be allowed to run from 1 slips instance.
            with Lock(name="slips_feeds_update"):
                self._init_whitelist()
                asyncio.run(self.update_ti_files())
                # Starting timer to update files
                self.update_timer.start()
        except CannotAcquireLock:
            # another instance of slips is updating TI files, tranco
            # whitelists and mac db
            return 1

    def main(self):
        """
        nothing should run in a loop in this module
        """
        # Prevent tight CPU loop, but wake immediately on shutdown.
        self.termination_event.wait(timeout=0.1)
