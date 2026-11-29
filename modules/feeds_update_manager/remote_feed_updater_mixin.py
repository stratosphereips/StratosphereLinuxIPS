# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>

# SPDX-License-Identifier: GPL-2.0-only


import asyncio
import contextlib
import datetime
import fcntl
import json
import os
import sys
import time
import traceback

import requests

from modules.feeds_update_manager.feed_status import (
    mark_feed_as_loaded,
    record_feed_status,
)

CHUNK_SIZE = 64 * 1024


class RemoteFeedUpdaterMixin:
    """Download, persist, and parse remote feeds."""

    @staticmethod
    def _is_blank_file(path: str) -> bool:
        """
        The file is read in chunks because feeds can be big.

        Parameters:
            path: path of a downloaded feed.

        Returns:
            True if the file is empty or only has whitespace.
        """
        with open(path, "rb") as file:
            while chunk := file.read(CHUNK_SIZE):
                if chunk.strip():
                    return False
        return True

    def write_file_to_disk(self, response, full_path: str) -> None:
        """
        Streams the response body to disk chunk by chunk, so the feed is
        never fully held in memory. Closes the response when done.
        """
        try:
            with response, open(full_path, "wb") as f:
                for chunk in response.iter_content(chunk_size=CHUNK_SIZE):
                    f.write(chunk)
        except Exception:
            # don't leave a partially downloaded feed on disk
            with contextlib.suppress(FileNotFoundError):
                os.remove(full_path)
            raise

    async def update_ti_file(self, link_to_download: str) -> bool:
        """
        Update remote TI files, JA3 feeds and SSL feeds by writing them to
        disk and parsing them

        writing the file to disk and parsing it are blocking, CPU/IO bound
        calls with no 'await' of their own, so running them straight from
        this coroutine would run every scheduled update_ti_file() task to
        completion one after the other instead of overlapping them, even
        though update() schedules them all as concurrent tasks. Offload
        them to a thread so multiple feeds are actually processed at the
        same time.
        """
        return await asyncio.to_thread(
            self._update_ti_file_sync, link_to_download
        )

    @contextlib.contextmanager
    def _lock_feed_file(self, file_name: str):
        """
        Block until no other Slips process is writing or parsing this feed
        file in the shared download dir.

        The startup lock (slips_feeds_update) only covers the first update
        and makes other processes skip it, so it can't stop timer updates
        of concurrent Slips runs from overwriting or deleting the same
        file. A blocking lock per feed file does.

        Parameters:
            file_name: name of the feed file inside the download dir.
        """
        lock_path = os.path.join(
            self.path_to_remote_ti_files_dir, f".{file_name}.lock"
        )
        with open(lock_path, "a") as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file, fcntl.LOCK_UN)

    def _update_ti_file_sync(self, link_to_download: str) -> bool:
        """
        Blocking implementation of update_ti_file(), run in a thread.
        """
        file_name = link_to_download.split("/")[-1]
        try:
            with self._lock_feed_file(file_name):
                return self._update_ti_file_locked(link_to_download)
        except Exception:
            self.print(
                f"Problem on update_ti_file() for {link_to_download}", 0, 1
            )
            self.print(traceback.format_exc(), 0, 1)
            return False

    def _update_ti_file_locked(self, link_to_download: str) -> bool:
        """
        Download and parse one feed while holding its file lock.
        """
        try:
            self.log(f"Updating the remote file {link_to_download}")
            file_name_to_download = link_to_download.split("/")[-1]

            # only the headers were fetched when checking the e-tag,
            # download the body now
            response = self.download_file(link_to_download)
            if not response:
                return False

            # first download the file and save it locally
            feed_local_path = os.path.join(
                self.path_to_remote_ti_files_dir, file_name_to_download
            )
            self.write_file_to_disk(response, feed_local_path)
            record_feed_status(
                self.db,
                link_to_download,
                downloaded_at=time.time(),
                download_bytes=os.path.getsize(feed_local_path),
                checked_at=time.time(),
            )
            # an empty download is treated as a failed update, so the
            # IoCs loaded from this feed before are kept
            if self._is_blank_file(feed_local_path):
                record_feed_status(
                    self.db,
                    link_to_download,
                    checked_at=time.time(),
                    status="error",
                    error="Empty download; kept previously loaded entries.",
                )
                self.db.set_feed_last_update_time(
                    link_to_download, time.time()
                )
                self.log(
                    f"Skipped empty remote feed {link_to_download}; "
                    "retained previously loaded entries."
                )
                os.remove(feed_local_path)
                return False

            # File is updated in the server and was in our database.
            # Delete previous iocs of this file.
            self.db.delete_feed_entries(link_to_download)

            # ja3 files and ti_files are parsed differently, check which file is this
            # is it ja3 feed?
            if link_to_download in self.ja3_feeds and not self.parse_ja3_feed(
                link_to_download, feed_local_path
            ):
                self.print(
                    f"Error parsing JA3 feed {link_to_download}. "
                    f"Updating was aborted.",
                    0,
                    1,
                )
                record_feed_status(
                    self.db,
                    link_to_download,
                    status="error",
                    error="JA3 parsing failed.",
                )
                return False

            # is it a ti_file? load updated IPs/domains to the database
            elif link_to_download in self.url_feeds and not self.parse_ti_feed(
                link_to_download, feed_local_path
            ):
                self.print(
                    f"Error parsing feed {link_to_download}. "
                    f"Updating was aborted.",
                    0,
                    1,
                )
                record_feed_status(
                    self.db,
                    link_to_download,
                    status="error",
                    error="Feed parsing failed.",
                )
                return False
            elif (
                link_to_download in self.ssl_feeds
                and not self.parse_ssl_feed(link_to_download, feed_local_path)
            ):
                self.print(
                    f"Error parsing feed {link_to_download}. "
                    f"Updating was aborted.",
                    0,
                    1,
                )
                record_feed_status(
                    self.db,
                    link_to_download,
                    status="error",
                    error="SSL parsing failed.",
                )
                return False
            elif (
                link_to_download == self.tor_nodes_feed_link
                and not self.parse_tor_nodes_feed(feed_local_path)
            ):
                self.print(
                    f"Error parsing feed {link_to_download}. "
                    f"Updating was aborted.",
                    0,
                    1,
                )
                record_feed_status(
                    self.db,
                    link_to_download,
                    status="error",
                    error="Tor list parsing failed.",
                )
                return False

            # Store the new etag and time of file in the database
            file_info = {
                "e-tag": self.get_e_tag(response),
                "time": time.time(),
                "Last-Modified": self.get_last_modified(response),
            }
            self._mark_feed_as_updated(link_to_download, extra_info=file_info)
            self.log(
                f"Successfully updated the remote file {link_to_download}"
            )

            # done parsing the file, delete it from disk
            try:
                os.remove(feed_local_path)
            except FileNotFoundError:
                # this happens in integration tests, when another test deletes
                # the file while this one is updating it, ignore it
                pass

            return True

        except Exception:
            record_feed_status(
                self.db,
                link_to_download,
                checked_at=time.time(),
                status="error",
                error="Feed update failed; see Slips logs.",
            )
            exception_line = sys.exc_info()[2].tb_lineno
            self.print(
                f"Problem on update_ti_file() line {exception_line}", 0, 1
            )
            self.print(traceback.format_exc(), 0, 1)
            return False

    def update_riskiq_feed(self):
        """Get and parse RiskIQ feed"""
        if not (self.riskiq_email and self.riskiq_key):
            return False
        try:
            self.log("Updating RiskIQ domains")
            url = "https://api.riskiq.net/pt/v2/articles/indicators"
            auth = (self.riskiq_email, self.riskiq_key)
            today = datetime.date.today()
            days_ago = datetime.timedelta(7)
            a_week_ago = today - days_ago
            data = {
                "startDateInclusive": a_week_ago.strftime("%Y-%m-%d"),
                "endDateExclusive": today.strftime("%Y-%m-%d"),
            }
            # Specifying json= here instead of data= ensures that the
            # Content-Type header is application/json, which is necessary.
            response = requests.get(
                url, timeout=5, auth=auth, json=data
            ).json()
            # extract domains only from the response
            try:
                response = response["indicators"]
                accepted_domains = set()
                for indicator in response:
                    # each indicator is a dict
                    malicious_domains_dict = {}
                    if indicator.get("type", "") == "domain":
                        domain = indicator["value"]
                        accepted_domains.add(domain)
                        malicious_domains_dict[domain] = json.dumps(
                            {
                                "description": "malicious domain detected by RiskIQ",
                                "source": url,
                            }
                        )
                        self.db.add_domains_to_ioc(malicious_domains_dict)
            except KeyError:
                self.print(
                    f'RiskIQ returned: {response["message"]}. '
                    f"Update Cancelled.",
                    0,
                    1,
                )
                return False

            mark_feed_as_loaded(
                self.db,
                "riskiq_domains",
                {"domains": len(accepted_domains)},
                downloaded_at=time.time(),
                url=url,
            )
            self._mark_feed_as_updated("riskiq_domains")
            self.log("Successfully updated RiskIQ domains.")
            return True
        except Exception as e:
            self.log(
                "An error occurred while updating RiskIQ domains. "
                "Updating was aborted."
            )
            self.print("An error occurred while updating RiskIQ feed.", 0, 1)
            self.print(f"Error: {e}", 0, 1)
            return False
