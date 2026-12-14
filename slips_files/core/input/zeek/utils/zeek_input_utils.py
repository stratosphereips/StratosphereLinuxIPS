# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only

import datetime
import json
import os
import shlex
import subprocess
import threading
import time
from io import TextIOWrapper
from pathlib import Path
from re import split
from typing import Any, Dict, List, Optional, Tuple, Union

from modules.supported_module_names import Modules
from slips_files.common.input_type import InputType
from slips_files.common.parsers.analysis_config import (
    is_isolated_run,
)
from slips_files.common.slips_utils import utils
from slips_files.core.input.zeek.utils.dos_protector import DoSProtector
from slips_files.core.zeek_cmd_builder import ZeekCommandBuilder
from managers.process_manager.owned_processes import OwnedProcesses


class ZeekInputUtils:
    def __init__(self, input_process: Any) -> None:
        self.input = input_process
        self.open_file_handles: Dict[str, TextIOWrapper] = {}
        self.open_file_handlers_lock = threading.RLock()
        self.cache_lines: Dict[str, Dict[str, Any]] = {}
        self.file_time: Dict[str, float] = {}
        self.last_updated_file_time: Optional[datetime.datetime] = None
        self.rotated_files_to_delete: List[Tuple[str, float]] = []
        self.zeek_files: Dict[str, str] = {}
        self.zeek_threads: List[threading.Thread] = []
        self.zeek_pids: List[int] = []
        # the zeek process reading the given pcap, only set for pcap input
        self.pcap_zeek_process: Optional[subprocess.Popen] = None
        # the dir zeek writes its logs to, and the pcap or interface it
        # reads. spelled the same way the observer got them.
        self.zeek_dir: Optional[str] = None
        self.pcap_or_interface: Optional[str] = None
        self.zeek_processes = OwnedProcesses()
        # is set by zeek_input_utils if slips is live updating and
        # requesting to stop the zeek proc.
        self.zeek_shutdown_requested = False
        self.dos_protector = DoSProtector(self.input)
        self.args = self.input.args
        self.print = self.input.print
        self.update_msg_printed = False
        self.is_running_non_stop = self.input.db.is_running_non_stop()
        # bounds (in seconds) of the wait between read passes when no new
        # zeek lines are available. it doubles on every idle pass.
        self.min_idle_wait = 0.01
        self.max_idle_wait = 0.1
        self.idle_wait = self.min_idle_wait
        # seconds before the list of zeek files is re-read from the db
        self.zeek_files_refresh_interval = 1
        self.next_zeek_files_refresh = 0.0

    def check_if_time_to_del_rotated_files(self) -> bool:
        """Delete expired rotated files, retaining future deadlines in FIFO order.

        Returns:
            Whether any scheduled file was removed or already absent.
        """
        if not self.rotated_files_to_delete:
            return False

        now = time.time()
        removed = False
        while self.rotated_files_to_delete:
            file, delete_after = self.rotated_files_to_delete[0]
            if now < delete_after:
                break

            try:
                os.remove(file)
                self.input.print(
                    f"Done deleting rotated zeek file:" f" {file}.",
                    log_to_logfiles_only=True,
                )
            except FileNotFoundError:
                pass
            self.rotated_files_to_delete.pop(0)
            removed = True
        return removed

    def schedule_rotated_file_deletion(
        self, file_path: str, rotated_at: Optional[float] = None
    ) -> None:
        """
        Schedule a rotated Zeek logfile for deletion after the configured delay.

        :param file_path: Full path to the rotated logfile.
        :param rotated_at: Rotation timestamp as a unix timestamp.
        :return: None
        """
        if rotated_at is None:
            rotated_at = time.time()

        delete_after = rotated_at + self.input.keep_rotated_files_for
        self.rotated_files_to_delete.append((file_path, delete_after))

    def close_rotated_file_handle(self, filename: str) -> None:
        """
        closes the given file's handle and removes it from
        self.open_file_handlers

        :param filename: Full path to the active logfile name.
        """
        with self.open_file_handlers_lock:
            file_handler = self.open_file_handles.pop(filename, None)

        if file_handler is not None:
            file_handler.close()

    def get_file_handle(self, filename: str) -> Union[TextIOWrapper, bool]:
        with self.open_file_handlers_lock:
            file_handle = self.open_file_handles.get(filename)

            if file_handle:
                return file_handle

            try:
                # First time opening this file.
                file_handle = open(filename, "r")
                self.open_file_handles[filename] = file_handle
                # now that we replaced the old handle with the newly created file handle
                # delete the old .log file, that has a timestamp in its name.
            except FileNotFoundError:
                # for example dns.log
                # zeek changes the dns.log file name every 1d, it adds a
                # timestamp to it, it doesn't create the new dns.log until a
                # new dns request
                # occurs
                # if slips tries to read from the old dns.log now it won't
                # find it because it's been renamed and the new one isn't
                # created yet simply continue until the new log file is
                # created and added to the zeek_files list
                return False
        return file_handle

    def get_ts_from_line(
        self, zeek_line: str
    ) -> Tuple[Union[float, bool], Union[str, Dict[str, Any], bool]]:
        """
        used only by zeek log files
        :param line: can be a json or a json serialized dict
        """
        if self.input.is_zeek_tabs:
            # It is not JSON format. It is tab format line.
            nline = zeek_line
            nline_list = (
                nline.split("\t") if "\t" in nline else split(r"\s{2,}", nline)
            )
            timestamp = nline_list[0]
        else:
            try:
                nline = json.loads(zeek_line)
            except json.decoder.JSONDecodeError:
                return False, False
            # In some Zeek files there may not be a ts field
            # Like in some weird smb files
            timestamp = nline.get("ts", 0)
        try:
            timestamp = float(timestamp)
        except ValueError:
            # this ts doesnt repr a float value, ignore it
            return False, False

        return timestamp, nline

    def cache_nxt_line_in_file(self, filename: str, interface: str) -> bool:
        """
        reads 1 line of the given file and stores in queue for sending to the
        profiler

        :param filename: full path to the file. includes the .log extension
        :param interface: interface that generated the Zeek file
        :return: True if a line was cached, False otherwise
        """
        file_handle = self.get_file_handle(filename)
        if not file_handle:
            return False

        # Only read the next line if the previous line from this file was sent
        # to profiler
        if filename in self.cache_lines:
            # We have still something to send, do not read the next line from
            # this file
            return False

        # We don't have any waiting line for this file, so proceed
        try:
            flows_to_skip_reading_if_under_heavy_load: int = (
                self.dos_protector.get_number_of_flows_to_skip()
            )

            # skips flows
            for _ in range(flows_to_skip_reading_if_under_heavy_load):
                file_handle.readline()

            while zeek_line := file_handle.readline():
                if zeek_line.startswith("#close"):
                    # We reached the end of one of the files that we were
                    # reading.
                    return False

                if zeek_line.startswith("#fields"):
                    # this line contains the zeek fields, we want to cache it
                    # and send it to the profiler normally
                    nline = zeek_line
                    # to send the line as early as possible
                    timestamp = -1
                    break

                timestamp, nline = self.get_ts_from_line(zeek_line)
                if timestamp:
                    break
            else:
                # We reached the end of one of the files that we were reading.
                # Wait for more lines to come from another file.
                return False

        except ValueError:
            # remover thread just finished closing all old handles.
            # comes here if I/O operation failed due to a closed file.
            # to get the new dict of open handles.
            return False

        self.file_time[filename] = timestamp
        # Store the line in the cache
        self.cache_lines[filename] = {
            "type": filename,
            "data": nline,
            "interface": interface,
        }
        return True

    def reached_timeout(self) -> bool:
        """
        Checks if no new zeek log line arrived for bro_timeout seconds.

        Why we need it: interfaces and zeek dirs have no clear end, so
        this is how input knows zeek stopped writing. For pcaps it's only
        a safety net in case zeek gets stuck. A pcap normally stops
        earlier, once zeek exits and its logs are fully read, see
        read_zeek_files().

        Each input handler sets its own bro_timeout, for example
        PcapInput uses 120s and InterfaceInput never times out.

        Returns:
            True if bro_timeout seconds passed since the last line was
            read, and no lines are waiting to be sent.
        """
        if self.cache_lines:
            return False

        seconds_without_new_lines = utils.get_time_diff(
            self.last_updated_file_time, datetime.datetime.now()
        )
        return seconds_without_new_lines >= self.input.bro_timeout

    def _has_pcap_zeek_exited(self) -> bool:
        """
        Returns:
            True if zeek was reading a pcap and is done with it.
        """
        return (
            self.pcap_zeek_process is not None
            and self.pcap_zeek_process.poll() is not None
        )

    def _add_zeek_files_the_observer_missed(self) -> None:
        """
        Adds to the db every zeek log the observer hasn't added yet.

        Once zeek exits, all its logs are on disk. But the observer adds
        them to the db from its own thread, so it may still be behind,
        and the drain would skip the logs it didn't add yet.
        Paths are built the same way the observer builds them, so a log
        both of us add is stored once.
        """
        for root, _, filenames in os.walk(self.zeek_dir):
            for filename in filenames:
                if filename.endswith(".log"):
                    self.input.db.add_zeek_file(
                        os.path.join(root, filename), self.pcap_or_interface
                    )

    def close_all_handles(self) -> None:
        # We reach here after the break that happens
        # if no zeek files are being updated.
        # No more files to read. Close the files
        with self.open_file_handlers_lock:
            handles = list(self.open_file_handles.items())
            self.open_file_handles = {}

            for file, handle in handles:
                self.input.print(f"Closing file {file}", 2, 0)
                handle.close()

    def refresh_zeek_files(self, force: bool = False) -> None:
        """
        re-reads the zeek files from the db, at most once every
        zeek_files_refresh_interval seconds unless forced.

        :param force: refresh even if the interval didn't pass
        """
        now = time.monotonic()
        if not force and now < self.next_zeek_files_refresh:
            return
        self.zeek_files = self.input.db.get_all_zeek_files()
        self.next_zeek_files_refresh = now + self.zeek_files_refresh_interval

    def wait_for_new_lines(self) -> None:
        """
        sleeps between read passes that found no new lines, with an
        exponential backoff up to max_idle_wait, to avoid busy waiting.
        """
        time.sleep(self.idle_wait)
        self.idle_wait = min(self.idle_wait * 2, self.max_idle_wait)

    def get_earliest_line(
        self,
    ) -> Tuple[Union[Dict[str, Any], bool], Union[str, bool]]:
        """
        loops through all the caches lines and returns the line with the
        earliest ts
        """
        # Now read lines in order. The line with the earliest timestamp first
        try:
            # get the file that has the earliest flow
            file_with_earliest_flow = min(
                self.file_time, key=self.file_time.get
            )
        except ValueError:
            # No more keys. Just loop waiting for more lines
            # It may happen that we check all the files in the folder,
            # and there is still no files for us.
            # To cover this case, just refresh the list of files
            self.refresh_zeek_files()
            return False, False

        # comes here if we're done with all conn.log flows and it's time to
        # process other files
        earliest_line: Dict[str, str] = self.cache_lines[
            file_with_earliest_flow
        ]
        return earliest_line, file_with_earliest_flow

    def _print_update_msg(self) -> None:
        if not self.update_msg_printed:
            self.print(
                "Slips is live updating. Slips will stop receiving new "
                "flows in this instance and start receiving new flows using "
                "the updated version. "
            )
            self.update_msg_printed = True

    def read_zeek_files(self) -> int:
        """
        Runs when slips is analyzing pcaps, interface, zeek dirs, and zeek
        log files
        """
        try:
            self.refresh_zeek_files(force=True)
            self.open_file_handles = {}
            # stores zeek_log_file_name: timestamp of the last flow read from
            # that file
            self.file_time = {}
            self.cache_lines = {}
            # Try to keep track of when was the last update so we stop this
            # reading
            self.last_updated_file_time = datetime.datetime.now()
            # draining means zeek is gone, so its logs won't grow anymore.
            # we read what is left in them, then stop.
            is_draining = False
            # the updated slips instance needs the flows left, so a live
            # update drain goes on even if slips is asked to stop.
            ignore_stop_requests = False
            while True:
                is_live_updating = (
                    self.input.is_slips_live_updating_event is not None
                    and self.input.is_slips_live_updating_event.is_set()
                )
                if is_live_updating and not is_draining:
                    # Stop Zeek first so this instance has a finite set of
                    # generated logs to drain before the updated instance
                    # continues.
                    self._print_update_msg()
                    self.shutdown_zeek_runtime()
                    self.refresh_zeek_files(force=True)
                    is_draining = True
                    ignore_stop_requests = True
                elif not is_draining and self._has_pcap_zeek_exited():
                    self._add_zeek_files_the_observer_missed()
                    self.refresh_zeek_files(force=True)
                    is_draining = True

                if self.input.should_stop() and not ignore_stop_requests:
                    break

                self.check_if_time_to_del_rotated_files()

                # implemented in icore.py
                self.input.store_flows_read_per_second()

                # Go to all the files generated by Zeek and read 1
                # line from each of them

                # PS: self.zeek_files ties each zeek file to its interface (
                # beacause slips supports reading multiple interfaces)

                if is_draining:
                    self.refresh_zeek_files(force=True)

                cached_new_line = False
                for filename, interface in self.zeek_files.items():
                    if utils.is_ignored_zeek_log_file(filename):
                        continue

                    # reads 1 line from the given file and cache it
                    # from in self.cache_lines
                    if self.cache_nxt_line_in_file(filename, interface):
                        self.last_updated_file_time = datetime.datetime.now()
                        cached_new_line = True

                if (
                    is_draining
                    and not cached_new_line
                    and not self.cache_lines
                ):
                    # done draining the flows left
                    break

                if self.reached_timeout():
                    break

                earliest_line, file_with_earliest_flow = (
                    self.get_earliest_line()
                )
                if not file_with_earliest_flow:
                    self.wait_for_new_lines()
                    continue

                self.idle_wait = self.min_idle_wait

                # self.print('\t> Sent Line: {}'.format(earliest_line), 0, 3)
                self.input.give_profiler(earliest_line)
                self.input.lines += 1

                # when testing, no need to read the whole file! #TODO this
                #  is bad practice, fix it
                if self.input.lines == 10 and self.input.testing:
                    break

                # Delete this line from the cache and the time list
                del self.cache_lines[file_with_earliest_flow]
                del self.file_time[file_with_earliest_flow]

                # Get the new list of files. Since new files may have been
                # created by Zeek while we were processing them.
                self.refresh_zeek_files()
            self.close_all_handles()
        except KeyboardInterrupt:
            pass

        return self.input.lines

    def _is_auto_update_enabled(self) -> bool:
        """
        returns true if slips is analyzing an interface (-i , -ap or -g)
        and auto_update is enabled in slips.yaml
        """
        return self.is_running_non_stop and self.input.conf.auto_update_slips()

    def create_zeek_output_dir(self) -> str:
        """
        Return the Zeek output directory, create it if needed,
        and store its path in the DB.

        :return: Directory where Zeek should write log files.
        """

        without_ext = Path(self.input.given_path).stem
        # isolated runs always keep zeek files in their own output dir
        if (
            self.input.conf.store_zeek_files_in_the_output_dir()
            or is_isolated_run()
        ):
            zeek_dir = Path(self.input.args.output) / "zeek_files"
        else:
            zeek_dir = Path(f"zeek_files_{without_ext}")

        if self._is_auto_update_enabled():
            # slips is gonna be auto updating for each new version, we need
            # 1 zeek dir for each started version
            zeek_dir = Path(zeek_dir) / f"slips_v{utils.get_current_version()}"

        zeek_dir = str(zeek_dir)

        Path(zeek_dir).mkdir(parents=True, exist_ok=True)
        self.input.db.set_input_metadata({"zeek_dir": zeek_dir})
        return zeek_dir

    def init_zeek_and_start_the_zeek_thread(
        self,
        observer: Any,
        zeek_dir: str,
        pcap_or_interface: str,
        tcpdump_filter: Optional[str] = None,
    ) -> bool:
        """
        Start Zeek and return whether startup succeeded.

        Parameters:
        observer: Observer that tracks generated Zeek logs.
        zeek_dir: Directory where Zeek will write logs.
        :param pcap_or_interface: name of the pcap or interface zeek
        is going to run on
        tcpdump_filter: Optional packet filter passed to Zeek.

        Return:
        True if Zeek starts without hitting the immediate error path,
        False otherwise.
        """
        observer.start(zeek_dir, pcap_or_interface)
        self.zeek_dir = zeek_dir
        self.pcap_or_interface = pcap_or_interface

        zeek_files = os.listdir(zeek_dir)
        if len(zeek_files) > 0 and not self.args.is_slips_started_by_an_update:
            # First clear the zeek folder of old .log files
            for file_name in zeek_files:
                os.remove(os.path.join(zeek_dir, file_name))

        # the zeek thread fills this error if it runs into one.
        startup_status = {"error": None}
        # the zeek thread is gonna set this event if starting of zeek was
        # successfull
        startup_finished_event = threading.Event()

        zeek_thread = threading.Thread(
            target=self.run_zeek,
            args=(
                zeek_dir,
                pcap_or_interface,
                startup_finished_event,
                startup_status,
            ),
            kwargs={
                "tcpdump_filter": tcpdump_filter,
            },
            daemon=True,
            name="run_zeek_thread",
        )
        zeek_thread.start()
        self.zeek_threads.append(zeek_thread)

        # Give Zeek some time to generate at least 1 file.
        startup_finished = startup_finished_event.wait(timeout=60)

        error = startup_status["error"]
        if error:
            self.input.print(f"Zeek startup failed.\n{error}\n")
            self.input.mark_input_as_failed()
            self.input.db.publish_stop()
            return False

        if not startup_finished:
            # no errors, just startup timeout.
            self.input.print("Zeek startup timed out. Stopping Slips.")
            self.input.mark_input_as_failed()
            self.input.db.publish_stop()
            return False

        if self.zeek_pids:
            self.input.db.store_pid(
                f"Zeek_{pcap_or_interface}", self.zeek_pids[-1]
            )

        if not hasattr(self.input, "is_zeek_tabs"):
            self.input.is_zeek_tabs = False
        return True

    def init_zeek(
        self,
        observer: Any,
        zeek_dir: str,
        pcap_or_interface: str,
        tcpdump_filter: Optional[str] = None,
    ) -> bool:
        """
        Backward-compatible wrapper for Zeek initialization.

        Parameters:
        observer: Observer that tracks generated Zeek logs.
        zeek_dir: Directory where Zeek will write logs.
        pcap_or_interface: name of the pcap or interface zeek is going to run on
        tcpdump_filter: Optional packet filter passed to Zeek.

        Return:
        True if Zeek startup succeeded, False otherwise.
        """
        return self.init_zeek_and_start_the_zeek_thread(
            observer,
            zeek_dir,
            pcap_or_interface,
            tcpdump_filter=tcpdump_filter,
        )

    def _construct_zeek_cmd(
        self, pcap_or_interface: str, tcpdump_filter: Optional[str] = None
    ) -> List[str]:
        """
        constructs the zeek command based on the user given
        pcap/interface/packet filter/etc.
        """
        is_lite_live_capture = self.input.conf.is_lite_live_capture is True
        builder = ZeekCommandBuilder(
            zeek_or_bro=self.input.zeek_or_bro,
            input_type=self.input.input_type,
            default_rotation_interval=self.input.default_rotation_interval,
            enable_rotation=self.input.enable_rotation,
            tcp_inactivity_timeout=int(self.input.tcp_inactivity_timeout),
            packet_filter=self.input.packet_filter,
            is_lite_live_capture=is_lite_live_capture,
        )

        cmd = builder.build(pcap_or_interface, tcpdump_filter=tcpdump_filter)
        # lite-live.zeek doesn't load the scripts these options configure
        if is_lite_live_capture:
            return cmd

        cmd.extend(self._get_packet_timing_zeek_args())
        cmd.extend(self._get_smb_logging_zeek_args())
        return cmd

    def _get_smb_logging_zeek_args(self) -> List[str]:
        """
        Returns the extra zeek arguments that turn off the extra SMB logging
        the user doesn't want. Returns an empty list when all of it is on,
        which is how zeek-scripts/smb-logging.zeek starts.
        """
        conf = self.input.conf
        is_smb_analyzer_going_to_run = self._is_smb_analyzer_going_to_run()
        zeek_args = []
        for option in ("log_file_operations", "log_authentication_failures"):
            is_option_on = conf.read_configuration(
                Modules.SMB_ANALYZER.value, option, True
            )
            if not is_smb_analyzer_going_to_run or is_option_on is False:
                zeek_args.extend(["-e", f"redef SMB::slips_{option}=F;"])
        return zeek_args

    def _is_smb_analyzer_going_to_run(self) -> bool:
        """
        Returns True if smb_analyzer.enabled is true or not set in
        slips.yaml and the module is not listed in modules.disable.
        """
        conf = self.input.conf
        disabled_modules = conf.read_configuration("modules", "disable", [])
        disabled_names = {
            utils.normalize_module_name(str(module_name))
            for module_name in disabled_modules
        }
        smb_analyzer_name = utils.normalize_module_name(
            Modules.SMB_ANALYZER.value
        )
        return (
            conf.is_smb_analyzer_enabled()
            and smb_analyzer_name not in disabled_names
        )

    def _is_beacon_detector_going_to_run(self) -> bool:
        """
        Returns True if beacon_detector.enabled is true in slips.yaml and the
        module is not listed in modules.disable.
        """
        conf = self.input.conf
        disabled_modules = conf.read_configuration("modules", "disable", [])
        return (
            conf.is_beacon_detector_enabled()
            and Modules.BEACON_DETECTOR.value not in disabled_modules
        )

    def _get_packet_timing_zeek_args(self) -> List[str]:
        """
        Returns the extra zeek arguments that make zeek write
        packet_timing.log for the beaconing module. Returns an empty list
        when packet timing is disabled, so zeek doesn't do work nobody
        reads.
        """
        if not self._is_beacon_detector_going_to_run():
            return []
        # imported here because importing the beaconing module at the top
        # of this file would load it even when it's disabled
        from modules.beacon_detector.detection_settings_reader import (
            RepeatingPacketSettings,
        )

        # read the settings the same way the beaconing module does, so a
        # config file without a packet_timing section gets the same default
        # here and there. otherwise the module waits for a log that zeek
        # never writes.
        packet_timing_settings = RepeatingPacketSettings.from_config(
            self.input.conf
        )
        if not packet_timing_settings.enabled:
            return []
        return [
            os.path.join(os.getcwd(), "zeek-scripts", "packet-timing.zeek"),
            "-e",
            packet_timing_settings.get_zeek_overrides(),
        ]

    def run_zeek(
        self,
        zeek_logs_dir: str,
        pcap_or_interface: str,
        startup_finished_event: threading.Event,
        startup_status: Dict[str, Optional[str]],
        tcpdump_filter: Optional[str] = None,
    ) -> None:
        """
        Start Zeek and monitor its output. runs in its own thread.

        Parameters:
        zeek_logs_dir: Directory where Zeek writes logs.
        pcap_or_interface: PCAP path or interface name for Zeek input.
        startup_finished_event: Event set once startup has succeeded or
        failed.
        :kwarg tcpdump_filter: optional tcp filter to use when
        starting zeek with -f
        startup_status: dict used to report startup errors.

        Return:
        None.
        """
        try:
            zeek: subprocess.Popen = self._prep_and_start_the_zeek_proc(
                zeek_logs_dir, pcap_or_interface, tcpdump_filter
            )
            if zeek and not self.args.interface:
                # zeek is very fast, it can start and finish analyzing
                # files in seconds, by the time slips checks
                # _did_zeek_startup_successfully zeek would have alreadu finished!
                # this is why we only check successfull startup when
                # analyzing interface.
                # read_zeek_files() keeps reading until this zeek process
                # exits and its logs are fully read, or until no line
                # arrives for bro_timeout seconds.
                startup_finished_event.set()
                return

            is_zeek_running = self._did_zeek_startup_successfully(zeek)
            if is_zeek_running:
                startup_finished_event.set()
            else:
                return

            # if your debugger reached here, this means startup went fine,
            # zeek is running, and the following communicate() is just to
            # catch errors in case zeek threw any.
            # if no errs happen, then this communicate() will just wait
            # for  zeek to finish.
            out, error = zeek.communicate()
            self._handle_zeek_process_result(zeek, out, error, startup_status)
        except Exception as error:
            startup_status["error"] = str(error)
            return

    def _prep_and_start_the_zeek_proc(
        self,
        zeek_logs_dir: str,
        pcap_or_interface: str,
        tcpdump_filter: Optional[str] = None,
    ) -> subprocess.Popen:
        """
        Prepare the Zeek command and start the Zeek process.

        Parameters:
        zeek_logs_dir: Directory where Zeek writes logs.
        pcap_or_interface: PCAP path or interface name for Zeek input.
        tcpdump_filter: Optional packet filter to apply.

        Return:
        The started Zeek subprocess.
        """
        command, safe_zeek_logs_dir = self._get_zeek_cmd_and_logs_dir(
            zeek_logs_dir, pcap_or_interface, tcpdump_filter
        )
        return self._start_zeek_process(command, safe_zeek_logs_dir)

    def _did_zeek_startup_successfully(
        self,
        zeek: subprocess.Popen,
    ) -> bool:
        """
        Check whether Zeek fails immediately during startup.

        Parameters:
        zeek: Started Zeek subprocess.

        Return:
        Zeek exits anytime during the 2.5s window -> False
        Zeek is still running after 2.5s -> True
        """
        startup_deadline = time.time() + 2.5
        while time.time() < startup_deadline:
            # poll returns None if the proc is running
            is_zeek_running = zeek.poll() is None
            if not is_zeek_running:
                # zeek exited.
                return False
            # zeek is running, but wait some more time to ensure zeek is
            # still running and doesn't crash
            time.sleep(0.1)

        return True

    def _get_zeek_cmd_and_logs_dir(
        self,
        zeek_logs_dir: str,
        pcap_or_interface: str,
        tcpdump_filter: Optional[str] = None,
    ) -> Tuple[List[str], str]:
        """
        Build the Zeek command and validate the working directory.

        Parameters:
        zeek_logs_dir: Directory where Zeek writes logs.
        pcap_or_interface: PCAP path or interface name for Zeek input.
        tcpdump_filter: Optional packet filter to apply.

        Return:
        Tuple containing the Zeek command and validated logs directory.
        """
        command = self._construct_zeek_cmd(pcap_or_interface, tcpdump_filter)
        safe_zeek_logs_dir = utils.validate_safe_path(
            zeek_logs_dir, must_exist=True
        )
        str_cmd = shlex.join(command)
        self.input.print(f"Zeek command: {str_cmd}", log_to_logfiles_only=True)
        return command, safe_zeek_logs_dir

    def _start_zeek_process(
        self, command: List[str], zeek_logs_dir: str
    ) -> subprocess.Popen:
        """
        Start Zeek and store its PID for shutdown handling.

        Parameters:
        command: Zeek command arguments.
        zeek_logs_dir: Validated working directory for Zeek.

        Return:
        The started subprocess.Popen instance.
        """
        zeek = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE,
            cwd=zeek_logs_dir,
            start_new_session=True,
        )
        # you have to get the pid before communicate()
        self.zeek_pids.append(zeek.pid)
        if self.input.input_type == InputType.PCAP:
            self.pcap_zeek_process = zeek
        self.zeek_processes.track(zeek.pid)
        return zeek

    def _did_zeek_stop_bc_slips_asked_it_to(
        self, zeek: subprocess.Popen
    ) -> bool:
        """
        Check whether Zeek exited because slips asked it to stop.

        Parameters:
        zeek: Started Zeek subprocess.

        Return:
        True if the process was terminated during normal shutdown.
        """
        return self.zeek_shutdown_requested and zeek.returncode is not None

    def _handle_zeek_process_result(
        self,
        zeek: subprocess.Popen,
        stdout: Optional[bytes],
        stderr: Optional[bytes],
        startup_status: Dict[str, Optional[str]],
    ) -> bool:
        """
        Process Zeek output and stop SLIPS when Zeek fails.

        Parameters:
        zeek: Started Zeek subprocess.
        stdout: Zeek stdout bytes.
        stderr: Zeek stderr bytes.
        startup_status: dict used to report startup errors.

        Return:
        True when Zeek exits cleanly, False when startup failed.
        """
        if self._did_zeek_stop_bc_slips_asked_it_to(zeek):
            return True

        if stdout:
            print(f"Zeek: {stdout}")

        if stderr:
            decoded_error = stderr.decode("utf-8", errors="replace").strip()
            error_message = (
                f"Zeek error. return code: {zeek.returncode} "
                f"\n{decoded_error}"
            )
            self._report_zeek_error_and_stop_slips(
                error_message, startup_status
            )
            return False

        if zeek.returncode not in (0, None):
            error_message = f"Zeek exited with return code {zeek.returncode}."
            self._report_zeek_error_and_stop_slips(
                error_message, startup_status
            )
            return False

        return True

    def _report_zeek_error_and_stop_slips(
        self,
        error_message: str,
        startup_status: Optional[Dict[str, Optional[str]]],
    ) -> None:
        """
        Store and report a Zeek failure.

        Parameters:
        error_message: Human-readable error message to print.
        startup_status: dict used to report startup errors.
        """
        if startup_status is not None:
            startup_status["error"] = error_message
        self.input.print(error_message)
        self.input.mark_input_as_failed()
        self.input.db.publish_stop()

    def shutdown_zeek_runtime(self) -> None:
        """Flush and stop this input's Zeek processes, then join monitors."""
        self.zeek_shutdown_requested = True
        self.zeek_processes.kill_all(grace_seconds=2)
        try:
            for zeek_thread in self.zeek_threads:
                zeek_thread.join(3)
        except Exception:
            pass

    def is_zeek_tabs_file(self, filepath: str) -> bool:
        """
        returns true if the given path is a zeek tab separated file
        :param filepath: full log file path with the .log extension
        """
        with open(filepath, "r") as f:
            line = f.readline()

        if "\t" in line:
            return True

        if line.startswith("#separator"):
            return True
        try:
            json.loads(line)
            return False
        except json.decoder.JSONDecodeError:
            return True
