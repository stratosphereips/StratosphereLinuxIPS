# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
# Stratosphere Linux IPS. A machine-learning Intrusion Detection System
# Copyright (C) 2021 Sebastian Garcia

# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.

# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
# MA  02110-1301, USA.
# Contact: eldraco@gmail.com, sebastian.garcia@agents.fel.cvut.cz,
# stratosphere@aic.fel.cvut.cz

from multiprocessing.synchronize import SEM_VALUE_MAX
import json
import multiprocessing
import threading
import time
from typing import List

from multiprocessing import Process
from multiprocessing.queues import Queue as MultiprocessingQueue

from slips_files.common.idmefv2 import IDMEFv2
from slips_files.common.abstracts.icore import ICore
from slips_files.common.output_paths import get_alerts_path_inside_output_dir
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.parsers.run_profiles import (
    LITE_LIVE_WORKERS_PER_STAGE,
)
from slips_files.common.slips_utils import utils
from slips_files.common.style import (
    green,
)
from slips_files.core.evidence_logger import EvidenceLogger
from slips_files.core.helpers.notify import Notify
from slips_files.core.structures.alerts import Alert
from slips_files.core.text_formatters.evidence_formatter import (
    EvidenceFormatter,
)
from slips_files.core.evidence_handler_worker import EvidenceHandlerWorker

DEFAULT_EVIDENCE_HANDLER_WORKERS = 3
EVIDENCE_HANDLER_SHUTDOWN_GRACE_PERIOD_SECONDS = 30


# Evidence Process
class EvidenceHandler(ICore):
    name = "evidence_handler"
    description = "Processes evidence from modules and generates alerts"
    is_evidence_done_by_others = (
        EvidenceHandlerWorker.is_evidence_done_by_others
    )
    is_slips_p2p_evidence = EvidenceHandlerWorker.is_slips_p2p_evidence
    is_filtered_evidence = EvidenceHandlerWorker.is_filtered_evidence
    get_threat_level = EvidenceHandlerWorker.get_threat_level
    send_to_exporting_module = EvidenceHandlerWorker.send_to_exporting_module
    is_blocking_modules_supported = (
        EvidenceHandlerWorker.is_blocking_modules_supported
    )
    show_popup = EvidenceHandlerWorker.show_popup

    def init(
        self,
        total_processes_to_start: int = 1,
        evidence_worker_queue: MultiprocessingQueue | None = None,
        evidence_logger_q: MultiprocessingQueue | None = None,
    ) -> None:
        """Set up evidence workers and their main-owned queues.

        Parameters:
            total_processes_to_start: Expected startup announcement count.
            evidence_worker_queue: Queue shared with evidence workers.
            evidence_logger_q: Queue shared with the evidence logger.
        """
        # shared with every evidence worker this process starts, so
        # they all announce themselves against the same run-wide total
        self.total_processes_to_start = total_processes_to_start
        self.read_configuration()
        self.idmefv2 = IDMEFv2(self.logger, self.db)
        self.formatter = EvidenceFormatter(self.db, self.args)
        self.is_running_non_stop = self.db.is_running_non_stop()
        # to keep track of the number of generated evidence
        self.db.init_evidence_number()
        # thats just a tmp value, this variable will be set and used when
        # the module is stopping.
        self.last_msg_received_time = time.time()
        # we don't want the workers to subscribe to channels and
        # read from there, in that case all workers will process the same
        # msg. instead we use a queue, so that each worker processes a
        # unique msg.
        self.evidence_worker_queue = (
            evidence_worker_queue
            if evidence_worker_queue is not None
            else multiprocessing.Queue(maxsize=min(30000000, SEM_VALUE_MAX))
        )
        self.evidence_worker_child_processes: List[Process] = []

        # A thread that handing I/O to disk (writing evidence to log files)
        self.logger_stop_signal = threading.Event()
        self.evidence_logger_q = (
            evidence_logger_q
            if evidence_logger_q is not None
            else multiprocessing.Queue(maxsize=min(30000000, SEM_VALUE_MAX))
        )
        self.evidence_logger = EvidenceLogger(
            logger_stop_signal=self.logger_stop_signal,
            evidence_logger_q=self.evidence_logger_q,
            output_dir=get_alerts_path_inside_output_dir(
                self.parent_output_dir
            ),
            slips_args=self.args,
        )
        self.logger_thread = threading.Thread(
            target=self.evidence_logger.run_logger_thread,
            daemon=True,
            name="thread_that_handles_evidence_logging_to_disk",
        )
        utils.start_thread(self.logger_thread, self.db)

        conf = ConfigParser()
        self.exporting_modules_enabled = (
            conf.export_to() or conf.send_to_warden()
        )
        self.notify = None
        if self.popup_alerts:
            self.notify = Notify()
            self.notify.prepare(self.db)

    def subscribe_to_channels(self):
        self.c1 = self.db.subscribe("evidence_added")
        self.c2 = self.db.subscribe("new_blame")
        self.channels = {
            "evidence_added": self.c1,
            "new_blame": self.c2,
        }

    def read_configuration(self):
        conf = ConfigParser()
        self.width: float = conf.get_tw_width_in_seconds()
        self.detection_threshold = conf.evidence_detection_threshold()
        self.print(
            f"Detection Threshold: {self.detection_threshold} "
            f"attacks per minute "
            f"({self.detection_threshold * int(self.width) / 60} "
            f"in the current time window width)",
            2,
            0,
        )
        self.GID = conf.get_GID()
        self.UID = conf.get_UID()

        self.popup_alerts = conf.popup_alerts()
        self.detection_threshold_in_this_width = (
            conf.risk_accumulated_threat_level()
            if self.db.is_running_non_stop()
            else self.detection_threshold * self.width / 60
        )
        # In docker, disable alerts no matter what slips.yaml says
        # if IS_IN_A_DOCKER_CONTAINER:
        #     self.popup_alerts = False

    def handle_unable_to_log(self, failed_log, error=None):
        self.print(f"Error logging evidence/alert: {error}. {failed_log}.")

    def add_alert_to_json_log_file(self, alert: Alert):
        """
        Add a new alert/event line to our alerts.json file in json format.
        """
        idmef_alert: dict = self.idmefv2.convert_to_idmef_alert(alert)
        if not idmef_alert:
            self.handle_unable_to_log(alert, "Can't convert to IDMEF alert")
            return

        to_log = {
            "to_log": idmef_alert,
            "where": "alerts.json",
        }
        self.evidence_logger_q.put(to_log)

    def add_evidence_to_json_log_file(
        self,
        evidence,
        accumulated_threat_level: float = 0,
    ):
        """
        Add a new evidence line to our alerts.json file in json format.
        """
        idmef_evidence: dict = self.idmefv2.convert_to_idmef_event(evidence)
        if not idmef_evidence:
            self.handle_unable_to_log(
                evidence, "Can't convert to IDMEF evidence"
            )
            return

        try:
            idmef_evidence.update(
                {
                    "Note": json.dumps(
                        {
                            "evidence_type": str(evidence.evidence_type),
                            # this is all the uids of the flows that cause
                            # this evidence
                            "uids": evidence.uid,
                            "accumulated_threat_level": accumulated_threat_level,
                            "threat_level": str(evidence.threat_level),
                            "evidence_signal": str(evidence.evidence_signal),
                            "timewindow": evidence.timewindow.number,
                            "source_module": evidence.source_module,
                        }
                    )
                }
            )

            to_log = {
                "to_log": idmef_evidence,
                "where": "alerts.json",
            }

            self.evidence_logger_q.put(to_log)

        except KeyboardInterrupt:
            return True
        except Exception as e:
            self.handle_unable_to_log(evidence, e)

    def add_to_log_file(self, data: str):
        """
        Add a new evidence line to the alerts.log and other log files if
        logging is enabled.
        """
        to_log = {"to_log": data, "where": "alerts.log"}
        self.evidence_logger_q.put(to_log)

    def log_alert(self, alert: Alert, blocked=False):
        """
        constructs the alert descript ion from the given alert and logs it
        to alerts.log and alerts.json
        :param blocked: bool. if the ip was blocked by the blocking module,
                we should say so in alerts.log, if not, we should say that
                we generated an alert
        """
        now = utils.get_human_readable_datetime()

        alert_description = (
            f"{alert.last_flow_datetime}: Src IP {alert.profile.ip:26}. "
        )
        if blocked:
            # Add to log files that this srcip is being blocked
            alert_description += "Is blocked "
        else:
            alert_description += "Generated an alert "

        alert_description += (
            f"given enough evidence on timewindow "
            f"{alert.timewindow.number}. (real time {now})"
        )
        # log to alerts.log
        self.add_to_log_file(alert_description)
        # log to alerts.json
        self.add_alert_to_json_log_file(alert)

    def shutdown_gracefully(self):
        self.print("Stopping all workers.", log_to_logfiles_only=True)
        self.stop_evidence_workers()
        self.logger_stop_signal.set()
        self.print("Stopping the logger thread.", log_to_logfiles_only=True)
        try:
            self.logger_thread.join(
                timeout=EVIDENCE_HANDLER_SHUTDOWN_GRACE_PERIOD_SECONDS
            )
            if self.logger_thread.is_alive():
                self.print(
                    "Logger thread did not stop in time.",
                    0,
                    1,
                    log_to_logfiles_only=True,
                )
        except Exception:
            pass

        self.print("Stopping the used queues.", log_to_logfiles_only=True)
        used_queues = [
            self.evidence_worker_queue,
            self.evidence_logger_q,
        ]

        for q in used_queues:
            q.cancel_join_thread()
            q.close()
        self.print("Done shutting down gracefully.")

    def stop_evidence_workers(self) -> None:
        """Drain accepted evidence, then wait for the workers to exit.

        The queue is FIFO, so each worker finishes the accepted tasks
        before reaching its stop marker. All workers share one grace
        period so a stuck worker can't block shutdown forever; whoever
        is still running after it is killed.
        """
        for _ in self.evidence_worker_child_processes:
            self.evidence_worker_queue.put("stop")
        deadline = (
            time.monotonic() + EVIDENCE_HANDLER_SHUTDOWN_GRACE_PERIOD_SECONDS
        )
        for worker in self.evidence_worker_child_processes:
            try:
                worker.join(timeout=max(0.0, deadline - time.monotonic()))
                if worker.is_alive():
                    self.print(
                        f"Evidence worker {worker.pid} did not stop in "
                        "time. Killing it.",
                        0,
                        1,
                        log_to_logfiles_only=True,
                    )
                    worker.kill()
                    worker.join(timeout=1)
            except (OSError, ChildProcessError):
                pass

    def start_evidence_worker(self, worker_id: int = None):
        worker_name = f"evidence_handler_worker_process_{worker_id}"
        worker = EvidenceHandlerWorker(
            logger=self.logger,
            output_dir=self.parent_output_dir,
            redis_port=self.redis_port,
            termination_event=self.termination_event,
            conf=self.conf,
            ppid=self.ppid,
            slips_args=self.args,
            bloom_filters_manager=self.bloom_filters,
            name=worker_name,
            evidence_queue=self.evidence_worker_queue,
            evidence_logger_q=self.evidence_logger_q,
            notify=self.notify,
            total_processes_to_start=self.total_processes_to_start,
        )
        worker.start()
        self.evidence_worker_child_processes.append(worker)

    def should_stop(self) -> bool:
        """
        Determine whether the evidence handler can stop safely.

        Return value:
            True when shutdown was requested and no new evidence arrived
            during the grace period.
        """
        if not self.termination_event.is_set():
            return False

        # wait some extra time for new evidence to arrive
        # without this, slips has problems processing the last evidence
        # sent by some of the modules.
        if (
            time.time() - self.last_msg_received_time
            < EVIDENCE_HANDLER_SHUTDOWN_GRACE_PERIOD_SECONDS
        ):
            return False

        # the grace period passed since the last evidence with no new msgs.
        return True

    def queue_incoming_messages(self) -> bool:
        """
        Drain one message from each subscribed channel into the worker queue.

        Return value:
            True when at least one message was forwarded to a worker.
        """
        received_message = False

        if msg := self.get_msg("evidence_added"):
            self.evidence_worker_queue.put(
                {
                    "channel": "evidence_added",
                    "message": msg,
                }
            )
            received_message = True

        if msg := self.get_msg("new_blame"):
            self.evidence_worker_queue.put(
                {
                    "channel": "new_blame",
                    "message": msg,
                }
            )
            received_message = True

        if received_message:
            self.last_msg_received_time = time.time()

        return received_message

    def pre_main(self):
        if not self.db.is_running_non_stop():
            self.print(f"Using threshold: {green(self.detection_threshold)}")
        number_of_evidence_workers = (
            LITE_LIVE_WORKERS_PER_STAGE
            if self.conf.is_lite_live_capture is True
            else DEFAULT_EVIDENCE_HANDLER_WORKERS
        )
        for worker_id in range(number_of_evidence_workers):
            self.start_evidence_worker(worker_id)

    def main(self):
        while True:
            self.queue_incoming_messages()
            if self.should_stop():
                return
