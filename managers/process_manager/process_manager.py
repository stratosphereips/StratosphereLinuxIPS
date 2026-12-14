# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from multiprocessing.synchronize import SEM_VALUE_MAX
from multiprocessing import Event, Process, Queue, Semaphore
from typing import List, Set

from modules.supported_module_names import Modules

from .config_mixin import ConfigMixin
from .module_loading_mixin import ModuleLoadingMixin
from .reporting_mixin import ReportingMixin
from .shutdown_mixin import ShutdownMixin
from .startup_mixin import StartupMixin
from .web_interface_shutdown_mixin import WebInterfaceShutdownMixin


class ProcessManager(
    ReportingMixin,
    ConfigMixin,
    StartupMixin,
    ModuleLoadingMixin,
    ShutdownMixin,
    WebInterfaceShutdownMixin,
):
    """
    Responsible for starting and stopping all the slips processes and
    modules.
    Here's how the stopping of input.py and profiler.py works
    input.py
      -> realizes that no more flows are arriving
      -> puts "stop" in the profiler_queue
      -> is_input_done_event.set()
      -> waits on is_profiler_done_event

    profiler.py
      <- recvs is_input_done_event for normal input completion
      <- recvs is_input_failed_event for abnormal input failure
      -> waits/join() profiler workers

    profiler workers
      <- recvs the "stop" from the  profiler_queue
      -> exit

    profiler.py
      <- realizes that all workers exited
      -> is_profiler_done_semaphore.release()
      -> is_profiler_done_event.set()

    input.py
      <- is_profiler_done_event
      -> is_input_done.release()

    process_manager
      <- is_input_done
      <- is_profiler_done_semaphore
      -> Slips can finish shutdown
    """

    # non-detection-module processes counted alongside modules in the
    # live startup progress: main, evidence handler, profiler, input
    NUM_CORE_PROCESSES = 4

    def __init__(self, main: object) -> None:
        """
        Initialize shared process-manager state.

        Parameters:
            main: Main Slips coordinator object.
        """
        self.main = main
        # Can be used by signal handlers before startup finishes.
        self.processes: List[Process] = []
        # this is the queue that will be used by the input process
        # to pass flows to the profiler
        # Queue capacity counts items, not bytes. Preserve the existing
        # bound where supported, and respect macOS's smaller semaphore limit.
        self.profiler_queue = Queue(maxsize=min(1321528, SEM_VALUE_MAX))
        # The main process owns queues shared by child workers. If a child
        # must be killed, its queue semaphores still belong to this process
        # and can be released during final shutdown.
        self.aid_queue = Queue(maxsize=min(30000000, SEM_VALUE_MAX))
        self.evidence_worker_queue = Queue(
            maxsize=min(30000000, SEM_VALUE_MAX)
        )
        self.evidence_logger_q = Queue(maxsize=min(30000000, SEM_VALUE_MAX))
        self.termination_event = Event()
        # to make sure we only warn the user once about
        # the pending modules
        self.warning_printed_once = False
        # the evidence handler and the modules reading its output stop after
        # everything else, one stage at a time (see LATE_STOP_STAGES)
        self.evidence_handler_termination_event = Event()
        self.late_stop_events = [self.evidence_handler_termination_event]
        self.late_stop_events += [Event() for _ in self.LATE_STOP_STAGES[1:]]
        self.stopped_modules: List[str] = []

        # modules whose process exited but whose "stopped" message isn't
        # printed yet. only the web interface ends up here: its web server
        # keeps running after its module process exits, so its message is
        # printed once the server stops.
        self.modules_with_delayed_stopped_msg: Set[str] = set()

        # used to stop slips when these 2 are done
        # since the semaphore count is zero, slips.py will wait until another
        # thread (input and profiler)
        # release the semaphore. Once having the semaphore, then slips.py can
        # terminate slips.
        self.is_input_done = Semaphore(0)
        # when profiler is done processing, it releases this semaphore,
        self.is_profiler_done_semaphore = Semaphore(0)
        # is set by the profiler process to indicate that it's done so
        # input can shutdown no issue
        # now without this event, input process doesn't know that profiler
        # is still waiting for the queue to stop
        # and input stops and renders the profiler queue useless and profiler
        # cant get more lines any more!
        self.is_profiler_done_event = Event()
        self.is_profiler_done_starting_initial_workers_event = Event()
        # is set by the input process to indicate no more flows are coming
        # so profiler can safely begin shutdown/joins.
        self.is_input_done_event = Event()
        # is set by the input process when it stops because of a failure.
        self.is_input_failed_event = Event()
        self.is_slips_live_updating_event = Event()
        self.user_disabled_modules: Set[str | Modules] = set()
        self.slips_disabled_modules: Set[Modules] = set()
        self.read_config()
        self.all_children_started = False
        self.core_module_failure = False
        self.shutdown_cause = ""
        self.disabled_warning_printed = False
        # shutdown-related flags. shutdown_signal_received is the umbrella
        # "something asked Slips to stop" flag, set by any of: SIGTERM,
        # SIGHUP, SIGQUIT (sig_handler) or Ctrl-C (KeyboardInterrupt).
        # the other 3 narrow down *which* signal it was, because the
        # shutdown code (firewall/web interface prompts) behaves
        # differently depending on the cause:
        #  - sigterm_received: the signal was specifically SIGTERM (as
        #    opposed to SIGHUP/SIGQUIT), treated as an unattended/service
        #    shutdown that should skip interactive prompts.
        #  - keyboard_interrupt_received: the user pressed Ctrl-C in the
        #    main loop, treated like a normal completion since a human is
        #    present to answer prompts.
        #  - force_shutdown_requested: the user pressed Ctrl-C *again*
        #    while Slips was already shutting down, requesting an
        #    immediate, no-prompt cleanup.
        self.sigterm_received = False
        self.shutdown_signal_received = False
        self.web_interface_shutdown = False
        self.keyboard_interrupt_received = False
        self.force_shutdown_requested = False
        # value at which the shutdown stops waiting for the
        # modules and kills them. there's no deadline until the shutdown
        # starts. see _get_seconds_left_to_shutdown()
        self.shutdown_deadline = float("inf")
        # event id -> (thread setting that event, errors it raised)
        self._stop_event_setter_threads = {}
        # total number of detection modules plus core processes (main,
        # evidence handler, profiler, input) slips is starting, used to
        # show live "x/total" progress as each one announces itself.
        # set for real by set_total_processes_to_start() once slips
        # knows whether detection modules will be loaded at all.
        self.total_processes_to_start = self.NUM_CORE_PROCESSES
