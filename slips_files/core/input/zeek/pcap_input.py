# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only

from slips_files.common.abstracts.iinput_handler import IInputHandler
from slips_files.common.style import header_line
from slips_files.core.input.observer_manager import InputObserver
from slips_files.core.input.zeek.utils.zeek_file_remover import ZeekFileRemover


class PcapInput(IInputHandler):
    def __init__(self, input_process):
        super().__init__(input_process)
        self.db = self.input.db
        self.observer = InputObserver(self.input)
        self.file_remover = ZeekFileRemover(self.input, self.input.zeek_utils)

    def run(self):
        """
        runs when slips is given a pcap with -f
        """
        zeek_dir: str = self.input.zeek_utils.create_zeek_output_dir()
        self.input.print(header_line("Zeek Logs", zeek_dir))
        if self.input.is_running_non_stop:
            self.file_remover.start()

        # a pcap normally stops earlier, once zeek exits and its logs are
        # fully read. this timeout only stops slips if zeek gets stuck.
        # it's long because zeek can be slow to write its first lines on a
        # busy machine.
        self.input.bro_timeout = 120
        if not self.input.zeek_utils.init_zeek_and_start_the_zeek_thread(
            self.observer, zeek_dir, self.input.given_path
        ):
            return False

        self.input.lines = self.input.zeek_utils.read_zeek_files()

        return True

    def shutdown_gracefully(self):
        self.observer.stop()
        self.file_remover.shutdown_gracefully()
        self.input.zeek_utils.shutdown_zeek_runtime()
        self.input.zeek_utils.close_all_handles()

        self.input.mark_self_as_done_processing()
        return True
