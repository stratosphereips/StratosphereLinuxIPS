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
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
# Contact: eldraco@gmail.com, sebastian.garcia@agents.fel.cvut.cz, stratosphere@aic.fel.cvut.cz

import os
import json
import time
from watchdog.events import RegexMatchingEventHandler


class FileEventHandler(RegexMatchingEventHandler):
    REGEX = [r".*\.log$"]

    def __init__(self, dir_to_monitor, db, pcap_or_interface):
        super().__init__(regexes=self.REGEX)
        self.dir_to_monitor = dir_to_monitor
        # name of the pcap or interface zeek is monitoring
        self.pcap_or_interface = pcap_or_interface
        self.db = db

    def on_created(self, event):
        """this will be triggered everytime zeek creates a log file"""
        filename, ext = os.path.splitext(event.src_path)
        if "log" in ext:
            self.db.add_zeek_file(filename + ext, self.pcap_or_interface)

    def is_zeek_log_rename(self, src_path: str, dest_path: str) -> bool:
        """
        Checks if a rename moved a .log file to another .log file, both
        inside the zeek dir. Used to ignore renames of unrelated files.

        Parameters:
            src_path: the old path of the renamed file.
            dest_path: the new path of the renamed file.

        Return value:
            True if both paths are .log files inside the zeek dir.
        """
        source = os.path.abspath(src_path)
        destination = os.path.abspath(dest_path)
        zeek_dir = os.path.abspath(self.dir_to_monitor)
        if not source.endswith(".log") or not destination.endswith(".log"):
            return False
        return (
            os.path.commonpath((zeek_dir, source)) == zeek_dir
            and os.path.commonpath((zeek_dir, destination)) == zeek_dir
        )

    def on_moved(self, event) -> None:
        """
        Called by watchdog when a file is renamed. Zeek renames its logs
        when it rotates them, so input.py is told to switch to the new
        files.
        Renames of anything that isn't a zeek log inside the zeek dir are
        ignored.

        Parameters:
            event: has the old and the new path of the renamed file.
        """
        if not self.is_zeek_log_rename(event.src_path, event.dest_path):
            return
        # tell input.py to change open handles
        if event.dest_path != "True":
            to_send = {"old_file": event.dest_path, "new_file": event.src_path}
            to_send = json.dumps(to_send)
            self.db.publish("remove_old_files", to_send)

            # give inputProc.py time to close the handle or delete the file
            time.sleep(1)

    def on_modified(self, event):
        """
        this will be triggered everytime zeek modifies a log file
        """
        # we only need to know modifications to reporter.log,
        # so if zeek receives a termination signal,
        # slips would know about it
        filename, ext = os.path.splitext(event.src_path)

        if "reporter" in filename:
            # check if it's a termination signal
            # get the exact file name (a ts is appended to it)
            for file in os.listdir(self.dir_to_monitor):
                if "reporter" not in file:
                    continue
                with open(os.path.join(self.dir_to_monitor, file), "r") as f:
                    while line := f.readline():
                        if "termination" in line:
                            # tell slips to terminate
                            self.db.publish_stop()
                            break
