#!/usr/bin/env python3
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

from __future__ import print_function

import multiprocessing
import os
import sys
import warnings

# Must be set before importing anything from Slips: class-level locks and
# shared values (e.g. in Output) are created at import time, and only
# spawn-style ones can be reopened by a spawned child. Children get only
# picklable config and build their own resources, so every OS uses the same
# start method.
multiprocessing.set_start_method("spawn", force=True)

# this import has to come after set_start_method() above
from managers.process_manager.instance_control import (  # noqa: E402
    handle_instance_command,
)

# Ignore warnings on CPU from tensorflow
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"
# Ignore warnings in general
warnings.filterwarnings("ignore")


####################
# Main
####################
if __name__ == "__main__":
    if sys.version_info[0] < 3:
        sys.exit("Slips can only run on python3+ .. Stopping.")

    status = handle_instance_command(sys.argv[1:])
    if status is not None:
        sys.exit(status)

    from managers.process_manager.saved_run_viewer import handle_view_command

    # --view only shows the web interface of a saved run, so it is handled
    # here, before the rest of slips starts
    status = handle_view_command(sys.argv[1:])
    if status is not None:
        sys.exit(status)

    from slips.main import Main
    from slips.daemon import Daemon

    slips = Main()

    if slips.args.daemon:
        print("Slips daemon starting..", flush=True)
        Daemon(slips).start()
    else:
        # interactive mode
        slips.start()
