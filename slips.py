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


def run_command_that_skips_slips_startup(arguments: list[str]) -> int | None:
    """
    Runs the commands that do their job and exit, without starting a new
    slips run.

    We check for them first, before the config, logs and Redis
    are set up, because a normal start would create a new capture and
    output folder, which these commands must not do.

    The commands are:
        --list-instances: prints the slips instances that are running.
        --stop [PID|all]: stops one or all running instances.
        --restart [PID]: stops a running daemon and starts it again.
        --view <output folder>: opens the web interface for the results
            of a run that was already saved, without analyzing anything.

    Parameters:
        arguments: the command line arguments, without the program name.

    Returns:
        The exit code of the command that ran, so slips.py can exit with
        it. None if none of these commands was given, which means this is
        a normal slips run and startup should continue.
    """
    exit_code = handle_instance_command(arguments)
    if exit_code is not None:
        return exit_code

    from managers.process_manager.saved_run_viewer import handle_view_command

    return handle_view_command(arguments)


def start_slips() -> None:
    """
    Starts slips as a daemon if the user asked for one, and in the
    terminal otherwise.
    """
    from slips.main import Main
    from slips.daemon import Daemon

    slips = Main()
    if slips.args.daemon:
        print("Slips daemon starting..", flush=True)
        Daemon(slips).start()
    else:
        slips.start()


if __name__ == "__main__":
    exit_code = run_command_that_skips_slips_startup(sys.argv[1:])
    if exit_code is not None:
        sys.exit(exit_code)

    start_slips()
