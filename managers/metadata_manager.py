# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import subprocess
import psutil
import sys
import os
import shutil
import json
import yaml
from typing import (
    Tuple,
    Set,
)

from modules.supported_module_names import Modules
from slips_files.common.parsers.analysis_config import (
    build_isolated_analysis_config,
    is_isolated_run,
)
from slips_files.common.parsers.arg_parser import get_auto_web_port
from slips_files.common.slips_utils import utils
from slips_files.common.style import header_line


class MetadataManager:
    def __init__(self, main):
        self.main = main
        self.enable_metadata = self.main.conf.enable_metadata()

    def _is_metadata_enabled(self) -> bool:
        """
        Isolated runs always keep metadata, whatever slips.yaml says.

        Returns:
            True when the metadata dir should be written.
        """
        return self.enable_metadata or is_isolated_run()

    def get_pid_using_port(self, port):
        """
        Returns the PID of the process using the given port or
        False if no process is using it
        """
        port = int(port)
        for conn in psutil.net_connections():
            if conn.laddr.port == port:
                return psutil.Process(conn.pid).pid  # .name()
        return None

    def _create_metadata_dir(self) -> str:
        """
        Create output/metadata/ if it doesn't exist yet.

        Returns:
            The path of the metadata dir.
        """
        metadata_dir = os.path.join(self.main.args.output, "metadata")
        os.makedirs(metadata_dir, exist_ok=True)
        return metadata_dir

    def _write_isolated_run_config(self, captured_config: str) -> None:
        """
        Replace the config copy with the settings of this isolated run.
        Some are overridden in memory, so they differ from the original
        .yaml file, which stays unchanged.

        Parameters:
            captured_config: Path of the config copy in the metadata dir.
        """
        effective_config = build_isolated_analysis_config(
            self.main.conf.config, self.main.args.output
        )
        with open(captured_config, "w", encoding="utf-8") as target:
            yaml.safe_dump(effective_config, target, sort_keys=False)

    def _write_web_port(self, captured_config: str) -> None:
        """
        Record the web interface port that was actually used.

        Parameters:
            captured_config: Path of the config copy in the metadata dir.
        """
        with open(captured_config, encoding="utf-8") as source:
            config = yaml.safe_load(source) or {}
        web_settings = config.get("web_interface") or {}
        web_settings["port"] = self.main.conf.web_interface_port
        config["web_interface"] = web_settings

        with open(captured_config, "w", encoding="utf-8") as target:
            yaml.safe_dump(config, target, sort_keys=False)

    def _copy_config(self, metadata_dir: str) -> None:
        """
        Copy the config used by this run into the metadata dir.

        Parameters:
            metadata_dir: The metadata dir.
        """
        config_file = self.main.args.config or "config/slips.yaml"
        shutil.copy(config_file, metadata_dir)
        captured_config = os.path.join(
            metadata_dir, os.path.basename(config_file)
        )

        # isolated run: -m with -o and -f, to analyze a file while another
        # instance analyzes an interface. Not isolated without -m.
        if is_isolated_run():
            self._write_isolated_run_config(captured_config)

        if (
            isinstance(getattr(self.main.args, "web_port", None), int)
            or get_auto_web_port() is not None
        ):
            self._write_web_port(captured_config)

    def _copy_whitelist(self, metadata_dir: str) -> None:
        """
        Copy whitelist.conf into the metadata dir, if it exists.

        Parameters:
            metadata_dir: The metadata dir.
        """
        whitelist = self.main.conf.local_whitelist_path()
        if os.path.isfile(whitelist):
            shutil.copy(whitelist, metadata_dir)

    def _write_info_file(self, metadata_dir: str) -> str:
        """
        Write info.txt (version, input, commit, command, start date).

        Parameters:
            metadata_dir: The metadata dir.

        Returns:
            The path of info.txt.
        """
        info_path = os.path.join(metadata_dir, "info.txt")
        now = utils.get_human_readable_datetime()
        cmd = " ".join(sys.argv)
        with open(info_path, "w") as f:
            f.write(
                f"Slips version: {self.main.version}\n"
                f"File: {self.main.input_information}\n"
                f"Branch: {self.main.db.get_branch()}\n"
                f"Commit: {self.main.db.get_commit()}\n"
                f"Command: {cmd}\n"
                f"Slips start date: {now}\n"
            )
            if hasattr(self.main, "zeek_bro"):
                f.write(f"Zeek version: {self.main.db.get_zeek_version()}\n")
        return info_path

    def _add_metadata(self):
        """
        Create a metadata dir output/metadata/ that has a copy of
        slips.yaml, whitelist.conf, current commit and date
        """
        metadata_dir = self._create_metadata_dir()
        self._copy_config(metadata_dir)
        self._copy_whitelist(metadata_dir)
        self.info_path = self._write_info_file(metadata_dir)
        self.main.print(header_line("Metadata", metadata_dir))
        return self.info_path

    def set_analysis_end_date(self, end_date):
        """
        Add the analysis end date to the metadata file and
        the db for the web interface to display
        """
        if not self._is_metadata_enabled():
            return

        end_date = utils.convert_ts_format(end_date, utils.alerts_format)
        self.main.db.set_input_metadata({"analysis_end": end_date})

        # add slips end date in the metadata dir
        try:
            with open(self.info_path, "a") as f:
                f.write(f"Slips end date: {end_date}\n")
        except (NameError, AttributeError):
            pass
        return end_date

    def get_zeek_version(self) -> str:
        """
        Get the version of zeek/bro used if zeek is used. (e.g. in pcaps
        and interface)
        """
        if not self.main.zeek_bro:
            return

        cmd = [self.main.zeek_bro, "--version"]
        version = subprocess.check_output(cmd).decode()
        return version.split("version ")[1]

    def set_input_metadata(self):
        """
        save info about name, size, analysis start date, and used interface
         in the db
        """
        now = utils.get_human_readable_datetime()
        (
            user_disabled_modules,
            slips_disabled_modules,
        ) = self.main.proc_man.get_disabled_modules()
        disabled_modules: Set[str | Modules] = (
            user_disabled_modules | slips_disabled_modules
        )
        disabled_modules_list = [
            module.value if isinstance(module, Modules) else str(module)
            for module in disabled_modules
        ]
        self.main.proc_man.user_disabled_modules = user_disabled_modules
        self.main.proc_man.slips_disabled_modules = slips_disabled_modules
        info = {
            "slips_version": self.main.version,
            "name": self.main.input_information,
            "analysis_start": now,
            "disabled_modules": json.dumps(disabled_modules_list),
            "output_dir": self.main.args.output,
            "input_type": self.main.input_type,
            "evidence_detection_threshold": self.main.conf.evidence_detection_threshold(),
        }
        if self.main.args.interface or self.main.args.access_point:
            info.update(
                {
                    "interface": ",".join(
                        utils.get_all_interfaces(self.main.args)
                    )
                }
            )

        zeek_dir = self.main.db.get_zeek_output_dir()
        if isinstance(zeek_dir, str) and zeek_dir:
            info.update({"zeek_dir": zeek_dir})

        if hasattr(self.main, "zeek_bro") and self.main.zeek_bro:
            info.update({"zeek_version": self.get_zeek_version()})

        size_in_mb = "-"
        if self.main.args.filepath not in (False, None) and os.path.exists(
            self.main.args.filepath
        ):
            size = os.stat(self.main.args.filepath).st_size
            size_in_mb = float(size) / (1024 * 1024)
            size_in_mb = format(float(size_in_mb), ".2f")

        info.update(
            {
                "size_in_MB": size_in_mb,
            }
        )
        # analysis end date will be set in shutdown_gracefully
        # file(pcap,netflow, etc.) start date will be set in
        self.main.db.set_input_metadata(info)

    def update_slips_stats_in_the_db(self) -> Tuple[int, Set[str]]:
        """
        updates the number of processed ips, slips internal time,
         and modified tws so far in the db
        """
        slips_internal_time = float(self.main.db.get_slips_internal_time()) + 1

        # Get the amount of modified profiles since we last checked
        # this is the modification time of the last timewindow
        last_modified_tw_time: float
        (
            modified_profiles,
            last_modified_tw_time,
        ) = self.main.db.get_modified_profiles_since(slips_internal_time)
        modified_ips_in_the_last_tw = len(modified_profiles)
        self.main.db.set_input_metadata(
            {"modified_ips_in_the_last_tw": modified_ips_in_the_last_tw}
        )
        # last_modified_tw_time is 0 the moment we start slips
        # or if we don't have modified tw since the last slips_internal_time
        if last_modified_tw_time != 0:
            self.main.db.set_slips_internal_time(last_modified_tw_time)

        return modified_ips_in_the_last_tw, modified_profiles

    def add_metadata_if_enabled(self):
        if not self._is_metadata_enabled():
            return
        self.info_path = self._add_metadata()
