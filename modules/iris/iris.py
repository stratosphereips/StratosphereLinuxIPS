import platform
import signal
from pathlib import Path


from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.ips import IPV4_LOCALHOST
from slips_files.common.abstracts.imodule import IModule
from slips_files.core.database.redis_db.redis_auth import (
    ensure_redis_password,
)
import json
import os
import subprocess
import yaml


class Iris(IModule):
    # Name: short name of the module. Do not use spaces
    name = "iris"
    description = "Global P2P module cooperating with Fides"
    authors = ["David Otta"]
    process = None
    stopFlag = False

    def init(self):
        pass

    def subscribe_to_channels(self):
        # To which channels do you want to subscribe? When a message
        # arrives on the channel the module will receive a msg
        # You can find the full list of channels at
        # slips_files/core/database/redis_db/database.py
        self.f2n = self.db.subscribe("fides2network")
        self.n2f = self.db.subscribe("network2fides")
        self.fi = self.db.subscribe("iris_internal")
        self.channels = {
            "network2fides": self.n2f,
            "fides2network": self.f2n,
            "iris_internal": self.fi,
        }

    def make_relative_path(self, executable_path, config_file_path):
        # Get the directory of the executable
        executable_dir = os.path.dirname(executable_path)

        # Calculate the relative path from executable directory to the config file
        relative_path = os.path.relpath(config_file_path, executable_dir)

        return relative_path

    def _write_runtime_config(self, config: dict) -> str:
        """
        Write the iris config slips built for this run to a 0600 file
        inside this module's output dir, so the redis password in it
        never lands in the tracked config/iris_config.yaml.

        Parameters:
            config: iris config dict to dump as yaml.

        Returns:
            path of the written runtime config.
        """
        path = self.get_module_specific_output_path("iris_config.yaml")
        fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as file:
            yaml.dump(config, file, default_flow_style=False, sort_keys=False)
        os.chmod(path, 0o600)
        return path

    def _iris_configurator(self, config_path: str, redis_port: int):
        """
        Read the user's iris config, fill in the redis and server
        settings for this run and write the result to a runtime copy.

        Parameters:
            config_path: path of the user's iris config yaml.
            redis_port: port of the redis server slips started.

        Returns:
            path of the runtime config to pass to iris, or None on error.
        """
        try:
            # Read the YAML configuration
            with open(config_path, "r") as file:
                config = yaml.safe_load(file) or {}

            wifi_interface = self.db.get_wifi_interface()
            # Ensure the Redis section exists and update the port
            config.setdefault("Redis", {})
            config["Redis"]["Port"] = redis_port
            config["Redis"]["Host"] = IPV4_LOCALHOST
            config["Redis"]["Tl2NlChannel"] = "iris_internal"
            # slips starts every redis-server with the shared requirepass,
            # so iris' go redis client needs the same password
            config["Redis"]["Password"] = ensure_redis_password()

            config.setdefault("Server", {})
            # config["Server"]["Port"] = 9010
            config["Server"]["Host"] = self.db.get_host_ip(wifi_interface)
            config["Server"]["DhtServerMode"] = "true"

            return self._write_runtime_config(config)

        except FileNotFoundError:
            # Handle the case when the file doesn't exist
            self.print("The file was not found.")
            return None
        except IOError:
            # Handle other I/O related errors (e.g., permissions issues)
            self.print("An error occurred while reading the file.")
            return None
        except Exception as e:
            # Catch any other unexpected errors
            self.print(f"An unexpected error occurred: {e}")
            return None

    def pre_main(self):
        """
        Initializations that run only once before the main() function runs in a loop
        """

        conf = ConfigParser()
        # iris is started from inside modules/iris (see cwd= below), so the
        # paths of the binary and its config have to be relative to that dir
        full_cwd = Path("modules") / "iris"
        iris_exe_path = os.path.relpath(
            conf.read_configuration(
                "global_p2p", "iris_binary", "modules/iris/iris"
            ),
            full_cwd,
        )
        if not iris_exe_path.startswith("."):
            iris_exe_path = f"./{iris_exe_path}"
        runtime_conf = self._iris_configurator(
            conf.get_iris_config_location(), self.redis_port
        )
        if runtime_conf is None:
            self.stopFlag = True
            return
        iris_conf_path = os.path.relpath(runtime_conf, full_cwd)

        command = [
            iris_exe_path,
            "--conf",
            iris_conf_path,
        ]
        # self.log_line(f'Initializing IRIS module with {command}')

        command_str = " ".join(
            f'"{arg}"' if " " in arg or '"' in arg else arg for arg in command
        )

        self.print(f"Running Iris using command: {command_str}")

        # Open the log file
        self.log_file_path = self.get_module_specific_output_path(
            "iris_logs.txt"
        )
        self.log_file = open(self.log_file_path, "w")
        self.log_file.write(f"Running Iris using command: {command_str}")

        try:
            # Start the subprocess, redirecting stdout and stderr to the same file
            self.process = subprocess.Popen(
                command,
                stdout=self.log_file,
                stderr=self.log_file,
                cwd=full_cwd,
            )
            self.print(f"Running Iris with PID: {self.process.pid}")
        except OSError as e:
            self.print(
                f"Iris Module failed to start Iris "
                f"(peercli/iris) using command: {command_str}, "
                f"generating: {e}",
                verbose=1,
                debug=3,
            )
            self.stopFlag = True
            return

    def _simplex_duplex_translator(self):
        if msg := self.get_msg("fides2network"):
            # Fides send something to the network (Iris)
            # FORWARD to Iris
            payload = json.loads(msg["data"])
            # this is the version of the iris protocol, not the slips
            # channel version, so slips should not add its own
            payload["version"] = 1
            self.db.publish(
                "iris_internal", json.dumps(payload), add_version=False
            )
            self.print(f"fides2network: {msg}")

        if msg := self.get_msg("iris_internal"):
            # Message on Iris duplex channel
            # Get the message
            type = json.loads(msg["data"])["type"]
            if "nl2tl" in type:
                # Message is from Iris addressed to Fides Module
                # FORWARD to Fides Module
                self.db.publish("network2fides", msg["data"])
                self.print(f"iris_internal: {msg}")
            # else: pass, message was just an echo from F -> I forwarding

    def is_msg_version_compatible(self, message: dict, channel: str) -> bool:
        """
        msgs in iris_internal come from the iris binary, not from slips, so
        they don't have the slips channel version. for them we check the
        version of the iris protocol instead.
        msgs of all other channels are checked the usual way.
        """
        if message and channel == "iris_internal":
            try:
                payload = json.loads(message["data"])
            except (KeyError, TypeError, ValueError):
                return False
            return self._is_msg_from_iris_to_fides(payload)
        return super().is_msg_version_compatible(message, channel)

    @staticmethod
    def _is_msg_from_iris_to_fides(payload) -> bool:
        """
        True if the given iris_internal msg uses version 1 of the iris
        protocol and its type starts with "nl2tl_" (network layer to trust
        layer). the msgs we forward to iris are echoed back to us in the same
        channel, this is how we skip them.
        """
        return (
            isinstance(payload, dict)
            and payload.get("version") == 1
            and str(payload.get("type", "")).startswith("nl2tl_")
        )

    def _check_iris_status(self):
        if self.process.poll() is None:
            return True
        self.log_file.close()
        self.iris_log_reader = open(self.log_file_path, "r")
        keywords = {"ERROR", "FATAL", "PANIC"}
        for line in self.iris_log_reader:
            if any(keyword in line for keyword in keywords):
                self.print(f"Iris says: {line}", verbose=0, debug=1)
        return False

    def main(self):
        """Main loop function"""
        if self.stopFlag:
            return True
        try:
            self._simplex_duplex_translator()
            if (
                not self._check_iris_status()
            ):  # Iris needs attention, canceled, crashing, ...
                self.print(
                    f"Iris in a critical state, stopping! \n\t "
                    f"For more info than above, please access the "
                    f"logs in {self.log_file_path}",
                    verbose=1,
                    debug=3,
                )
                return True
        except KeyboardInterrupt:
            # the only way to stop this module is by using the ctrl+c
            # so we're returning true so that Imodule wouold to call
            # shutdown_gracefully()
            return True

    def shutdown_gracefully(self):
        self.print("Iris Module terminating gracefully")
        if self.process and self.process.poll() is None:
            # process is running, killit
            self.send_sigterm(self.process.pid)

            if self.process.poll() is None:
                self.print("Iris Module terminating. wait")
                self.process.wait()

        if self.log_file is not None:
            self.log_file.close()

        self.print("Iris Module terminated gracefully")

    def send_sigterm(self, pid):
        current_platform = platform.system()
        # sanitize pid
        try:
            int(pid)
        except ValueError:
            self.print(f"Invalid PID: {pid}. PID must be an integer.")

        if current_platform == "Windows":
            # Windows: Using taskkill to terminate a process
            try:
                subprocess.run(["taskkill", "/PID", str(pid)], check=True)
                self.print(f"Sent SIGTERM to process {pid} on Windows")
            except subprocess.CalledProcessError as e:
                self.print(f"Failed to kill process {pid}: {e}")
        else:
            # Unix-like systems: Sending SIGTERM signal
            try:
                os.kill(pid, signal.SIGTERM)
                self.print(
                    f"Sent SIGTERM to process {pid} on {current_platform}"
                )
            except ProcessLookupError:
                self.print(f"Process {pid} not found.")
            except PermissionError:
                self.print(
                    f"Permission denied when trying to kill process {pid}."
                )
            except Exception as e:
                self.print(f"An error occurred: {e}")
