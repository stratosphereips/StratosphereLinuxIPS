import os
from typing import List, Optional

from slips_files.common.input_type import InputType
from slips_files.common.slips_utils import utils


class ZeekCommandBuilder:
    """
    Builds Zeek (or Bro) command lines based on the given configuration.
    """

    def __init__(
        self,
        zeek_or_bro: str,
        input_type: InputType,
        default_rotation_interval: str,
        enable_rotation: bool,
        tcp_inactivity_timeout: int,
        packet_filter: Optional[str] = None,
        is_lite_live_capture: bool = False,
    ):
        self.zeek_or_bro = utils.sanitize(zeek_or_bro)
        self.input_type = input_type
        # this represents the zeek default_rotation_interval parameter
        self.default_rotation_interval = utils.sanitize(
            default_rotation_interval
        )
        self.enable_rotation = enable_rotation
        self.tcp_inactivity_timeout = tcp_inactivity_timeout
        self.packet_filter = self._sanitize_packet_filter(packet_filter)
        self.is_lite_live_capture = is_lite_live_capture

    def _sanitize_zeek_target(self, pcap_or_interface: str) -> str:
        """
        Validate the Zeek target before building the command.

        Parameters:
        pcap_or_interface: PCAP path or interface name given by the user.

        Return:
        The validated PCAP path or interface name.
        """
        if self.input_type == InputType.PCAP:
            return utils.validate_safe_path(pcap_or_interface, must_exist=True)

        safe_interface = utils.sanitize(str(pcap_or_interface).strip())
        if safe_interface != str(pcap_or_interface).strip():
            raise ValueError(f"Unsafe interface argument: {pcap_or_interface}")
        return safe_interface

    def _sanitize_packet_filter(self, packet_filter: str = None) -> str:
        """
        Validate a packet filter passed to Zeek.

        Parameters:
        packet_filter: Packet filter text to validate.

        Return:
        The validated packet filter or None.
        """
        if packet_filter is None:
            return None

        packet_filter = str(packet_filter).strip()
        if any(char in packet_filter for char in ("\x00", "\n", "\r")):
            raise ValueError(f"Unsafe packet filter: {packet_filter}")
        return packet_filter

    def _get_input_parameter(self, pcap_or_interface: str) -> List[str]:
        if self.input_type == InputType.INTERFACE:
            return ["-i", pcap_or_interface]

        elif self.input_type == InputType.PCAP:
            pcap = self._get_relative_pcap_path(pcap_or_interface)
            # using a list of params instead of a str for storing the cmd
            # becaus ethe given path may contain spaces
            return ["-r", pcap]

        raise ValueError(f"Unsupported input_type: {self.input_type}")

    def _get_rotation_args(self) -> List[str]:
        # rotation is disabled unless it's an interface
        if self.input_type == InputType.INTERFACE and self.enable_rotation:
            # default_rotation_interval is how often to rotate zeek files?
            # taken from slips.yaml
            return [
                "-e",
                f"redef Log::default_rotation_interval={self.default_rotation_interval};",
            ]
        return []

    def _build_packet_filter(self, tcpdump_filter: Optional[str]) -> List[str]:
        # build packet filter
        # user-defined filter in slips.yaml
        packet_filter = (
            ["-f", self.packet_filter] if self.packet_filter else []
        )

        if tcpdump_filter:
            # no need to quote manually; just wrap in parentheses
            tcpdump_filter = f"({tcpdump_filter.strip()})"

            if packet_filter:
                # combine user-provided and tcpdump filters
                combined = f"{self.packet_filter} and {tcpdump_filter}"
                packet_filter = ["-f", combined]
            else:
                packet_filter = ["-f", tcpdump_filter]

        return packet_filter

    def _get_relative_pcap_path(self, pcap: str) -> str:
        # Find if the pcap file name was absolute or relative
        if not os.path.isabs(pcap):
            # now the given pcap is relative to slips main dir
            # slips can store the zeek logs dir either in the
            # output dir (by default in Slips/output/<filename>_<date>/zeek_files/),
            # or in any dir specified with -o
            # construct an abs path from the given path so slips can find the given pcap
            # no matter where the zeek dir is placed
            pcap = os.path.join(os.getcwd(), pcap)
        return pcap

    def build(
        self, pcap_or_interface: str, tcpdump_filter: Optional[str] = None
    ) -> List[str]:
        """
        constructs the zeek command based on the user given
        pcap/interface/packet filter/etc.
        """
        safe_target = self._sanitize_zeek_target(pcap_or_interface)
        safe_filter = self._sanitize_packet_filter(tcpdump_filter)
        bro_parameter = self._get_input_parameter(safe_target)
        rotation = self._get_rotation_args()
        packet_filter = self._build_packet_filter(safe_filter)
        # zeek loads all the scripts of a dir, or only the given script
        zeek_scripts_to_load = os.path.join(os.getcwd(), "zeek-scripts")
        if self.is_lite_live_capture:
            zeek_scripts_to_load = os.path.join(
                zeek_scripts_to_load, "lite-live.zeek"
            )

        # 'local' is removed from the command because it
        # loads policy/protocols/ssl/expiring-certs and
        # and policy/protocols/ssl/validate-certs and they have conflicts
        # with our own
        # zeek-scripts/expiring-certs and validate-certs
        # we have our own copy pf local.zeek in __load__.zeek
        command = [
            self.zeek_or_bro,
            "-C",
            *bro_parameter,
            "-e",
            f"redef tcp_inactivity_timeout={self.tcp_inactivity_timeout}mins;",
            *rotation,
            zeek_scripts_to_load,
            *packet_filter,
        ]
        return command
