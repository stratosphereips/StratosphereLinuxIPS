# zeek logs about SMB, logins and remote calls, read by the smb_analyzer
SMB_LOG_TYPES = (
    "smb_mapping",
    "smb_files",
    "smb_cmd",
    "ntlm",
    "dce_rpc",
)

SUPPORTED_LOGFILES = (
    "conn",
    "dns",
    "http",
    "ssl",
    "ssh",
    "dhcp",
    "ftp",
    "smtp",
    "tunnel",
    "notice",
    "files",
    "arp",
    "software",
    "weird",
    "login",
    *SMB_LOG_TYPES,
    "packet_timing",
)
