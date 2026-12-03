# SMB behavior detection

The `smb_analyzer` module looks for suspicious use of Windows file sharing and
remote administration.

- It only reads Zeek logs. It never looks inside files or packet contents.
- It has no list of bad IPs, domains or malware names.
- It works on live traffic, PCAP files and existing Zeek folders.
- Every evidence blames the client that started the connection, and names the
  server and the connections that caused it.

## What it detects

The numbers below are the defaults.

| Evidence | Raised when | Threat / confidence |
| --- | --- | --- |
| `SMB_SCAN` | A client tries to connect to 20 SMB servers (port 139 or 445) in 60 seconds, and at least 80% of the connections fail. | Medium / 0.85 |
| `SMB_SHARE_SWEEP` | A client opens shares on 8 servers, or 10 different share names, in 60 seconds. | Medium / 0.80 |
| `SMB_SHARE_IP_MISMATCH` | The IP written in the share path isn't the IP the client is connected to. Reported the first time it happens. | Low / 0.90 |
| `SMB_SHARE_PATH_MISMATCH` | The same IP written in the share path is sent to 3 different servers in 60 seconds. | Medium / 0.75 |
| `SMB_SUSPECTED_PROPAGATION` | The mismatch above, together with connections to, or shares on, 20 servers, or a recent confirmed SMB scan. | High / 0.90 |
| `SMB_EXTERNAL_CONNECTION` | SMB is used with a public IP that isn't in `external_allowed_networks`. A connection attempt alone isn't enough. | Low / 0.80 |
| `SMB_LARGE_CONNECTION` | One SMB connection sends or receives 4 MiB or more. | Info / 0.95 |
| `SMB_LARGE_FILE` | A client reads, writes or closes a file of 100 MiB or more. | Info / 0.80 |
| `SMB_SUSPICIOUS_UPLOAD` | A client sends 4 MiB or more over SMB, and it recently scanned or keeps sending a mismatched share path. | High / 0.85 |
| `SMB_REMOTE_EXECUTION` | A client writes a program file to an admin share, then asks the same server to create or start a service within 15 minutes. | High / 0.85 |
| `SMB_PASSWORD_GUESSING` | 10 connections with a failed login in 60 seconds. | Medium / 0.85 |
| `SMB_PASSWORD_SPRAYING` | The failed logins above use 5 or more accounts, or hit 5 or more servers. | High / 0.85 |
| `SMB_RAPID_FILE_CHANGES` | A client writes, renames or deletes 30 different files in 60 seconds. | Medium / 0.80 |
| `SMB_RANSOMWARE_BEHAVIOR` | A client renames 20 different files, and writes or deletes 10 different files, in 60 seconds. | High / 0.85 |

The general port scan detector keeps working next to this module.

## Threat level and confidence

- **Threat level** says how serious the behavior is.
  - Copying a big file is only informational.
  - Scanning followed by a big upload, or a program written then started as a
    service, is high.
- **Confidence** says how clearly the logs show the behavior. It is not the
  chance that the client is infected, or that an attack worked.
- Things that can look like an attack but may be normal:
  - Backups and admin work also change many files.
  - NAT, or a server with several IPs, can cause one share IP mismatch.
- Opening `IPC$` once is normal Windows behavior and raises nothing.

## Change or silence a detection

| What you want | Where |
| --- | --- |
| Change the threat level or confidence of one evidence | `smb_analyzer.rules` in `config/slips.yaml` |
| Turn one evidence off | `DisabledAlerts.disabled_detections` in `config/slips.yaml`. This is the only place to turn a detection off. |
| Ignore known, allowed activity | `config/whitelist.conf` |
| Allow SMB to a known public server | `smb_analyzer.external_allowed_networks`. Only silences `SMB_EXTERNAL_CONNECTION`. |

## Share path IP mismatch

A client connects to `192.168.1.135` but asks for the share
`\\192.168.56.20\IPC$`.

- The client only talked to `192.168.1.135`. The other IP is just text inside
  the request.
- This is suspicious because malware can reuse one hardcoded share path against
  many servers.
- `SMB_SHARE_IP_MISMATCH` reports it right away.
- `SMB_SHARE_PATH_MISMATCH` waits until the same path IP is used with
  `mismatch_min_hosts` different servers.
- Paths with a server name instead of an IP are not compared, and no DNS
  lookups are done.
- See Microsoft's
  [SMB2 share connection specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/decadb64-9619-46e5-8892-c634213396d2).

## Scans that keep growing

`SMB_SCAN` and `SMB_SHARE_SWEEP` use the shared
[scan progress rules](scan_progress.md).

- The confidence in the settings is only the starting value.
- With the default settings:

| Detection | Confidence 0.95 | Confidence 1.0 |
| --- | --- | --- |
| `SMB_SCAN` | 40 servers, 90% of the connections failed | 200 servers, 95% of the connections failed |
| `SMB_SHARE_SWEEP` | 20 servers or 20 share names | 100 servers or 100 share names |

- For a scan, a connection only counts as failed here if Slips saw it start.
- Once confidence reaches 1.0, Slips stops keeping every server or share. It
  keeps a small count and the last 20 connection IDs.
- After that, a new evidence is raised near 1,000, 10,000, and so on.
- Tracking starts again after `cooldown_seconds` without new activity.
- All other SMB detections keep their configured confidence.

## Logs it needs

- `conn.log`, `smb_mapping.log`, `smb_files.log`, `smb_cmd.log`, `ntlm.log`
  and `dce_rpc.log`, as JSON or tab separated.
- When Slips runs Zeek, it loads `zeek-scripts/smb-logging.zeek`, which adds:
  - the real time of each file operation
  - an ID per open file, so renaming one file many times counts as one file
  - at most one read and one write line per open file, plus the close
  - failed logins in `smb_cmd.log`. Other SMB commands are left out.
- `log_file_operations` and `log_authentication_failures` turn these extras off.
- They are also off when the module doesn't run: `smb_analyzer.enabled` is
  anything other than `true` (leaving the whole option out counts as `true`),
  or `smb_analyzer` is listed in `modules.disable`.

## What it can't see

- SMB encryption, unsupported commands, lost packets and changes made directly
  on the server.
- Whether a write, rename or delete really succeeded.
- Whether a requested service really ran.
- A failed login only counts when NTLM says it failed, or the reply status is
  listed in `authentication_failure_statuses`. "Access denied" and unfinished
  logins don't count.
- One connection counts as one failed login, even if both `ntlm.log` and
  `smb_cmd.log` report it, or it tried several passwords.
- Passwords are never visible, so Slips can't prove one password was reused.

## Settings and limits

Every setting is explained next to its value in `config/slips.yaml`.

- All time settings use the time in the capture, so old PCAPs work the same.
- There is no training period.
- `cooldown_seconds` stops the same evidence from repeating too often.
- The `max_*` settings limit memory use.
  - When a limit is reached, the oldest information is forgotten and Slips
    prints a warning.
  - This can make it miss detections. Saved flows are not deleted.
- The module adds no Redis keys. After a restart it starts counting from zero.

## Zeek documentation

- [SMB fields](https://docs.zeek.org/en/current/scripts/base/protocols/smb/main.zeek.html)
- [NTLM fields](https://docs.zeek.org/en/current/scripts/base/protocols/ntlm/main.zeek.html)
- [DCE-RPC fields](https://docs.zeek.org/en/current/scripts/base/protocols/dce-rpc/main.zeek.html)
