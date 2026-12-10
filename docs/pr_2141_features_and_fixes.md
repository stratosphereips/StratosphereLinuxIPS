# PR #2141 — Features and fixes explained

- This page lists what [PR #2141: Cross-platform native Slips for macOS, Linux, and Raspberry Pi](https://github.com/stratosphereips/StratosphereLinuxIPS/pull/2141) added to Slips and what it fixed, grouped by area.
- Each section ends with links to the docs that have the details.

## Contents

- [Defaults worth knowing](#defaults-worth-knowing)
- [Running, stopping and reopening Slips](#running-stopping-and-reopening-slips)
- [macOS, Linux and Raspberry Pi](#macos-linux-and-raspberry-pi)
- [Network changes and device identity](#network-changes-and-device-identity)
- [History and storage](#history-and-storage)
- [Web interface](#web-interface)
- [Reviews, scores and whitelists](#reviews-scores-and-whitelists)
- [P2P communication and trust](#p2p-communication-and-trust)
- [P2P network catch-up](#p2p-network-catch-up)
- [SMB detection](#smb-detection)
- [Beaconing and packet timing](#beaconing-and-packet-timing)
- [Service anomaly detection](#service-anomaly-detection)
- [HTTP, TLS and machine learning](#http-tls-and-machine-learning)
- [Scan detection](#scan-detection)
- [Other false positive fixes](#other-false-positive-fixes)
- [Threat intelligence and integrations](#threat-intelligence-and-integrations)
- [After you upgrade](#after-you-upgrade)

## Defaults worth knowing

These are the defaults in `config/slips.yaml`:

| Feature | Default |
| --- | --- |
| SMB detection (`smb_analyzer`) | On. |
| Beaconing detection (`beacon_detector`) | On. The old `rnn_cc_detection` module is off (it is listed in `modules.disable`). |
| Packet timing inside one TCP connection | On (`beacon_detector.packet_timing.enabled: true`). |
| Service anomaly detection (`service_anomaly_detector`) | On. It only reports after its training time and enough connections. |
| Local P2P | Off (`local_p2p.use_p2p: False`). |
| P2P network catch-up | On (`local_p2p.catch_up.enabled: true`). It only works when local P2P is on. |
| Firewall blocks asked for by catch-up | On (`local_p2p.catch_up.protection.enabled: true`). They only work when firewall blocking is already running. |

- Your own config file can have other values.
- The sections below describe each feature. They are not all on in every run.

## Running, stopping and reopening Slips

| Option | What it does |
| --- | --- |
| `--list-instances` | Lists the running Slips instances of every Slips directory on this computer: PID, mode, web port, input, output folder and Slips directory. |
| `--stop`, `--stop PID`, `--stop all` | Stops the only running instance, one chosen instance, or all instances of this Slips directory, with their workers. It replaces `-S`. |
| `--restart`, `--restart PID` | Stops a daemon, waits for its workers to finish, and starts it again with its original arguments. |
| `--web-port PORT` | Uses this web interface port for one run, instead of `web_interface.port`. |
| `--view OUTPUT` | Opens the web interface of a saved output folder without analyzing it again. Add `-D` to run it in the background. |
| `--keep-history` | Keeps the alerts, evidence and web history of the previous live run in the same output folder. |

- `--list-instances` no longer shows a module worker as a separate Slips instance on Linux.
- `--view` does not start capture, Zeek, the detection modules, P2P or blocking.
- `--view` starts its own Redis from the saved copy, so it never reads the data of another running analysis.
- `--view` uses the web port of the original run when that port was saved. If the port is busy, it stops with an error. Choose another port with `--web-port`.
- `--keep-history` also works on the first start. When there is no `flows.sqlite` yet, Slips starts fresh.
- A restart with `--keep-history` no longer fails because Slips took its own stop or restart command for a second run. Two real runs on the same history are still refused.
- A PCAP can be analyzed next to a live capture with the same `-c` config file. Slips keeps the data of the two runs separate by itself.
- A daemon that needs longer to start is reported as still starting, with the paths of its logs. It is not reported as failed.

Details:

- [Find, stop and restart running instances](usage.md#find-stop-and-restart-running-instances)
- [Analyze a PCAP while a live capture is running](usage.md#analyze-a-pcap-while-a-live-capture-is-running)
- [Keep detections across a live-interface restart](usage.md#keep-detections-across-a-live-interface-restart)
- [Reopen a saved run's webpage](usage.md#reopen-a-saved-runs-webpage)

## macOS, Linux and Raspberry Pi

- Slips now runs natively on macOS, including Apple Silicon. Linux and ARM64 Raspberry Pi are still supported.
- Startup errors on macOS are fixed, and so are cases where the main loop of Slips stopped responding.
- Input from stdin works on all of them:
  - Zeek, Argus and Suricata lines are recognized, also when a local folder has the same name as the format.
  - The end of the input ends the run normally.
- NetFlow input: the output of nfdump is read in a fixed CSV format, and its numbers are converted correctly.
- Argus and stdin input can find the local network without a capture interface.
- Shutdown with Ctrl-C, `--stop` or a kill signal finishes in a limited time. It does not wait forever.
- Workers stop on their own when their main Slips process is gone. So an old worker can't take the traffic of a restarted run.
- Slips only stops the Zeek processes that it started itself.
- The web interface of a run stops with that run.
- Slips does not ask for firewall permissions at exit when blocking was never enabled.
- Blocking on macOS (`-p`, needs root) uses Slips' own Packet Filter anchor, `com.apple/slips`. Your other firewall rules are not touched.
- The Redis PID files are written in a place where a normal user can write.
- Pop-up alerts (`detection.popup_alerts`) work on macOS.
- Empty feeds, bad domain data and Redis errors no longer cause more errors during startup or shutdown.

Details: [installation on macOS](installation.md#macos-hosts), [usage](usage.md).

## Network changes and device identity

Network changes:

- While Slips monitors an interface on Linux or macOS, it reads the network of that interface: connection state, IPv4 and IPv6 addresses, subnet, router, DNS servers and network name.
- A missing router or DNS server no longer crashes this.
- A network is recognized by its router and its subnet, not only by its private range. So two networks that both use `192.168.1.x` are not mixed.
- A flow that is processed late is checked against the network it was captured on, not against the network of now.
- With `web_interface.bind: interface`, the web server starts again on the new address when the IP of the interface changes.
- You can give a network a name in the web interface. The name is saved for later visits to that network.

Device identity:

- What Slips learns about a host (names, MAC address, vendor, DNS names, networks) is saved in `hosts.sqlite`.
  - On an interface, it is kept after Redis forgets the host, after a restart and after a network change.
  - The work is done in the background, not while flows are saved.
- Addresses of one device, IPv4 and IPv6, are shown as one device when Slips has proof that they belong together.
- The score of a grouped device is the score of one of its addresses. The scores of its addresses are not added up.
- A public IP is never made part of a device because it was seen with the MAC of the router.
- When several hosts share a MAC and Slips can't tell them apart, they stay separate.
- The names and notes that you give a device stay with it across runs and address changes.
- A private IP that is later used by another device does not get the name of the old device.
- A DNS or mDNS name is only given to the address that the answer describes, not to the host that asked.
- `zeek-scripts/mdns-identity.zeek` records which name owns each address in mDNS answers.
- The web interface shows saved clues about a host apart from the traffic seen on the current network. A saved network, for example eduroam, does not mean that the computer is connected to it now.
- A country is only shown for public IPs.

Details: [live network changes](web_interface.md#live-network-changes), [permanent host profiles](web_interface.md#permanent-host-profiles).

## History and storage

- Only runs on an interface delete old data. PCAPs and log files keep everything.
- Alerts, evidence and reviews stay after their flows are deleted.
- Old flows are deleted by age and by size, in small steps. Flows that are linked to evidence are kept longer.
- Old alerts, evidence and reviews are moved to monthly archive files in `databases/archives/`.
  - A record is copied to the archive before it is removed from the active database.
  - A move that was interrupted continues later. Nothing is lost.
- Default limits for alerts and evidence:

| What | Default | Setting in `detection_history` |
| --- | --- | --- |
| Time in the active database | 90 days | `active_days` |
| Size of the active database | 2048 MB | `max_active_size_mb` |
| Size of all archives together | 4096 MB | `max_archive_size_mb` |
| Time an archive is kept after its last write | 30 days | `archive_retention_days` |

- The size limits are soft. Recent records are never moved or deleted early because of the size.
- Archives can be opened in the web interface. They are read-only.
- Slips logs and the log of the web server are rotated when they reach `detection_history.log_max_size_mb`.
- A database file can stay large after a cleanup, because SQLite uses the freed space again. This does not mean that the cleanup failed.
- The beaconing, ARP and service anomaly detections save what they learned, with limits on age and size. So a restart does not lose it.
- Old web interface metrics, temporary host data and P2P reputation rows are cleaned up too.
- When a flow is gone from the database, the evidence page tries to read it from the Zeek logs of the run. When the Zeek logs are gone too, the page says that the data is missing.
- The list of hosts is built again from the kept alerts and evidence when it is missing. Host filters still find evidence after its flows are deleted.
- Cleanup and archiving work in small steps, so they do not slow down the capture.
- Flows, logs, saved Redis databases and the saved data of modules also use disk space.

Details: [How Slips forgets the past](data_retention.md), [detection history archives](web_interface.md#detection-history-archives).

## Web interface

This section only lists what you can't guess from the page.

| Topic | What changed |
| --- | --- |
| **Current network only** | On by default in a live capture. It shows the activity on the network the computer is connected to now, including earlier visits to that network inside the chosen time range. |
| **This connection** time range | Shows only the activity since the computer last connected to this network. |
| End of a time range | For a live run it is the current time. For a PCAP or a log file it is the newest timestamp in the data. So an old capture is not hidden because of its dates. |
| Counts in grouped tables | One row of a table grouped by device can hold many evidence. The counts say if they count groups or evidence. |
| Login | You stay logged in after Slips or the browser restarts. Each Slips installation has its own cookie, so two installations on different `localhost` ports do not log each other out. |
| Saved filters | Sorting, grouping and time range are remembered for each analysis. A new PCAP on the same web port does not get the filters of the old one. |
| Time windows | The page does not show time window numbers such as `timewindow1`. The saved data still has them. |
| Flow labels | A flow label is only shown when you gave Slips a label for the input. |
| Configuration tab | Shows the settings the run started with, not later changes to the config file. |
| Logs tab | Shows messages from `slips.log` and `errors.log` of the current run by default. Older runs of the same output folder can be chosen. Repeated startup and statistics lines are left out. |
| Overview | CPU and memory of the whole computer are shown apart from the CPU and memory of this Slips run. The run includes its Zeek and Redis processes. |
| Whitelisted evidence | Hidden by default. It can be shown, with the reason why it was left out. |
| Public IP with no hostname | The page can show the organization of its ASN, or of a known organization IP range. The label says where the name comes from. |
| Web interface speed | Counts and searches on long runs use less CPU. A slow request is no longer cancelled by the automatic refresh. |

Details: [web interface guide](web_interface.md), [network filter](web_interface.md#network-filter), [time ranges](web_interface.md#time-ranges).

## Reviews, scores and whitelists

Reviews and scores:

- Each evidence keeps the score it had when it was processed. The web interface shows a score that is not known apart from a real zero.
- An evidence is saved before other parts of Slips are told about it. So the whitelist check always finds it.
- Your reviews of alerts and evidence, and your notes on hosts, are saved. A review is not lost when the P2P database is busy.
- Flows can be exported with your reviews as labels. Model predictions and default flow labels are not used as your review. See [exporting flows with analyst review](exporting.md#exporting-flows-with-analyst-review).

Whitelists:

| New | What it does |
| --- | --- |
| Rule from an evidence | The web interface suggests the IPs, ports, direction and evidence type. The rule is added to the whitelist file of the run. Your other rules and comments stay. |
| IP with a port | A rule can match an IPv4 or IPv6 address on one port, or a source IP going to one destination port. |
| `EvidenceType` column | Optional fifth column. It limits a rule to one detection. Other evidence of the same hosts is still shown. |
| `blocking` mode | Flows, evidence, scores and alerts are kept, but the IP is never blocked in the firewall or ARP poisoned. |
| `uri` rule | Skips one exact HTTP request path, so you do not have to whitelist the whole host. |

- `zeek-scripts/airplay-info.zeek` marks the AirPlay `/info` discovery request. So it can be whitelisted with a `uri` rule, without the IP of each device.
- On a live interface, Slips ignores its own lookup connections, such as `whois`.
- An organization rule matches the exact domain and its subdomains. Another domain that only has the same text in it does not match.
- Each run loads its own local whitelist. Changes made in the web interface go to the whitelist file of that run.
- Slips never deletes your whitelist file during cleanup.

Details: [whitelisting](usage.md#whitelisting), [whitelist columns](usage.md#whitelist-columns), [evidence signals](evidence_signals.md).

## P2P communication and trust

Connections:

- Slips remembers the peers it knows and connects to them again after a restart or a short disconnect.
- Peer discovery uses the monitored interfaces and follows address and network changes.
- Slips keeps its own P2P identity key across restarts and interface changes.
- Peer addresses from another network are not dialed. This needs the matching Pigeon binary. Updating the Python code alone is not enough.
- An older Pigeon without catch-up support can still do normal P2P.
- A busy reputation database no longer takes P2P offline.
- A connected peer stays shown as connected when it sends no reports. A Slips with no peers is shown as listening, not as failed.

Reports:

- A report with several detections gives one evidence for each detection. The original `P2P_REPORT` is kept, and the trust model still counts it as one report.
- Evidence that came from a peer is not shared again as a local detection.
- Reports about this computer, old answers and answers from another network are ignored.
- The evidence page shows who sent a report, which host it is about, and who received it.

Trust:

- Good reachability alone gives a trust of at most 0.35. So a quiet healthy peer can stay near 0.3.
- Trust in a peer goes up when our own detection and other independent peers agree with its report (`local_p2p.report_agreement.enabled`, on by default).
  - It is counted once for each peer and reported target.
  - The report must arrive before this Slips detects the target itself. So a peer can't gain trust by copying our reports.
- Your true positive and false positive reviews confirm that credit or take it back.
- Old rewards and penalties count less as they get older.
- An info evidence or a default benign flow label does not prove that a host is safe.
- On macOS, trust measurements that did not update are fixed.
- The time away from the network of a peer is not counted as failed communication.

Details: [P2P](P2P.md), [scores, trust and blames](P2P.md#scores-trust-and-blames), [P2P Graph](P2P.md#visual-report-delivery).

## P2P network catch-up

- When Slips comes back to a network it knows, it asks up to three peers for the warnings it missed.
- Recent warnings and corrections come first, then recent incidents, then older history. `local_p2p.catch_up.history_days` is 7 by default.
- Peers share short summaries with the first time seen, the last time seen and counts. They do not share packet contents or full flows.
- A transfer continues where it stopped. Slips saves its position for each peer and network.
- The size and the speed of a transfer are limited. See [fixed limits](P2P.md#fixed-limits).
- History that is not complete is marked as partial. An empty answer is not shown as proof that nothing happened.
- A summary is signed by the peer that wrote it. A peer that forwards it can't change it.
- When a detection is reviewed as a false positive, its author sends a correction. Receivers keep the correction and refuse older versions.
- History that Slips receives does not raise the current score of a host, train a model or give trust credit.
- The P2P page shows what is stored to share apart from what was really sent and received.

Temporary firewall blocks:

- Catch-up can ask for a short firewall block only when blocking is already running and strict checks are met. See [automatic protection](P2P.md#automatic-protection).
- It never turns blocking on by itself and never asks for ARP poisoning.
- With the default empty `protection.peer_ids`, a local detection is always needed.
- A block follows the whitelists, and never blocks this computer or the router.
- Each block has a time limit and is removed afterwards.

Details: [learning what happened while a peer was away](P2P.md#learning-what-happened-while-a-peer-was-away).

## SMB detection

- The new `smb_analyzer` module looks for suspicious use of Windows file sharing (SMB). It is on by default.
- It only reads Zeek logs. It does not use a list of WannaCry IPs or domains.
- It sets 14 evidence types, from `SMB_SCAN` and `SMB_SHARE_SWEEP` to `SMB_REMOTE_EXECUTION` and `SMB_RANSOMWARE_BEHAVIOR`. See the table in [what it detects](smb_detection.md#what-it-detects).
- The threat level and confidence of each evidence can be changed in `smb_analyzer.threat_level_and_confidence_per_evidence`.
- The confidence of `SMB_SCAN` and `SMB_SHARE_SWEEP` grows as the scan grows. The other evidence types keep the confidence from the config.
- `zeek-scripts/smb-logging.zeek` makes Zeek log file operations and failed logins. The detections that need them only work with these logs. See [logs it needs](smb_detection.md#logs-it-needs).
- Several SMB records on the same connection are all kept. A later one does not replace the earlier ones.

Details: [SMB behavior detection](smb_detection.md).

## Beaconing and packet timing

- The new `beacon_detector` module finds connections that repeat on a regular schedule. It is on by default and replaces `rnn_cc_detection`.

| Evidence | Threat level | Meaning |
| --- | --- | --- |
| `PERIODIC_CONNECTION` | info | Connections repeat on a regular schedule. |
| `SUSPECTED_C2_CHANNEL` | low | The repeating connections also look like the malware C2 examples of the model. |
| `PERIODIC_PACKETS` | info | Packets repeat on a regular schedule inside one TCP connection. |
| `SUSPICIOUS_PACKET_HEARTBEAT` | medium | Small messages repeat very regularly on a port where TLS is expected, and Zeek sees no known protocol. |

- It works with TCP and UDP, and with connections that are a bit early or late, missing, repeated or out of order.
- A beacon that keeps going is not reported on every check. A change to suspected C2 is still reported quickly.
- What the module learned is saved during a live run. A PCAP analysis starts with its own empty data.
- A warning about channel capacity means that older timing data was dropped because a memory limit was reached. See [settings](beacon_detector.md#settings).
- Slips does not need the training tools to use the model. See [train or test your own model](beacon_detector.md#train-or-test-your-own-model).

Packet timing:

- `zeek-scripts/packet-timing.zeek` records the time and size of packets inside a long TCP connection. It never stores the content of the packets.
- It is on by default. Set `beacon_detector.packet_timing.enabled: false` to turn it off.
- ACK timing alone can't set `SUSPICIOUS_PACKET_HEARTBEAT`.
- An old output can't get packet times with `--view`. Run Slips on the PCAP again.

The old RNN module:

- Its preprocessing and training were fixed. See [fixes made to the RNN module](detection_modules.md#fixes-made-to-the-rnn-module).
- The existing model file is not read in a new way. A new model must be trained with the fixed code.

Details: [beaconing and suspected C2 detection](beacon_detector.md), [packet timing](beacon_detector.md#packet-timing-repeating-packets-inside-one-tcp-connection), [C2 detection strategy](cc_detection_strategy.md).

## Service anomaly detection

- The new `service_anomaly_detector` module learns how TCP and UDP services are used. It is on by default. Set `enabled: false` to turn it off.

| It reports | When |
| --- | --- |
| New service | A port on a local host answers for the first time after the training of that host. |
| Unknown client | A client that is new to a service tries to connect. |
| Unusual hour | A connection starts at a time of day that is rare for the service. The `timezone` setting is used. |
| Unusual length | A TCP connection is much shorter or longer than usual. |

- `mode` can be `auto` (learn first, then check), `train` (only learn) or `detect` (only check).
- Learning uses the time of the capture. So a PCAP that is replayed fast does not count as many days of learning.
- By default a service is checked after 168 hours of training (`training_hours`), 30 successful connections (`min_connections_before_checking`) on 3 different days (`min_days_before_checking`).
- A service is only learned from connections that it answered. Failed attempts do not create a service.
- What was learned is saved and used again after a restart. Entries that are inactive for 90 days are forgotten (`days_before_forgetting_inactive`).

Details: [service anomaly detection](service_anomaly_detection.md), [HTTPS anomaly detection](https_anomaly_detection.md).

## HTTP, TLS and machine learning

| Evidence | Threat level | Meaning |
| --- | --- | --- |
| `HTTP_IP_HOST` (new) | info | The HTTP `Host` header is an IPv4 or `[IPv6]` address, with or without a port. |
| `HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE` (new) | medium | A POST has a body that Zeek identifies as binary, and no `Content-Type`. |
| `HTTP_BINARY_RESPONSE_AS_HTML` (new) | medium | The server says `text/html`, but Zeek identifies the body as binary. The server is blamed. |
| `EXECUTABLE_MIME_TYPE` | medium (raised) | Zeek sees an executable file type in an HTTP response. |
| `TLS_PROVIDER_IMPERSONATION` | high | The certificate names a provider that Slips knows, but the server name and IP are outside the known domains and networks of that provider. This is the old "Incompatible CN" detection. |

- `zeek-scripts/http-content-headers.zeek` adds the needed header fields to `http.log`. It does not save the bodies.
- The headers of one request are not mixed with another response on the same connection.
- `TLS_PROVIDER_IMPERSONATION` has fewer false positives for Microsoft and Twitter services that use another delivery network. The organization is read from the real certificate fields, not from any matching text.
- Certificate dates of an old capture are judged by the time of the capture, not by the date of today. When the capture has no real dates, the result is shown as unknown.
- The web interface no longer adds "legacy" to the name of an evidence.
- The two ML evidence types are now shown as **ML Suspicious Flow · Linear** and **ML Suspicious Flow · Online**. The `ml_linear_model` and `ml_online_model` modules are not new.

Details: [HTTP Host and binary content checks](detection_modules.md#http-host-and-binary-content-checks), [TLS provider impersonation](flow_alerts.md#certificate-organization-and-capture-dates), [evidence type names](web_interface.md#evidence-type-names).

## Scan detection

Horizontal and vertical port scans:

- Only new connection attempts count. ACKs, FINs, resets and the ends of old connections do not. So a network outage no longer looks like a scan.
- A fast check finds quick scans and a slow check finds scans that go slowly.
- Destinations that the host normally reaches, and connections that worked, count against a scan.
- A large horizontal scan can't push out the vertical scans that Slips is following.

Confidence and scans that keep going (port, SMB, ARP and DHCP scans):

| Confidence | Needs |
| --- | --- |
| at least 95% | Twice the minimum number of targets, and at least 20. |
| 100% | Ten times the minimum number of targets, and at least 100. |

- Enough of the targets must also look like scanning.
- At 100% Slips drops the list of targets and keeps a small counter. This uses much less memory. The counts after that are approximate.
- A scan that keeps going sets new evidence when it reaches around 1,000 targets, then 10,000, 100,000 and so on. It does not set one for every new target.
- After a quiet time, a new scan is counted from zero.
- If a memory limit in the settings is lower than the count needed for 100%, the scan can't reach 100%.
- ICMP scans use the counts given by Zeek. Slips can't report growth when Zeek sends no more notices.

ARP:

- Normal lookups of known neighbours, address conflict checks and announcements are not treated as a scan. A broad search for unknown addresses is.
- What Slips knows about neighbours is kept across a restart, and is not mixed between networks.
- Warnings about a memory limit are not repeated all the time.

Details: [scan confidence and scans that keep going](scan_progress.md), [horizontal port scans](horizontal_port_scans.md), [ARP scans](arp_scans.md).

## Other false positive fixes

| Detection | What was fixed |
| --- | --- |
| Long connection | ICMP, ICMPv6, broadcast and multicast traffic are skipped. Reports of them to and from P2P peers are refused too. |
| Connection to a private IP | Broadcast and special addresses are skipped, for example NetBIOS broadcast. DNS over UDP and TCP with the configured DNS server is skipped. |
| Connection without DNS | Not set for connections to the DNS servers themselves, for local discovery and mDNS, or for Slips' own lookups and P2P traffic. |
| DGA | The same failed DNS query asked again counts once. |
| Non-HTTP connection on port 80 | Slips first checks if the connection has HTTP records, also when the service field is empty or late. |
| Client and server roles | A server answer that is captured in the middle of a connection is not taken for a new client connection. |
| Device changing IP | Only compared inside one visit to a network. A public IP is not linked to the MAC of the router. |
| Different local network | A late flow is compared with the network it was captured on. The host that starts the connection gets a high threat level. The host that only receives it gets info. |
| Unknown port | Still reported for a working service when the same host was also scanning. |
| Known ports | TCP 5223 of the Apple Push Notification service and other Apple ports were added. |
| User agent | The letters "NT" inside "Macintosh" are no longer read as Windows. |
| Data upload | Only the configured time is checked, not the total since the start. Source and destination are both saved, so an organization whitelist rule can match the destination without a DNS name. |
| SSH password guessing | Needs real failed logins. Successful sessions and SSH banners alone do not count. |
| ICMP | Type and code are shown correctly, also when they are zero. They are not shown as ports. |

- Evidence descriptions are shorter. Repeated general warnings were removed from them.

Details: [detection modules](detection_modules.md), [flow alerts](flow_alerts.md), [SSH brute force detection](brute_force_detector.md).

## Threat intelligence and integrations

- The new **Threat Intelligence** tab lists the feeds and local files, their update state, when they were last checked and loaded, and how many indicators were accepted. See [Threat Intelligence](web_interface.md#threat-intelligence).
- The numbers are recorded while a feed is updated. Older feeds get them at their next update.
- An empty feed no longer breaks an update.
- Information about public IPs is cached. MAC vendor and CIRCL lookups run in the background, are not repeated, and do not delay the exit.
- Fides can look up known peers by their service trust. See [Fides](fides.md).
- Iris and the compiled YARA rules work in a native installation. See [Iris](iris_module.md).

## After you upgrade

- A fix only changes how new traffic is checked. `--view` shows saved evidence as it was. It does not run the detections again or change old scores, threat levels or descriptions.
- A running Slips keeps the code and the settings it started with. Restart it after an update or a config change.
- Packet timing, the HTTP header checks and some SMB checks need new Zeek fields. For old traffic, run Slips on the PCAP again.
