# Service anomaly detection

The `service_anomaly_detector` module learns how services are normally used,
and creates evidence when something differs.

- **Service:** A TCP or UDP port on one computer that Slips has seen answer,
  such as SSH on port 22.
- **Client:** The computer that starts the connection.
- **Host:** A local computer.

An unusual connection is a reason to investigate, not proof of an attack.

## Contents

- [What it reports](#what-it-reports)
- [Settings](#settings)
  - [Main settings](#main-settings)
  - [Training](#training)
  - [New services](#new-services)
  - [Unusual hours](#unusual-hours)
  - [Unusual connection lengths](#unusual-connection-lengths)
  - [Learning and memory limits](#learning-and-memory-limits)
  - [Repeated evidence and saving](#repeated-evidence-and-saving)
- [What the evidence contains](#what-the-evidence-contains)
- [Short tests](#short-tests)
- [Which connections and computers are remembered](#which-connections-and-computers-are-remembered)
- [Where learning is saved](#where-learning-is-saved)
- [Shared code](#shared-code)

## What it reports

- **New service:** A port on a local host answers for the first time after that
  host's training. This works even if the host received no connections during
  training.
- **Unknown client:** A client that is new to a service tries to connect, even if
  the attempt fails.
- **Unusual hour:** A connection starts at a time of day that is rare for the
  client or service.
- **Unusual length:** A TCP connection is much shorter or longer than usual.

- The "new service" check covers only local hosts. The other checks cover every
  service seen, including Internet servers.
- Example: computer B usually uses SSH on computer A. Slips can report computer C
  trying it, B connecting at an unusual hour, or B staying connected much longer.
- Slips cannot tell when the port was actually opened.
- Slips checks each TCP and UDP connection when Zeek reports it. It does not read
  application details, such as SSH logins or HTTP requests.


## Settings

- All settings go under `service_anomaly_detector`, in `config/slips.yaml` or
  in your custom configuration file.
- A setting missing from the file Slips uses gets the default shown below.

### Main settings

| Setting | Default | What it does |
| --- | --- | --- |
| `enabled` | `true` | Turns the module on or off. |
| `mode` | `auto` | Chooses between learning and checking, see the modes below. |
| `timezone` | `UTC` | Your local timezone, used for usual hours, weekdays and weekends. `Europe/Prague` follows summer and winter time. Changing it clears the learned hours, but keeps known clients and connection lengths. |

- `auto`: Learns first, then checks. It can keep learning from known clients, see
  `keep_learning_from_known_clients`.
- `train`: Only learns, and creates no evidence from this module. Use it to
  accept legitimate new clients, ports or habits, then switch back.
- `detect`: Only checks. It accepts no new ports or clients as normal, and does
  not change learned hours or lengths. A trained host can still report a new
  service.

### Training

| Setting | Default | What it does |
| --- | --- | --- |
| `training_hours` | `168` (7 days) | Hours of learning before checking. Fractions work: `0.0167` is about one minute. |
| `min_connections_before_checking` | `30` | Successful connections Slips needs for a service. Failed attempts do not count. |
| `min_days_before_checking` | `3` | Different UTC dates with successful connections Slips needs for a service. |

- Unknown client, unusual hour and unusual length checks are learned per service.
  All three settings above must be met.
- The new service check only needs `training_hours`.
- `training_hours: 0` removes the training time, but not the other two
  requirements.
- The training time starts at the first reply Slips sees from the service (for
  the unknown client, unusual hour and unusual length checks), or at the first
  time Slips sees the host (for the new service check).
- For the computer running Slips on a capture, that is the moment the capture
  starts.
- Time is taken from connection timestamps, so a PCAP covering seven days does
  not take seven days to learn.
- Gaps between connections count towards `training_hours`. Days without learned
  connections do not count towards `min_days_before_checking`.
- Restarting Slips keeps what was learned and does not restart the training time.
- Slips assumes that what it learns is normal. It does not learn from records
  labeled malicious, malware or attack.

What can teach Slips that a client is normal:

- A TCP connection teaches Slips once it is established, even if it has not
  finished.
- A UDP connection teaches Slips only with packets in both directions.
- A failed attempt never teaches Slips.
- For TCP, Slips must see enough of the handshake to know which side is the
  client. Otherwise the connection is ignored, so that a client's temporary port
  is not taken for a service.

### New services

| Setting | Default | What it does |
| --- | --- | --- |
| `detect_new_services` | `true` | Reports new services. `false` keeps only the other three checks. |
| `max_hosts_kept_in_memory` | `2048` | Hosts whose answering ports are remembered. Extra hosts are skipped. |
| `max_new_service_evidence_per_host_per_hour` | `10` | New service evidence allowed per host in each UTC hour of connection time, for all its ports together. |

- A port answers when a TCP connection is established or a SYN gets a SYN-ACK, or
  when UDP packets go both ways. Refused and unanswered attempts do not count.
- Only local hosts are checked, not Internet servers. In recorded traffic, local
  means private IP addresses.
- A host's training starts with its first TCP or UDP connection, incoming or
  outgoing. Unanswered attempts to a host Slips never saw do not start it.
- A connection that started during training counts as training, even if Zeek
  reports it later.
- A new service stays unusual until you accept it with `mode: train`. Accepted
  ports stay accepted after you switch back.
- A port that already has learned clients is treated as normal.
- Ports are remembered per network and per computer. A new IP or briefly missing
  MAC address alone does not make a port new. A different network or device
  starts learning again.
- After a capture outage or a long gap, review the evidence: the gap counted as
  training time.

### Unusual hours

- Slips remembers connection times in half hours, separately for weekdays and
  weekends.
- A known client is compared with its own history. An unknown client is compared
  with the history of the whole service. The evidence says which one was used.
- The [training](#training) requirements must be met too.

| Setting | Default | What it does |
| --- | --- | --- |
| `unusual_hour_min_days` | `14` | Different local dates with learned connections needed before checking. |
| `unusual_hour_min_weekdays_or_weekend_days` | `3` | Weekday dates needed to check a weekday connection, or weekend dates to check a weekend one. |
| `unusual_hour_probability_threshold` | `0.01` | Each half hour gets a score based on how often it was seen, including nearby times. Scores below this are unusual. Higher reports more. It is not the chance of an attack. |
| `unusual_hour_min_routine_strength` | `0.35` | From `0` to `1`: how much the activity must gather around certain hours before checking. Higher needs a clearer routine. `0` removes this requirement. |

- Many connections in the same half hour of a day count only once.
- Times up to one hour away get part of the credit, also across midnight, so
  small shifts are less likely to be reported.
- A service or client can have several usual times.
- Only dates within `days_of_connection_hours_kept` are used.
- Holidays, occasional late work and capture gaps can still cause false alarms.

### Unusual connection lengths

- Length is the number of seconds a TCP connection lasted according to Zeek, not
  how long someone was logged in.
- Only TCP connections that ended normally (Zeek state `SF`) and got a reply are
  learned and checked.
- As with hours, a known client is compared with its own lengths, and an unknown
  client with those of the whole service.

| Setting | Default | What it does |
| --- | --- | --- |
| `unusual_duration_min_connections` | `50` | Lengths needed before checking. From `10` to `max_durations_kept_per_client`. |
| `max_durations_kept_per_client` | `128` | Lengths kept for each client, and for the whole service, from `10` to `512`. More uses more memory and remembers old habits longer. |
| `unusual_duration_min_score` | `4.5` | How far from usual a length must be, compared with how much lengths normally vary. It is not seconds or a multiplier. Higher reports less. |
| `unusual_duration_min_times_longer_or_shorter` | `3` | How many times above the usual upper end, or below the usual lower end, a length must be. |
| `unusual_duration_min_difference_seconds` | `30` | Minimum seconds above the upper end or below the lower end. |

- All three conditions (score, times and seconds) must be met.
- The usual lower and upper ends are the 1st and 99th percentiles of past
  lengths, so both short and long connections can be normal.
- Example: with an upper end of 120 seconds and the default of `3`, a long
  connection must last more than 360 seconds.

### Learning and memory limits

| Setting | Default | What it does |
| --- | --- | --- |
| `keep_learning_from_known_clients` | `true` | After training, keeps learning from successful connections of known clients when nothing unusual was found. It adds no new clients or ports. `train` mode learns even if this is `false`. |
| `days_of_connection_hours_kept` | `56` | Days of connection times kept, from `1` to `90`. Known clients and lengths are not affected. |
| `days_before_forgetting_inactive` | `90` | Days of connection time after which inactive hosts, ports, services and clients are forgotten. |
| `max_services_kept_in_memory` | `8192` | Maximum services with learned clients. Separately, also the maximum ports remembered across all hosts. |
| `max_clients_kept_in_memory` | `8192` | Maximum clients across all services. One computer using two services counts twice. |
| `max_clients_kept_per_service` | `64` | Maximum clients remembered for one service. |

- `min_days_before_checking`, `unusual_hour_min_days` and
  `unusual_hour_min_weekdays_or_weekend_days` must be between `1` and
  `days_of_connection_hours_kept`.

What keeps something from being forgotten:

- A port is kept by answered connections. An unused port is forgotten even if its
  host stays active.
- A client is kept by successful connections.
- A host is kept by any observed traffic. The computer running a live capture is
  kept even when quiet.
- A returning host is trained again. A forgotten port or client may be reported
  as new.

When a limit is full, Slips avoids guessing:

- Services full, new service is outside your network: it is not learned, and
  the services already learned are kept.
- Services full, new service is local: Slips forgets a service outside your
  network to learn it. Services still in training go first, then the one not
  seen for the longest time.
- Clients full, new client of a local service: Slips forgets a service outside
  your network that has clients, to remember this one.
- A local service is never forgotten to make room. If only local services fill
  the limit, the new one is not learned and Slips logs a warning.
- Ports of a host full: no new service evidence for that host.
- Client list of a service incomplete: no unknown client evidence for that
  service. Hour and length checks still work.

The warning says how many services, clients, hosts or ports were not learned
since the last warning, and the current limits.

On restart, a local service that was saved with an incomplete client list is
trained again if it has room for more clients:

- Its old client list is deleted, so the clients Slips missed are not reported
  as new.
- The ports its host answers on are kept.
- This is skipped in `detect` mode.

### Repeated evidence and saving

| Setting | Default | What it does |
| --- | --- | --- |
| `seconds_before_repeating_evidence` | `3600` | Seconds of connection time before the same client, service and reasons are reported again. For new services, it applies per host and port, whoever connects. `0` removes the wait. |
| `max_evidence_per_service_per_hour` | `10` | Connections reported for client, hour or length per service in each UTC hour of connection time, for all clients together. |
| `seconds_between_saves` | `30` | Real seconds between saving to disk, from `1` to `300`. Shorter loses less after a crash but writes more often. Slips also saves on a normal shutdown. |

- Each service remembers only its 16 latest client and reason combinations for
  the repeat wait.
- Saving less often does not delay the checks.

## What the evidence contains

- One evidence per unusual thing about a connection:

| Detection | Evidence type |
| --- | --- |
| New service | `ANOMALOUS_FLOW_NEW_SERVICE` |
| Unknown client | `ANOMALOUS_FLOW_UNKNOWN_CLIENT` |
| Unusual hour | `ANOMALOUS_FLOW_UNUSUAL_HOUR` |
| Unusual length | `ANOMALOUS_FLOW_UNUSUAL_LENGTH` |

- The evidence of one connection share its confidence, so several reasons don't
  multiply the score.
- Each has the Zeek connection ID (UID), client, server, ports and time.
- Each has a low threat level. The usual Slips rules decide whether to raise an alert or
  block.
- To keep the evidence but never block a computer, use a
  [blocking whitelist rule](usage.md#blocking-whitelist).

## Short tests

Use these settings in a separate test run:

```yaml
service_anomaly_detector:
  enabled: true
  mode: auto
  timezone: UTC
  training_hours: 0.0167  # About one minute.
  detect_new_services: true
  min_connections_before_checking: 10
  min_days_before_checking: 1
  unusual_hour_min_days: 1
  unusual_hour_min_weekdays_or_weekend_days: 1
  unusual_hour_probability_threshold: 0.03
  unusual_hour_min_routine_strength: 0
  unusual_duration_min_connections: 10
  seconds_before_repeating_evidence: 0
```

- **Unknown client:** Make 10 successful connections from client A to one service
  over about a minute. Then try from client B; the service does not need to
  answer.
- **Unusual length:** After A's 10 TCP connections ended normally, make a much
  longer one. The three length conditions still apply.
- **New service:** Keep the capture computer free of incoming connections for at
  least 61 seconds after the capture starts. Then connect to a port on it that
  Slips has never learned, and close the connection so Zeek reports it.
- **Unusual hour:** Replay recorded connections at a regular hour, followed by one
  at a distant hour on the same date.

- The 10 connections must go to the same service. The new service test does not
  need them.
- These settings only show that the checks work. Use the defaults for normal use.
- For a live test, use a separate `parameters.permanent_dir`, Redis and output
  directory. Going back to normal settings does not erase what was learned.

## Which connections and computers are remembered

- Slips ignores multicast, broadcast and ICMP traffic, connections from a
  computer to itself, invalid ports, and TCP connections with an unclear
  direction. Broadcasts to the local subnet are ignored when Slips knows it.
- A refused or reset connection alone does not show that a port answers.
- A service is identified by its network, computer, protocol (TCP or UDP) and
  port.

- A network is told apart by its router MAC address and subnet, so two networks
  with the same private IPs stay separate. If the network is unknown, as with
  recorded traffic, learning is only used in the current run.
- A computer is told apart by its local MAC address, which follows it across IP
  changes. Without one, its IP on that network is used.

- The router's MAC address is never used to identify computers behind it.
- A connection that finishes after a network change belongs to the network that
  was active at its time.
- Briefly losing a client's MAC address, or learning it later, does not make the
  client new.

## Where learning is saved

- Live interface or growing capture:
  `<parameters.permanent_dir>/service_anomaly_detector/baseline.sqlite`
- PCAP and other finished input:
  `<output directory of the run>/service_anomaly_detector/baseline.sqlite`

- Analyzing a PCAP does not change what the live capture learned.
- Slips continues from an existing file. Only one Slips process can write to it.
- If another running Slips already uses the file in the permanent directory,
  the new run starts with nothing learned and saves in its own output
  directory instead.
- If the file is damaged or has an unsupported format, the module reports an
  error and does not delete it.
- This database is separate from the flows and detection history databases. If
  it is busy, saving is retried later, so capture is not slowed down.
- The module runs in its own process, adds no Redis keys and does not scan past
  flows.
