# Beaconing and suspected C2 detection

- A beacon is a connection that repeats on a regular schedule, like a program that calls its server every few minutes.
- Malware often does this to reach its command and control (C2) server. Many normal programs do it too, for example update checks.
- The `beacon_detector` module finds these repeating connections by looking at their timing, bytes, packets and duration.
- It can also say when a repeating connection looks like the malware C2 examples it was trained on.

## What is reported

| Evidence | Threat level | Meaning |
|---|---|---|
| `PERIODIC_CONNECTION` | info | The connections repeat on a regular schedule. Normal programs can cause this. No malware example is needed to find it. |
| `SUSPECTED_C2_CHANNEL` | low | The connections repeat, at least 80% of them were answered, and they also look like the malware C2 examples. |

- The score in `SUSPECTED_C2_CHANNEL` says how much the traffic looks like the C2 examples. It is **not the chance that the computer is infected**.
- Neither evidence proves malware on its own. Use it together with threat intelligence and other evidence.
- Both evidence types are marked as DAMP in the default configuration.
- They go through the usual evidence, whitelist and alert steps of Slips.
- The module never blocks anything itself. Slips can still block a host when enough evidence adds up, if blocking is enabled.
- The web interface shows each evidence under its source host, with `beacon_detector` as the module.

Each evidence describes:

- the repeat interval in seconds, and the same value as a frequency in Hz.
- the number of connections and the time they cover.
- how many of the gaps follow the schedule, and how much they vary.
- how many gaps had missed connections.
- the usual (median) bytes sent and received, and the usual connection duration.
- up to 32 flow UIDs that link to the original flows.

For repeating packets inside one long connection, see [packet timing](packet_timing.md).

## Enable it

In `config/slips.yaml`:

```yaml
beacon_detector:
  enabled: true
  model_file: modules/beacon_detector/c2_pattern_model.json
  c2_score_threshold: 0.5

modules:
  disable:
    - template
    - rnn_cc_detection
```

- The default configuration enables this module and disables the old RNN module.
- Your own older configuration files keep whatever modules they enable or disable.
- To only find repeating connections, without the C2 check, set `model_file: ''`.
- Restart Slips after changing these settings.

If you use your own configuration file, for example `-c permanent/pcap-analysis/slips.yaml`:

- Add the `beacon_detector` section to it. Files copied before this module existed don't get it automatically.
- A `beaconing:` section from an older config file is still read when the same option is not in `beacon_detector:`. Rename it when you can.
- Without the section, the module still runs with its built-in defaults.
- The Configuration tab of the web interface only shows what is in the file. A missing section there doesn't mean the module is off.

How long until the first evidence:

- There is no training period, and no traffic is assumed to be clean.
- With the defaults, a connection history needs 12 connections that cover at least 30 seconds before it is checked.
- Slow beacons take longer. A one minute test can't show a connection that happens once per hour.

## What is measured

A connection history is all the connections with the same source IP, destination IP, destination port and protocol.

- The source port is ignored, because clients change it on every connection.
- Only TCP and UDP connections to a single host are used.
- ICMP, multicast, broadcast (when the subnet is known) and broken records are skipped.
- Each flow is counted once, from the side of the source host.
- Different destination IPs are different connection histories. The module doesn't assume that two IPs of the same CDN are the same service.

For the latest connections in a history, Slips tries three ways of finding a schedule:

1. The time from the start of one connection to the start of the next.
2. The time from the end of one connection to the start of the next. This fits programs that sleep for a fixed time after they get an answer.
3. The time between groups of connections that are close together. This fits programs that send several requests each time.

How a schedule is accepted, with the default settings:

- Slips tries several possible intervals taken from the gaps it saw.
- At least 80% of the gaps must be within 25% of the interval.
- A gap of two or three intervals is accepted as missed connections, but at least half of the gaps must be one interval long.
- Gaps of zero seconds don't count as a schedule.
- Any interval between `min_period_seconds` and `max_period_seconds` is checked. No specific interval is treated as malicious.
- Connections that overlap are noted as overlapping. They are not treated as a negative sleep time.

### The C2 check

- The check is a small model: 32 decision trees, each at most three questions deep.
- It uses:
  - how much the intervals, sizes, packet counts and durations vary, and their usual values.
  - how many connections were answered, how many were missed and how many overlapped.
- It does not use IP addresses, ports, domains, capture names or stratoletters.
- The model is a JSON file. Slips needs no TensorFlow or scikit-learn to use it, and loads no pickle file.
- The model that comes with Slips was trained on **TCP** only. Repeating UDP connections are still reported as `PERIODIC_CONNECTION`, but can't be reported as `SUSPECTED_C2_CHANNEL`.

### Limitations

- Slips works on finished Zeek flows, so a connection is only seen after Zeek writes it.
- One long connection is one flow. Messages that repeat inside it can't be seen here. The optional [packet timing collector](packet_timing.md) looks at those.
- C2 with fully random timing can be missed.
- A weak schedule mixed with other traffic to the same destination can be missed. Slips looks for the main interval of a connection history, not for every hidden frequency.
- A slow beacon needs `retention_hours` to cover enough connections. See the [settings](#settings).

## How it keeps memory and CPU low

The limits below are fixed in `modules/beacon_detector/detection_settings_reader.py`. They are not options of `config/slips.yaml`.

| Limit | Value | Meaning |
|---|---|---|
| `max_short_histories` | 4096 | Connection histories that have fewer than `min_connections` connections so far. |
| `max_checked_histories` | 2048 | Connection histories that reached `min_connections` and are checked for a schedule. |
| `window_connections` | 128 | The latest connections kept for each checked connection history. |

- Short histories and checked histories have separate limits, so one-time connections and scans can't push out the connection histories that matter.
- When a limit is reached, the connection history that was quiet the longest is dropped. If it comes back it has to collect connections again.
- The same flow UID is not counted twice.
- Flows that arrive out of order are put in the right place by their start time.

Messages about the limits:

- `Beaconing short history capacity: ...` is information only. New, short connection histories were dropped.
- `Beaconing history capacity: ...` is a warning. Checked connection histories were dropped, so some beacons may be missed.
- Each message shows how many connection histories were dropped since the previous message. It is only printed when there are new drops.
- An older Slips version printed `Beaconing channel capacity reached: 410 older windows evicted`. That number was the total since the module started, and the message was repeated even when nothing new was dropped.

### Saved state

- On an interface, or with a growing Zeek directory, the module saves its connection histories in `<permanent_dir>/beacon_detector/channels.sqlite` (`permanent_dir` is set in `slips.yaml`, default `permanent`). When reading a file or PCAP, it saves them in `<output>/beacon_detector/channels.sqlite` instead.
- Only one Slips run can use the file in the permanent directory at a time. A second live run prints a warning, starts empty and saves its histories in its own `<output>/beacon_detector/channels.sqlite`.
- Only connection histories that changed are saved, every 30 seconds, and not once per flow.
- If the database is busy, the changes are kept and saved on a later try.
- Old records are removed after `retention_hours`, and the number of saved connection histories is limited.
- No new Redis keys are used and old flows are never read again from the database.
- When reading a file, the module starts empty.
- On an interface, or with a growing Zeek directory, the module loads the recent state saved in the permanent directory. It also remembers what it already reported.
- Files saved by an older version of the module can still be loaded.

### How often evidence is repeated

- A new schedule sets one evidence.
- If the schedule goes on, the next evidence is set at around 100 connections, then 1,000, then 10,000 and so on.
  - The number of connections can be a bit higher, because Slips waits for the next successful check.
  - This replaces one evidence per hour for a schedule that didn't change.
- Each evidence has the total number of connections and the total time so far. The timing and size numbers are from the latest connections only.
- `PERIODIC_CONNECTION` and `SUSPECTED_C2_CHANNEL` are counted separately. A connection history that starts to look like C2 is reported right away.
- A new evidence can also be set right away when:
  - the interval becomes at least two times longer or shorter.
  - the way the schedule was found changes, between the three ways listed above.
- When a schedule is lost and then found again, the same schedule is reported again only after `alert_cooldown_seconds`.
- When a connection history is quiet for longer than both `alert_cooldown_seconds` and four intervals, its old connections are dropped and it starts again.

How often a connection history is checked:

- A connection history with no schedule yet is checked after every 4 new connections, and at most once every 5 seconds.
- Once a schedule is found, it is checked after every 32 new connections, and at most once every 60 seconds.
- When a check fails, the faster checking comes back.
- The C2 check only runs after a successful schedule check.

### Who started the connection

- For TCP flows with a Zeek history, the handshake must show who the client is.
- A flow that Slips first saw in the middle of a connection is skipped. Otherwise the client's temporary port could be taken for a service.
- Flows that Zeek flipped are still used when their history supports the final direction.
- See [TCP direction handling](flow_alerts.md#tcp-direction-when-capture-starts-during-an-existing-connection).

### The same private IP in different networks

- On an interface, a connection history also includes the interface, the gateway MAC, the subnet and the MAC of the client when it is known.
- So `192.168.1.5` on a phone hotspot and `192.168.1.5` on a Wi-Fi network are different computers for the module.
- Flows that arrive late use the network that was active at the time of the flow.
- When the gateway is not known, the connection histories are only valid for the current run. They are not joined with the ones from before a restart.

## Settings

Every option is also explained next to it in `config/slips.yaml`.

| Option | Default | Range | What it does |
|---|---|---|---|
| `enabled` | `true` | `true`, `false` | Turns the module on or off. Restart Slips to apply. |
| `min_connections` | `12` | 6-512 | Connections needed before a connection history is checked. More means fewer chance matches, but slow beacons take longer to find. |
| `min_span_seconds` | `30` | 0-31536000 | Seconds the connections must cover. This stops a short burst from looking like a beacon. Lower it for short tests. |
| `min_period_seconds` | `0.1` | 0.001-86400 | Shortest repeat interval to look for. A smaller value also matches fast loops of normal programs. |
| `max_period_seconds` | `86400` | 0.001-604800 | Longest repeat interval to look for. `retention_hours` must be long enough to collect the connections. |
| `jitter_tolerance` | `0.25` | 0.01-0.45 | How far a gap can be from the interval. `0.25` allows 25% earlier or later. A higher value finds less regular beacons and more normal traffic. |
| `min_support` | `0.8` | 0.6-1 | Part of the gaps that must follow the schedule. `0.8` means 80%. A lower value allows more interruptions and more chance matches. |
| `retention_hours` | `72` | 1-8760 | Hours that connections and quiet connection histories are kept. It can't be shorter than `max_period_seconds`. 12 connections that are one day apart need at least 264 hours. |
| `alert_cooldown_seconds` | `3600` | 1-2592000 | Seconds before a schedule that was lost and found again is reported again. See [how often evidence is repeated](#how-often-evidence-is-repeated). |
| `model_file` | `modules/beacon_detector/c2_pattern_model.json` | a path, or `''` | The model used for the C2 check. Empty turns the C2 check off and keeps `PERIODIC_CONNECTION`. |
| `c2_score_threshold` | `0.5` | 0.5-1 | Lowest score for `SUSPECTED_C2_CHANNEL`. A higher value gives fewer evidence and misses more C2. The model also has its own lowest score, and the higher of the two is used. |

The options under `beacon_detector.packet_timing` are explained in [packet timing](packet_timing.md#parameters).

## Test results, 25 October 2026

How the model was trained:

- Each capture was put, as a whole, in the training, validation or test group before the model was chosen. No capture is split between groups.
- Training captures:
  - Hancitor 2020-01-21, Hancitor 2021-02-09 and Qakbot 2021-02-12, using only their known C2 servers.
  - CTU-Normal-38 as normal traffic.
- Validation captures: SystemBC 2021-02-01 and CTU-Normal-39.
- Only the flows to the known C2 servers were labeled as C2. Other flows of the malware captures were left without a label.
- A few tree depths were compared on the validation captures, and the simplest model was the best.

| Capture | Flows | Repeating histories | Suspected C2 histories | Used for, and result |
|---|---:|---:|---:|---|
| Hancitor 2020-01-21 | 60 | 2 | 2 | Training |
| Hancitor 2021-02-09 | 711 | 2 | 2 | Training |
| Qakbot 2021-02-12 | 1,105 | 3 | 1 | Training. The TLS C2 server was missed |
| SystemBC 2021-02-01 | 517 | 2 | 2 | Validation |
| CTU-Normal-38 | 72,307 | 40 | 0 | Normal traffic, training |
| CTU-Normal-39 | 114,520 | 50 | 0 | Normal traffic, validation |
| Qakbot 2021-05-18 | 605 | 1 | 0 | Test. Its Cobalt Strike C2 server was missed |
| Syprix spyware capture 1 | 125 | 0 | 0 | Extra check. The connections don't repeat enough |
| NuclearEk02 | 395 | 1 | 0 | Extra check. Repeating connections found, not reported as C2 |
| `test-cc` simulation 1 | 299 | 1 | 0 | Test. Repeating connections found |
| `test-cc` simulation 2 | 263 | 1 | 0 | Test. Repeating connections found |
| Cherry's saved live flows | 235,931 | 64 | 1 | Traffic assumed to be normal. One false `SUSPECTED_C2_CHANNEL` |

What these results mean:

- ❌ The model is mostly tuned to these Hancitor and Cobalt Strike examples. It was not tested on many malware families.
- ❌ The C2 server of the test capture (Qakbot 2021-05-18) was missed.
- ❌ One HTTP connection history in normal live traffic was reported as suspected C2, because its numbers look like the training examples.
- These misses and the false evidence are kept here on purpose. The model was not changed to hide them.
- The two simulations are not real malware.
- This is why `SUSPECTED_C2_CHANNEL` has a low threat level. More labeled examples, including normal programs that poll over TCP, are needed before raising it.
- Don't use the score alone to decide that a computer is infected.

CPU and memory:

| What was measured | Result |
|---|---|
| Reading and checking the 114,520 flows of CTU-Normal-39 | About 7.5 CPU seconds in total |
| Reading and checking the 235,931 saved live flows | About 17.6 CPU seconds in total, including reading JSON and SQLite, without the C2 check |
| Memory with 2,048 connection histories of 128 connections each | About 84 MiB, 86 MiB at the highest, on top of Python itself |
| Saving that full state | 0.44 CPU seconds, 0.53 seconds in total, 12.2 MiB file |

- These are totals for a whole capture, not a CPU percentage.
- A Raspberry Pi, and long runs at the limits, were not measured yet.

Where the captures come from:

- [Hancitor 2020-01-21](https://malware-traffic-analysis.net/2020/01/21/index2.html)
- [Hancitor 2021-02-09](https://www.malware-traffic-analysis.net/2021/02/09/index2.html)
- [Qakbot 2021-02-12](https://www.malware-traffic-analysis.net/2021/02/12/index.html)
- [SystemBC 2021-02-01](https://www.malware-traffic-analysis.net/2021/02/01/index.html)
- [Qakbot 2021-05-18](https://www.malware-traffic-analysis.net/2021/05/18/index.html)
- The captures are not in the repository. `modules/beacon_detector/c2_pattern_model.json` lists the hashes of the training files, the C2 servers used and the validation numbers.

## Train or test your own model

Run the commands from the root of the repository.

1. Turn each PCAP into Zeek logs, each in its own directory:

   ```bash
   mkdir -p output/beacon_detector/sample
   nice -n 15 zeek -C -r path/to/sample.pcap LogAscii::use_json=T \
     'Log::default_logdir=output/beacon_detector/sample'
   ```

2. Write a JSON file that lists the captures:

   ```json
   [
     {"name":"normal-training","path":"path/to/normal/conn.log","split":"train","label":"benign"},
     {"name":"c2-training","path":"path/to/malicious/conn.log","split":"train","label":"malicious-capture","c2_endpoints":["203.0.113.10:443/tcp"]}
   ]
   ```

   - `path` is a JSON or TSV `conn.log`, or a `flows.sqlite` saved by Slips.
   - `split` is `train`, `validation` or `test`. Put a whole capture in one of them.
   - `label` is one of:
     - `benign`: normal captures used for training or validation.
     - `malicious-capture`: malware captures. List each C2 server you checked in `c2_endpoints`, as `IP:port/protocol`. A flow is not C2 just because it is in a malware capture.
     - `benign-assumed`: live traffic that you think is normal. It is used for checking, not for training.
     - `simulation`: simulated beacons. They are used for checking, not for training.
   - `group` is optional. Give the same `group` to captures that come from the same recording or session.
   - The two entries above are not enough to train. You need normal **and** C2 captures in both `train` and `validation`.
   - Keep the test captures out of training and validation.

3. Extract the numbers, train, then test:

   ```bash
   python -m modules.beacon_detector.tools.capture_replay_evaluator manifest.json --output output/beacon_detector/features.json
   python -m modules.beacon_detector.tools.c2_model_trainer output/beacon_detector/features.json --output output/beacon_detector/candidate.json
   python -m modules.beacon_detector.tools.capture_replay_evaluator test-manifest.json --model output/beacon_detector/candidate.json \
     --output output/beacon_detector/test-results.json
   ```

4. Check the false evidence, the missed C2 servers and the CPU and memory use. Only then set `model_file` to the new model.

Good to know:

- The trainer stops if the same capture, or the same `group`, is in more than one split.
- Each connection history gets a weight, so one very long capture doesn't decide the whole model.
- Training needs scikit-learn and NumPy. Running Slips doesn't.

## The old RNN module

The `rnn_cc_detection` module is still there, so that the two can be compared. It is disabled by default.

Fixed in the old module:

- It now accepts the Zeek state `SF`. It compares state names exactly, so `NotEstablished` is not taken for `Established` anymore.
- Training and running prepare the input in the same way: padding with the number zero, and the latest 500 symbols.
- The confidence counts the flows only, not the punctuation or the long gap symbols between them.
- It runs the model less often and keeps a small cache, so it repeats less work.

Not changed:

- The `.h5` model that comes with Slips was not trained again and keeps its old letter numbers. In it, the letter `a` and the padding are both the number zero. Changing that without training again would break the model.

Training a new RNN model:

- The input is a tab separated file with the columns `group`, `split`, `label` and `state`.
  - `split` is `train`, `validation` or `test`.
  - `label` is `benign` or `c2`. The old wide `Botnet` and `Malware` labels are refused.
  - Each split must have both labels.
  - Give the same `group` to sessions that belong together.
- The trainer uses a separate number for padding and saves the letter numbers in a file next to the model.
- It refuses the same input in more than one split.
- It tunes on the validation split and only uses the test split at the end.

```bash
python -m modules.rnn_cc_detection.training_code.train_optimization_optuna \
  -D reviewed-labels.tsv -S output/beacon_detector/rnn_model.h5 --epochs 30 --trials 10
```

- Test the new model on other data first, then use the `.h5` and its `.h5.json` file together.
- See the [original review](cc_detection_strategy.md) for the reasons behind these fixes, and for ideas that are not done yet.
