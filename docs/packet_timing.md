# Repeating packets inside one TCP connection

- Some malware opens one TCP connection, keeps it open for hours and sends a small message on a regular schedule.
- Zeek writes one line in `conn.log` for the whole connection, so the [beaconing detection](beacon_detector.md) of connections can't see these messages.
- The packet timing collector records the time and size of the packets inside a connection, so Slips can find the schedule.
- It never stores the content of the packets.

## Evidence

| Evidence | Threat level | Confidence | Meaning |
|---|---|---|---|
| `PERIODIC_PACKETS` | info | 0.60 | Packets repeat on a regular schedule inside one connection. It adds nothing to the score of the host. |
| `SUSPICIOUS_PACKET_HEARTBEAT` | medium | 0.85 | Small messages of the same size repeat very regularly, on a port where TLS is expected, and Zeek sees no TLS or any other known protocol. |

`SUSPICIOUS_PACKET_HEARTBEAT` is set only when all of these are true:

- the packets carry application data and come from the client.
- the TCP handshake shows who the client is.
- both sides sent application data in the connection.
- the destination port is in `expected_tls_ports`.
- Zeek recognized no application protocol.
- the usual message is at most 128 bytes, and at least 90% of the messages have the same size.
- at least 95% of the gaps follow the schedule, and they vary by at most 5%.

It adds `0.5 × 0.85 = 0.425` to the score of the host that started the connection, with the default threat level.

What can only be `PERIODIC_PACKETS`:

- connections where Zeek recognized TLS, HTTP or another protocol.
- pure ACKs and TCP keepalives. They are only collected when `include_acks` is on.

What is never counted:

- retransmitted data.
- packets larger than 512 bytes, and packets less than 1 second after the previous one. These clear what was collected so far for that direction and kind of packet, so a burst is not turned into a fake schedule.
- a TCP keepalive can look the same as a retransmitted one byte packet. Neither is used for `SUSPICIOUS_PACKET_HEARTBEAT`.

What the evidence means:

- `SUSPICIOUS_PACKET_HEARTBEAT` describes a suspicious behaviour. It doesn't name a malware family.
- A normal program with its own protocol on port 443 can cause it too.
- For traffic you checked and trust, add a whitelist rule for this evidence type and that source or destination.
- Don't whitelist port 443 for everything, and don't treat every `PERIODIC_PACKETS` as malicious.
- The C2 model of the `beacon_detector` module is not used on packets. It was trained on connections.

What each evidence has:

- who sent and who received the packets, and the UID of the connection.
- the repeat interval, how many gaps follow it and how much they vary.
- the usual size of the messages.
- the times and sizes of the packets it is based on. No content.

When it is set:

- The evidence can be set while the connection is still open. The `conn.log` line of the connection only comes when Zeek closes it.
- If an info evidence was set and the stronger one applies later, the stronger one is set right away.
- After the stronger one was set, the info one is not set again for the same connection, direction and kind of packet.
- If the schedule goes on, the next evidence is set at around 100 packets, then 1,000 and so on.

## Enable and run

Packet timing is on in the default `config/slips.yaml`. In the configuration file you pass with `-c`:

```yaml
beacon_detector:
  enabled: true
  packet_timing:
    enabled: true
```

- The Zeek collector is loaded when `beacon_detector` is enabled, is not in `modules.disable`, and `packet_timing.enabled` is not `false`.
- If your configuration file has no `packet_timing` section, the default is used, which is enabled.
- Set `beacon_detector.packet_timing.enabled: false` to turn it off.
- Enabling another evidence type or opening a web page doesn't turn it on.
- Restart Slips after changing these options.

Old outputs:

- Packet times are written by Zeek to a new `packet_timing.log`.
- An output made before this can't get them back with `--view`. Run Slips on the PCAP again.
- A Zeek directory can be given to Slips directly when it already has this log.

Things to check:

- Keep `parameters.tcp_inactivity_timeout` longer than the gap you expect between messages.
  - Slips sets it to 60 minutes by default.
  - With Zeek's own default of 5 minutes, messages that are 300.7 seconds apart would be split into separate connections.
- Measure the cost on your own traffic before using it all the time on a busy network.

## Parameters

All options are under `beacon_detector.packet_timing` in `config/slips.yaml`. Restart Slips to apply them.

| Option | Default | What it does |
|---|---|---|
| `enabled` | `true` | Loads the Zeek collector and checks what it collects. Turn it off to save the CPU used per packet. |
| `include_acks` | `false` | Also collects pure ACKs and TCP keepalive probes. They can only set info evidence. Leave it off to get less noise. |
| `expected_tls_ports` | `[443]` | Ports where TLS is expected. Regular small messages with no known protocol on these ports set `SUSPICIOUS_PACKET_HEARTBEAT`. Up to 64 ports. An empty list turns that evidence off. |
| `suspicious_threat_level` | `medium` | Threat level of `SUSPICIOUS_PACKET_HEARTBEAT`: `info`, `low`, `medium`, `high` or `critical`. Lower it so it adds less to the score of the host. |

The values below are fixed in `modules/beacon_detector/detection_settings_reader.py`. They are not options of `config/slips.yaml`.

| Fixed value | Meaning |
|---|---|
| 12 packets | Packets needed before a schedule is checked. |
| 64 packets | The latest packets kept for each connection, direction and kind of packet. |
| every 8 packets | How often Zeek sends an update after the first 12 packets. |
| 2048 connections | Connections followed at the same time. |
| 30 seconds | Packets in the first 30 seconds of a connection are skipped. |
| 1 second | Shortest gap between two packets. |
| 60 seconds | Time the packets must cover. |
| 512 bytes | Largest packet that is collected. |
| 90% and 10% | For `PERIODIC_PACKETS`: part of the gaps that must follow the schedule, and how much they can vary. |
| 95% and 5% | The same two values for `SUSPICIOUS_PACKET_HEARTBEAT`. |
| 128 bytes and 90% | For `SUSPICIOUS_PACKET_HEARTBEAT`: largest usual message, and part of the messages that must have the same size. |
| 0.85 and 0.6 | Confidence of `SUSPICIOUS_PACKET_HEARTBEAT` and of `PERIODIC_PACKETS`. |

Zeek explains the cost and the meaning of the sequence numbers of its
[`tcp_packet` event](https://docs.zeek.org/en/v8.0.5/scripts/base/bif/plugins/Zeek_TCP.events.bif.zeek.html#id-tcp_packet).

## How it keeps memory and CPU low

In Zeek (`zeek-scripts/packet-timing.zeek`):

- The work per TCP packet is small and always the same size.
- Each connection has at most six lists: two directions times three kinds of packet (data, ACK, keepalive). Each list keeps the latest 64 packets.
- Zeek sends a summary after 12 packets, then after every 8 more, and when the connection closes if something new was not sent yet.
- When a connection closes, its memory is freed. A connection that is quiet for one hour is forgotten.
- When 2048 connections are followed, new ones are not added and a warning is logged.

In Slips:

- Slips gets the summaries through the `new_packet_timing` channel. It doesn't get one message per packet.
- The profiler only reads, stores and passes on the summaries.
- The `beacon_detector` module looks for the schedule, using the same method as for connections.
- What was already reported is remembered for a limited number of connections.
- The collector starts empty every time Zeek starts. Saved summaries can be viewed later, but normal flows can't replace packet times that were not collected.

## Looking at packet timing in the web interface

Where the packet timing samples are shown:

- only in the `PERIODIC_PACKETS` and `SUSPICIOUS_PACKET_HEARTBEAT` evidence, next to the recorded timing decision.
- not in other evidence views, even when they share the UID of the connection. For example **Long Connection** uses the duration, not packet times.
- they are not counted as application protocol records.

The **Packet timing** tab:

- shows the gap between each packet and the one before it, in seconds or milliseconds, next to the size of the packet.
- the first packet has no gap.
- hover over a packet number to see its full timestamp. The original timestamps are also in the JSON that can be expanded.
- the summary shows the direction, the application protocol, the number of packets shown, the median gap and the range of the gaps.
- the number of packets shown can be lower than the total number counted in a long connection.
- these are only the collected data, ACK or keepalive packets of one direction. They are not all the TCP packets.
- packets that are broken or out of order are not sorted or removed. The web interface says that their gaps can't be computed.

The **Why this was flagged** panel, shown when the saved numbers of the evidence are available:

- shows the repeat interval, the percentage of gaps that match it and how much the timing varies.
- **More detection details** adds how many messages have the same size, the median size, and whether the schedule is between packets or between groups of packets.
- a gap matches when it is one interval long, or an allowed whole number of intervals.
- how much the timing varies is not the same as the confidence of the evidence.
- the panel shows what was recorded when the evidence was set. It doesn't use the current configuration and doesn't detect again in the browser.

## Example: training-capture-022

What the capture has:

- A known DarkVNC server: `10.0.2.15 → 37.48.125.108:443`.
- The client sends an **8 byte message about every 300.5–300.8 seconds**.
- One TCP connection has 85 of these messages over about seven hours.
- They are real application data. They are not retransmitted packets and not TCP keepalives.
- The server sends application data at the start, but Zeek recognizes no TLS or other protocol on port 443.

What Slips finds with the default settings:

- The first long connection reaches 12 messages about 1 hour and 1.5 minutes into the capture. The interval is about 300.503 seconds.
- `SUSPICIOUS_PACKET_HEARTBEAT` is set for it. Slips doesn't use the IP of the server or the name `DARKVNC` for this.
- Short connections with only a few messages don't have enough packets to be checked.

Results on the full capture (613,753 packets):

- 17 summaries came from Zeek.
- ✅ Three medium `SUSPICIOUS_PACKET_HEARTBEAT` evidence were set, all for the known DarkVNC server.
- ✅ One `PERIODIC_PACKETS` evidence was set. No other server got a `SUSPICIOUS_PACKET_HEARTBEAT`.
- This is the result for one capture. It is not a false positive rate.

Cost on this capture, with the same Zeek scripts and TCP timeout:

| Run | Zeek CPU time |
|---|---|
| Without packet timing | 2.586 seconds |
| With packet timing | 3.218 seconds |

- That is about 0.632 seconds more, or 24%. The total time on the clock changed from run to run because of caching.
- When packet timing is off, the Zeek script is not loaded, so there is no extra cost.
- Python doesn't handle every packet. It only checks the summaries.

About the PCAP file:

- The original PCAP ends with a cut packet. The test used a copy with only the complete packets. The original file was not changed.
- This has nothing to do with the detection.

### Running this capture with less noise

The first run of this capture also had many evidence from other models that were not about the DarkVNC server:

| Module | Evidence |
|---|---|
| `ml_linear_model` | 447 |
| `ml_online_model` | 12 |
| `anomaly_detection_https` | 108 |

- These need a review before those models are used to score this capture.
- Lowering the alert threshold for everything would make this noise worse.

For a cleaner test of this capture:

- Add these three modules to `modules.disable` and enable packet timing.
- Keep `beacon_detector` and the detectors of each protocol enabled.
- This is only for this test. It doesn't change the defaults of Slips.
- Use a free web port and a new output directory.

```bash
nice -n 15 .venv-macos/bin/python slips.py -m -w \
  -c output/packet-rhythm-development/conservative-pcap-022.yaml \
  -f output/packet-rhythm-development/readable-capture.pcap \
  -o output/pcap-case-22-packet-timing --web-port 55022
```

- `conservative-pcap-022.yaml` is a copy of the PCAP analysis configuration with the changes above.
- `readable-capture.pcap` is the copy of the capture without the cut last packet.
