# Detection modules

Slips is a behavioral-based IPS that uses machine learning to detect malicious behaviors in the network traffic. It is a modular software that can be extended. When Slips is run, it spawns several child processes to manage the I/O, to profile attackers and to run the detection modules.

Here we describe what detection modules are run on the traffic to detect malicious behaviour.


Modules are Python-based files that allow any developer to extend the functionality of Slips. They process and analyze data, perform additional detections and store data in Redis for other modules to consume. Currently, Slips has the following modules:


<style>
table {
  font-family: arial, sans-serif;
  border-collapse: collapse;
  width: 100%;
}

td, th {
  border: 1px solid #dddddd;
  text-align: left;
  padding: 8px;
}

tr:nth-child(even) {
  background-color: #dddddd;
}
</style>


<table>
  <tr>
    <th>Module</th>
    <th>Description</th>
    <th>Status</th>
  </tr>
  <tr>
    <td>Beacon Detector</td>
    <td>Finds connections that repeat on a regular schedule, and the ones that look like malware C2. Replaces the RNN C&C Detection module, which is now disabled by default. See <a href="beacon_detector.html">the beaconing docs</a>.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>ARP</td>
    <td>Finds ARP scans and MITM with ARP in the local networrk.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Exporting Alerts</td>
    <td>Exports Slips alerts to Slack servers and STIX servers.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>IP Info</td>
    <td>Finds Geolocation country, and ASN for an IP address.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>CESNET</td>
    <td>Send and receive alerts from warden servers.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Risk IQ</td>
    <td>Finds information from RiskIQ, such as passive DNS for domains and downloads the Threat Intelligence feed.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Update Manager</td>
    <td>Takes care of downloading each of the files used by Slips, but only if there is a need to update them. It stores and checks the ETags of remote files to know if they changed. It can be configured to update each file with a different frequency. Most importantly it updates all the Threat Intelligence feeds.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Threat Intelligence</td>
    <td>Checks if any domain or IP is included in Threat Intelligence feeds. Domains include DNS requests, DNS replies, HTTP hostnames, and TLS SNI. IPs include source and destination IPs, both IPv4 and IPv6. </td>
    <td>✅</td>
  </tr>
  <tr>
    <td>HTTPS Anomaly Detection</td>
    <td>Learns each host's usual HTTPS traffic and reports unusual changes.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Service Anomaly Detection</td>
    <td>Reports new services on local computers, unknown clients, and connections at unusual hours or of unusual length.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Port Scan Detector</td>
    <td>detects Horizontal and Vertical port scans</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Timeline</td>
    <td>creates a timeline of what happened in the network based on all the flows and type of data available</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>RNN C&C Detection</td>
    <td>detects command and control channels using recurrent neural network and the stratosphere behavioral letters</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>VirusTotal</td>
    <td>module to lookup IP address on VirusTotal</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Flow Alerts</td>
    <td>Finds malicious behaviours by analyzing one flow at a time. It detects self-signed certificates, invalid TLS certificates, Zeek vertical and horizontal port-scan notices, long connections, successful SSH, DNS and connection heuristics, SMTP bruteforce, and related per-flow behaviours.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Bruteforcing</td>
    <td>Detects SSH bruteforcing from repeated SSH sessions, SSH authentication metadata, client banners from software.log, and Zeek SSH password-guessing notices.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Leak Detector</td>
    <td>module to  detect leaks of data in the traffic using YARA rules</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>ARP</td>
    <td>module to check for ARP attacks in ARP traffic</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>HTTP Analyzer</td>
    <td>module to analyze HTTP traffic.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Blocking</td>
    <td>Blocks the alerted IPs in the Linux iptables Firewall.</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>ml_linear_model</td>
    <td>standalone linear sklearn-based module to detect malicious flows using machine learning.<br/>
    <i>This module uses a machine learning model that is the result of training with the <a href="https://github.com/stratosphereips/pipeline_ml_training_for_SLIPS">Slips-ML-Training-Pipeline</a>. The official models, along with training results, usage instructions, and details on how they were trained, are published in the <a href="https://github.com/stratosphereips/Stratosphere-ML-trained-models">Stratosphere-ML-trained-models</a> repository.</i></td>
    <td>✅</td>
  </tr>
  <tr>
    <td>ml_online_model</td>
    <td>standalone online module to detect malicious flows using machine learning.<br/>
    <i>This module uses a machine learning model that is the result of training with the <a href="https://github.com/stratosphereips/pipeline_ml_training_for_SLIPS">Slips-ML-Training-Pipeline</a>. The official models, along with training results, usage instructions, and details on how they were trained, are published in the <a href="https://github.com/stratosphereips/Stratosphere-ML-trained-models">Stratosphere-ML-trained-models</a> repository.</i></td>
    <td>✅</td>
  </tr>
  <tr>
    <td>LLM</td>
    <td>shared service module that sends prompts to configured OpenAI, Anthropic, or Ollama backends and publishes the replies for other modules</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>Alert Summary</td>
    <td>analyst-facing module that summarizes each alert and its correlated evidence into one human-readable paragraph using the shared LLM service</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>RegexGenerator</td>
    <td>shared service module that continuously generates pseudo-random regexes, rejects those matching benign corpora, and stores accepted regexes for later modules</td>
    <td>✅</td>
  </tr>
  <tr>
    <td>T Cell</td>
    <td>immune-style responder that consumes PAMP evidence, matches accepted regexes, and escalates to blocking or memory using a per-antigen state machine</td>
    <td>✅</td>
  </tr>

</table>

## Connections outside the local subnet

`conn_analyzer` checks for connections that use private IP addresses outside the monitored subnet.

What is checked:

- DNS queries on UDP port 53 are checked by `flow_alerts` instead, so one connection is not reported twice.
- Known DNS servers on port 53, and special addresses such as multicast, loopback and link-local, are skipped.
- TCP connections are skipped if Slips did not see [who started them](flow_alerts.md#tcp-direction-when-capture-starts-during-an-existing-connection).
- Connections from an IP to itself are skipped.

For a connection from A to B, Slips creates two linked `DIFFERENT_LOCALNET` evidence:

| Host | Severity | Why |
| --- | --- | --- |
| A, the source | High | A started the connection. |
| B, the destination | Info | B only received it, so this adds no points to B's score. |

- Each evidence is saved in its own host's profile, and both point to the same flow.
- The severity depends on who started the connection, not on which address is outside the subnet.
- Example: with local subnet `192.168.0.0/16`, an ICMP flow from `10.0.2.2` to `10.0.2.15` gives high evidence for `10.0.2.2` and info evidence for `10.0.2.15`.
- The description says which host started or received the connection, and which addresses are outside the subnet.
- For ICMP, the description shows the type and code, not ports.

Which subnet is used in live capture:

- Slips uses the subnet that was active when the flow was captured, even if the flow is processed later.
- Slips reads the network settings every few seconds, so the first packets after a network change can be older than the new settings.
- Slips uses the new settings for such a packet only if all of these are true:
  - The new settings were saved at most 10 seconds after the packet.
  - The packet does not match the previous settings.
  - The packet's IP and MAC match the interface's own address, or the new gateway with the other side inside the new subnet.
- Having the same private address range is not enough to switch to the new settings.
- Slips remembers up to 10 recent network changes.
- Device IP changes and saved host information use the same rule.

Which subnet is used for PCAPs and Zeek logs:

- A private range from `parameters.client_ips`, if you set one.
- Otherwise, the range of the first private source address Slips sees.
- A recording can contain more than one private network, so this evidence alone does not prove an attack.
- Slips does not change evidence saved by older runs. Analyze the capture again into a new output directory to get new results.

## Long connections

`conn_analyzer` checks non-ICMP unicast flows against `long_connection_threshold`.
ICMP and ICMPv6 records are excluded regardless of their aggregated duration.
It excludes limited IPv4 broadcast (`255.255.255.255`), directed broadcast
under the subnet recorded at capture time, multicast IPs, and broadcast or
multicast destination MACs. An address ending in `.255` is not automatically
a broadcast: its subnet determines that. Short flows do not need the broadcast
subnet lookup.

P2P receivers discard explicit Long Connection reports identifying ICMP,
ICMPv6, limited broadcast or multicast endpoints. Other detections in a mixed report remain available.
Saved local observations with the same explicit endpoints are excluded from
outgoing reputation reports. Subnet-specific broadcast classification stays
with the capturing peer, which knows the original subnet and Ethernet data.
Catch-up storage and bootstrap also exclude explicit ICMP duration findings.
These checks run in module workers and add no core capture/profiling work.

## Device IP changes across networks

This part applies to live interface capture:

- For each network you join, `conn_analyzer` remembers the first private IPv4 address of each MAC.
- A network is recognized by its router and IPv4 subnets.
- If you move from home Wi-Fi to a hotspot, or come back to home Wi-Fi, Slips starts learning again.
- Addresses learned on other networks or in earlier runs are not compared.
- A DNS server change alone does not make Slips start again.
- Flows processed late are compared with the network that was active when they were captured.

When evidence is created:

- The same MAC uses a different IPv4 address on the same network: `DEVICE_CHANGING_IP`, medium threat, 80% confidence.
- No evidence if both addresses are assigned by your system to the monitored interface itself.
- The gateway is never reported.

When the older check is used instead (see [Devices changing IPs](flow_alerts.md#devices-changing-ips)):

- Slips analyzes a PCAP or Zeek logs.
- The address is outside the current subnets.
- Slips has no usable network settings for the flow.

Memory limits (the least recently used entries are removed first):

- 4096 remembered devices.
- 8192 seen MAC and IP pairs.
- 64 networks.

Slips does not remove evidence it already saved.

## Bruteforcing Module

The `Bruteforcing` module is responsible for SSH bruteforcing detection.

It consumes:

- `ssh.log`
- `software.log`
- `notice.log`

It correlates repeated SSH sessions by source IP, destination IP, destination port, and time window. It starts alerting at `9` attempts by default, reports sparsely as the count grows, uses the SSH client banner to adjust confidence, and uses Zeek `SSH::Password_Guessing` notices as confirmation.

For the full design and configuration details, see:

- [Bruteforcing Module](bruteforcing.md)
## LLM Module

The LLM module is a shared service for other Slips modules.

It listens on the Redis channel `llm_request`, sends the request to the selected
configured backend, and publishes the result on `llm_response`.

For the full request and response format, backend configuration, and examples,
see [LLM Module](llm_module.md).

## Alert Summary Module

The Alert Summary module is an analyst-facing consumer of the shared LLM
service.

It listens on `new_alert`, loads the evidence records referenced by the alert,
sends that structured context to the shared `LLM` module, and writes one
paragraph per alert to `output/alerts/alerts_summary.log`.

The generated paragraph is meant to help a human analyst quickly judge whether
the alert looks real, how strong the evidence is, and what operational risk it
implies.

For the full configuration, prompt behavior, and output format, see
[Alert Summary Module](alert_summary_module.md).

## Regex Generator Module

The RegexGenerator module is a shared service for other Slips modules.

It uses the shared LLM module to generate one regex at a time for DNS domains,
URIs, filenames, TLS SNI, and certificate CN fields, tests that regex against
a benign corpus, and stores accepted regexes in a local SQLite database.

For the full configuration, acceptance pipeline, and DB helper usage, see
[Regex Generator Module](regex_generator_module.md).

## T Cell Module

The T Cell module is a second-stage immune responder for Slips.

It listens on `evidence_added`, uses the central `evidence_signal` field,
extracts structured antigens from evidence and linked altflows, and checks
those values against accepted regexes already stored by `RegexGenerator`.
Depending on co-stimulation and context signals, it becomes tolerant,
activates, requests containment over `new_blocking`, or stores memory in its
own SQLite DB. Both `PAMP` and `DAMP` can create a recognized cell when a
regex matches an extracted antigen, but `DAMP` primes a weaker cell with
stricter later thresholds and a shorter wait window. Stored `DAMP`
observations also raise the danger pressure used by co-stimulation and
context.

For the full state machine, formulas, DB schema, and configuration, see
[T Cell Module](t_cell_module.md).

## Service anomaly detection

This module learns how services are normally used. It is enabled by default
and reports:

- new services on local computers,
- unknown clients, even when their attempt fails,
- connections at unusual hours,
- unusually short or long TCP connections.

See [Service anomaly detection](service_anomaly_detection.md) for settings and
tests.

## HTTPS Anomaly Detection Module

For the full technical description of the HTTPS anomaly detector (features, training, adaptation, z-score logic, evidence format, and configuration), see:

- [HTTPS Anomaly Detection](https_anomaly_detection.md)

The module ships with a local HTML report generator that visualizes detections, confidence levels, and top anomaly reasons from `https_anomaly_detector.log`.



### Virustotal Module

This module is used to lookup IPs, domains, and URLs on virustotal.

To use it you need to add your virustotal API key in ```config/vt_api_key```

### RiskIQ Module

This module is used to get different information (passive DNS, IoCs, etc.) from [RiskIQ](https://www.riskiq.com/)
To use this module your RiskIQ email and API key should be stored in ```config/RiskIQ_credentials```

the format of this file should be the following:

```
example@domain.com
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

The hash should be your 64 character API Key.

The path of the file can be modified by changing the ```RiskIQ_credentials_path``` parameter in ```config/slips.yaml```

## RNN C&C Detection Module

- This old module is disabled by default. The [beaconing module](beacon_detector.md) replaces it.
- It is still there, so that the two can be compared. The text below describes it.
- The [original review](cc_detection_strategy.md) explains what was wrong with it.

This module is used to detect command and control channels in a network by analyzing the features of the network flows and representing them as Stratosphere Behavioral Letters(Stratoletters). This is achieved through the use of a recurrent neural network, which is trained on these letters to identify and classify potential C&C traffic.

### Strato letters

Stratoletters is a method used to represent network flows in a concise and standardized manner.
Stratoletters encodes information about the periodicity, duration, and size of network flows into a string of letter(s) and character(s).

The **letter** is the key part in a Stratoletter string. It is derived from a dictionary and defined based on the features of the flow such as periodicity, size and duration.

*periodicity* : A number that denotes how frequent the flow is, calculated based on time of past flows

-1 = No previous data

1-4 = 1 strongly periodic to 4 strongly not periodic

*size* : Number denotes the size of flow, range from 1 to 3

*duration* : Number that denotes the duration of flow, range from 1 to 3

A visual representation of the dictionary from which letter is derived

In this image, each block represents the possible values of the letter,
We choose the block based on the periodicity
and choose the letter from the block based on the duration(number of row) and size (number of column).

![stratoletters letter mapping matrix](https://raw.githubusercontent.com/stratosphereips/StratosphereLinuxIPS/develop/docs/images/stratoletters.png)


Example:
```commandline
# Slips computed value of the flow
periodicity = 1     # Strongly periodic
duration = 1
size = 3
letter = g          # lowercase letter for periodicity 1(Strongly periodic) and 3(Weakly not periodic)
```
```commandline
periodicity = -1    # no previous flow data
duration = 2
size = 3
letter = 8          # the letter will be an integer if there is no previous data
```
```commandline
periodicity = 4     # Weakly not periodic
duration = 3
size = 3
letter = Z          # uppercase letter for periodicity 2(Weakly periodicity) and 4(Strongly not periodicity)
```

Stratoletters represent details of current flow and past available flow with latest on left. The current flow symbol is concise of three parts.

each symbol consists of hrs passed since last flow + a letter that represents the periodicity,size and dur of the
flow + a char showing the time passed since last flow

```
symbol = zeros + letter + timechar
 ```

*zero* : hours passed since last flow, each hour is represented by 1 zero. foe xample, 2 hours = ```00```

*letter* : chosen based on the periodicity, size, and dur of the flow eg: `1`,`w`,`H`

*timechar* : character to denote the time eloped since last flow, can be: `.`, `,`, `+`, `*` or null

Ultimately this is how a Stratoletter is formed
```commandline
No of hours passed since last flow = 2
periodicity = 2     # Weakly not periodicity
duration = 1
size = 1
timechar =
stratoletter of last flow = 9*z*
letter = A
symbol = 00A9*z*

No of hours passed since last flow = 0
periodicity = 3     # Weakly not periodic
duration = 1
size = 2
timechar = *
stratoletter of last flow = e.
letter = u
symbol = u*e.
```
Then the model will predict how secure each flow is based on the Stratoletter
```commandline
symbol = 99*z*i.i*
model_score = 0.9573354
symbol = 99.
model_score = 0.9063127
symbol = 77*g.g*g*g.g.g.g*x*x*x*g.g.
model_score = 0.96772265
```
In first example **9** is Stratoletter of current flow. **9*** is previous one, **z*** is before that and so on.

### Fixes made to the RNN module

Fixed:

- It now accepts the Zeek state `SF`. It compares state names exactly, so `NotEstablished` is not taken for `Established` anymore.
- Training and running prepare the input in the same way: padding with the number zero, and the latest 500 symbols.
- The confidence counts the flows only, not the punctuation or the long gap symbols between them.
- It runs the model less often and keeps a small cache, so it repeats less work.

Not changed:

- The `.h5` model that comes with Slips was not trained again and keeps its old letter numbers. In it, the letter `a` and the padding are both the number zero. Changing that without training again would break the model.

### Training a new RNN model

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

## Leak Detection Module

This module on runs on pcaps, it uses YARA rules to detect leaks.

You can add your own YARA rule in ```modules/leak_detector/yara_rules/rules``` and it will be automatically compiled and stored in ```modules/leak_detector/yara_rules/compiled``` and matched against every pcap.

## Blocking Module

Blocking in Slips is done for any IP that results in an alert. If an IP is detected as malicious and is blocked,
it stays blocked forever, unless it is unblocked manually.

The feature of unblocking IPs after a while is not supported yet.

The blocking is done using iptables, and the blocked IPs are stored in the database for future reference.

Blocking is disabled by default. To enable blocking in slips, start slips with the ```-p``` flag.

This feature is only supported in linux using iptables when running on an interface.

## Exporting Alerts Module

Slips supports exporting alerts to other systems using different modules (ExportingAlerts, CESNET sharing etc.)


For now the supported systems are:

- Slack
- TAXII Servers (STIX format)
- Warden servers
- suricata-like JSON format
- Logstash


Refer to the [exporting section of the docs](https://stratospherelinuxips.readthedocs.io/en/develop/exporting.html) for detailed instructions on how to export.


## Flowalerts Module

This module is responsible for detecting malicious behaviours in your traffic.

Refer to the [Flowalerts section of the docs](https://stratospherelinuxips.readthedocs.io/en/develop/flowalerts.html) for detailed explanation of what Slips detects and how it detects.

## Disabled alerts

All Slips detections are turned on by default. Configure the detections to
disable in `config/slips.yaml` before starting Slips.

Slips support disabling unwanted alerts, simply add the detection you want to disable in
the ```disabled_detections``` list and slips will not generate any alerts of this type.

For example, to disable connections without DNS resolution:

```yaml
DisabledAlerts:
  disabled_detections: [CONNECTION_WITHOUT_DNS]
```

Use the uppercase `EvidenceType` names listed in the comments above this
setting in `config/slips.yaml`. Legacy CamelCase names remain accepted. The
setting is applied when a Slips run starts, so restart Slips after changing it.


Supported detections are:


ARPScan, ARP-outside-localnet, UnsolicitedARP, MITM-ARP-attack, SSHSuccessful,
LongConnection, MultipleReconnectionAttempts,
ConnectionToMultiplePorts, InvalidCertificate, UnknownPort, Port0Connection,
ConnectionWithoutDNS, DNSWithoutConnection,
MaliciousJA3, DataExfiltration, SelfSignedCertificate, VerticalPortscan,
HorizontalPortscan, Password_Guessing, MaliciousFlow,
SuspiciousUserAgent, multiple_google_connections, NETWORK_gps_location_leaked,
 Command-and-Control-channels-detection,
ThreatIntelligenceBlacklistDomain, ThreatIntelligenceBlacklistIP,
MaliciousDownloadedFile, DGA, MaliciousSSLCert, YoungDomain, MultipleSSHVersions
DNS-ARPA-Scan, SMTPLoginBruteforce, BadSMTPLogin,
IncompatibleUserAgent, ICMP-Timestamp-Scan, ICMP-AddressScan, ICMP-AddressMaskScan


## Threat Intelligence Module

Slips has a complex system to deal with Threat Intelligence feeds. The Threat Intelligence Module in Slips is designed to enhance detection capabilities, utilizing both external and internal thread intelligence sources.

Slips supports various indicators of compromise (IoCs) from Threat Intelligence (TI) feeds, including IPs, IP ranges, domains, JA3 hashes, and SSL hashes. This provides comprehensive coverage against potential threats

While file hashes and URLs aren't supported in TI feeds directly, Slips compensates by integrating with specialized external services for these types of IoCs.

### External Threat Intelligence Services

Besides searching 40+ TI files for every IP/domain Slips encounters, Slips integrates with the following external threat intelligence services to enrich its detection capabilities:

**URLhaus**: This service is utilized for checking URLs observed in `http.log` and files observed in `files.log` against known malicious URLs and files. URLhaus provides a comprehensive database of malicious URLs, which Slips queries to determine if observed URLs or files are associated with known malware or phishing campaigns.

**Spamhaus**: Spamhaus is used for inbound traffic IP lookups to assess the reputation of IP addresses encountered during the analysis. By querying Spamhaus, Slips can identify IP addresses associated with spamming activities, botnets, and other malicious behaviors, enhancing its ability to detect and alert on suspicious network traffic.

**Circl.lu**: Circl.lu's service is leveraged for hash lookups, particularly for downloaded files. Each file hash extracted from `files.log` is checked against Circl.lu's extensive database of known malicious file hashes. This integration allows Slips to identify and react to the transfer or presence of known malicious files within the monitored network environment.

Circllu returns scores (`hashlookup:trust`) for each md5. this score ranges from 0 to 100, with 0 being the most malicious.
This score is converted to a value that slips can deal with using the following equation
```python
malicious_percentage = 100 - circll_score
# scale the benign percentage from 0 to 1
threat_level = float(malicious_percentage) / 100
```
And then it's converted to a string threat level using the table in https://stratospherelinuxips.readthedocs.io/en/develop/architecture.html#threat-levels

**URLhaus Access**:
  - **Purpose**: Identify malicious URLs and files.
  - **Method**: Slips queries the URLhaus API with URLs and file hashes observed in network traffic logs.
  - **Response Handling**: If a URL or file is found in the URLhaus database, Slips generates an alert indicating the presence of a known threat.

**Spamhaus Access**:
  - **Purpose**: Assess the reputation of IP addresses.
  - **Method**: IP addresses are queried against Spamhaus's DNSBL (DNS-based Block List).
  - **Response Handling**: Slips interprets the DNSBL response to determine if an IP address is associated with known malicious activities, triggering alerts accordingly.

**Circl.lu Access**:
  - **Purpose**: Perform hash lookups for downloaded files.
  - **Method**: File hashes are checked against Circl.lu's database via their API.
  - **Response Handling**: Matches with known malicious hashes result in the generation of alerts to inform about potential threats.

By integrating these external services, Slips significantly enhances its detection capabilities, allowing for real-time alerting on threats identified through global intelligence feeds. This integration not only broadens the scope of detectable threats but also contributes to the overall security posture by enabling proactive responses to emerging threats.


### Matching of IPs

Slips gets every IP it can find in the network (DNS answers, HTTP destination IPs, SSH destination IPs, etc.)
and tries to see if it is in any blacklist.

If a match is found, it generates an evidence, if no exact match is found,
it searches the Blacklisted ranges taken from different TI feeds.


### Matching of Domains
Slips gets every domain that can find in the network and tries to see if it is in any blacklist.
The domains are currently taken from:

- DNS requests
- DNS responses
- HTTP host names
- TLS SNI

Once a domain is found, it is verified against the downloaded list of domains
from the blacklists defined in ```ti_files``` path in the configuration file ```config/slips.yaml```.
which is ```config/TI_feeds.csv``` by default.
If an exact match is found, then an evidence is generated.

If an exact match is not found, then Slips verifies if the verified domain is a
subdomain of any domain in the blacklist.


For example, if the domain in the traffic is _here.testing.com_,
Slips first checks if the exact domain _here.testing.com_ is in any blacklist,
and if there is no match, it checks if the domain _testing.com_ is in any blacklists too.

Slips also sets evidence about DNS answers of blacklisted domains. If test.com is blacklisted, and test.com resolves to 1.2.3.4, slips sets
an evidence when it encouters the DNS answer with 1.2.3.4.

### Matching of JA3 Hashes

Every time Slips encounters an TLS flow,
it compares each JA3 and JA3s with the feeds of malicious JA3 and alerts when
there’s a match.
Slips is shipped with the Abuse.ch JA3 feed by default
You can add your own SSL feed by appending to the ```ja3_feeds``` key in ```config/slips.yaml```

### Matching of SSL SHA1 Hashes

Every time Slips encounters an SSL flow, it tries to get the certificate hash from zeek ssl.log,
then it compares the hash with our list of blacklisted SSL certificates

Slips is shipped with the Abuse.ch SSL feed by default,

You can add your own SSL feed by appending to the ```ssl_feeds``` key in ```config/slips.yaml```


### Matching of ASNs

Every time Slips sees a new IP, it stores info about it in the db, for example its organization, RDNs, and ASN.
If the ASN of an IP matches a blacklisted ASN, slips alerts.

Blacklisted ASNs are read from out local TI file ```config/local_data_files/own_malicious_iocs.csv```,
so you can update them or add your own.

### Local Threat Intelligence files

Slips has a local file for adding IoCs of your own,
it's located in ```config/local_data_files/own_malicious_iocs.csv``` by default,
this path can be changed by changing ```download_path_for_local_threat_intelligence``` in ```config/slips.yaml```


The format of the file is "IP address/IP Range/domain/ASN","Threat level", "Description"

Threat level available options: info, low, medium, high, critical

Refer to the [architecture section of the docs](https://stratospherelinuxips.readthedocs.io/en/develop/architecture.html) for detailed explanation of Slips threat levels.


Example:

    "23.253.126.58","high","Simda CC"
    "bncv00.no-ip.info", "critical", "Variant.Zusy"

### Local JA3 hashes

Slips has a local file for adding JA3 hashes of your own,
it's located in ```config/local_data_files/own_malicious_JA3.csv``` by default.

The format of the file is "JA3 hash", "Threat level", "Description"

Threat level available options: info, low, medium, high, critical

Refer to the [architecture section of the docs](https://stratospherelinuxips.readthedocs.io/en/develop/architecture.html) for detailed explanation of Slips threat levels.

Example:

    "e7d705a3286e19ea42f587b344ee6865","medium","Standard tor client"
    "6734f37431670b3ab4292b8f60f29984", "high", "Trickbot Malwar"


### Whitelisting known FP hashes

To avoid false positive "Malicious downloaded file" detections, before looking up MD5 hashes of each downloaded file online, Slips checks if the given hash is part of a known FP.

The list of known FP MD5 hashes is at config/local_ti_files/known_fp_md5_hashes.csv. This list is taken from https://github.com/Neo23x0/ti-falsepositives/tree/master

If the hash is a part of that list, Slips doesn't look it up.

### Adding your own remote feed


We update the remote ones regularly. The list of remote threat intelligence
files is set in the path of ```ti_files``` variable in ```config/slips.yaml```.
The path of all the TI feeds is in ```config/TI_feeds.csv``` by default.

You can add your own remote threat intelligence feeds in this variable.
Supported extensions are: .txt, .csv, .netset, ipsum feeds, or .intel.

Each URL should be added with a threat_level and a tag, the format is (url,threat_level,tag)

tag is which category is this feed e.g. phishing, adtrackers, etc..

Threat level available options: info, low, medium, high, critical

Refer to the [architecture section of the docs](https://stratospherelinuxips.readthedocs.io/en/develop/architecture.html) for detailed explanation of Slips threat levels.


TI files commented using # may be processed as they're still in our database.

Use ```;``` for commenting TI files in ```config/slips.yaml``` instead of ```#```.

Commented TI files (lines starting with ;) will be completely removed from our database.


The remote files are downloaded to the path set in the ```download_path_for_local_threat_intelligence```.
By default, the files are stored in the Slips directory ```permanent/remote_data_files/``` (inside ```parameters.permanent_dir```)
are deleted after slips is done reading them.


Domains found in remote feeds are considered invalid, and therefore discarded by Slips,
if they have suffix that doesn't exist in
https://publicsuffix.org/list/public_suffix_list.dat

### Commenting a remote TI feed

If you have a remote file link that you wish to comment and remove from the database
you can do so by adding ';' to the line that contains the feed link in ```config/TI_feeds.csv```, don't use the '#'
for example to comment the ```bruteforcelogin``` feed you should do the following:

    ;https://lists.blocklist.de/lists/bruteforcelogin.txt, medium,['honeypot']

instead of:

    #https://lists.blocklist.de/lists/bruteforcelogin.txt,medium,['honeypot']

## Update Manager Module

To make sure Slips is up to date with the most recent IoCs in all feeds,
all feeds are loaded, parsed and updated periodically and automatically by
Slips every 24 hours, which requires no user interaction.

The 24 hours interval can be changed by changing the ```TI_files_update_period``` key in ```config/slips.yaml```

Update manager is responsible for updating all remote TI files (including SSL and JA3 etc.)

By default, local slips files (organization_info, ports_info, etc.) are
cached to avoid loading and parsing

then everytime we start slips. However, they are updated automatically by
the update manager if they were changed on disk.

Only one slips instance is allowed to be using the update manager at a time to avoid race conditions.

By default, slips starts without the TI files, and runs the Update Manager in the background
if the ```wait_for_TI_to_finish``` option in slips.yaml is set to yes, slips will not start until the update manager is done

 and all TI files are loaded successfully,
this is useful if you want to ensure that slips doesn't miss
the detection of any blacklisted IPs, but it adds some time to the startup of slips
since it will be downloading, parsing, and caching 45+ different TI feeds.


## IP Info Module

The IP info module has several ways of getting information about an IP address, it includes:

- ASN
- Country by Geolocation
- Given a MAC, its Vendor
- Reverse DNS

It also archives the identity of the hosts it sees, see [Host identity archive](#host-identity-archive).

### ASN

Slips is shipped with an offline database (GeoLite2) in ```databases/GeoLite2-ASN.mmdb```
to search for ASNs, if
the ASN of a given IP is not in the GeoLite2 database, we try to get the ASN online
using the online database using the ```ipwhois``` library.
However, to reduce the amount of requests, we retrieve the range of the IP and we cache the whole range.
To search and cache the whole range of an IP, the module uses the ipwhois library.
The ipwhois library gets the range of this IP by making a connection to the server ```cymru.com``` using a TXT DNS query.
The DNS server is the one set up in the operating system. For example to get the ASN of the IP 13.32.98.150,
you will see a DNS connection asking for the TXT record of the domain ```150.98.32.13.origin.asn.cymru.com```.

### Country by Geolocation

Slips is shipped with an offline database (GeoLite2) in ```databases/GeoLite2-Country.mmdb```
to search for Geolocation.

### Mac Vendors

Slips is shipped with an offline database ```databases/macaddress-db.json``` for
MAC address vendor mapping.

Slips updates this database by default every 2 weeks using the following online db

https://maclookup.app/downloads/json-database/get-db?t=22-08-19&h=d1d39c52de447a7e7194331f379e1e99f94f35f1

You can change how often this db is updated by changing the value of
```mac_db_update``` in ```config/slips.yaml```.

Slips gets the MAC address of each IP from dhcp.log and arp.log and then searches the offline
database using the OUI.

If the vendor isn't found in the offline MAC database,
Slips tries to get the MAc using the online database https://www.macvendorlookup.com

The offline database is updated manually and shipped with slips, you can find it in
the ```databases/``` dir.

Slips makes sure it doesn't perform duplicate searches of the same MAC Address either online, or offline.


### Host identity archive

The IP info module keeps the names and identity clues of hosts across Slips runs,
in ```permanent/host_profiles/hosts.sqlite``` (inside ```permanent_dir```).

- It reads the flows Slips already stored, in small batches, and saves the host names,
  MAC addresses and other clues found in them.
- It also saves what Slips learned about each IP, like its reverse DNS name, ASN,
  country and threat intelligence matches, and refreshes it every 5 minutes.
- After each batch it rests four times as long as the batch took, so a long backlog
  never slows down the lookups or the detection modules.
- When Slips stops, the flows that are still waiting get up to 2 seconds to be saved.

Disabling the ```ip_info``` module also stops this archive.
The files are readable by the user that owns the Slips directory only.

## Reverse DNS
This is obtained by doing a standard in-addr.arpa DNS request.

## ARP Module

This module is used to check for ARP attacks in your network traffic.

By default, zeek doesn't generate and log ARP flows, but Slips is shipped with it's
own zeek scripts that enable the logging of ARP flows in ```arp.log```

The detection techniques are:

- ARP scans
- ARP to a destination IP outside of local network
- Unsolicited ARP
- MITM ARP attack

### ARP Scans

Slips considers an IP performing an ARP scan if it sends 5
or more non-gratuitous ARP to different destination addresses in 30 seconds or less.

### ARP to a destination IP outside of local network

Slips alerts when an ARP flow is being sent to an IP outside of local network as it's a weird behaviour
that shouldn't be happening.

### Unsolicited ARP

Unsolicited ARP is used to update the neighbours' ARP caches but can also be used in ARP spoofing, we detect it with
threat level 'info', so we don't consider it malicious, we simply notify you about it.

### MITM ARP attack

Slips detects when a MAC with IP A, is trying to tell others that now that MAC
is also for IP B (ARP cache attack)


## CESNET sharing Module

This module is responsible for importing and exporting alerts from and to warden server

Refer to the [exporting section of the docs](https://stratospherelinuxips.readthedocs.io/en/develop/exporting.html)
for detailed instructions on CESNET exporting and the format of the configuration files.

To enable the importing alerts from warden servers,
set ```receive_alerts```  to ```yes``` in config/slips.yaml

Slips imports 100 alerts from warden servers each day, and automatically stores the IoCs in our database


Time to wait before receiving alerts from warden server is 1 day by default, you can change this
by chaning the ```receive_delay``` in ```config/slips.yaml```


These are the categories Slips imports:
['Availability', 'Abusive.Spam','Attempt.Login', 'Attempt', 'Information', 'Fraud.Scam', 'Information', 'Fraud.Scam']

## HTTP Analyzer Module

This module handles the detections of HTTP flows

Available detection are:

- Multiple empty connections
- Suspicious user agents
- Incompatible user agents
- Multiple user agents
- Pastebin downloads
- Unencrypted HTTP traffic
- Non-HTTP connections on port 80.




### Multiple empty connections

Due to the usage of empty connections to popular site by malware to check for internet connectivity,
We consider this type of behaviour suspicious activity that shouldn't happen

We detect empty connection to 'bing.com', 'google.com', 'yandex.com', 'yahoo.com' , 'duckduckgo.com' etc.

If Google is whitelisted in `whitelist.conf`, this detection will be suppressed.


### Suspicious user agents

Slips has a list of suspicious user agents, whenever one of them is found in the traffic, slips generates
and evidence.

Our current list of user agents has:
['httpsend', 'chm_msdn', 'pb', 'jndi', 'tesseract']

### Incompatible user agents

Slips uses and offline MAC address database to detect the type of device based on the MAC OUI.

First, Slips store the MAC address and vendor of every IP it sees (if available)

Second, When slips encounters a user agent in HTTP traffic it performs an online
query to http://useragentstring.com to get more info about this user agent,
like the os type, name and browser.

Third, When slips has both information available (MAC vendor and user agent),
it compares them to detect incompatibility using a list of keywords for each operating system.

Available keywords for Apple: ('macos', 'ios', 'apple', 'os x', 'mac', 'macintosh', 'darwin')

Available keywords for Microsoft: ('microsoft', 'windows', 'nt')

Available keywords for Android: ('android', 'google')

- OS keywords only match whole words, so the `nt` inside `Macintosh` is not read as Windows NT.
- The evidence description shows the OS and browser names as written, for example `OS X`.
- Chrome and HeadlessChrome on macOS are not reported just because the OS type is `Macintosh`.

### Multiple user agents

Slips stores the MAC address and vendor of every IP it sees
(if available) in the redis database. Then, when an IP iss seen
using a different user agent than the one stored in the database, it tries to extract
os info from the user agent string, either by performing an online
query to http://useragentstring.com or by using zeek.

If an IP is detected using different user agents that refer to different
operating systems, an alert of type 'Multiple user agents' is made

for example, if an IP is detected using a macOS user agent then an android user agent,
slips detects this with 'low' threat level

### Pastebin downloads

Some malware use pastebin as the host of their malicious payloads.

Slips detects downloads of files from pastebin through HTTP with size >= 700 bytes.

This value can be customized in slips.yaml by changing ```pastebin_download_threshold```

When found, slips alerts pastebin download with threat level low because not all downloads from pastebin are malicious.


### Unencrypted HTTP traffic

When slip sees an HTTP unencrypted traffic in zeek's http.log it generates
an evidence with threat_level low


### Non-HTTP connections on port 80

Slips checks established TCP connections to destination port 80 that exchanged data.

No `NON_HTTP_PORT_80_CONNECTION` evidence is created if any of these is true:

- The `service` field in `conn.log` contains `http`, also combined, for example `http,ssl`.
- Zeek has an HTTP record with the **same connection UID**. An empty `service` field does not mean the traffic is not HTTP.
- Zeek saw HTTP between the same source and destination within 5 minutes before or after the connection.

How the waiting works:

- Slips waits up to 5 minutes for more flows, or until all input is processed, and then checks again.
- Slips does not search through all stored flows for this.

Example: Zeek can log an HTTP request with the unusual method `Get` and leave `service` empty. This is still HTTP, so it can create `WEIRD_HTTP_METHOD` but not `NON_HTTP_PORT_80_CONNECTION`.

Slips does not change evidence saved by older runs. Analyze the capture again to get new results.


### Executable HTTP downloads

`EXECUTABLE_MIME_TYPE` is created when Zeek sees an executable file type in an HTTP response.

- Threat level **medium**, confidence **100%**.
- One evidence for the downloading host and one for the server, each adding 0.5 to that host's score.
- Matched types include `application/x-dosexec`, `application/x-msdownload` and `application/octet-stream`.
- Older versions used low threat. Saved evidence keeps its old level until you analyze the capture again.

### HTTP Host and binary content checks

Slips checks every HTTP request and response pair. One pair can create more than one of these evidence:

| Evidence type | Created when | Threat | Reported host |
| --- | --- | --- | --- |
| `HTTP_IP_HOST` | The `Host` header is an IPv4 or `[IPv6]` address, with or without a port, instead of a domain. | Info | Client |
| `HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE` | A POST has a body that Zeek identifies as binary, and no `Content-Type` value. | Medium | Client |
| `HTTP_BINARY_RESPONSE_AS_HTML` | The server says `text/html`, but Zeek identifies the response body as binary. | Medium | HTTP server |

Why these matter, and when they can be normal:

- `HTTP_IP_HOST` helps to find direct communication with an IP. Routers, monitoring tools and other normal programs also do this, so it does not mean there is an attack.
- A binary upload without a `Content-Type` hides what is being sent.
- A binary file sent as a web page can be a hidden download.
- For `HTTP_BINARY_RESPONSE_AS_HTML`, the client is listed as the other host, and is not blamed for the server's header.

What counts as binary:

- Only the file types Zeek detects (`orig_mime_types` and `resp_mime_types`). Slips does not read the file or the packet content.
- Executables, `application/octet-stream`, common archives, PDF, common image formats, MP3 and MP4.
- Unknown types, plain text, SVG and other types are not treated as binary.

Slips loads `zeek-scripts/http-content-headers.zeek` when it starts Zeek. The script adds these fields to `http.log`:

| Zeek field | Meaning |
| --- | --- |
| `slips_request_content_type` / `slips_response_content_type` | The `Content-Type` that was really sent. Empty means no type was sent. |
| `slips_request_headers_complete` / `slips_response_headers_complete` | Zeek saw the end of the headers. Slips reports a missing `Content-Type` only when this is true. |
| `slips_request_content_encoding` / `slips_response_content_encoding` | The `Content-Encoding` that was sent. The two binary checks are skipped unless it is empty or `identity`, so compressed pages are not reported. |

- Only the main headers of the request and of the final response are kept. Headers of attached parts and replies like `100 Continue` are ignored.
- Each header value is cut at 256 bytes.
- The evidence saves the request number, because many HTTP requests can share one connection UID.

Limits:

- Normal Zeek logs do not have these new fields. Analyze the capture again with Slips' Zeek scripts to get them. Opening an old output folder cannot add them.
- If Zeek cannot tell the type of a binary body, the two binary checks cannot see it.
- A missing file type or file hash in a log does not prove the body was binary or that the header was missing.

All three checks are on by default.


## SMB Analyzer Module

`smb_analyzer` uses Zeek's records to detect:

- Scanning, and access to many shares.
- Share paths that repeatedly name a different server.
- Possible spreading between computers.
- SMB connections to external servers.
- Large sessions and files, and suspicious transfers.
- An executable written to a share, followed by a service request.
- Failed logins.
- Many file changes in a short time.

See [SMB behavior detection](smb_detection.md) for the rules, confidence, settings, memory limits and what this module cannot see.


## Leak Detector Module

This module work only when slips is given a PCAP

The leak detector module uses YARA rules to detect leaks in PCAPs

### Module requirements

In order for this module to run you need:
<ul>
  <li>to have YARA installed and compiled on your machine</li>
  <li>yara-python</li>
  <li>tshark</li>
</ul>

using
```sudo apt install yara```

You can install tshark by running

`sudo apt install wireshark`


### How it works

This module works by

  1. Compiling the YARA rules in the ```modules/leak_detector/yara_rules/rules/``` directory
  2. Saving the compiled rules in ```modules/leak_detector/yara_rules/compiled/```
  3. Running the compiled rules on the given PCAP
  4. Once we find a match, we get the packet containing this match and set evidence.

Packet findings carry their source and destination IPs, ports, transport, timestamp
and capture offset. The detector links a finding to the real Zeek connection by
matching both directions of that five-tuple and checking its time interval. It
never invents a flow UID. When profiling has not stored the connection yet, the
web resolves the saved packet metadata after that flow becomes available;
ambiguous matches remain unlinked.

`IP_GEOLOCATION_RESPONSE` (**IP Geolocation Response**) is info evidence for a location lookup:

- It is created when a packet with coordinates is a successful JSON reply from `ip-api.com/json` or `pro.ip-api.com/json`.
- The coordinates are the service's estimate for the queried IP, not a GPS position sent by a device.
- It is saved on the host that asked, with the queried IP, latitude and longitude. One reply creates one evidence.
- All other packets with coordinates, including uploads, still create `NETWORK_GPS_LOCATION_LEAKED`.



### Extending

You can extend the module be adding more YARA rules in ```modules/leak_detector/yara_rules/rules/```.

The rules will be automatically detected, compiled and run on the given PCAP.

If you want to contribute, improve existing Slips detection modules or implement your own detection modules, see section :doc:`Contributing <contributing>`.


## Network Service Discovery Module

This module is responsible for detecting scans such as:
- Vertical port scans
- Horizontal port scans
- PING sweeps
- DHCP Scans


### Vertical port scans

Slips considers an IP performing a vertical port scan if it contacts 5 or more different destination ports to the
same destination IP in at least one time window (usually 1hs). The flows can be both, Non-Established TCP or
UDP flows. On each arriving flow this check is performed.

The first portscan is detected as soon as it happens so the analysts knows with minimum 5 ports.

Slips reports evidence of a vertical portscan based on a log scale.
meaning every 10, 100, 1000 ports scanned will generate an evidence.
This avoids generating one port scan alert per flow in a long scan.


The total number of _packets_ in all flows in the scan give us the confidence of the scan.

To minimize false positives, Slips ignores the broadcast IP 255.255.255.255 and the multicast IP if it's the source
of vertical port scan.



### Horizontal port scans

- Slips counts the different IPs a source tries on the same port, in the last minute and in the last 30 minutes. These periods don't depend on Slips time windows.
- It reads the TCP flags of each flow to tell new connection attempts apart from what's left of old connections.
- Connections with no data, ACK/FIN probes and UDP with no answer are checked separately.
- IPs that the source connected to successfully a short while ago are treated as reconnections, not as new targets.
- The confidence depends on what the traffic looks like, not on the number of packets.
- Detection starts right away, and no port is skipped, 443 included.

See [Horizontal port scans](horizontal_port_scans.md) for the exact rules, settings and limits.


### PING Sweeps

ICMP messages can be used to find out which hosts are alive in a network.
Slips relies on Zeek detections for this, but it is done with our own Zeek scripts located in
zeek-scripts/icmps-scans.zeek. The scripts detect three types of
ICMP scans: 'ICMP-Timestamp', 'ICMP-Address', 'ICMP-AddressMask'.

We detect a scan every threshold. So we generate an evidence when there is
5,10,15, .. etc. ICMP established connections to different IPs.

Slips does this detection using Slips' own zeek script located in
zeek-scripts/icmps-scans.zeek for zeek and pcap files and using the portscan module for binetflow files.

### DHCP Scans

DHCP requests can be used to find out which IPs are taken in a network.
Slips detects when an IP is requesting 4, 8, 12, etc. different IPs from the DHCP server within the same
twimewindow (1 hour by default)

# Connections Made By Slips

Slips uses online databases to query information about many different things, for example (user agents, mac vendors etc.)

During live capture, only connections attributed to Slips sockets are automatically excluded, using their full IP/port tuple and transport for the current run. The default whitelist does not whitelist these services for all applications or imported PCAPs. Unattributed external command traffic remains eligible for detection. See [Connections Made By Slips](features.md#connections-made-by-slips) for details.

The list below contains all connections made by Slips

useragentstring.com -> For getting user agent info if no info was found in Zeek
macvendorlookup.com -> For getting MAC vendor info if no info was found in the local maxmind db
maclookup.app -> For getting MAC vendor info if no info was found in the local maxmind db
ip-api.com -> For getting ASN info about IPs if no info was found in our Redis DB
ipinfo.io -> For getting your public IP
virustotal.com -> For getting scores about domains, IPs and URLs
urlhaus-api.abuse.ch -> For getting info about URLs and downloaded files
check.torproject.org -> For getting info about tor exist nodes.
cert.pl -> Used in our list of TI files.
abuse.ch -> Used by urlhaus for getting info about contacted domains and downloaded files.

---

If you want to contribute: improve existing Slips detection modules or implement your own detection modules, see section :doc:`Contributing <contributing>`.


# Zeek Scripts

Slips is shipped with it's own custom zeek scripts to be able to extend zeek functionality and
customize the detections

### Detect DoH

In the ```detect_DoH.zeek``` script, slips has it's own list of ips that belong to dns/doh servers,

When slips encouters a connection to any IP of that list on port 443/tcp, it assumes it's a DoH connetion,

and times out the connection after 1h so that the connection won't take too long to appear in slips.

### Detect ICMP Scans

In the ```zeek-scripts/icmps-scans.zeek``` script, we
check the type of ICMP in every ICMP packet seen in the network,

and we detect 3 types of ICMP scans: ICMP-Timestamp-Scan, ICMP-AddressScan,
and ICMP-AddressMaskScan based on the icmp type

We detect a scan every threshold. So we generate an evidence when there is
5,10,15, .. etc. ICMP established connections to different IPs.


### Detect the Gateway address

The ```zeek-scripts/log_gw.zeek``` script is responsible for recognizing the gateway address using zeek, and logging it to
notice.log
