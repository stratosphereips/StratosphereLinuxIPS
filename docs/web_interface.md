# Local web interface

- The `web_interface` module is a web page that shows the technical details of one Slips run.
- It is made for the person who runs Slips. It does not receive data from other Slips installations, and it does not combine several runs.
- By default it listens only on this computer (`localhost`).
- Most of the page only shows data. You can also review or delete alerts and evidence, name hosts and networks, and add whitelist rules.

## Contents

- [Start it](#start-it)
  - [Choose the web port](#choose-the-web-port)
  - [Login](#login)
  - [Stopping Slips and the web page](#stopping-slips-and-the-web-page)
  - [Keeping an SSH tunnel to the web page open](#keeping-an-ssh-tunnel-to-the-web-page-open)
  - [Several runs at the same time](#several-runs-at-the-same-time)
- [Reopen a saved run](#reopen-a-saved-run)
- [Header and shared controls](#header-and-shared-controls)
  - [Header](#header)
  - [Light and dark theme](#light-and-dark-theme)
  - [Icons](#icons)
  - [Browser tab title](#browser-tab-title)
  - [Names next to IP addresses](#names-next-to-ip-addresses)
  - [Network filter](#network-filter)
  - [Time ranges](#time-ranges)
  - [Devices with several addresses](#devices-with-several-addresses)
  - [Filters](#filters)
  - [What the browser remembers](#what-the-browser-remembers)
  - [Charts, times and JSON](#charts-times-and-json)
  - [Evidence type names](#evidence-type-names)
- [Storage and retention](#storage-and-retention)
- [Long-running behavior](#long-running-behavior)
  - [Flow retention](#flow-retention)
  - [Detection history archives](#detection-history-archives)
  - [Log rotation](#log-rotation)
- [Live network changes](#live-network-changes)
- [Permanent host profiles](#permanent-host-profiles)
- [Sections and pages](#sections-and-pages)
  - [Severity, scores and times](#severity-scores-and-times)
  - [Overview](#overview)
  - [Alerts](#alerts)
  - [Evidence](#evidence)
  - [Reviewing alerts and evidence](#reviewing-alerts-and-evidence)
  - [Metadata](#metadata)
  - [Threat Intelligence](#threat-intelligence)
  - [Logs](#logs)
  - [Firewall](#firewall)
  - [ARP poisoning](#arp-poisoning)
  - [P2P Graph](#p2p-graph)
  - [P2P](#p2p)
  - [Configuration](#configuration)
  - [Whitelists](#whitelists)
  - [Host score history](#host-score-history)
  - [Alerts and evidence](#alerts-and-evidence)
  - [Hosts](#hosts)
  - [MAC address markers](#mac-address-markers)
- [Immune modules and AI explanations](#immune-modules-and-ai-explanations)
- [Historical API](#historical-api)
  - [Tests](#tests)

## Start it

The interface starts with every run. Nothing needs to be passed:

```bash
./slips.py -e 1 -f dataset/test7-malicious.pcap
```

The default URL is http://localhost:55000/. To turn it off, set `enabled: false` in config/slips.yaml. This is the only way to disable it:

```yaml
web_interface:
  enabled: true
  bind: localhost
  port: 55000
  require_password: true
```

`bind` accepts:

- `localhost` — default; listens only on `127.0.0.1`.
- `interface` — listens only on the IPv4 address of the interface Slips is monitoring. Slips reports the resulting URL in the console. This mode fails closed if no monitored IPv4 interface is available.

### Choose the web port

Use `--web-port` to choose the port for one analysis without changing the configuration file:

```bash
./slips.py -m --web-port 55002 -c permanent/pcap-analysis/slips.yaml \
  -f dataset/test7-malicious.pcap -o output/pcap-analysis-01
```

- `--web-port` accepts a port from 1 to 65535. It is used instead of `web_interface.port` for this run only.
- Your configuration file is not changed. The copy of the configuration saved with the run, and the Configuration tab, show the port that was used.
- `--web-port` only chooses the port. The page is on unless `web_interface.enabled` is `false`.
- Without `--web-port`, Slips moves to the next free port when `web_interface.port` is busy.
- To run another analysis at the same time, give it another free port and another output directory. The example above uses the separate PCAP configuration described in [Usage](usage.md#running-several-slips-instances).

### Login

- The web interface asks for a password before it shows any run data.
- By default this is the same password that Slips generates for Redis. See the section "Redis authentication" in [installation.md](installation.md).
- Read it with `cat permanent/redis_auth.conf`. The login page also shows the path of this file.
- After you log in, the browser keeps a signed session cookie for one year. You stay logged in when Slips or the browser is closed.
- Changing the password logs every browser out.
- Each Slips installation uses its own cookie name. This lets you stay logged in to a local Slips and to remote ones opened through SSH tunnels on other `localhost` ports at the same time.
- Runs that use a copy of the same web password file share one login.
- If your Redis server has no password set, as in some older installations, the web interface connects to it without one. A wrong password on a protected Redis server is still an error.

`require_password: false` disables this password. Only use it for local
testing/CI - never on a machine reachable beyond localhost, and especially
never combined with `bind: interface`.

- When Slips is started with `-c <configfile>`, the web server reads these settings from that file, not from `config/slips.yaml`.

`bind: interface` exposes run data, and the login password, to any host that
can reach that network interface over plain HTTP (no TLS).
Prefer `bind: localhost` plus an SSH port-forward (`ssh -L 55000:localhost:55000
<host>`) for remote access instead.

- With `bind: interface`, when the IPv4 address of the interface changes, the web server starts again on the new address.
- The new URL is written to `slips.log`. Open the new URL in the browser.

### Stopping Slips and the web page

When a file or folder analysis finishes naturally, or after the first Ctrl-C stops a web-enabled live analysis, Slips asks `Slips analysis has stopped. Stop the web interface? [y/N]`. Answer `y` or `yes` to stop the page and finish shutdown. Answer `n`, `no`, or press Enter to keep the page and its Redis/SQLite data available; Slips then waits until the page is stopped or you press Ctrl-C. A later web-enabled run can replace a verified older listener.

- After Ctrl-C, Slips waits at most 30 seconds for the modules to finish. This is true even when `wait_for_modules_to_finish` is set to a much longer time.
- If the modules are not done after 30 seconds, Slips says so, stops them, and then asks about the web interface.
- A second Ctrl-C stops everything right away.
- The question about the web interface is also written to `slips.log`, so the log shows when Slips is waiting for your answer.

If blocking was enabled with `-p` and the `slipsBlocking` chain contains
Slips-managed rules at shutdown, Slips first asks
`Keep the installed firewall rules? [Y/n]`. Press Enter or answer
`y` to retain enforcement; answer `n` or `delete` to remove the complete Slips
chain and its local recovery records. Non-interactive and forced shutdowns
keep the rules because silently dropping enforcement would be unsafe.

A second Ctrl-C, SIGTERM, SIGHUP, SIGQUIT, daemon stop, core-module failure, and update shutdowns stop the web server with Slips without prompting. SIGKILL and SIGSTOP cannot be caught by any process, so no application can perform cleanup for those signals. In a non-interactive session where Slips cannot read a console answer, the web interface is stopped instead of leaving the command blocked indefinitely.

### Keeping an SSH tunnel to the web page open

- When Slips runs on another computer, for example in a classroom Docker, the browser reaches the page through an SSH tunnel.
- Closing the tunnel, losing Wi-Fi or suspending your computer cuts the page, but Slips keeps running. Open the tunnel again, there is no need to restart the analysis.
- Example for a Docker reached through the `bsyclass` SSH alias on port 9101, with the web page on port 55213:

```sh
ssh -NT -p 9101 \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -L 127.0.0.1:15513:127.0.0.1:55213 bsyclass
```

- Keep it running and open **http://127.0.0.1:15513/**. Only the web port is forwarded. Redis doesn't need a tunnel.
- `ServerAlive*` keeps an idle tunnel open and notices a broken one in about 90 seconds. After your computer is back online, run the command again.
- `ExitOnForwardFailure` makes SSH exit when the local port is already used, instead of staying connected without a tunnel.
- To find out if the problem is the tunnel or the server, run:

```sh
# inside the Docker
curl --max-time 5 -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:55213/login
# on the computer of the browser
curl --max-time 5 -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:15513/login
```

- `200` means the login page works. If only the Docker answers, the tunnel is the problem.

### Several runs at the same time

- Several Slips runs can each have their own web page at the same time.
- Each run needs its own Redis server, output directory, permanent directory and web port. Follow the [separate PCAP instance example](usage.md#running-several-slips-instances).
- Each web page shows only its own run.
- If you don't give `--web-port` and the configured port is already in use, for example by another Slips run, the new run picks the next free port, prints it in the console, and records it in the saved configuration. The page of the other run stays open.
- If the port you give with `--web-port` is busy, Slips prints that it is busy and stops. Choose another port, or leave `--web-port` out and Slips uses a free port automatically.
- Slips never stops a web server or program that it didn't start in this run.

Every data request checks that Redis still advertises the output directory configured for that server. If Redis belongs to a different run, the API returns HTTP 409 and the page displays a persistent run-mismatch banner instead of mixing runs. Detection producers perform the same ownership check before publishing evidence, so a delayed process from a replaced run cannot write into the new run.

ARP scan evidence requires at least five requests from one source to five distinct destination IPs within 30 seconds. The bundled ARP Zeek script writes a unique synthetic UID into every `arp.log` request and reply. Slips preserves that UID through parsing, storage, and evidence linking; it also assigns a fallback UID when reading legacy or externally generated ARP logs without one. New ARP scan evidence can therefore display every retained contributing request. Older evidence explicitly reports that its linked records were collapsed and states the detector threshold instead of implying that one packet triggered the detection.

## Reopen a saved run

Open the web page of a finished output folder without analyzing the traffic again:

```bash
python3 slips.py --view output/pcap-case-18 --web-port 55001
```

- `--view` starts its own Redis server from a temporary copy of the saved Redis file, and reads the saved SQLite results.
- It does not need a capture or another Redis server.
- The header says **Viewing saved results**. The page listens only on this computer (`127.0.0.1`).
- Without `--web-port`, the viewer uses the web port of the original analysis. If that port is busy, the viewer stops with an error and does not pick another port. Choose one with `--web-port`.
- Older outputs that have no saved port use the port from the configuration, or a free port near it.
- Add `-D` to run the viewer in the background.
- Ctrl-C or `--stop PID` stops only this viewer and its Redis server.
- See [reopening saved runs](usage.md#reopen-a-saved-runs-webpage) for the files it needs, passwords, what is kept and how to stop it.

## Header and shared controls

### Header

The menu on the left and the header at the top are the same on every page.

| Part | What it shows |
| --- | --- |
| Run name | The name of the output directory, in the box at the top of the menu. |
| Computer name | The hostname of the computer that runs Slips, next to the run name. |
| Line below the name | The monitored interface or input file, the saved name of the connected network, the Slips version, and a **run details** link that opens **System > Modules and run**. |
| Address line | Every IPv4 and IPv6 address that the monitored interfaces have now, including IPv6 link-local and temporary addresses. |
| **Loading…** or **Searching…** | Shown while the page waits for data that you asked for. Checks that run in the background do not show it. |
| Menu | The six sections. See [sections and pages](#sections-and-pages). |
| **Light theme** / **Dark theme** button | At the bottom of the menu. Switches the theme. |
| Section title | The name of the open section, at the top left of the header. |
| **Detection history** selector | Opens an archive of older detections. See [detection history archives](#detection-history-archives). |
| Status | The state of the run, **Viewing saved results**, or **Disconnected from backend**. |
| Uptime and last update | How long the run has been going, and when the page last got data. |

- On a narrow window the menu moves above the page.

- The network name and the addresses are checked every five seconds, on every tab. You do not need to open Overview after changing networks.
- While the browser tab is in the background, this check runs once per minute and everything else is paused.
- Coming back to the tab, or the browser getting its connection back, updates the header right away.
- Press Enter in a search box to search right away. Typing also searches after a short pause.

### Light and dark theme

- Use the **Light theme** or **Dark theme** button at the bottom of the menu to switch the theme.
- The choice is saved in this browser and is used again when you reopen the page, also after Slips restarts.
- The default is the light theme.

### Icons

- A small icon sits in front of the buttons that repeat on many pages, so the same action looks the same everywhere.
- Every icon has its text label next to it. No button is an icon only, except the **×** that closes a panel.

| Icon | Button |
| --- | --- |
| Circular arrow | **Refresh** |
| Arrow pointing down to a line | **Export CSV**, **Export reviewed flows** |
| Two sheets | **Copy JSON** |
| Sheet with lines | **View YAML** |
| Check mark in a circle | **Review** |
| Shield with a check mark | **Whitelist** |
| Plus sign | **New rule** |
| Bin | **Delete…** |
| Padlock | The **View only** mark of the Configuration page |
| Funnel | The filter button |

- Tables, headings and numbers have no icons.

### Browser tab title

- The title of the browser tab shows the number of alerts and the run name, for example `Slips (7 alerts) · pcap-case-18`.
- The number counts the single alerts that match the filters of the Alerts tab: time range, network, interface, review, search and severity. Grouping and paging do not change it.
- The title keeps updating while another tab of the page is open, and while the browser tab is in the background.
- The menu shows the same number next to **Detections**, for example **7 alerts**.
- The menu shows the number of system warnings next to **System**, for example **1 issue**. They are the warnings of the System card of Overview.

### Names next to IP addresses

- IP addresses in Overview, Alerts, Evidence, Firewall, ARP poisoning and Hosts are shown with a name next to them. This includes IPs inside evidence descriptions.
- The name is chosen in this order:
  1. the name you saved for the host.
  2. a hostname that Slips learned.
  3. a DNS or reverse DNS name.
  4. the MAC vendor followed by "device".
- The IP always stays visible next to the name.
- The addresses of the computer that runs Slips are labeled **This device** with its hostname.
- When no name is known, the page says **Name unknown**.
- A public IP that has no DNS name can show the organization that owns it.
  - Hover the name to see where it comes from: **ASN organization** (the cached ASN data), or **Organization IP range** (the organization IP ranges saved on this computer).
  - No request is sent to the internet for this, and it does not change any whitelist rule.
- Reverse DNS names of private IPs:
  - The same private IP can be a different device on every network, so Slips ties its reverse DNS name to the network, the DNS servers of that network and the MAC of the device.
  - The lookup asks the DNS server of that network directly. The resolver cache of the system is not used, because it may have the answer of another network.
  - Older private reverse DNS names saved without a network and a MAC stay in the history, but are not shown as the current name. Slips looks them up again in the background.
  - Names from DHCP, mDNS and the ones you saved are not affected.
  - Public IPs keep using the shared reverse DNS cache.

### Network filter

During a live capture on one interface:

- The filter menu of each tab where it makes sense has a **Current network only** switch: Overview, Alerts, Evidence, Hosts, P2P, P2P Graph, Firewall and ARP poisoning.
- It is on by default. It shows the activity recorded on the network the computer is connected to now, including earlier visits to that network inside the chosen time range.
  - Example: **7 days** on your home Wi-Fi shows the home Wi-Fi detections of the whole week, even if you visited other networks in between.
  - **Full run** shows everything kept for that network.
- Turn it off to see the other networks too.
- The switch is the same on every tab and is saved in this browser. Changing it keeps your severity, grouping and time choices.
- Evidence and alerts are matched by the network that was saved with each detection, not by the IP the host has today.
- An older record whose network is not known is only shown when the switch is off. Slips does not guess its network.
- The filter only changes what the page shows. It does not change how Slips detects or scores.

During a live capture on two interfaces (`-ap wlan0,eth0`, see [several interfaces](multiple_interfaces.md)):

- The filter menus show a **Network** selector and an **Interface** selector instead of the switch.
- The defaults are **All active networks** and **All interfaces**.
- Choose one network or one interface to see only its activity.
- **All retained networks** also includes older history and history with no known network.
- Overview shows the network and the addresses of each monitored interface.
- The Overview cards **Hosts retained · full run** and **Flows processed · full run** count the whole run, not your selection.

PCAPs, log files, saved runs and archives are not filtered by the networks of the computer you view them on.

### Time ranges

| Range | What it shows |
| --- | --- |
| **This connection** | Only the activity since the computer last connected to this network. It is offered only during a live interface capture. |
| **Live** | The last hour. |
| **1 hour**, **24 hours**, **7 days** | That much time back from the end of the range. |
| **Full run** | Everything that is kept for the run. |
| **Custom** | The **From** and **To** times you enter. |

- These ranges are in Alerts, Evidence, Hosts and the host page. Alerts also has **5 minutes** and **15 minutes**. The P2P charts and P2P Graph have their own shorter lists.
- The range a tab starts with depends on the input:

| Input | Starting range |
| --- | --- |
| Live interface capture | **This connection** |
| Standard input and CYST | **Live** |
| PCAPs, log files, finished runs, saved runs and archives | **Full run** |

- **This connection** follows a new connection on its own, and shows nothing while the computer is disconnected.
- With two interfaces, **This connection** uses the connection start of each selected interface. Reconnecting the Wi-Fi does not hide the activity of the Ethernet connection that stayed up.
- A range that you pick is remembered for that analysis.
- Custom ranges, and ranges that end in the past, do not refresh on their own. Changing a filter goes back to the first page.
- Where a range ends:
  - For interface, standard input and CYST runs, it ends at the current time of the computer. So old detections kept by `--keep-history` leave **Live** once they are more than an hour old.
  - For PCAPs and log files, it ends at the newest timestamp in the data. So **Live** means the last hour of the capture, not the last hour on the clock.
- Some test datasets mix times in seconds since the start with real dates. A 24 hour range can't cover both, so use **Full run** for them.

### Devices with several addresses

- Local IPv4 and IPv6 addresses that were seen with the same MAC address are shown as one device. This is automatic, there is no switch for it.
- It is used in the Hosts list, in grouped Alerts and grouped Evidence, and in the alerts, evidence and flows of the selected device.
- Each device row lists its addresses.
- Public addresses are never joined. A MAC address shared by more than 16 addresses is not used to join them, because it can be a router that other hosts are reached through.
- Slips still scores each IP on its own. The device row shows the highest score of its addresses.
- A group of alerts or evidence uses the IP of its newest record as its title. The single records keep their own source and destination IPs.
- For the computer that runs Slips, the operating system says which addresses belong to the monitored interface during a live capture. These always form one device.
- The score chart of a device shows the score of the IP in its title only.

### Filters

- Alerts, Evidence and Hosts always show the search box and the number of results.
- A funnel icon opens the other filters in a small window. The icon shows how many filters are active.
- Next to the funnel, one small labelled box shows each choice that limits what the page shows, for example **Time** Full run and **Network** Current network. **Interface** and **Threat** boxes appear when those are set.
- A page whose range selector is already visible next to the funnel, like P2P Graph, has no **Time** box, so the range is not written twice.
- Filters are used as soon as you change them. There is no Apply button.
- Close the window with its close button, with Escape, by clicking outside it, or by changing tabs. Closing it keeps your choices.
- The **From** and **To** fields are shown only when the range is **Custom**.
- Severity filters offer **All**, **Critical+**, **High+**, **Medium+**, **Low+** and **Info+**. The `+` means that level and every level above it.
  - For hosts, the level is the highest threat level of the evidence of the host.
  - Changing the grouping keeps the severity filter, and changing the severity filter keeps the grouping.
- **Show Whitelisted Evidence** is explained in [alerts and evidence](#alerts-and-evidence).

### What the browser remembers

These choices are saved in the browser and are used again after Slips restarts:

- the theme and the **Current network only** switch.
- search text, review filters, severity filters, time ranges and grouping.
- the sorted column and its direction.
- the optional columns of the Hosts list.
- the widths of the panes in Evidence and Hosts.

What to know about it:

- Searches, time ranges, severity and review filters belong to one analysis (its output folder and start time). A different analysis on the same web port starts with fresh filters. The layout and the theme are shared by all of them.
- Reopening the same analysis with `--view` brings its filters back.
- The Alerts tab always opens with half of the width for the lists and half for the details.
- The search and the threat filter inside a host page are not saved. Opening the first host clears them. After that they, and the time range, are kept while you move from one host to another.

### Charts, times and JSON

- Hover anywhere on a chart in Overview, P2P or a host page to see the nearest sample with its full local date, time and values.
- Times are shown in the local time of the browser. Hover any time, short clock, age or chart label to see the full date, time and UTC offset.
- Captures that have no real dates show the time since the start of the capture instead, for example `T+07:53:06`.
- Every opened JSON viewer has a **Copy JSON** button. This works for evidence, alerts, connection and protocol records, P2P messages and the cached threat intelligence of a host.
- JSON is shown indented and colored, and long values wrap inside the pane. Very large records are shown as plain text to keep the page fast.

### Evidence type names

- Evidence types are shown in Title Case everywhere in the page. For example `UNKNOWN_PORT` is shown as **Unknown Port**.
- Short forms such as DNS, HTTP, SMB and ML stay in capital letters.
- The saved identifiers, the JSON, the whitelist rules and the exports keep the original names.
- The machine learning (ML) evidence types have short names:

| Shown as | Evidence type | Module | The model learns from |
| --- | --- | --- | --- |
| **ML Suspicious Flow · Linear** | `ML_LINEAR_MALICIOUS_FLOW` | `ml_linear_model` | groups of labeled flows |
| **ML Suspicious Flow · Online** | `ML_ONLINE_MALICIOUS_FLOW` | `ml_online_model` | one labeled flow at a time |
| **ML suspicious flow (federated)** | `FEDERATED_NN_MALICIOUS_FLOW` | `federated_nn_detector` | windows of flows labeled from alerts, and the P2P peers' models |

- The page does not show time window numbers. It shows real dates, durations and what was done. The saved JSON and YAML still have the original fields.
- The Configuration tab calls the width of the time window **Analysis interval**.

## Storage and retention

The interface separates current state from durable history.

Redis database 0 on this run's assigned port contains current profiles, time windows, process IDs, and counters. Redis expiry is not treated as historical storage.

The run database keeps raw traffic and durable detection relationships:

```text
output/<run>/databases/flows.sqlite
```

- It holds the recent flows and altflows, every evidence with its complete record, the flows that caused each evidence, and the evidence that is part of each alert.
- Slips writes the evidence and the alert links when it creates them, whether a browser is open or not.
- In live interface runs, old flows are deleted. See [flow retention](#flow-retention).

When an older run is opened after this upgrade, the module first backfills evidence and correlations still in Redis. Backfill runs only when Redis belongs to the same output directory. The web interface does not read `DisabledAlerts` or make its own suppression decisions. It presents the records and whitelist decisions Slips stored; deciding whether a detection should be generated belongs to the Slips detection and evidence pipeline. The module then consumes this file incrementally in bounded batches as a best-effort fallback for records that already expired:

```text
output/<run>/alerts/alerts.json
```

Web-only indexes and operational history are stored inside the module output directory:

```text
output/<run>/web_interface/history.sqlite
```

This database contains a compact bidirectional flow index, last-known host identity, parsed log events, runtime samples, rollups, and restart checkpoints. It references raw flows by UID and does not duplicate raw flow JSON.

The live flow index and one-second performance sample are incremental. A full
last-known host identity snapshot runs once per minute rather than on every UI
refresh. Redis detection recovery is a one-time compatibility import only when
the durable evidence table is empty; afterward, the append-only alerts file is
processed incrementally from its saved byte offset once per minute. The web
workers never rescan all retained profile/time-window keys on a timer.

The web server's own log is:

```text
output/<run>/web_interface/server.log
```

For example:

```text
output/test7-malicious.pcap_2026-08-22_18:10:46/web_interface/server.log
```

All paths belong to this specific run. Nothing is written to a repository-level performance_metrics directory.

## Long-running behavior

The browser never loads a complete run:

- General tables contain at most 100 rows per page.
- Host traffic supports 25, 50, 100, 250, 500, or 1000 rows per page.
- Previous and Next use stable server cursors ordered by the selected column and record ID.
- Search, threat, association, scope, time filters, and column sorting execute on the server.
- Refresh replaces visible rows and chart points; it never appends indefinitely.
- Charts receive server-side aggregates with no more than 1200 points.

The time ranges and where they end are explained in [time ranges](#time-ranges).

Offline file and folder analyses initially open Alerts, Evidence, Hosts, and host traffic at **Full run**, so a short final capture interval cannot make a populated run look empty. Live interface captures open at **This connection**, and standard input and CYST analyses open at **Live**. The user can change the range at any time. Capture-relative timestamps are displayed as elapsed values such as `T+07:53:06`, never as misleading dates in 1970.

Only the active tab refreshes every five seconds and only when its range includes the present. Polling pauses while the browser tab is hidden. Returning triggers an immediate refresh. Superseded requests are cancelled, and repeated failures back off exponentially to 60 seconds.

### Flow retention

Only runs on an interface delete old flows. PCAPs and log files keep all their flows. The limits are in `flow_retention` in `config/slips.yaml`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `ordinary_hours` | 24 | Hours to keep a flow that is not linked to any evidence. |
| `linked_days` | 30 | Days to keep a flow that is linked to evidence. |
| `max_size_mb` | 512 | Size that Slips tries to keep the flow database under. |
| `size_min_age_minutes` | 60 | A flow younger than this is never deleted because of the size. |

- Slips checks once per minute and deletes in small steps.
- When the database is over `max_size_mb`, flows with no evidence go first, then flows with evidence, starting with the oldest evidence.
- A flow with evidence is always kept for `ordinary_hours` after its newest evidence. So the database can be bigger than `max_size_mb` when the evidence alone needs more room.
- Evidence and alerts stay after their flows are deleted. The Alerts and Evidence tabs still show them. The traffic numbers and flow charts of a host only cover the flows that are still kept.
- When a flow is gone from the database, the evidence page tries to read it from the Zeek logs of the run, if they are still there.
- Overview shows the size of `flows.sqlite` and the free space on the output disk.
- New databases give the deleted space back to the disk. A database made by an older Slips reuses the space but does not get smaller until you stop Slips and run the SQLite `VACUUM` command. `VACUUM` needs free disk space while it runs.
- See [How Slips forgets the past](data_retention.md) for the full description.

### Detection history archives

During a live interface capture, Slips moves old alerts and evidence out of `flows.sqlite` into archive files. The limits are in `detection_history` in `config/slips.yaml`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `active_days` | 90 | Days that alerts and evidence stay in the active database. |
| `max_active_size_mb` | 2048 | Above this size, records are moved to an archive earlier. |
| `min_active_hours` | 24 | A record younger than this is never moved early. |
| `archive_file_size_mb` | 256 | A new archive file is started after this size. |
| `archive_retention_days` | 30 | An archive file is deleted this many days after it was last written. |
| `max_archive_size_mb` | 4096 | Above this total size, the oldest archive files are deleted early. |
| `min_free_disk_mb` | 1024 | Slips stops moving records when the disk has less free space than this. |

- Archive files are named `databases/archives/detections-YYYY-MM-NNNN.sqlite`.
- The month in the name is when Slips moved the records, not when the traffic happened. The last number only counts the files.
- The complete records, their reviews and their links are copied to the archive before they are removed from the active database. Flows are not copied.
- An archive is a piece of detection history. It is not a backup of a finished run. With `--keep-history`, one archive can hold detections from several starts of Slips.
- PCAPs and log files are not archived.

To look at an archive:

- Choose it in the **Detection history** selector in the header.
- Each choice shows the earliest and the latest detection in that file, in the local time of the browser. A **part** number tells apart files that cover the same dates. Hover a choice to see its full date range and size.
- While an archive is open:
  - alerts and evidence are read from that file only, and can't be reviewed, deleted or exported.
  - the network filter is not used.
  - Overview, the counters and the status still describe the active run.
- The Metadata tab shows how much the archives use and how far the cleanup is.
- Details that were deleted with an old archive can't be brought back.
- See [How Slips forgets the past](data_retention.md#disk-alerts-and-evidence) for the full description.

### Log rotation

- `slips.log`, `errors.log`, `alerts.log`, `alerts.json`, the HTTPS anomaly log and the log of the web server are rotated when they reach `detection_history.log_max_size_mb` (64 MB by default).
- The old files are moved to a `rotated/` folder next to the log.
- At most `log_backup_count` old files are kept for each log (30 by default). They are deleted after `archive_retention_days`.
- The web interface also deletes its own saved log messages and performance numbers after `active_days`.

## Live network changes

When Slips monitors an interface on Linux or macOS, it checks the network settings of that interface every five seconds.

- Overview has a network card for each monitored interface. Its title has the name of the network, the interface, and whether it is connected.
- The card shows the IP of this computer, the local network, the router and its MAC address, and the DNS servers.
- Each change is also written to `slips.log` with the old and the new values.
- A value that Slips can't read is shown as Unknown. Slips never shows the value of the previous network in its place.
- Slips keeps the last ten settings of each interface for the run. A flow that arrives late is checked against the network it was captured on.
- PCAPs and log files do not use the Wi-Fi settings of the computer that analyzes them.

Where the values come from:

| Value | Source |
| --- | --- |
| Addresses and subnet | The interface. |
| Router | The route table of the system. |
| DNS servers | `resolvectl` or NetworkManager on Linux, `scutil --dns` on macOS. |

Naming a network:

- Press **Rename** on the network card and type a name such as `Home Wi-Fi` or `Office Ethernet`. Save an empty name to remove it. The button only works while the interface is connected.
- The name is saved in the [permanent host profiles](#permanent-host-profiles) database.
- It is shown on the network card, in the header above the IP addresses, and on the saved host profiles of that network.
- When the router MAC is known, the name follows that network in later Slips runs.
- When the router MAC is not known, the card says that the name is used for this run only. This stops two different private networks from being mixed.
- On a host page, each saved network has a **Name network** button. Use it for older networks that can't be matched to the current router. It names that network for all the hosts saved under it.

## Permanent host profiles

Slips saves what it learns about each host in `hosts.sqlite`. Where the file is depends on what Slips is analyzing:

| Slips is running on | Path of the database | Kept for the next run |
| --- | --- | --- |
| An interface or a growing Zeek directory | `permanent/host_profiles/hosts.sqlite` (inside `parameters.permanent_dir`) | Yes |
| A PCAP or any other file | `<output>/host_profiles/hosts.sqlite` | No, it belongs to that run only |

- The web interface and `--view` read the same file that Slips writes.
- On an interface, this database is kept between runs and output directories, and after Redis forgets a host.
- The `ip_info` module fills it in the background, also when the web interface is off.
- Only the owner can read its directory, because the saved URLs can hold private information.
- The names in console alerts and summaries come from the same database.
- Hosts of older runs are not imported. Only new traffic fills the database.

What is saved for a host:

| Clue | Where it comes from |
| --- | --- |
| Hostname | DHCP and profile updates. |
| DNS names | DNS answers, and multicast DNS (mDNS) answers on port 5353. |
| Server names | TLS SNI and the HTTP Host header. |
| URLs | The HTTP URLs the host asked for. |
| Reverse DNS, ASN and country | Lookups done by Slips. The country is saved for public IPs only. |
| Threat intelligence | The feeds that list the IP. |
| MAC address | DHCP, ARP, and the Ethernet addresses on the local link. |

- Each clue has the first and the last time it was seen, and how many times.
- At most 200 different values are kept for each kind of clue, for each host and network.
- On a host page the clues are grouped by where they come from. Open a group to see them. Open groups stay open while the page refreshes.

How hosts are kept apart:

- A public IP has one profile for all runs.
- A private IP is saved under the router MAC of its network, when the address belongs to the monitored subnet.
- When Slips can't tell the network, the address is saved under this run only, so two different networks are never mixed.
- A host page shows up to 50 network profiles of its IP, newest first, with the first and last time seen. Each one has the title **Network**, and the current network comes first.

Names:

- A saved name follows the MAC address of the device to a new IPv4 or IPv6 address, and to another network.
- A private IP that is later used by another device does not get the name of the old device. The network and the MAC must match.
- Names seen only in mDNS questions, service names, visited DNS names and TLS server names are never used as the name of a device.
- New live captures load `zeek-scripts/mdns-identity.zeek`. It records which name owns each address in mDNS answers, up to 64 for each DNS record. Slips uses this to link the addresses of one device when no MAC is known.

Reverse DNS:

- Slips looks up the reverse DNS name of source and destination addresses in the background. It never does a lookup while a page loads.
- The Identity card of a host shows the reverse name, or that the lookup failed, or that no lookup was done yet. Hover it to see when it was checked.
- After a temporary error Slips tries again after five minutes. For a public IP with no reverse name it tries again after one day.
- The lookup gives the answer of today, also when you analyze an old PCAP. The DNS answers seen in the capture are shown separately.

The **Network observations** card of a host:

- It lists the networks where the device itself was seen, using its MAC address and the dates it was seen with it.
- Records of the same IP with another MAC, or with no proof of who used it, are in the opened address history with a warning.
- An IP that was only mentioned, for example in a DNS answer, does not count as the device being on that network.

## Sections and pages

The menu on the left has six sections. A section with more than one page shows its pages in a bar under the header.

| Section | Pages |
| --- | --- |
| Overview | Overview |
| Detections | Alerts, Evidence |
| Hosts | Hosts, and the page of each host |
| Peers | Peers (the P2P page), Report graph (the P2P Graph page) |
| Rules | Whitelists, Firewall, ARP isolation (the ARP poisoning page) |
| System | Modules and run (the Metadata page), Logs, Configuration, Threat intelligence, T cell, Regex generator |

- Opening a section again shows the page it showed last.
- The sections below keep their old page names in their headings, for example [Metadata](#metadata) is **System > Modules and run**.

### Severity, scores and times

- Severity is shown with one chip everywhere: **Critical**, **High**, **Medium**, **Low** or **Info**. The chip has four bars, and the number of filled bars gives the level, so it can be read without colors.
- Scores have two decimals, like **0.04**. The column heading is only **Score**. The alert threshold is the same for every row, so it is written once under the table, like **Slips raises an alert at a score of 5**, and in the hover text of the heading and of each score.
- The bar next to a host score is full at the alert threshold, and turns orange once the host reaches it.
- Times from today show the clock, like **06:12:51**. Older times show the day and the minute, like **26 Oct 19:28**. Hover a time to see the full date.
- Evidence types are written as words, like **Connection without DNS**, not as names like `CONNECTION_WITHOUT_DNS`.

### Overview

Overview fits these parts on one desktop screen:

| Part | What it shows |
| --- | --- |
| Status card | **Alerts grouped by host**: how many alerts and hosts match, and the first four hosts. Click a host to open its page. When there are no alerts, it shows the highest current host score. |
| System card | Warnings: the output disk is almost full, host CPU or memory is at 90% or more, or there are errors in the logs. The CPU warning has a **Modules** link to the Metadata page. |
| Count cards | Alerts, Evidence, Hosts seen, Flows processed and Firewall blocks. |
| Network card | The network of each monitored interface, with **Rename**. See [live network changes](#live-network-changes). |
| **Host load** | CPU, memory and disk use. See the table below. |
| **Slips performance** | CPU and Memory charts of this run, for 5 minutes up to the full run. |
| **Flow throughput** | Flows per second, for the same time range as the performance charts. |
| **More run details** | The estimated attacks stopped by the firewall. |

- The Status card and the Alerts count use the filters of the Alerts tab: time range, review state, severity and search.
- The Evidence card first reads **Evidence retained · full run** and counts the whole run. Press **Load evidence counts** in the Metadata tab to count only the selected network. The card then reads **Evidence**.
- Each chart has numbers and a unit on its Y axis.
- Uptime is the time since this Slips run started. It stops at the end of the analysis for finished runs.
- The table of modules is in the Metadata tab.

The **Host load** card:

| Row | Meaning |
| --- | --- |
| **Host CPU** | CPU use of the whole computer, averaged over all its logical cores. |
| **Slips CPU** | CPU used by this run, as a share of all the cores. 100% means all cores are busy. One busy core on an 8 core computer is 12.5%. |
| **Host memory** | Physical RAM used by the whole computer. Swap is not counted. |
| **Slips memory** | Physical RAM used by this run (resident memory). Swap is not counted. |
| **Output disk** | How full the disk of the output directory is, and its free space. |

- The ⓘ buttons explain each row when you hover or focus them.
- This run means the main Slips process and everything it started (Zeek and the modules), plus the Redis server of this run and the cache Redis server that all Slips runs share. Other Slips instances and their Redis servers are not counted.
- Slips memory is the sum of the resident memory of each process. Memory shared by several processes can be counted more than once.
- The CPU and memory plots also draw the Redis server of this run and the cache Redis server on their own lines. Both are already part of the Slips line. When the run and the cache use the same Redis server, one **Run + cache Redis** line is drawn, because Redis can't tell how much each database uses. Runs saved by older versions only have the Slips line.
- **—** means there is no fresh sample: the last one is older than 15 seconds, the page is disconnected, or you are viewing a saved run.
- **≥** means some processes could not be read, so the real value is at least the one shown.
- The line under the rows shows the load average of the computer and the size of `flows.sqlite`.

The header uses a one-second heartbeat written by the Slips-owned history collector, not HTTP reachability to the retained web server. A clean backend shutdown marks disconnection immediately; an unexpected loss is detected after 15 seconds without a heartbeat. While disconnected, the indicator and last uptime are red, the status reads **Disconnected from backend**, and uptime remains frozen at the final heartbeat even though historical API pages remain available.

Overview also shows the run-wide estimated firewall impact: packets and flows
observed from blocked source IPs during recorded enforcement intervals, plus
evidence created for those IPs while blocked. Zeek captures ingress packets
from the interface before the iptables INPUT hook drops them, so an attempted
connection can be counted without reaching a local service.

Internal worker threads share Redis PID bookkeeping with processes but are not
shown as standalone modules. Their work and resource use belong to the parent
module row.

CPU, resident memory, and processed flows per second are sampled from the complete Slips process tree every second. CPU is a percentage of total host capacity. Exact samples are retained for 24 hours. Complete old minutes are transactionally compacted into permanent average, maximum, and flow-total rollups. Charts support 5 minutes, 15 minutes, 1 hour, 24 hours, and Full run.
Flow totals use exact profiler counter deltas rather than assuming every sample is exactly one second apart. Existing web history databases are upgraded in place when the module starts.

### Alerts

How the tab is laid out:

- It opens with half of the width for the alert lists and half for the details. Drag a divider to resize, or focus it and use the left and right arrow keys. The page keeps your widths while it refreshes, and goes back to half and half the next time you open the tab.
- **Group by host** is the default:
  1. The **Alerts grouped by host** pane lists the hosts.
  2. Choose a host to see **Alerts for this host**.
  3. Choose an alert to see its score, network, linked evidence, whitelist control, review panel and original record.
  4. Choose an evidence card to open that evidence in a fourth pane next to the alert.
- **All alerts** lists the single alerts, and opens the alert and the evidence details next to the list.
- Each alert row lists the evidence types in the alert with their counts, and a short description taken from its newest evidence.
- Each row shows the IP, the device name under it, and the score colored by its threat level.
- **Back to alerts** and the close button return to the list at the same scroll position. Closing an evidence returns to its alert.
- When you open an alert from an evidence record, **Back to evidence** returns to that record.
- The selected host and alert stay open while the list refreshes.
- Each alert row shows the Slips score at the moment the threshold was crossed, and the threshold.

Filters and sorting:

- The search box is always visible. The funnel icon opens the grouping, review, severity, time range and whitelisted evidence controls.
- The **Review** filter shows **Open (active + in review)** by default. It can also show Active, In review, Resolved, or all alerts.
- The severity filter is used on the host list and on the alerts of the selected host.
- When the chosen range has no alerts but the run has some, a **Show full run alerts** button appears.
- Hosts can be sorted by latest alert, host, severity, score, alert count, evidence count and label.
- The alerts of a host can be sorted by time, severity, score, label, evidence count and ID.
- The arrow button next to each sort menu turns the order around.
- The alerts of a host load 50 at a time. **Load more** loads older ones.

### Evidence

How the tab is laid out:

- The left pane is the table of evidence groups.
- The middle pane shows the selected group and its records.
- Selecting a record opens a third pane with its details. The run header and the tabs stay visible.
- With a record open, the panes start at about 25%, 25% and 50% of the width. Drag the dividers or use the arrow keys. The browser remembers the widths.

Grouping, under **Group by** in the funnel window:

| Button | Groups by |
| --- | --- |
| **Device + type** (or **Host + type**) | One row for each device and evidence type. This is the default. |
| **Type** | One row for each evidence type, for all hosts together. |
| **Device** (or **Host**) | One row for each device. |
| **None** | No groups. Each row is one evidence. |

- The table says clearly what it counts: **groups** or **records**. One device row can hold many evidence, so the number of groups is not the number of detections.
- Before you select a group, the middle pane shows the evidence types on the loaded page as bars. Click a bar to filter the table by that type.
- After you select a group, the middle pane starts with a short summary of it: its type, host, description, threat, score and network.
- Selecting a group loads its first 50 records in the chosen order. **Load more** loads the next 50.
- With **None**, the middle pane is hidden. Select an evidence in the left table to open its details on the right. Closing the details gives the table the full width.

Other filters in the funnel window:

- **Review**, including **Ignored**.
- **Severity**.
- **Only scored > 0**, to show only the evidence whose saved host score is above zero.
- **Alert links**: all evidence, only evidence that is in an alert, or only evidence without an alert.
- **Range**.
- **Show Whitelisted Evidence**.

The **Records** table of a group:

- Its columns are time, type and module, threat, **Host score then**, confidence, number of flows, number of alerts, and description.
- **Host score then** is the score the host had when this evidence was processed, followed by the alert threshold. It is not a score of the evidence itself.
  - **Unavailable** means the score was not saved. It is never shown as zero.
  - **Excluded** means the evidence is whitelisted.
- An evidence received from another Slips has a **From P2P** badge next to its type, and shows the peer that reported it. A group with both kinds says **Includes P2P**.
- Click a column header to sort the whole group. Click again to turn the order around. The browser remembers the sort.
- You can also move with the arrow keys and open a row with Enter.

**Filters for this group** only changes the records inside the selected group:

- **Group by → Type** shows one section for each type that can be opened and closed. Its count covers all matching records, also those not loaded yet. Open a type and use **Load more** inside it.
- **All sources**, **Detected locally** or **From P2P**.
- A threat filter. The search box is next to the menu.
- These filters are added on top of the main Evidence filters and do not change them.
- **Reset group filters** resets only these controls. Opening another group clears them too.

The details of one evidence:

- The summary, threat, score and confidence are at the top, above the triggering flows.
- The first 20 triggering flows are loaded. **Load more triggering flows** loads the next 20, with their protocol records. An evidence with more than 1,000 flows can still be read completely this way.
- The count says how many flows are loaded, how many are not available any more, and how many were read back from the Zeek logs.
- Each flow shows its two ends and its numbers, with one tab for the connection and one for each related protocol record.
- Other saved values are in a small table. Empty fields can be shown, and the complete JSON is always there.
- **Evidence record** is closed by default. Open it for the identifiers, the detection details, the alert links and, for P2P evidence, the reporting peer. **Copy ID** and **JSON** are next to its title.
- The side column has the whitelist editor for this evidence. It offers values from the linked flows. A whitelisted evidence still shows the rule that matched it.
- The review panel is at the bottom.
- Previous and next move through the loaded records. Closing the details returns to the same group and scroll position.
- An evidence opened inside Alerts uses the fourth Alerts pane. An evidence opened from a host keeps the host table next to it.

**Input label**:

- Flow tables, detail cards and grouping menus show **Input label** only when the input came with labels.
- Slips reads the labels from the `ground_truth_label` and `detailed_ground_truth_label` fields of the input. The external `netflowlabeler` tool adds them to the logs before Slips reads them. Putting its `labels.config` next to a PCAP does not label the traffic.
- The default `benign` or `normal` label that Slips saves is not shown as an input label.

### Reviewing alerts and evidence

Alerts have a state:

| State | Meaning |
| --- | --- |
| **Active** | A new alert. Every alert starts here. |
| **In review** | You are looking into it. |
| **Resolved** | You checked it. An analyst note is needed to save this state. |

- The Alerts tab shows Active and In review alerts by default. Use its **Review** filter to see Resolved or all alerts.
- Resolved alerts are not counted in Overview or in the browser title.
- Set a resolved alert back to **Active** to open it again.
- Resolved alerts and their evidence stay in the database of the run after Slips restarts.
- An alert also has a separate **Human verdict for linked flows**: True positive, False positive, Expected behavior or Inconclusive. The state and the verdict are saved on their own, so an alert can stay In review while its flows already have a verdict.
- **Export reviewed flows** in the Evidence tab downloads the kept flows with the label from the detector and your review.

Evidence has a review mark and an optional note:

| Mark | Meaning |
| --- | --- |
| **Unreviewed** | Nobody looked at it yet. |
| **In review** | You are looking into it. |
| **True positive** | The detection is right. |
| **False positive** | The detection is wrong. |
| **Expected behavior** | The detection is right, but the activity is allowed. |
| **Inconclusive** | There is not enough data to decide. |

Where the review and whitelist forms are:

- The details of an evidence and of an alert open with the facts only. The forms are optional and stay hidden until you ask for them.
- The buttons are in the heading of the record, next to its threat level and score:

| Button | What it opens |
| --- | --- |
| **Review** | The review form: decision, analyst note, **Save review** and **Delete…**. |
| **Whitelist** | The whitelist form, with values from the record already suggested. The side panel of an alert, which opens from the Overview, has only the **Review** button. |

- The form opens right under the heading. Click the same button again to hide it.
- Only one form is open at a time. Opening one closes the other.
- After you save a decision, the **Review** button shows it, for example **Review · true positive**. A record that nobody reviewed shows only **Review**.
- On a host page, the open form and an unsaved note are kept when you follow a link to another host and come back.

- Each single evidence has **Ignore**, **FP** and **TP** buttons in its row and in its details.
  - **FP** and **TP** save the review at once. No note is needed, and a note you wrote before is kept.
  - **Ignore** only hides the record from the normal lists. The evidence, its flows, its alerts, its score and its review mark are all kept.
  - To find ignored records, choose **Ignored** in the Evidence **Review** filter. **Unignore** shows a record again.
- These buttons work on single records, never on groups.
- A review records what you think. It does not change the Slips score, the detector or the whitelist. Use the whitelist editor to stop future matches.
- True positive, false positive and expected behavior reviews are used for the report accuracy of P2P peers. See [reviews in the web interface](P2P.md#reviews-in-the-web-interface). Ignoring a record sends nothing to peers.
- After you save a review, the details stay open. If the record no longer matches the **Review** filter, it leaves the list but its details stay open until you close them.
- If the review controls are disabled with a restart message, restart Slips. Refreshing the page does not load new server code.

Deleting:

- The review panel has a **Delete…** button with a menu of what to delete.

| For | Choices |
| --- | --- |
| An alert | **Alert only**, **Alert + unshared evidence**, or **Alert + unshared evidence + flows**. |
| An evidence | **Evidence only**, or **Evidence + unshared flows**. |

- You must write the reason in the note box and confirm in the browser.
- Unshared means used by nothing else. An evidence that is also in another alert is kept. A flow that is also linked to another evidence is kept.
- The rows are removed from the `flows.sqlite` of the run and can't be restored from the web interface. Deleting a record closes its details.
- Slips keeps a short record of each deletion: the ID, the reason, the time and how much was removed.
- Reviews belong to the run. Deleting the output directory deletes them too.

### Metadata

- The **Run** card shows every saved fact of the run at once, in two groups. Nothing has to be unfolded.

| Group | Facts |
| --- | --- |
| **This run** | When it started, when it ended (once it has ended), the input (interface or file), and the command that started it. |
| **Software** | The Slips version, branch and commit, and the Zeek version. |

- A fact that Slips did not save shows **Not recorded**.
- The **This device** card shows the monitored interface and its IPv4 and IPv6 addresses.
- The **Modules** table lists each module with its state, PID, CPU, memory, flows per minute, evidence and errors.
  - Click a heading to sort. Use the box to filter by module name.
  - CPU is shown as a percentage and a bar. Memory is shown in MiB. Hover it to see the share of the host memory.
  - **Load evidence counts** fills the Evidence column only when you press it, so the page opens fast on a big run.
- The **History storage** card shows how much the archives use and how far the cleanup is.

### Threat Intelligence

The **Threat Intelligence** tab lists the remote feeds and the local threat intelligence (TI) files that Slips knows. It also lists other downloads, such as the Tor exit list, the domain allowlist and the MAC vendor data.

- Search by source, type or tag. Filter by status. Click a column heading to sort.
- **Refresh** reads the saved status again. It never downloads a feed.
- The tab loads when you open it. It does not refresh on its own.
- The cards at the top show how many different indicators are in the cache now.
- Passwords and query strings are removed from the source links that are shown.

| Column | Meaning |
| --- | --- |
| **Entries** | The different items that were accepted from this source the last time it was loaded, by kind (IPs, domains, ranges, ASNs, fingerprints, and so on). Bad or unsupported lines are not counted. |
| **Last downloaded** | When a download last finished. Local files have no download date. |
| **Download size** | The size of that downloaded file, when it was recorded. |
| **Last loaded** | When the source was last read into the cache of Slips. |
| **Last checked** | When Slips last checked the source. This also moves when the source did not change. |
| **Check every** | The update interval from the configuration. It is not how often the publisher updates the feed. |

- Sources can overlap. Do not add up their **Entries** to guess how many different indicators are in the cache.

| Status | Meaning |
| --- | --- |
| **In use** | Slips read the source into its cache without errors and checks traffic against it. Slips saves this status as `ready`. |
| **In use, check is late** | Slips checks traffic against the copy it loaded, but the update interval has passed since the last good check. |
| **Update failed** | The last try failed. Slips keeps using the copy it loaded before, when there is one, and the counts from before stay visible. |
| **Not loaded yet** | The source is known but has no saved results yet, so it is not used. |
| **Status not saved** | The source was saved by an older Slips that did not record these counts and dates. It shows **Not recorded** until the source is loaded again. |

- Hover a status to read what it means for detection. A failed update also shows the error there.

Which cache is shown:

- The tab says which cache it reads.
- Live runs use the current **shared TI cache**. Choosing an old detection archive does not change this.
- `--view` uses the cache of the viewer. It can show no sources when the shared TI database was not saved with the run.
- A cache that can't be reached is shown as not available.

### Logs

The Logs tab shows messages from `output/<run>/slips.log` and `output/<run>/errors.log`. Older runs use `error.log` when there is no `errors.log`.

- These parts of `slips.log` are left out: the statistics of analyzed IPs, the list of started modules, and the printed evidence and alerts.
- **Log history → This run** is the default. It shows the messages from the start of this Slips process until its end.
  - Restarting Slips with the same output directory does not make old messages look new.
  - The error counts in Overview and in the Modules table cover the same period.
- **All retained runs** shows the older messages of that output directory. This is not the Detection history selector: archives hold alerts and evidence, not logs.
- The **Source** column says which log file a message comes from.
- Messages from `slips.log` are shown as info, unless they are warnings or failures. Info messages are not counted as errors in Overview.
- Click a table heading to sort by time, level, source, module or message.

Times:

- A message with a timestamp keeps it.
- Old output with no timestamp shows **Time not recorded**, and is only listed under **All retained runs**.
- A new message with no timestamp gets the time it was read, marked with **≈**. Its real time is not known.
- Error times are real clock times, also when Slips analyzes an old capture.

Opening a message:

- Select a row to open a panel with the complete timestamp, the module, the level and the complete text of the message, also when it has several lines.
- A traceback also shows its final exception when there is one.
- Colors mark the level, paths and IP addresses. The saved log is not changed.
- With the keyboard, press Enter to open the selected row.

### Firewall

The Firewall tab lists IPs currently confirmed in Slips' `slipsBlocking` firewall state. It distinguishes the current blocking window from the final **probation** window, shows the scheduled unblock time and remaining duration when available, and includes each IP's evidence and alert totals. A block whose deadline has passed but whose rules have not been removed is marked **overdue** instead of silently showing `0s` probation.

Each new iptables rule has a readable ownership comment containing the run,
the original block time, and the scheduled deletion time, for example
`Slips run=eno1_... blocked=2026-08-28T10:00:00Z delete=2026-08-28T11:00:00Z`.
When firewall blocking starts, Slips inspects existing managed rules before it
accepts new requests. It warns in the console, rebuilds the local active-block
and probation schedule from valid comments, resumes future deadlines, and
queues already-expired rules for removal. The Firewall tab's **Rule origin**
column identifies these recovered records. Older `Slips rule` comments and
malformed comments do not provide a trustworthy deletion deadline; Slips
keeps them, warns about them, and marks them **stale** in the web interface for
manual review rather than guessing when to remove them.

The tab includes the same run-wide estimated impact and cumulative per-IP
columns. A **stopped flow** is an indexed flow whose source IP was inside a
block interval when that flow began. **Stopped packets** sums originator packet
counts for those flows. **Evidence while blocked** counts durable evidence for
that profile IP whose creation time falls inside the interval. Block intervals
are reconstructed from the durable transition log and supplemented with the
current Redis block timestamps, so completed block/unblock/reblock periods
remain part of the run total. These are estimates of attempted traffic stopped
by enforcement, not firewall rule counters and not proof that every observed
packet was malicious.

The tab also shows a newest-first block/unblock history for the run. Its authoritative append-only source is `output/<run>/blocking/blocking.log`; Slips records the human timestamp, IP, direction when blocked, successful removal, and failed removal attempts. The unblocker retains zero-window requests until their rules are actually absent, retries partial failures, and restores persisted schedules after a blocker restart.

Click any column heading in the two Firewall tables to sort them.

### ARP poisoning

The ARP poisoning tab separates local ARP isolation from iptables firewall
blocking. It shows whether `arp_poisoner` is running, every host poisoned or
released during the run, its target MAC, scheduled release time,
remaining duration, and every schedule extension.
If a release deadline passes without a recorded release, the host is marked
**release due** instead of being shown as released.

Poison, extension, and release transitions come from the run's durable
`arp_poisoner/arp_poisoning.log`. The detection table comes from durable Slips
evidence produced by the `arp` module. Every displayed column is sortable;
search applies to isolation state, transition history, and ARP evidence.

### P2P Graph

The **P2P Graph** tab shows who sent a report to whom, from left to right: the peer that reported, the report about a host, and the peer that received it.

- The cards in the middle are reports. They are not devices that received an attack.
- A peer can be on both sides when it sends and receives reports.
- Peers are identified by their peer ID. Known IPs and host names are shown to make them easier to recognize. Hover a peer to see its full ID.
- Each IP has its own color, and keeps it in all three columns.
- The graph includes the reports accepted through [network catch-up](P2P.md#catch-up-in-the-web-interface).

Using the graph:

- Select a report card or an arrow, with a click or with Enter or Space, to see its messages in the right pane: times, evidence types and confidence.
- Select a message to see the detection descriptions, the source and destination of the reported traffic, the reporting peer, the receiver, and the JSON with **Copy JSON**.
- Click a peer to highlight its routes. Click it again, or press **Clear selection**, to remove the highlight. Nothing is hidden by this.
- **Open local evidence** and **Open local alerts** open the page of the reported host with **Full run** selected. They show what this Slips saved. They do not mean that the peer sent its own alerts or flows.
- A report can be sent now about a detection that is older than the current connection. Such reports are marked in the details. The graph filters by the time of the message, and host evidence is filtered by the time of the detection.

Filters:

- Search matches peer IDs, IPs, known names, reported hosts, evidence names and descriptions.
- **Direction**, **Peer**, **Evidence** and **Range** narrow the graph. The range **All saved reports** shows every report that Slips still has. **Show** sets how many routes are drawn: 12, 24 or 48. The 12 routes with the newest activity are shown by default.
- **Current network only** is used here too.
- **Reset filters** clears the filters and puts the range back to the starting range of this run.
- Use the zoom buttons, **Fit width** and the scroll bars for big graphs. Your selection stays while the graph refreshes.

What the graph can't show:

- It reads the newest 1,000 reports and up to 200 saved reports of this run. It is not a complete history.
- Reports are kept in their own list, apart from the connection updates, so frequent pings with peers can't push reports out of the graph. Both lists keep 1,000 entries, and the report list expires 7 days after the last report.
- It only shows what this Slips recorded. A received message means it arrived here. A sent message shows who it was meant for.
- A broadcast is drawn once, to **All peers**.
- Reports between two other peers are only visible if this Slips recorded them.
- An older saved report whose original message was not kept says **Evidence type unavailable**. The graph does not rebuild missing evidence or alerts.

### P2P

| Part | What it shows |
| --- | --- |
| Top line | The local Pigeon identity and listen address, with copy buttons. |
| Summary cards | Connected and known peers, numbers of reports and requests, and the average reliability. |
| **Network catch-up** | What was received from peers after being away. See below. |
| **Peers** table | Each peer with its IP, peer ID, connection state, trust, reliability, number of reports, **Report accuracy** and last time seen. |
| **Peer reliability history** | A chart of the same number as the **Reliability** column, from 0 to 1. |
| **Peer trust history** | A chart of the calculated trust, from 0 to 0.85, with the same peer colors. |
| **Reports and message activity** | The messages sent and received in this run. |

- Every heading of the Peers table can be sorted.
- Click a peer to filter the message table. Click it again, or clear the filter, to see all peers.
- Peer IDs are shown shortened. Hover to see the full ID. The copy buttons copy the full ID.
- A peer that was known before stays listed as offline until it connects again.
- A P2P module that is enabled with no connected peers is shown as healthy and listening.

Reliability and trust:

- **Reliability** is how well the peer communicates, measured by Pigeon. It goes from 0 to 1.
  - It is only measured while the peer is on its own confirmed network. It keeps its value while Slips is away from that network.
- **Trust** is calculated from the reliability, from what this Slips itself detected about the peer, and from agreement credit. So the two columns do not need to be equal.
- The page shows the formula under the charts: `Trust = (0.7 × reliability + (1 − 2 × local maliciousness) × local confidence) / 2 + agreement credit`, with a top value of 0.85.
- When this Slips has detected nothing about the peer, the table says **Communication only** and trust is `0.7 × reliability / 2`. A reliability of `1.000` gives a trust of `0.350`. A stable peer that stays near 0.34 is correct.
- Otherwise the table says **Local assessment**. Hover the trust to see each part and their sum.
- A dash means the trust is not calculated yet.
- Agreement credit is shown under the trust, for example **+0.025 from agreement**. See [learning from local detections and peer agreement](P2P.md#learning-from-local-detections-and-peer-agreement).
- An old local detection about a peer counts less with time. It keeps its full weight for the first hour, then loses half of it every 24 hours. This value is fixed and is not a setting. See [recovery after an old local detection](P2P.md#recovery-after-an-old-local-detection).
- Being reachable for longer does not prove that the reports of a peer are right. The **Report accuracy** column shows that part.

The two history charts:

- They share the time range selector: Live, 1 hour, 24 hours, 7 days, This connection and Full history.
- They use the same start and end, also when one of them starts later.
- Trust and reliability are saved every minute while a peer is connected, also when the tab is closed.
- The samples are kept in `permanent/p2p_trust_runtime/trustdb.db`, so the history can cover earlier runs. They are deleted after `detection_history.active_days` (90 days by default).
- Trust history starts when Slips started saving it. Older values are not calculated back. A peer that is offline stops at its last sample.
- Negative trust values are shown in the table and when you hover a sample. The chart lines stop at zero.
- A long history is drawn with about 2,000 samples in total. The first and the latest sample of each peer are always drawn.

The **Reports and message activity** table:

- The buttons above it show all messages, reports, requests or connection updates. The **Show** menu also has received reports, sent reports and blame reports.
- Every column can be sorted. **Load more** shows the rest of the kept rows.
- **Detection / message** shows the evidence types of reports and blames. An older report that came with no type or description says that it was not supplied.
- Select a row to see its content next to the table, with **Copy JSON**.
- When only the saved report is left and the original message is gone, the details show the saved fields and say that the message is missing.
- The message counters start when the P2P module starts. The number of received reports, in total and for each peer, counts only this run.
- The summary cards count the messages of the current time window. The history views use the selected range.

Reports from peers in other tabs:

- Evidence that a peer reported has a **From P2P** tag in **Evidence**.
- An alert with such evidence shows **Includes P2P**.
- A connection or a ping with a peer is not evidence, so it adds no tag. No tags doesn't mean that the connection to the peer is broken.

**Network catch-up** has three tables:

| Table | What it shows |
| --- | --- |
| **Peer transfers** | For each peer: progress, accepted and skipped records, received data, and a **Continue catch-up** or **Check again** button. |
| **Requests and replies** | Requests sent and received, what was asked, and the records in the replies. A queued message is still waiting to be sent. A reply means the peer answered. |
| **Incidents received from peers** | The incidents with the last time seen, source, behavior, threat, confidence, author, the peer that delivered it, and state. |

- The history received through catch-up does not raise the current score of any host.
- See [learning what happened while a peer was away](P2P.md#learning-what-happened-while-a-peer-was-away) for the settings and limits.

Pigeon adds the running Slips version to every Go-to-Python message. The P2P module also accepts unversioned messages only on its dedicated local Pigeon channel so an older bundled binary cannot silently disconnect the data pipeline. Authenticated libp2p TCP 5-tuples are stored in Redis as individually expiring records and removed from live state on disconnect. The web tab derives connected/offline status from those same live records, while `peer_info` and the persistent trust database retain historical identity, reliability, peer-IP mappings, and reports. The local identity and listen address come from Pigeon's Redis `multiAddress`, with `p2p.log` used only as a fallback for older runs.

### Configuration

- The Configuration tab reads the copy of the YAML configuration that was saved to `output/<run>/metadata/` when this run started.
- Next to the title, a **View only** mark with a padlock says that the page shows the settings and can't change them. To change a setting, edit the configuration file and start Slips again. The line after it says how many settings were saved and from which file.
- Under the title, one strip shows the six main settings. Each one is a name and a value in plain words, for example **Analysis interval** 1 hour. Hover a setting to read what it means.

| Setting in the strip | What it shows |
| --- | --- |
| **Alert threshold** | The score a host must reach before Slips raises an alert in a live capture. |
| **Analysis interval** | How long Slips adds up the evidence of a host, as hours, minutes or seconds. |
| **Traffic analyzed** | **Outgoing only**, or **Incoming and outgoing**. |
| **Modules turned off** | The names of the modules that are off, their number when there are more than two, or **None**. |
| **Threat intelligence feeds** | How often Slips checks the feeds for a newer copy. |
| **Local P2P** | **On** or **Off**. |

- Below the strip are a list of sections and a table of settings.
- For each setting the table shows its name, the saved value, the complete YAML path, an explanation, and the default that comes with Slips when it is known.
- Search matches names, keys, values and explanations in all sections.
- The **All**, **Changed** and **Secrets** buttons narrow the sections and the table.
- **Changed** compares the saved value with the `config/slips.yaml` that is on disk now. The result can change after you update Slips, even though the saved value stays the same.
- **View YAML** opens the saved YAML with the secret values hidden.
- Click a table heading to sort the settings of the selected section.

The **Detection** section also shows how these settings decide when an alert is made. It is a picture of three numbered steps, with the saved values of this run filled in:

| Step | What it shows |
| --- | --- |
| **1. Each evidence adds points** | **points = threat level × confidence**, and a bar for the points of each threat level: info 0, low 0.2, medium 0.5, high 0.8 and critical 1. Confidence goes from 0 to 1. |
| **2. The points of a host add up** | The points of one host are added up during one analysis interval. The step also lists what is not counted: whitelisted evidence, reports received from P2P peers, and evidence already used in an alert. After an alert the total starts again from zero. |
| **3. An alert is raised at the threshold** | For a live capture, **host total × risk weight ≥ alert threshold**, and a bar chart of the host total needed for an alert at the low, medium and high risk weight. For PCAPs and log files, **host total ≥ evidence_detection_threshold × interval_seconds / 60**, already worked out. |

- The low, medium and high weights are risk levels that go up after alerts. They are not the threat level of one evidence.
  - The highest weight that was reached is used for all hosts.
  - A higher weight or a lower threshold makes Slips more sensitive.
- Hover a bar of step 3 to see the calculation behind it.
- A bar or a formula is left out when the value it needs was not saved. The default of today is not used in its place.
- **Exact rules and setting names** under the steps opens the full rules as a list, with the names used in the YAML: **ATL** (accumulated threat level, the host total), **RATL** (ATL × active risk weight), `risk_accumulated_threat_level`, `evidence_detection_threshold` and `interval_seconds`, which is the saved `parameters.time_window_width`.
- **popup_alerts** only turns desktop notifications on or off. It does not change detection.
- These are the values of the saved YAML. Options given on the command line can change what the run really used.

This is the configuration supplied to the run, not the current repository
file. A setting omitted from the snapshot can still use a built-in default in
Slips. Values whose names indicate API keys, passwords, private keys, secrets,
authentication tokens, or credentials are shown as configured but are never returned to the
browser.

### Whitelists

The Whitelists tab shows the rules that the run really read.

- Local IP, request URI, domain, organization and MAC rules come from the whitelist that Slips keeps in Redis. The `metadata/*.conf` file saved with the run is used when Redis is not there.
- Each row says whether the rule applies to the source, the destination or both sides, and whether it stops flows, evidence and alerts, both, or only blocking.
- The page is laid out from top to bottom in the order you need it:

| Part | What it shows |
| --- | --- |
| Sources strip | One line for the **Local rules file** and one for the **Online benign domains**, each with an **On** or **Off** mark. |
| Toolbar | The search box, the rule type buttons, the number of rules shown, and **New rule**. |
| Table | The rules. Every column can be sorted. |

- The rule type buttons are **All**, **IP addresses**, **Domains**, **Organizations**, **MAC addresses** and **Request URIs**. Each shows how many rules of that type exist, and a click shows only those rules.
- The **Local rules file** line shows the name of the saved file and how many rules were read from it.
- The **Online benign domains** line shows how many domains are in the shared cache now, the limit from the settings, how often the list is refreshed, and a link to the list.
  - The number of loaded domains is the state of the cache now. The cache can be refreshed after a run has ended, so it can differ from the limit of that run.

Adding a rule from the page:

| Where | Button |
| --- | --- |
| Whitelists tab | **New rule**, at the right end of the toolbar above the table. The form opens between the toolbar and the table, and the same button hides it again. With no rules yet, the form is already open. |
| The details of an evidence or an alert | **Whitelist**, next to **Review** in the heading of the record. |
| A host page | **Whitelist**. The IP is filled in and **Both sides** is selected. |

- Slips must be running, and `whitelists.enable_local_whitelist` must be on.
- From another computer, rules can only be changed when the web interface asks for a password. A web interface with no password accepts changes only from the computer it runs on.
- A rule only works on new traffic. The evidence and alerts that already exist stay as they are.
- A new rule is used by the running modules within a few seconds.
- Every rule added from the page is listed in the Whitelists table with a **Remove** button. Every column of the table can be sorted.
- For a device with several addresses, a checkbox on the host page saves one rule for each known address. Addresses learned later need their own rules.

The kinds of rules:

| Rule type | Matches | Extra conditions |
| --- | --- | --- |
| **IP or port** | An IP, an `IP:port` pair, or `*:port`. A rule with only a port matches that port on any IP, so choose its side with care. | Evidence type, destination port. |
| **Domain / HTTP host** | The name and its subdomains, in the HTTP Host, the TLS server name and DNS. `api.example.com` does not cover `other.example.com`. | Evidence type. |
| **Organization** | The known IPs and domains of one of the organizations listed in the editor. | None. All evidence types. |
| **MAC address** | That device address on the chosen side. | None. All evidence types. |
| **Request URI** | One exact request path and query, on all hosts and ports. | None. |

What a rule can stop:

| Choice | Effect |
| --- | --- |
| **Future evidence and alerts** | The default. The flows stay visible. New matching evidence is not scored, makes no alert, and is hidden by default. |
| **Flows** | Matching flows are not processed at all. |
| **Flows, evidence and alerts** | Both of the above. |
| **Blocking only (keep alerts)** | Everything is still detected, scored and alerted. The IP is never blocked by the firewall and never ARP poisoned. |

The values offered in the evidence editor:

- It offers the source and destination IPs, the exact `IP:port` pairs and `*:port` rules of the evidence and its flows.
- It also offers the HTTP Host, the TLS server name, the DNS names, the request URIs and the MAC addresses that were seen.
- Up to eight values are shown as buttons, and the IPs always get a place. All the values are in the list of the value field.
- Example: click **icanhazip.com** to get a **Domain / HTTP host** rule on **Destination** that stops **Future evidence and alerts**. The flow stays visible.
- Changing between IP and domain rules keeps the chosen **Evidence type**.

Rules for one evidence type:

- Choose an **Evidence type** to make an IP or domain rule work for one detection only. It does not hide the flows or the other detections.
- Examples: `192.168.1.10` as the source of `ARP_SCAN` evidence, or `ab.chatgpt.com` as the destination of `HTTP_TRAFFIC` evidence.
- In the whitelist file, the evidence type is an optional fifth column:

```csv
ip,192.168.1.10,src,alerts,ARP_SCAN
domain,ab.chatgpt.com,dst,alerts,HTTP_TRAFFIC
```

Rules for a source IP, a destination port and an evidence type together:

1. Enter the source IP without a port.
2. Fill **Destination port (optional)**. This selects **Source** for you.
3. Keep **Future evidence and alerts**.
4. Choose the **Evidence type**, or **All evidence types** to leave that condition out.

- Example: source `192.168.1.163`, destination port `902` and type `UNKNOWN_PORT` saves:

```csv
ip,192.168.1.163->*:902,src,alerts,UNKNOWN_PORT
```

- Only evidence that matches all the conditions is left out of the score. The flows stay. The destination IP and the source port can be anything.
- IPv6 sources work too. ICMP and ARP have no ports, so they can't use this condition.
- The table shows the **Destination port** of each rule, so rules for different ports can be removed one by one.

Blocking only rules:

- Choose **Blocking only (keep alerts)** to keep the flows, evidence, scores and alerts of one IP, but never block it or ARP poison it.
- The rule needs a single IP, **Both sides**, no port and no evidence type. In an evidence editor, select **All evidence types** first.
- The editor saves:

```csv
ip,192.168.1.128,both,blocking
```

- You can also write this line in the whitelist file yourself. Running Slips notices the change within about two seconds.
- Adding the rule also removes the firewall blocks that Slips already made for that IP, and stops poisoning it.
- Removing the rule allows blocking again, but does not block the host again by itself.

Request URI rules:

- Choose **Request URI** to stop one exact request path and query, whatever the host, IP or port. A `/` rule covers that path on all hosts.
- To allow one HTTP host, use **Domain / HTTP host**. A full URL is not a domain rule.
- Matching HTTP records are dropped before detection. Other traffic to the same host or port stays visible.
- Example for AirPlay discovery: enter `/info?txtAirPlay&txtRAOP RTSP/1.`. It is saved as `uri,/info?txtAirPlay&txtRAOP RTSP/1.,both,flows`.
  - Zeek writes this RTSP request in `http.log`, and marks its connection in `conn.log` as `airplay-info`.
  - Slips drops that connection too, only when this exact rule is on. This stops the connection detectors from reporting the same request.
  - This needs Slips to start Zeek with its own scripts. Logs that were made without them do not have the mark.

Where the rules are saved:

- The web interface writes its rules in the whitelist file of the configuration (`whitelists.local_whitelist_path`), between marked comments. They are kept after a restart, and are in the same file as the rules you wrote by hand.
- Rules from an older `.web.conf` file are moved into that part of the file on the next change.
- Slips keeps a `.bak` copy next to the whitelist file.
  - If the whitelist file is missing, Slips puts it back from the copy.
  - If both are missing, Slips does not start. It does not run without the local whitelist.
  - Slips also does not start when the file lost rules added from the page that are still in the copy. It changes neither file.
- Keep your own copy of a personal whitelist outside the repository before you replace your checkout.

### Host score history

The host workspace plots the real detector score recorded after each evidence
is processed for the selected profile IP. Scores are never combined across
MAC-derived host aliases because Slips accumulators are IP-specific. Interface,
standard-input, and CYST runs plot RATL; finite input runs plot ATL. The chart
includes the configured alert threshold, the last score and peak score in each
bounded server-side interval, and detected drops.
An analysis-period change appears as a score reset, alongside a drop after an
alert resets the accumulator. The host range selector also controls this
plot.

- Slips saves the exact score it calculated for each evidence in `flows.sqlite`. The saved value is kept when an alert sets the live score back to zero.
- A short PCAP run keeps its score history, because the scores are saved as the evidence is processed and not later.
- Scores that are missing in older runs can be read back from `alerts/alerts.json`. This only fills the gaps. It never replaces a saved score or evidence.
- For a PCAP or a Zeek folder, the chart stays on the clock of the capture. The last score is not drawn at the date of today, which would squeeze an old capture into the edge of the chart.
- A single score is drawn as a point, not as a flat line.
- The line breaks where no score was saved, and the caption gives the longest gap. A gap alone does not tell if the host was silent or if the capture missed traffic. Check the saved flows of that period.
- A device with several addresses gets the score of one IP, named next to the title. IPv4 is preferred. When that address has no saved score in the chosen range, an address that has one is used.

Evidence creation and evidence scoring are separate pipeline stages. The plot
therefore reports how many durable evidence records have a persisted score
sample. A host can have many evidence records and a current score of zero when
those records are still waiting for Evidence Handler processing, when an
alert reset the accumulator, when a new time window started, or when records
predate score persistence. Missing samples are reported explicitly and are
never replaced with scores calculated by the web interface.

### Alerts and evidence

Alerts:

- The default view groups alerts by host. **All alerts** shows the single alerts, at most 100 rows for each page.
- A host group shows its number of alerts, its number of evidence, the time of its latest alert, its highest threat, its highest score when an alert was made, and its labels.
- Selecting a host shows its newest alerts. Selecting an alert shows its evidence and how many there are of each type.

The network name on alerts and evidence:

- Alert and evidence rows show the saved name of the network where the detection happened.
- For a live interface capture, Slips uses the network settings of the interface at the time of the detection, also after recent network changes.
- For older detections, it matches the host and the time with the [permanent host profiles](#permanent-host-profiles). An address that was used on two networks is put on the right one.
- A detection with no matching network says **Unknown network (not recorded)**. A group that covers several networks says **Multiple networks**.

The two scores of a host:

- The current score of a host is what is left after alerts set it back to zero.
- **Host score then**, in the evidence details, is the score the host had when that evidence was processed. It is not what that evidence added.
- A score that was not saved is shown as **Unavailable**, never as zero. A saved zero stays zero.
- Example:
  - A low ARP evidence with confidence 0.8 adds `0.2 × 0.8 = 0.16`.
  - With a threshold of 1.2, eight of them reach 1.28 and make an alert. Then the score starts from zero again.
  - 82 of these evidence make ten alerts, and the last two leave a current score of 0.32.
  - The alert score of 1.28 and the current score of 0.32 are from different moments.

Evidence:

- The Evidence tab also has the evidence that never crossed the alert threshold.
- A single row shows the exact score that Slips saved when the evidence was processed. A group row shows the highest saved score of the group.
- A group row also shows how many evidence and alert links it has. Groups and the host page show how many of their records are whitelisted.
- For each triggering flow, the details show the connection first, with one tab for each related protocol record such as DNS, HTTP, TLS, SSH, DHCP, files and notices.
- Each flow and protocol record shows when it was seen.

The module column is provenance recorded by the Slips module that submitted the evidence, not a web-interface guess based on evidence type. New evidence stores this `source_module` in Redis, `flows.sqlite`, and the evidence `Note` in `alerts.json`. Runs created before this field existed retain the legacy type-based module label.

Evidence received from P2P peers:

- It is shown with its original evidence type, such as **Unknown Port**, and a separate **From P2P** mark in Hosts and Evidence. Grouping and filtering by type use that type.
- Selecting it shows the description, time, detector, protocol and ports that the peer sent, and then who sent the report.
- The title starts with the reported source, destination and service when they are known. For example: **192.168.1.163 connected to unknown port 55000/TCP on 192.168.1.170**.
- The lines below it show **Source**, **Destination** and **Reported by**, with IPs and host names you can click.
- The reporting peer is the Slips that sent the report. It does not have to be one of the two ends of the connection. An end that the peer did not send is shown as not supplied.
- The details have two drawings:
  - **Network activity reported**: from the source to the destination.
  - **Report delivery**: from the Slips that reported to the Slips that received. The receiver is called **This Slips**.
- The page does not try to load the flows of the peer from the local capture. The original report, with its peer ID, score and confidence, is in the record details.
- An unknown port evidence explains that a service Slips does not know is not an attack by itself.
- A peer needs a new enough Slips to send the description and ports. Old reports can't get what was never sent.
- New `MALICIOUS_IP_FROM_P2P_NETWORK` evidence names every peer ID that reported the address. When no reporter is known, the description says so.
- The Evidence and host tables have a **Reporting peers** column. For older evidence it lists the peers that reported the same IP. The old evidence did not save which of them counted for its score.
- Older `P2P_REPORT` descriptions are made clearer when they are shown: the peer is the sender, and the host IP is what the report is about. The saved evidence is not changed.
- See [P2P](P2P.md#where-received-reports-show-up) for more, and for an example where one reporter has separate Ethernet and Wi-Fi addresses.

When Evidence Handler finds a whitelisted attacker or victim, the evidence is
retained for investigation but deliberately excluded from the host score and
from alert formation. These rows show **Whitelisted** under **Score handling**,
and their score cell shows **Excluded** instead of **Pending**. The evidence
drawer identifies the matching attacker or victim, value, direction, and local
rule whenever those details can be reconstructed. Grouped Evidence and the
host workspace show how many records were excluded. New runs persist this
decision with the evidence in `flows.sqlite`; older active runs use Slips'
existing `whitelisted_evidence` decision set while it remains available.

Showing whitelisted evidence:

- Whitelisted evidence is hidden by default. Press **Show Whitelisted Evidence** to include it. The button then reads **Hide Whitelisted Evidence**.
- The choice is shared by Alerts, Evidence, the host page and the ARP detections, and is saved in the browser.
- Hidden evidence is taken out before grouping and paging. A group still shows when it also has scored evidence.
- On a host page, the flows that are linked only to whitelisted evidence are hidden too. Flows linked to scored evidence, and flows with no evidence, stay visible.
- Alerts are only made from scored evidence, so the list of alerts does not change.
- When the Evidence table is sorted by score, the **Excluded** rows stay together after the rows that have a score, in both directions.
- A new rule for one evidence type is used as soon as it is saved. Detections and alerts from before stay in the history of the run.
- Flows that were dropped by a `flows` whitelist rule were never saved, so they can't be shown.

The displayed score is not calculated by the web interface. For interface,
standard-input, and CYST runs it is Slips' risk-adjusted accumulated threat
level (RATL), compared with `detection.risk_accumulated_threat_level`. For
finite file analyses it is Slips' accumulated threat level (ATL), compared
with `detection.evidence_detection_threshold × time-window minutes`. Values
are rendered as `score / threshold`, and the score columns are sortable.

Protocol activity is rendered as labeled fields instead of connection metrics. For example, DNS shows the queried name and type, response code such as `NXDOMAIN`, answers, and TTLs; HTTP shows method, host, URI, response status, user agent, body sizes, MIME types, and response file IDs; TLS shows server name, version, validation, cipher, and certificate fields. Other supported protocols have equivalent structured fields, with a readable generic field view for unknown types. Complete flow and protocol-flow records remain available in separately labeled JSON expanders. Alert to evidence to flow drill-down remains available after Redis time windows expire.

TLS certificates:

- The validation text comes from the captured log. Opening an old run does not check the certificate against the date of today.
- With real dates, the page calls it **Validation at capture time**.
- If the log says the certificate was expired or not yet valid, but the capture only has times such as `T+00:04:14`, the page shows **Certificate dates unknown** with a neutral badge. A result that depends on the date can't be trusted without the real date.
- The original text stays visible under **Original validation in log** and in the JSON.
- Other failures, such as a self-signed certificate or an issuer that is not trusted, are still shown as failures.
- **Suspected TLS provider impersonation** (`TLS_PROVIDER_IMPERSONATION`) compares the provider named in the certificate with the known domains and networks of that provider.
  - New evidence has a high threat level and belongs to the server that showed the certificate. The description also names the client.
  - Known provider domains that are hosted on a CDN are accepted.
  - The provider data can have gaps, so this is a suspicion. It is not the same as an expired certificate or a wrong hostname.
  - Older `INCOMPATIBLE_CN` records are shown as **TLS provider mismatch**, and keep their saved threat level, profile and scores.

Notes on other evidence types:

| Evidence | What the page shows |
| --- | --- |
| ICMP evidence | **ICMP type** and **ICMP code** instead of ports. Zeek saves them in its `sport` and `dport` fields, so the raw flow JSON still uses these names. |
| ARP evidence | The saved number of targets, the earlier contacts of that source, the replies seen and the application traffic seen. `ARP_DISCOVERY` is informational and adds nothing to the score. See [ARP scan detection](arp_scans.md). |
| ARP records | **Source IP** and **Destination IP**, then the operation and hardware addresses. Both IPs open the host page. ARP has no connection record, so no connection is shown as missing. |
| `DIFFERENT_LOCALNET` | For a connection from A to B, a high evidence for A and an info evidence for B, linked to the same flow. The labels say which host started and which received the connection. See [connections outside the local subnet](detection_modules.md#connections-outside-the-local-subnet). |
| `ANOMALOUS_FLOW` | Evidence from the [service anomaly detector](service_anomaly_detection.md) (`service_anomaly_detector`). The description says which service is new, which computer connected, why the hour is unusual, or why the connection was unusually short or long. |
| `PERIODIC_PACKETS` and `SUSPICIOUS_PACKET_HEARTBEAT` | The packet timing samples. No other evidence shows them, also when it shares the connection. See [packet timing in the web interface](beacon_detector.md#looking-at-packet-timing-in-the-web-interface). |
| Evidence from a Zeek notice | The notice record. A notice about many SSH connections can't show each connection, unless Zeek gave their UIDs. |

Alert and evidence drill-down uses structured cards instead of unformatted
record text. Drag the left edge of the investigation panel to resize it
horizontally; the browser remembers the selected width. Source and destination
IP addresses in triggering flows open the corresponding host workspace. The
expandable JSON sections are explicitly labeled as the complete alert,
evidence, or flow record.

Nested investigation panels keep an in-browser navigation history. **Back**
restores the previous panel with its loaded content and scroll position.
**Close** discards the complete panel history and returns to the underlying
table, so the next selection starts a new investigation.

### Hosts

The list of hosts:

- The title of the page is in the top bar only, so the row of the search box starts with the search box.
- It fills the height of the browser window and loads more hosts as you scroll, until every matching host is shown. There is also a **Load more** button. The line under the table says how many hosts are loaded.
- The columns are host, vendor and MAC, scope, threat and peak score, flows, traffic, evidence, alerts, last seen, review and labels. **Columns** adds the hostname, the TI feeds and the current score.
- Click any heading to sort all the matching hosts.
- Search matches the IP, MAC, vendor, name, labels and notes.
- The funnel icon opens the severity and scope buttons, the review mark, the time range and **Only with alerts**.
- **Export CSV** saves the loaded rows.
- A refresh keeps your scroll position. Changing a filter or the network loads the list again.

Which hosts are listed:

- Hosts that Redis already forgot stay in the list.
- A host stays in the list after its flows were deleted, as long as it has evidence or alerts in the chosen range.
- A new flow adds its source IP to the list right away. A destination IP alone does not add a host, so a probe that got no answer does not make up a host.
- With **Current network only**, a host is listed when a flow, a detection or a discovery of it was really seen on this network, also in an earlier session on the same network. Learning its hostname does not bring an old host back.
- An ARP request proves that its sender is there, not the IP it asks for. Slips saves who asked for which IP on that network, but an IP that never answered is not listed as a host.
- An IP seen on this network without a MAC or a name of its own does not get the device identity that the same IP had on another network.
- An IP outside the local subnet can be listed when its traffic was captured on this network. This does not mean the IP belongs to the local subnet.
- When you open a run or use `--view`, Slips adds the hosts that are missing from the list from the saved evidence. This does not run the analysis again and does not change the evidence.

The threat and score columns:

- The threat of a host is the highest threat level of its evidence in the chosen time range and network. The filter uses the same evidence.
- **No evidence** is a status, not a threat level. These hosts are listed under **All** but match no severity filter.
- Info evidence means Info. It does not mean the host is benign.
- The peak score is the highest score saved for that exact IP in the chosen range. Its bar is full when the peak score reached the alert threshold, and turns red then. Hover it to see the current score. The line under the table says the same.
- Hiding whitelisted evidence also leaves it out of the peak score, the threat and the evidence count.

The page of one host:

- Under the title there is one strip with the numbers of the host. Then the page has three columns, one for each question:

| Column | Question it answers | What it has |
| --- | --- | --- |
| Left | Who is this host? | One card with the identity, the mDNS names and the saved networks. The identity is split into **Name and notes**, which you can edit, and **Seen on the network**, which Slips learned from the traffic. |
| Middle | What did Slips detect? | The score chart, then the **Alerts**, **Evidence** and **Flows** tabs. |
| Right | How much traffic, and with whom? | One card with the flows per minute, the bytes per minute, the top peers and the protocols. |

- The strip shows the current score, the peak score, the alerts, the evidence, the flows, the traffic, the packets and where the host was seen.
  - The time range and the network that these numbers are counted in are shown once, in the filter chips at the top right. Hover a number to read them again.
  - The current score has the alert threshold under it. The peak score has the time range under it.
  - The two scores have a grey background to set them apart. A score turns orange when it is near the threshold and red when it reached it.
- A long peer name is cut with "…". Hover it to read the whole name.
- Each column scrolls on its own, so the header stays visible.
- In a window narrower than 1180 pixels, the traffic card moves under the card about the host.
- A host with alerts opens on Alerts. Without alerts it opens on Evidence, and without evidence on Flows. After you choose a tab yourself, the page keeps using it.
- The page uses the time range of the list, also a custom one. The strip of numbers, the peak score, the highest threat, the score chart and the tables all use that range and the network filter. Choose **Full run** to see older evidence.
- For a device, the top of the page lists all its IPv4 and IPv6 addresses.
- **Whitelist** opens the rule editor next to the host.
- Click an IP in the evidence or flows of a host to open that address, with a **Back** button. Back brings the earlier host back with its selected evidence, filters, time range, page and scroll position. The page remembers up to twelve hosts this way.
- With **Current network only** off, the line under the title reads **Saved network: … · full history**. That is the network saved with the address, not the network in the page header.
- A host with nothing seen on the chosen network and range shows a note and empty tables.
- An IP in an evidence can have no profile of its own. Its page then explains why. With `analysis_direction: out`, Slips only made profiles for the source of each flow.

The Alerts, Evidence and Flows tabs of a host:

| Tab | **Group by** choices |
| --- | --- |
| Alerts | Evidence type, threat, module, review state. |
| Evidence | Type, threat, module, score handling. |
| Flows | Protocol, direction, peer, input label, state, linked threat. |

- The group titles and counts describe the loaded page. The other pages of the range are reached with the page buttons.
- The **Threat** filter, including **High+**, **Low+** and **Info+**, is used on all the records of the range before paging.
- For flows, the threat is the highest threat of the evidence linked to the flow. A flow with no evidence matches no threat filter.
- The evidence search matches the type, module, threat, confidence, score handling, numbers of flows and alerts, description and reporting peers. Type names can be written with spaces.
- Opening a host starts with all threat levels and an empty search. Grouping and sorting are kept.
- When a search or threat filter is on, a note shows it with the matching and total counts, such as **0 / 93**. **Clear activity filters** removes the search and the threat filter of that tab.
- An evidence with a medium threat level can exist without an alert. An alert needs the score of the host to reach the threshold.
- Click a row of the Evidence table to open the evidence in a pane on the right. The host and its table stay visible. Close it with **Close record**, **×** or Escape.
- For a device, the Flows table covers all its addresses. Each flow keeps its own addresses and direction, and the line under the table says how many addresses are covered.
- Every heading of the evidence and flow tables sorts the whole range of the host.

Opening a flow:

- Select a flow to open a panel with the same flow cards as in the evidence details: the two ends with their names, the ports, the numbers of the connection, other fields, a UID you can copy, and the complete JSON.
- The DNS, HTTP, TLS and other protocol records with the same UID are loaded when the panel opens, 20 at a time. **Load more protocol records** loads more and keeps your tab.
- The first protocol record is selected when there is one. A flow with none shows the connection tab.
- If the protocol records can't be loaded, the connection details can still be read.

The Identity card:

- It shows the **Review** mark, the **Labels**, the **Name** and the **Note** of the host.
- **Mark or name this host**, or **Edit host review and identity**, opens the editor.
  - The review marks are Unmarked, To analyze, Under review and Reviewed.
  - You can save up to ten labels, a name and a note. They are saved together.
- The list of hosts has Review and Labels columns that can be sorted, and a filter for the review mark. Both columns are in the CSV export.
- Marks, labels, names and notes are saved in the host profiles database (see [Permanent host profiles](#permanent-host-profiles)). On an interface they are kept in later runs. On a PCAP or a file they stay with that run.
- When the MAC of the device is known, they follow that MAC to its other IPv4 and IPv6 addresses and to other networks. The editor shows the MAC.
  - Using the same IP with another MAC does not move the name.
  - When no MAC is known, a device mDNS hostname such as `cherry.local` can carry the name and the note, but only when mDNS answers show that this hostname owns both addresses.
  - Without a MAC or such a hostname, the name stays on that one network profile.
- Marking a host does not label its flows and does not whitelist its traffic.
- The editors of older network profiles are under **All saved identity clues and network names**. With **Current network only** on, this is called **History · saved identity clues from all networks**.

A host page also shows:

- the name next to the IP and in the Name row. A name you saved always comes first;
- MAC and vendor, the exact profile IP, hostname, DNS, scope, and cached threat intelligence. The host and alert tables also show the cached reverse DNS (or the most related DNS domain) and the TI feeds that list the IP;
- total and inbound/outbound flow and byte counts, plus packet, evidence, and alert totals;
- inbound/outbound flow and byte plots;
- protocol/application distribution and top peers;
- compact related alerts and a full-width, sortable evidence table showing time, threat, type, module, confidence, triggering-flow count, alert links, and description; its search box matches every stored evidence field, including raw evidence attributes, triggering flow UIDs, and linked alert IDs;
- newest historical flows with cursor navigation into older traffic.

Other things to know:

- DNS details are shown as fields: the domains that point to the selected IP, the hosts that asked for them, and the time and flow UID of the latest one. Click a resolver address to open its host page.
- For the computer that runs Slips, during a live interface capture, the MAC is read from the operating system.
- Slips learns which MAC belongs to an IP from DHCP, from ARP, and from the Ethernet addresses on the local link.
  - Hosts reached through the router do not get the MAC of the router.
  - For the computer that runs Slips, the MAC from the operating system wins over the capture.
- The rows of the Flows table show direction, peer, addresses, ports, protocol and application, state, duration, packets, bytes, label and UID. Open a row for the raw details.

Native horizontal and vertical port-scan evidence links at most 20 contributing
non-established connection UIDs. The interface identifies this limit when a
scan is opened; other evidence types retain all of their triggering-flow links.
Selecting scan evidence therefore shows a bounded sample of attempted connections.

### MAC address markers

Every MAC address in the page has a small colored letter next to it. Hover the letter or the address to read what it means.

| Marker | Meaning |
| --- | --- |
| **L** | Locally administered. The U/L bit of the address is 1. |
| **U** | Universally administered. The U/L bit of the address is 0. |
| **B** | Broadcast. It reaches every device on the local link and is not the address of one device. |
| **M** | Multicast. It is the address of a group and not of one device. |
| **0** | An address of all zeros. No device MAC is given. |
| **?** | Not a valid MAC address. |

- The markers are shown in the list of hosts, at the top of a host page, in Identity cards, saved MAC clues, router addresses, whitelist rules, the ARP poisoning tables and the MAC fields of flows.
- The list of hosts shows the vendor name first, then the MAC and its marker.
- Search the list of hosts for **locally administered** or **universally administered**.
- The host API and the Hosts CSV have the same value in `mac_address_type`.

How it is decided:

- The second lowest bit of the first byte of a MAC is the Universal/Local (U/L) bit.
- Example: in `A2:D7:7B:FA:6A:55`, the first byte `A2` is `10100010` in binary. `0xA2 & 0x02 = 0x02`, so the address is **Locally administered**.
- The lowest bit of the first byte is zero for the address of a single device. Such addresses whose first byte ends in `2`, `6`, `A` or `E` are locally administered.

What it does not tell you:

- A locally administered address can be a private or random Wi-Fi address, an address set by hand, or a virtual interface. **The bits can't prove that the address is random.**
- **Universally administered** only describes the format. It does not prove that the address is real or was never changed.
- Slips does not look up the vendor of locally administered, broadcast and multicast addresses, because their first bytes do not name a maker.
- The marker does not change scores, whitelists, saved names, or the joining of addresses by MAC.

References: [IEEE EUI/OUI/CID guidelines](https://standards-support.ieee.org/hc/en-us/articles/4888705676564-Guidelines-for-Use-of-Extended-Unique-Identifier-EUI-Organizationally-Unique-Identifier-OUI-and-Company-ID-CID)
and [RFC 9797, Section 2](https://www.rfc-editor.org/rfc/rfc9797.html#section-2).

## Immune modules and AI explanations

- The **Regex Generator** and **T Cell** tabs only show what those modules saved. Opening them doesn't start the modules.
- AI explanations need the `llm_proxy` and `alert_summary` modules enabled, with a ready LLM backend.
- Evidence is only sent to the LLM when you ask for an explanation.
- You can turn each kind of explanation off with the `alert_summary.explain_*` settings.

## Historical API

The page uses bounded local endpoints:

```text
GET /api/identity
GET /api/overview
GET /api/metrics?range=...&max_points=...
GET /api/alerts?...filters...&sort=...&order=...&cursor=...
GET /api/evidence?...filters...&sort=...&order=...&cursor=...
GET /api/hosts?...filters...&sort=...&order=...&cursor=...
GET /api/host-names?ip=...
GET /api/hosts/<ip>
GET /api/hosts/<ip>/evidence?sort=...&order=...&cursor=...
GET /api/hosts/<ip>/flows?limit=...&from=...&to=...&cursor=...
GET /api/hosts/<ip>/traffic-summary?from=...&to=...&max_points=...
GET /api/hosts/<ip>/score-history?range=...&from=...&to=...&max_points=...
GET /api/evidence/<uuid>/flows?limit=20&cursor=<last-uid>
POST /api/host-annotation
```

Responses include bounded page metadata and selected ranges. Overview and identity include source freshness and indexing state. Request handlers use short-lived read-only SQLite connections so browser requests do not hold back WAL checkpoints.

Network parameters of the API:

| Parameter | Meaning |
| --- | --- |
| `network=current` | Everything recorded on the networks that are active now. |
| `network=connection` or `range=connection` | Only the current connections. |
| `network_id=<id>` | One of the networks that the server lists. |
| `interface=<name>` | One of the capture interfaces that the server lists. With a time range and no network, the earlier networks of that interface are included. |

- `include_full_total=0` on `/api/evidence` leaves out the total of the whole network, which makes opening a group faster.
- Each API line in `web_interface/server.log` has the time the request took, in seconds.
- JSON answers also have a `Server-Timing: app;dur=...` header in milliseconds. The Network tools of the browser show it, so you can tell server time from transfer and drawing time.

### Tests

| Test | What it does | Skipped when |
| --- | --- | --- |
| `tests/unit/zeek_scripts/test_mdns_identity.py` | Runs test packets through Zeek, the Slips parser and the host profile database to check the mDNS names. It does not capture from an interface. | Zeek or Scapy is not installed. |
| `tests/unit/modules/web_interface/test_browser.py` | Uses Playwright and Chrome to test the HTML, JavaScript and styles of the page with made-up API data. | Playwright or Chrome is not installed. |

- Neither Playwright nor Chrome is needed to run Slips.
- The normal server tests check saving, whitelist file writes and filtering without a browser.
