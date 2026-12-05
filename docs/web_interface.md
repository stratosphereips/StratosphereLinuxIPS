# Local web interface

## Peer activity and report origins

The P2P tab starts with connected peers, reliability and trust plots. **Recent
messages** and **Network catch-up** are collapsed beneath them. Selecting a peer
opens its messages. Refreshing keeps these sections in the state you selected.

A connection or ping confirms that a peer is reachable. A **From P2P** evidence
tag identifies an actual received finding; **Includes P2P** on an individual
alert means its linked evidence includes a peer finding. An absence of tags
does not by itself mean the peer connection failed. Summary message counters
cover the current scoring window; the history views use the selected range.

Detection report history is kept separately from connection updates, so frequent
heartbeats cannot erase report routes. Both buffers are limited to 1000 entries;
the report buffer also expires after seven days without a new report. The graph
shows sender, reported host and recipient with consistent colors, including under
the web server's strict security policy. Selecting a peer highlights its routes
without hiding the others. Detailed evidence appears after selecting a route.

## Private addresses and host names

Private IPs can belong to different devices on different networks. Slips binds
local reverse-DNS lookups to the capture network, its DNS servers and the
observed MAC address. A lookup uses that network's DNS directly rather than
the operating system's resolver cache, which may contain another network's
answer. Public reverse-DNS names keep using the shared cache.

Older private reverse-DNS records without network and owner information remain
in history but are not used as current device names. Slips refreshes them in
the background. Names learned from DHCP, mDNS and user annotations remain
available. Captured flows and evidence are preserved when a name is rejected.

## Immune module views and explanations

The **Regex Generator** tab shows accepted pattern counts by type, stored
rejections when enabled, database size, and the 40 newest stored patterns.
The **T Cell** tab shows current state counts on a lifecycle graph, the 100
newest active cells, and 100 recent transitions. Both tabs read module SQLite
stores only when opened or refreshed; they do not start the modules or scan
traffic. A missing store is shown as unavailable.

When `alert_summary.enabled` and `llm_proxy.enabled` are configured, completed
automatic alert summaries appear in alert details. **Explain with AI** in an
evidence record or group sends a request only when clicked. The group prompt
uses at most 20 matching records and identifies its sample size. Replies are
cached for seven days in the run Redis database; pending requests expire after
ten minutes. The current run must have a ready shared LLM backend. The three
`alert_summary.explain_*` settings control automatic alerts and the two on-click
explanation types independently.
Alert summaries are looked up by ID in the run's summary index, with a bounded
log fallback for runs created before the index existed.

The web_interface module is a technical view of one Slips run. It is designed for the person running Slips, not for receiving data from remote installations or combining concurrent runs. It binds to localhost by default.

Reopen a completed output folder without repeating the analysis:

```bash
python3 slips.py --view output/pcap-case-18 --web-port 55001
```

`--view` automatically starts a private Redis server from a temporary copy
of the saved snapshot and opens the existing SQLite results. It needs no
running capture or shared Redis server. The header says **Viewing saved
results**, and the page stays local to this computer. Omit `--web-port` to
reuse the original analysis's saved web port, or add `-D` to run in the background.
If the original port is busy, choose another with `--web-port`; the viewer does
not silently switch ports. Older outputs without a recorded port use the
configured default and, if necessary, a nearby free port.
Ctrl-C or `--stop PID` stops only this viewer and its Redis child.
See [reopening saved runs](usage.md#reopen-a-saved-runs-webpage) for required
files, passwords, retained data and shutdown details.

Host addresses in the Overview, Alerts, Evidence, Firewall, ARP, and Hosts views,
including IPs mentioned in evidence descriptions, appear with their stored
hostname or cached DNS name. Addresses on the monitored
computer are labeled **This device** with the system hostname. The header also
shows **This device** and the hostname separately from the run name. When no name
has been learned, the interface says **Name unknown** beside the IP. Name lookup
uses bounded batches of addresses already visible in the current view.

The shared header refreshes its network name and current IP from the
five-second backend heartbeat, including while another tab is open. It does
not wait for Overview to load, and can update even when Overview has not
loaded successfully. If saved capture settings still contain the previous
network's IPs, the web reads the current interface settings before looking
up the network name. These fallback readings share a single five-second
cache; changed IPs or saved settings invalidate it immediately. An older
heartbeat cannot overwrite a newer network transition from Overview. Snapshot
sampling times are not compared with network transition times. Heartbeat requests
time out after ten seconds and retry, so a request interrupted during a network
change cannot freeze the header. Browser reconnection, returning to a visible tab,
and restoring a page from the back/forward cache request an immediate update. This
work runs in the web process and does not scan detection databases or modify
capture settings.

The browser title shows the live alert count and run name, for example
**Slips (7 alerts) · sebas-en0**. It counts the individual alerts matching
the Alerts selection used by Overview, including its time range (by default
**This connection**), network, interface, review, search and severity filters.
Changing grouping or pagination does not change this count. Overview and Alerts
responses update the title immediately; older responses cannot overwrite a newer
count. The existing heartbeat refreshes it with an alert-only count query;
it does not count hosts or evidence or add a separate polling timer. While the browser tab is hidden, only this heartbeat
continues, once per minute, so the title stays current while page data and charts
remain paused. Grouped network evidence queries resolve network
membership once per request in a temporary ID table, then reuse it for counts and
groups. This work stays in the web process and never writes to the capture database.
Navigation tabs, including host activity tabs, contain only their names; total
badges and their update handlers are removed. Counts stay beside the data and its
active filters. Overview keeps its run totals.

The shared header shows **Loading** or **Searching** while a foreground data
request is pending. Its reserved space keeps the page width stable as the
indicator appears and disappears.

Use the **Light** or **Dark** button in the page header to switch between the
daylight and dark themes. The choice is saved in this browser and restored when
the page is reopened, including after a Slips restart. The default is the light
(white) theme. Saved browser choices take precedence over the defaults.

The header's compact **Detection history** selector sits before the run status;
uptime and update time stay at the far right. Hover an archive to see its full
date range and size. **Current network only** lives in
each applicable tab's filter menu, including Overview, Alerts, Evidence, Hosts,
P2P and its graph, and enforcement pages. The same network scope follows you
between tabs; changing it keeps severity, grouping and time selections intact.

For live interface capture, **Current network only** is enabled by default. It
selects activity recorded on the connected network, including **earlier visits**
within the chosen time range. For example, **7 days** on Home Wi-Fi includes
retained Home Wi-Fi detections from the whole week, even after visiting other
networks. **Full run** includes all retained activity on that network. Turn the
switch off to include other networks. The browser saves this choice.

For a live AP capture such as `-ap wlan0,eth0`, the filter menus instead offer
**Network** and **Interface** selectors. **All active networks** and **All
interfaces** are the defaults. Select a named network or one interface to
inspect its activity; **All retained networks** includes older and unidentified
history. Network and interface selections do not reset severity, grouping,
review, search or time choices. Overview shows each monitored interface's
network and addresses, and the shared header refreshes all of them.
The operational cards for retained hosts and processed input are labeled
**full run**; they remain run-wide totals rather than selected table counts.

The web supports older AP outputs whose metadata omitted the interface list:
it recovers the monitored names from the run's saved network states. It does
not split the run display name, so interface names containing underscores
remain intact. General comma-separated `-i` capture syntax is still separate
from this web support; use the existing `-ap` capture mode for an AP and uplink.

**This connection** is the default time range during live interface capture
in Alerts, Evidence, Hosts, host details, P2P history/messages and P2P Graph.
The first heartbeat applies it without waiting for Overview. It includes only
activity since the latest reconnection to this network. It follows a new
reconnection automatically, shows no activity while
disconnected, and preserves its boundary across a Slips restart on the same
router with `--keep-history`. Packet captures, completed analyses, saved views and archives do not
offer this range and default to **Full run** instead. Explicitly selected
ranges are remembered per analysis, including the P2P Graph range. Resetting
the graph filters restores the input source's default time range. Older saved
ranges matching the previous defaults migrate to the new defaults; other
saved range choices are retained.

The header and filters share the same live network snapshot. If the computer
has moved to another network before capture records its new connection,
**This connection** shows no matching activity until that boundary is available.
It does not reuse the previous network's start time. Stored detections remain
available in **Full run** with **Current network only** disabled.

With several interfaces, **This connection** uses each selected interface's
own session boundary. Reconnecting Wi-Fi does not discard Ethernet activity
from its still-active connection. Interfaces on the same identified LAN share
one network choice while retaining independent session boundaries. Disconnected
interfaces remain available for retained-history inspection. Detection and
traffic queries use the recorded interface and network context before counts,
grouping and pagination; a single earliest/latest timestamp is not used as
the membership rule for every interface.

Evidence, linked alerts and their grouped counts use the network identity saved
with each detection, rather than the host's present IP or its most recent visit.
The web worker also retains up to 4096 network transitions in
`web_interface/history.sqlite` to scope traffic and older records without an
explicit network identity. A legacy record whose network cannot be established
remains available with **Current network only** off; Slips does not assign it to
the current network by guessing. Networks without a router MAC conservatively
use their current connection. This bookkeeping runs outside capture and profiling.
When older evidence lacks an interface label, its linked connection or protocol
records may establish it. This fallback requires every linked record to exist
and agree on the interface. Ambiguous history remains visible under **All
retained networks**. These web changes do not migrate the capture engine's
IP-keyed detector state or correlate/deduplicate forwarded connections across
interfaces; the same private IP on separate networks still requires that
separate engine work. Live connectivity and protection status remain operational
run-wide information, rather than historical detection counts.

The API accepts `network=current` for the active-network union,
`network=connection` or `range=connection` for current sessions, `network_id`
for one advertised network, and `interface` for one advertised capture
interface. With only `interface` and a retained time range, records from earlier
networks on that interface are included. File analyses, saved viewers and
archives continue to use their recorded history independently of the viewing
computer's live interfaces.

Grouped Evidence views label both **groups** and **records** explicitly. A single
device row can contain many evidence records; its group count is not the number
of detections. Selecting **None** shows individual records.

Verified device grouping is automatic when supported, without a **Device view**
switch. Old saved switch preferences no longer disable grouping. It combines local
IPv4 and IPv6 profiles that have the same recorded unicast MAC address. It affects the Hosts inventory, grouped Alerts,
grouped Evidence, and the selected device's alert, evidence, and traffic
pages. Each device row lists its addresses. Public profiles and ambiguous MACs
shared by more than 16 profiles remain separate. Slips still scores each IP
profile independently; the device list shows the highest member score.
Evidence and alert groups use the IP of their latest matching record as the
heading, rather than the alphabetically first address. The address list shows
the other profiles included in the group; individual records retain their
original source and destination IPs. Filters and host sorting use the same
representative address.

The browser also remembers pane filters, search terms, review filters, time
ranges, grouping, table sort and direction, optional host columns, and resized
pane widths for Evidence and Hosts after Slips restarts. Alerts starts with an
equal list/details split each time you enter its tab. These view choices stay
in browser storage. Host-specific activity searches and threat selections apply
only while inspecting the current host; opening or reopening a host clears them.
Searches, time ranges, threat and review filters belong to the output folder
and analysis start time. A different analysis reusing the same web port starts
with fresh filters. Layout and theme remain shared browser choices.
Reopening the same analysis with `--view` restores its own filters; a first
visit starts with **Full run**, including saved interface captures. Select
**Full run** to compare all saved evidence. Some synthetic Zeek datasets mix
relative seconds with calendar dates: a 24-hour filter cannot include both.
Viewing saved data reads its evidence records without running detectors again.
Restart a running Slips server after updating its Python code.

Searches reuse the existing evidence covering index to reject out-of-range
and excluded records before reading full evidence details. Hosts calculates
finding statistics after search and pagination when the selected sort and
filters allow it. Device searches filter identities before aggregating
traffic, while retaining every address belonging to a matching device.
Evidence counts are reused from the same finding statistics. Opening an evidence group requests only its filtered records and exact group count, skipping the unused full-network total. The individual evidence API accepts `include_full_total=0` to omit that total; other requests retain the existing response. These paths add
no database indexes, background workers, or persistent result caches.

The input watcher observes only Zeek log files. It does not watch or remove
files in `config/`. A whitelist saved by the web interface is written to the
configured local whitelist file; its private recovery copy is kept beside it.
If the configured file is missing, Slips restores the copy before parsing and
fails startup when neither file exists. The recovery copy is local and ignored
by Git, just like a personal whitelist.

## Threat Intelligence sources

The **Threat Intelligence** tab lists recorded remote feeds and local TI files,
plus supporting downloads such as the Tor exit list, domain allowlist and MAC
vendor data. Search by source, type or tag, filter by update status, and click
column headings to sort. **Refresh** reads the cached status; it does not start
downloads. The tab loads on demand rather than polling every five seconds.

- **Entries** counts distinct accepted items of each type at that source's last
  successful load. Invalid or unsupported rows are excluded. The breakdown
  distinguishes IPs, domains, ranges, ASNs and fingerprints from allowlist or
  port data. Sources can overlap, so their counts must not be added to estimate
  the number of distinct cached indicators.
- **Last downloaded** records a completed remote download. **Download size** is
  the size of that downloaded file, when recorded.
- **Last loaded** records successful parsing into Slips's cache. Local files
  have this date but no download date.
- **Last checked** also advances when the source has not changed. It is
  separate from the download and load dates. **Check every** is the configured
  update interval, not a promise about the publisher's update schedule.
- **Update failed** records the latest failed attempt. Previously recorded
  counts remain visible. **Check overdue** means the configured interval has
  passed since the last successful check. **Not loaded yet** means a source
  has been registered without recorded load results.

Older cache records lack these counts and separate dates. They show **Older
status** or **Not recorded**, rather than a made-up zero or download time.
New fields are recorded when the updated feed workers next load a source.
The cards show current distinct cached indicators using Redis hash sizes.
The panel names the connected cache. Live runs use the current **shared TI
cache**; selecting an old detection archive does not change it into a snapshot.
Standalone `--view` uses its isolated viewer cache and can show no sources when
the shared TI database was not included in the saved data. An unreachable
cache is reported unavailable.
URL credentials and query strings are omitted from displayed source links.

Counts are taken from collections already built by the feed parsers. Status
is stored in the existing per-source metadata, with no download history list
that grows over time. Web requests read only those small records and seven
constant-time hash sizes. They never enumerate indicators, download feeds or
add processing to capture, parsing or profiling.

## Reviewing and cleaning up detections

Alerts open as **Active**. Mark one **In review** while investigating, or
**Resolved** with a required analyst note once checked. The Alerts tab shows
Active and In review alerts by default; its Review filter can show either
state, Resolved, or all alerts. Resolved alerts and their evidence remain in
the current run database after a Slips restart. Reopen a resolved alert by
setting it Active. The Overview and live alert counts exclude resolved alerts.
The Alerts filter popup has **Group by host** and **All alerts** choices. The
second choice shows a pageable list of individual alerts. Search, severity, time, visibility, review, and
sorting filters apply in both views. Selecting an individual alert opens its
existing evidence and review details beside the list.

An alert also has a separate optional human verdict: True positive, False
positive, Expected behavior, or Inconclusive. Its workflow state and verdict
are saved independently, so an alert may stay In review while its linked flows
receive an analyst label in an export.

Evidence can be marked **Unreviewed**, **In review**, **True positive**,
**False positive**, **Expected behavior** (correct detection of authorized
activity), or **Inconclusive** (insufficient data), with an optional note.
The Evidence Review filter works
with grouped and individual views. These labels record analyst judgment; they
do not change Slips scoring, the detector, or the whitelist. Use the
Whitelist control separately to suppress future matches.

Each individual evidence record has **Ignore**, **FP** and **TP** buttons in
its row or card and in its detail pane. FP and TP save the review immediately
without requiring a note, preserving any existing analyst note. Ignore only
hides that record from normal evidence lists; it keeps the evidence, linked
flows, alert relationships, score and review verdict. Select **Ignored** in
the Evidence Review filter to find hidden records, then choose **Unignore**
to show one again. Ignoring a record does not whitelist future detections or
send a TP/FP judgment to P2P peers. These controls apply to records, never groups.

The Evidence view has a resizable table, a full-height record list, and a
third pane for the selected record. The third pane retains triggering flows,
the complete record, review, whitelist, JSON, and previous/next navigation.
Closing a record returns to the selected group and scroll position.

Packet timing samples appear only in packet periodicity and suspicious packet
heartbeat findings. Other evidence views, including **Long Connection**, exclude
them even when they share a connection UID. Missing connection records remain
explicitly unavailable; timing samples do not reconstruct a missing connection's
duration or traffic totals.

In the middle pane, **Filters for this group** controls only the records inside
the selected evidence group. Its **Group by → Type** option shows collapsible
type sections with counts covering every matching record, including records
not loaded yet. Open a type to inspect its records and use **Load more** inside
that section. **Threat**, **Module**, and **Score handling** group the records
loaded so far, with counts labeled accordingly. The same menu contains the
group's source and exact or inclusive threat filters;
search stays beside it. These controls remain selected when you inspect another
group, intersect the main Evidence filters without changing them, and leave
record sorting unchanged. **Reset group filters** clears the record controls.

The **Alerts**, **Evidence**, and **Hosts** tabs keep search and result counts
visible, with a funnel icon opening the other filtering options in a popup.
Filters apply immediately; no Apply step is needed. The icon shows the number
of active criteria, and a compact summary keeps the range and severity visible.
Grouping, review, severity, whitelist visibility, score, scope, alert-link and
time controls remain available in their respective tabs. In Hosts, both severity
and scope use **All** without a result count. **From** and **To** labels and their
date fields appear together only when **Custom** is selected. Controls share the
same font and height.
Close the popup with its close button, Escape, or a click outside it. Changing
tabs closes it too. The browser remembers filter selections, searches, grouping,
range choices, network and interface selection, and layout when you switch
tabs, reload the page, or restart Slips. A run you revisit keeps its own saved
view; a new run starts with your latest browser preferences. Preferences are
stored in that browser's local storage. Table sorting and column controls stay
beside the tables.
The group summary shows its type once, one host identity, the description and
a compact row for threat, score and network. Record headers keep additional
description details without repeating their opening sentence. Identifiers stay
in the collapsed **Evidence record** section. Device names appear in a muted
color as **[name]**, at the address's font size and with their original case.
Host addresses in the group summary and its description open that address in
the Hosts workspace.
With evidence grouping set to **None**, the middle record-list pane is hidden.
Select evidence directly in the left table to open its details on the right;
the divider resizes these two panes. Closing the details gives the table the
full width. Grouped views retain their group, record-list and detail panes.
**Evidence record** is collapsed by default. Expand it for identifiers, detection
metadata and alert links; P2P records also retain reporting-peer metadata there.
Source and destination hosts remain in the description and triggering flows
without duplicate host cards in this section. **Copy ID** and **JSON** remain
available beside the collapsed heading. Review controls stay visible below it.
Each expanded JSON viewer has a **Copy JSON** button that copies its displayed
JSON text. This includes evidence, alerts, connection and protocol records, P2P
messages, and cached host threat intelligence. Copying keeps the current pane
open. Browsers without clipboard API access use a copy-command fallback, which
also supports remote pages opened over plain HTTP.
JSON uses indentation, a consistent monospace font, and separate colors for
field names, strings, numbers, booleans and null values in both themes. Long
values wrap inside the pane. Formatting preserves the complete displayed JSON
for copying and text selection. Closed record viewers are built only when
expanded; very large records use plain formatted text to keep the page responsive.
Flow tables, detail cards and grouping controls show **Input label** only when
labels were supplied with the input. Slips's default stored `benign`/`normal`
label is not shown as an input label. The host flow table offers this column
and grouping when its loaded page contains supplied labels; unlabeled rows on
a mixed page show a dash. Empty label fields are also omitted from Additional
fields. This applies when reopening saved analyses, without reprocessing them.
`labels.config` belongs to the external `netflowlabeler` tool: it labels the
logs before Slips reads them. Slips recognizes the resulting input fields
`ground_truth_label` and `detailed_ground_truth_label`; merely placing a label
configuration beside a PCAP does not label its traffic. Original stored JSON,
training labels, analyst reviews and host tags are preserved.

Evidence type names use the same Title Case throughout Evidence, Hosts,
Alerts, P2P, charts and whitelist controls. For example, `UNKNOWN_PORT` and
`Unknown port` both display as **Unknown Port**. Acronyms such as DNS, HTTP,
SMB and ML remain uppercase. Stored identifiers, JSON, whitelist rule values
and exports retain their original values.

Machine learning findings use the short labels **ML Suspicious Flow · Linear**
and **ML Suspicious Flow · Online**. **ML** means **Machine learning**; the type
label's tooltip explains it, and the detail header spells it out. Linear uses
the classifier trained in batches; Online uses the classifier trained one flow
at a time. The same names appear in Evidence, Hosts, Alerts and P2P reports,
including saved analyses. Configuration keys and JSON evidence identifiers
retain `ml_linear_model` / `ML_LINEAR_MALICIOUS_FLOW` and
`ml_online_model` / `ML_ONLINE_MALICIOUS_FLOW`, respectively.
Saving a review keeps the same alert or evidence detail pane open, including
evidence opened from Hosts or Alerts. The saved decision appears in place while
the lists refresh. If the new decision no longer matches a list's Review filter,
the record leaves that list but its detail pane stays open until you close it or
select another record. Deleting a record closes its details.

The selected group's **Records** pane shows a table with time, detection type
and module, threat level, **Host score then**, confidence, linked flow and alert
counts, and description. Reports received from another Slips have a **From P2P**
badge beside their detection type and show the reporting peer. **Host score
then** is the saved host score when that evidence was processed, followed by
the alert threshold; it is not a separate score assigned to the evidence.
Missing scores appear as **Unavailable**, and excluded records as **Excluded**.
Internal scoring interval identifiers are omitted throughout the readable web
interface: evidence and alert cards, headers and record fields, DNS context,
score tooltips, P2P headings, and firewall/ARP columns. Enforcement uses actual
dates, remaining durations and action descriptions. Alert sort controls use
visible fields only. Configuration calls the duration **Analysis interval**;
its equation uses `interval_seconds`, the captured `parameters.time_window_width`
value. Original JSON, copied records, captured YAML and stored analysis data
retain their original fields for export and debugging.

With grouping set to **None**, the middle Records pane shows the individual
evidence on the current page, using the filters above the main table. Its
columns remain sortable. Selecting a record or using previous/next in the
detail pane highlights the same record in the lists. Automatic refresh keeps
the Records pane visible in both grouped and ungrouped views.

Click any column header to sort the entire selected group, and click again to
reverse the order. The sort choice is remembered in this browser. The record
search and **All sources / Detected locally / From P2P** filter work across the
whole group, including records not loaded yet. A threat selector narrows this
table without closing the group. These controls combine with the main
Evidence search, range, threat, review and visibility filters. Opening another
group clears the record search, source and threat filters. Records load in pages of 50;
**Load more** follows the same filters and order. Clicking a row opens the
existing detail pane; keyboard users can use arrow keys and Enter.

In **Hosts**, clicking a row in a host's **Evidence** table opens the same
investigation in a resizable pane on the right. The host and its evidence table
remain visible. The pane includes triggering flows, review, whitelist, JSON and
previous/next navigation through that host's current evidence page. Close it
with **Close record**, **×**, or **Escape** to return to the full host layout.
Selecting another host or leaving its Evidence activity closes the pane.

The review panel also offers permanent deletion. For an alert, choose alert
only, alert plus evidence, or alert plus evidence and linked flows. For one
evidence record, choose evidence only or evidence and linked flows. A deletion
reason and browser confirmation are required. Evidence still linked to another
alert is kept when deleting an alert. A flow still linked to other evidence is
kept. Deletion removes stored rows from the run's `flows.sqlite`; the small
`review_deletions` table retains the record ID, reason, time, and removal
counts. Deleted rows cannot be restored from the web interface. Free SQLite
pages are reused by later writes; runs using incremental vacuum can also
return those pages to disk. The analyst decisions are run scoped, so deleting
the entire output directory also removes them.
If Slips is already running when the web code is updated, its existing web
server process must be restarted by the operator before these controls are
enabled. The browser disables the new actions until the server advertises
support; refreshing the page alone does not reload Python code.

## Start it

Enable the interface with -w:

```bash
./slips.py -e 1 -f dataset/test7-malicious.pcap -w
```

The default URL is http://localhost:55000/. It can also be enabled in config/slips.yaml:

```yaml
web_interface:
  enabled: true
  bind: localhost
  port: 55000
  require_password: true
```

The `-w` flag enables the module even when `enabled` is false. `bind` accepts:

- `localhost` — default; listens only on `127.0.0.1`.
- `interface` — listens only on the IPv4 address of the interface Slips is monitoring. Slips reports the resulting URL in the console. This mode fails closed if no monitored IPv4 interface is available.

Select the web port for one analysis with `--web-port`, reusing the same file:

```bash
./slips.py -m -w --web-port 55002 -c permanent/pcap-analysis/slips.yaml \
  -f dataset/test7-malicious.pcap -o output/pcap-analysis-01
```

`--web-port` accepts ports from 1 to 65535. It overrides `web_interface.port`
for this run, including its startup, shutdown and conflict checks. It leaves
the source configuration unchanged; the run's saved configuration and web
Configuration tab show the selected port. It only chooses the port; enable
the page with `-w` or `web_interface.enabled: true`. Use another unused port
and output directory for the next simultaneous analysis. This example uses
the isolated PCAP configuration described in [Usage](usage.md#running-several-slips-instances).

### Redis compatibility

The history collector and HTTP reader use the same Redis authentication check.
They try the persistent Slips password first, then retry without a password only
when an older Redis server explicitly reports that no password is configured.
This prevents repeated `History collector error: AUTH ... without any password
configured` messages while allowing history collection to continue. Incorrect
passwords on protected servers still raise an authentication error. Restart
Slips after upgrading to load this fix; refreshing the page alone does not
replace the collector.

### Login

The web interface requires a password before it shows any run data. By
default this is the same password slips generates for Redis (see
[installation.md](installation.md), section "Redis authentication") -
retrieve it with `cat permanent/redis_auth.conf`. The login page identifies
this as the **Redis password** and shows the password file path. Submitting
it issues a signed session cookie valid for one year. The browser
retains it when Slips or the browser closes. Sessions remain valid across
Slips runs using the same persistent web password record, and changing that
password invalidates existing sessions.

Each set of persistent web credentials has its own cookie name. This matters
when you open a local Slips page and remote Slips pages through SSH tunnels:
browser cookies are shared by hostname, including across different `localhost`
ports. Logging into one installation must not overwrite another installation's
session. Runs that copy the same web credentials can share a login, and server
restarts keep that login valid. Older cookies remain accepted during an upgrade;
logging in again creates the separated cookie. No password change is needed.

`require_password: false` disables this password. Only use it for local
testing/CI - never on a machine reachable beyond localhost, and especially
never combined with `bind: interface`.

`bind: interface` exposes run data, and the login password, to any host that
can reach that network interface over plain HTTP (no TLS).
Prefer `bind: localhost` plus an SSH port-forward (`ssh -L 55000:localhost:55000
<host>`) for remote access instead.

When interface binding is used and the interface changes IPv4 address,
the web listener restarts on the new address. The new URL appears in
slips.log. The browser must reconnect there.

### Keep a classroom web tunnel connected

Slips can keep serving a completed analysis while waiting at the console,
but the browser still needs its SSH tunnel to reach the Docker. Closing the
tunnel, losing Wi-Fi or suspending the client can interrupt access without
stopping Slips. Reconnect the tunnel; the analysis does not need restarting.

For a classroom Docker reached through the `bsyclass` SSH alias on port 9101,
with Slips listening on web port 55213:

```sh
ssh -NT -p 9101 \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -L 127.0.0.1:15513:127.0.0.1:55213 bsyclass
```

Leave this command running and open **http://127.0.0.1:15513/**. Only the web
port is forwarded; Redis does not need a tunnel. Keepalive checks help prevent
idle SSH connections from expiring and detect a broken connection within about
90 seconds. They cannot maintain access while the client is offline; rerun the
command after reconnecting. `ExitOnForwardFailure` reports an occupied local
port instead of leaving an SSH session running without its requested tunnel.

To distinguish a tunnel failure from a server failure, run these checks:

```sh
# Inside the Docker:
curl --max-time 5 -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:55213/login
# On the browser's computer:
curl --max-time 5 -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:15513/login
```

HTTP 200 confirms the login page is available. If only the Docker responds,
check or reconnect the tunnel.

Hover anywhere inside an Overview, P2P, or Host plot to see the nearest sample's
full local date and time and plotted values. Host score, flow, and byte charts
show each series available at that sample.

## Live network changes

When Slips monitors an interface, it checks that interface's current network
settings every five seconds on Linux and macOS. The Overview page shows the
current computer IP address, local subnet, router IP and MAC, DNS servers, connection
state, and time of the last change for each monitored interface. A change is
also written to `slips.log` with the old and new values.

Slips reads addresses and prefixes from the interface, its router from the
system route table, and DNS from `resolvectl` or NetworkManager on Linux and
`scutil --dns` on macOS. If neither link-specific source is available, Slips
uses the system resolver only when it monitors one interface. An unavailable
value is shown as Unknown; Slips does not reuse the previous network's value.
Alerts that require a known local subnet remain inactive until it is known.
The ten most recent settings for each interface are retained in the current
run so delayed flow records can be checked against the network active when
they were captured. Older records with no matching settings are not judged
against the wrong network.
Saved captures and log files do not use the analysis computer's current Wi-Fi
settings.
If a live run's saved network snapshot falls behind the monitored interface,
the Overview card reads the current interface settings directly. It labels
that result as a live reading and keeps the saved change time visible. The
saved history is updated by the Slips main process when it resumes.

The Current network card also lets you enter a name such as `Home Wi-Fi` or
`Office Ethernet`. Save an empty name to remove it. Names are stored in the
permanent host profile database and appear on both the network card and
matching permanent host profiles. The connected network's saved name also
appears in the top header above the computer's IP addresses and updates when
you save or change it. When the router MAC is known, the name
follows that network across Slips runs. If the router MAC is unavailable,
the card explains that its name is scoped to the current run so two unrelated
private networks are not combined. For a run with no earlier network changes,
the same name is also applied to host records observed before the router MAC
was learned.
Each permanent profile section in the Host workspace has a **Name network**
control for older run-scoped networks that cannot be matched safely to the
current router. Naming one of those sections updates all hosts recorded under
that same network identity.

## Permanent host profiles

Slips keeps identity clues in `host_profiles/hosts.sqlite` inside the configured
`parameters.permanent_dir` (by default `permanent/`). This database survives
individual output directories and Redis expiration. A separate `host_profile`
module reads completed flow rows in small batches and writes this database
asynchronously, including when the web interface is disabled. Host identity
can therefore appear shortly after its traffic, without delaying flow
analysis. The module limits its work rate and drains pending rows briefly
on shutdown.
The dedicated host profile directory is restricted to its owner because
requested URLs can contain private information.

The core hostname getter used by console alerts and summaries consults the same
permanent identity store. The snapshot writer also resolves durable names before
saving, so expired Redis metadata cannot overwrite a known device with blank
identity fields. Redis profile TTLs remain bounded: with a one-hour time window,
the profile cache expires after 48 hours even if other profile fields change.
Names belong to permanent device/network history, independently of that cache.

Host labels, inventory pages, device pages, searches and host details read saved
DHCP/profile hostnames, verified mDNS address-record names and reverse DNS from
this permanent database. Redis expiry and an empty refreshed run snapshot do
not erase the displayed name. A name can follow a recorded unicast MAC to a new
IPv4 or IPv6 address or another network. Reusing a private IP does not transfer
another device's name: the selected network and MAC ownership at the name's
observation must agree. Ambiguous ownership, mDNS questions, service labels,
visited DNS names and TLS server names cannot supply a recovered device name.

The Host workspace shows up to 50 recently seen network profiles for its IP,
with first and last observation times. It records hostnames learned from DHCP
or profile updates, DNS answers, multicast DNS answers on port 5353, TLS SNI,
HTTP Host, requested HTTP URLs, reverse DNS, ASN, public-IP country, and threat feed
appearances. Each clue has its own first and last observation time and
occurrence count. The Host workspace groups clues by source; each group can
be expanded. Open groups stay open as live data refreshes. Private and
unknown geolocation labels are omitted from the country group, including
labels stored by older runs.

Reverse DNS lookups cover both source and destination addresses, including
remote hosts that have no profiling record of their own. The host-profile
worker requests missing names in batches of up to 16; the IP information
module resolves them through its existing four-worker pool. No DNS lookup runs
inside a web request or the profiler's flow-processing path. The host Identity
card shows the reverse name, an unsuccessful lookup, or that no lookup result
has been recorded yet. Hover over the result to see when it was checked.
An unsuccessful result is different from an unattempted lookup: some IP owners
publish no reverse name. Temporary errors are eligible for another attempt
after five minutes; a public IP with no reverse name is eligible after one day.
Cached outcomes survive module restarts, and background retries happen when
the host-profile worker next revisits the address. Names and other saved clues
remain available through the permanent host database. These lookups describe
the current resolver's answer, even when analyzing an old PCAP; captured DNS
answers are shown separately.

ARP packets are complete records in the `altflows` table. Zeek does not create
a `conn.log` connection row for ARP, so their investigation cards show ARP
records without a missing-connection warning. This applies to offline and live
analyses. For protocols that do have a connection row, the web also attempts
recovery from retained Zeek JSON logs when the protocol row exists but the
connection row is missing. Imported PCAPs and fixed log analyses are never
pruned by the live-interface flow-retention worker, regardless of their age.

**Network observations** separates verified device identity from an IP address
mentioned in a capture. When the selected device has a MAC, the summary lists
networks with a matching local MAC binding and uses that binding's observation
dates. Reused-IP records with another MAC and records without identity proof
remain in the expanded address history with an explicit warning. Packet
endpoints establish that IP traffic was captured from a network; they do not
by themselves establish that a named device joined it.

DNS answers, including mDNS A/AAAA owner bindings, retain useful address/name
metadata without marking the advertised IP as a packet endpoint. Cached names
and IP information cannot create a named-network visit or advance a host's
traffic observation time. New cached private addresses without a recorded
network are kept under an unidentified run profile.

New endpoint observations are stored separately from legacy observations in
the permanent host database. Earlier versions also counted advertised DNS
addresses, so those older observation rows cannot establish network presence.
They remain available as unverified address history. Reading the page does
not rewrite saved annotations, names, or legacy records. The recording runs in
the existing bounded background host-profile worker.

Public IPs share one profile across runs. Private addresses are grouped by
the observed router MAC when the address belongs to the monitored subnet. If
Slips cannot identify the network, it keeps that address under the run's
output directory identity so unrelated networks do not merge. Local profiles
for the same IP appear as separate network sections in the Host workspace.
Each section heading is explicitly labeled **Network**; its saved network name
is separate from the host's **Custom name** field. The current network's profile
is shown first even if a recent run temporarily missed the router.
The database stores at most 200 distinct values per clue type per host and
network. Existing run history is not imported automatically; new observations
populate the database.

Multiple web-enabled Slips runs can use separate ports. A new -w run on an
occupied port replaces an older listener only after verifying that it is a
Slips web server owned by the same user. It never terminates an unrelated
program using the port. If another program owns the port, the module reports
an error and stops. Choose an unused `--web-port` to keep another run's page
open, and give concurrent analyses separate Redis servers and writable data
as described below.

When a file or folder analysis finishes naturally, or after the first Ctrl-C stops a web-enabled live analysis, Slips asks `Slips analysis has stopped. Stop the web interface? [y/N]`. Answer `y` or `yes` to stop the page and finish shutdown. Answer `n`, `no`, or press Enter to keep the page and its Redis/SQLite data available; Slips then waits until the page is stopped or you press Ctrl-C. A later web-enabled run can replace a verified older listener.

After Ctrl-C, Slips reports its module shutdown grace period immediately. It
waits no more than 30 seconds for modules to finish, even when
`wait_for_modules_to_finish` is configured for a much longer natural analysis
completion. A second Ctrl-C forces immediate cleanup. If modules exceed the
grace period, Slips reports this and stops them before asking about the web
interface. The web-interface question is also recorded in `slips.log`, so the
log shows when shutdown is waiting for a console answer.
If worker cleanup reaches its deadline, Slips stops the remaining workers but
still offers the web-interface choice after natural completion or the first
Ctrl-C. A worker timeout does not count as a second Ctrl-C.

If blocking was enabled with `-p` and the `slipsBlocking` chain contains
Slips-managed rules at shutdown, Slips first asks
`Keep the installed firewall rules? [Y/n]`. Press Enter or answer
`y` to retain enforcement; answer `n` or `delete` to remove the complete Slips
chain and its local recovery records. Non-interactive and forced shutdowns
keep the rules because silently dropping enforcement would be unsafe.

A second Ctrl-C, SIGTERM, SIGHUP, SIGQUIT, daemon stop, core-module failure, and update shutdowns stop the web server with Slips without prompting. SIGKILL and SIGSTOP cannot be caught by any process, so no application can perform cleanup for those signals. In a non-interactive session where Slips cannot read a console answer, the web interface is stopped instead of leaving the command blocked indefinitely.

Every data request checks that Redis still advertises the output directory configured for that server. If Redis belongs to a different run, the API returns HTTP 409 and the page displays a persistent run-mismatch banner instead of mixing runs. Detection producers perform the same ownership check before publishing evidence, so a delayed process from a replaced run cannot write into the new run.

ARP scan evidence requires at least five requests from one source to five distinct destination IPs within 30 seconds. The bundled ARP Zeek script writes a unique synthetic UID into every `arp.log` request and reply. Slips preserves that UID through parsing, storage, and evidence linking; it also assigns a fallback UID when reading legacy or externally generated ARP logs without one. New ARP scan evidence can therefore display every retained contributing request. Older evidence explicitly reports that its linked records were collapsed and states the detector threshold instead of implying that one packet triggered the detection.

Concurrent Slips instances can each use this interface with their own Redis
server, output directory, persistent directory and web port. Follow the
[separate PCAP instance example](usage.md#running-several-slips-instances).
Each webpage shows only its own run.

## Storage and retention

The interface separates current state from durable history.

Redis database 0 on this run's assigned port contains current profiles, time windows, process IDs, and counters. Redis expiry is not treated as historical storage.

The run database keeps raw traffic and durable detection relationships:

```text
output/<run>/databases/flows.sqlite
```

It contains recent flows and altflows, normalized evidence with its complete serialized record, evidence UUID to triggering flow UID relationships, and alert UUID to evidence UUID relationships. Evidence and alert relationships are written transactionally when Slips creates them, whether or not a browser is open. During live-interface runs, background retention removes ordinary raw flows after 24 hours and evidence-linked raw flows after 30 days by default, and targets a 512 MiB logical database size. Under size pressure, it prunes raw flows without non-excluded evidence first, then linked raw flows ordered by their latest evidence time. New evidence protects its linked flows even when those flows started earlier. Detection records and their UID relationships remain available when a raw flow expires. Configure these limits in `flow_retention` in `config/slips.yaml`.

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

The Logs tab combines useful messages from `output/<run>/slips.log` with
`output/<run>/errors.log`. Older runs use `error.log` only when `errors.log`
is absent. Each source has its own byte-offset and rotation checkpoints;
collection reads at most 5,000 lines per source per iteration in the web worker.
The collector omits analyzed-IP statistics, module startup listings, and printed
evidence/alert blocks from `slips.log`. Operational messages and warnings,
including errors while saving evidence, remain visible. Existing error history
and multiline tracebacks are preserved on upgrade.

The web server's own log is:

```text
output/<run>/web_interface/server.log
```

For example:

```text
output/test7-malicious.pcap_2026-08-22_18:10:46/web_interface/server.log
```

All paths belong to this specific run. Nothing is written to a repository-level performance_metrics directory.

### Resource measurements

**Host load** separates whole-machine CPU and physical RAM usage from this run's
**Slips CPU** and **Slips memory** shares. The ⓘ buttons explain each measure on
hover or keyboard focus. Both CPU percentages use total machine capacity:
100% means all logical cores are busy; one busy core on an eight-core machine
is 12.5% of that capacity. Memory percentages use total physical RAM; swap is
excluded. The **Memory** chart shows resident memory in MiB/GiB.

The web collector measures the main Slips process and its descendants,
including Zeek and module workers, plus the process identified by this run's
Redis connection and its descendants. Redis background-save children are
included, and duplicate PIDs count once. Other Slips instances and unrelated
Redis servers are excluded. Resident memory is the sum of process RSS values;
shared mappings can contribute to more than one process's RSS.

The resource bars reuse the collector's latest sample instead of inspecting
process trees during browser requests. Redis identity is checked at most once
every 30 seconds. Missing, stale (over 15 seconds), disconnected, saved-view,
or previous-run samples show **—**. Restricted process access produces **≥**
values for the measured lower bound. Historical charts keep their recorded
samples, including data collected by earlier Slips versions. Flow throughput
has its own panel and uses the selected performance-history time range.

The Overview CPU and memory plots also show the Redis server used by the run
and the shared cache Redis server. These lines are process CPU and resident RAM,
included in the Slips total. If both logical databases use the same Redis
server, one **Run + cache Redis** line is shown because process resources cannot
be attributed to individual Redis databases. The legend identifies the ports;
hover over a plot for exact values. Older history without Redis-specific
samples continues to show only the total.

## Long-running behavior

For live interfaces, Slips checks SQLite flow retention once per minute in small batches outside the profiler's flow path. Imported captures are left intact. Under size pressure, evidence-linked flows remain protected for at least the configured ordinary-flow age after their newest linked evidence; the size target is allowed to be exceeded when durable evidence alone is larger than the target. Web host traffic and flow charts cover retained raw flows; the Alerts and Evidence tabs can still show older detection records after their linked raw flow expires. The evidence drawer first reads SQLite and then recovers missing linked flows from bounded current or saved Zeek JSON logs when available. The compact web flow index follows raw-flow deletion and reconciles missed deletions after a restart. Overview shows the size of flows.sqlite, free space on the output disk, recent growth, and disk usage. On older databases, deleted rows may not reduce the file's physical size until Slips is stopped and SQLite `VACUUM` is run; allow temporary free disk space for that operation.

Detector lookups by profile and time window use composite indexes on both raw
flow tables. This keeps DNS checks from scanning retained traffic while holding
the shared database lock. After roaming, current-network hosts appear as their
new packet observations reach processing; previous-network hosts remain in
historical views.

New run databases use incremental SQLite vacuuming so deleted raw pages can return to the filesystem. Existing databases reuse freed pages for future writes but do not shrink physically without a separate maintenance vacuum.

Continuous runs also apply `detection_history` in the configuration file. Active
evidence and alerts are kept for up to 90 days, targeting 2 GiB of live pages.
Under size pressure, records older than the protected 24-hour window move
sooner. Full detection records, reviews and relationships are committed to
monthly SQLite archives before removal from the active database. A saved
checkpoint makes interrupted transfers restartable. Raw flow JSON is governed
by `flow_retention` and is not duplicated in detection archives.

This keeps everyday searches working on a smaller database while preserving
older findings for investigation. An archive is a piece of detection history,
not a backup of a finished Slips run. Reusing an output directory with
`--keep-history` can put detections from several starts in the same archive.
The filename's month is when Slips copied the records; its final number just
distinguishes storage segments. It does not describe when the traffic happened.

Archives live in `databases/archives/detections-YYYY-MM-NNNN.sqlite`, rotate
into segments targeting 256 MiB, and expire 30 days after their last write.
`detection_history.archive_retention_days` configures this one-month policy.
The default 4 GiB archive cap can expire older completed segments sooner.
Size limits are soft while recent records or unfinished transfers are protected.
Copying pauses when less than 1 GiB of disk space is free. Imported captures
are preserved. See [Usage](usage.md) for the complete configuration example.

Use the small **Detection history** selector at the right of the header to open an archive explicitly.
Each choice shows the earliest and latest detection dates inside that file,
in your browser's local timezone. Single-day archives also show their start
and end times. A secondary **part** number distinguishes overlapping ranges.
These dates describe the stored evidence and alerts, not a run's start or end.
Archive detection queries are read-only, use the selected file, and do not
filter by the current live network. Related evidence and retained raw flows
can be read from other retained databases. Expired details cannot be restored.
The Overview, live counters and operational panels continue to describe the
active run. Metadata reports maintenance progress and archive storage.

Compact evidence grouping uses exact hourly summaries plus raw rows at the
selected range's boundaries. Updates invalidate affected summaries, and queries
fall back to the time index while those summaries are rebuilt. Maintained
record counters avoid scanning the entire database for each page.

`slips.log`, `errors.log`, `alerts.log`, `alerts.json`, the HTTPS anomaly log and the web server log
rotate at `detection_history.log_max_size_mb` (64 MiB by default). Their rotated
files stay beside the active logs in `rotated/` for the archive retention age,
with at most `log_backup_count` backups each (30 by default). The collector
detects replaced log files by inode as well as size. Live web error events,
minute metrics and transient host snapshots expire after `active_days` in
bounded batches; one-second samples roll up after 24 hours.

The browser never loads a complete run:

- General tables contain at most 100 rows per page.
- Host traffic supports 25, 50, 100, 250, 500, or 1000 rows per page.
- Previous and Next use stable server cursors ordered by the selected column and record ID.
- Search, threat, association, scope, time filters, and column sorting execute on the server.
- Refresh replaces visible rows and chart points; it never appends indefinitely.
- Charts receive server-side aggregates with no more than 1200 points.

Alerts, Evidence, Hosts, and host traffic support Live, 1 hour, 24 hours, 7 days, Full run, and Custom ranges. Custom and past ranges are frozen during investigation. Changing a filter resets pagination. The Alerts and Evidence navigation badges count matching individual records, even when the table groups them by host or type. Each table separately reports its filtered group total and current page size.

For interface, standard-input, and CYST runs, named ranges use the computer's current time as their endpoint. This keeps old detections retained by `--keep-history` out of **Live** after they become more than an hour old. For offline files, named ranges use the newest timestamp in that data source as their endpoint; **Live** evidence means the final hour of evidence in the capture, not the final hour on the computer's wall clock.

Offline file and folder analyses initially open Alerts, Evidence, Hosts, and host traffic at **Full run**, so a short final capture interval cannot make a populated run look empty. Interface, standard-input, and CYST analyses initially open at **Live**. The user can change the range at any time. Capture-relative timestamps are displayed as elapsed values such as `T+07:53:06`, never as misleading dates in 1970.

Only the active tab refreshes every five seconds and only when its range includes the present. Polling pauses while the browser tab is hidden. Returning triggers an immediate refresh. Superseded requests are cancelled, and repeated failures back off exponentially to 60 seconds.

## Tabs

The header shows **Searching…** or **Loading…** with a small activity indicator while foreground requests are running. It clears when they finish, fail or are cancelled. Its reserved space keeps the page width and header height stable during refreshes. Press Enter in a search field to run the search immediately; typing still searches after a short pause. Background heartbeat checks do not activate the indicator.

### Overview

Overview puts the run state, alerts grouped by host, system warnings, five key counts, current network, host load, Slips CPU and Memory charts, and a separate Flow throughput chart (flows per second) on one desktop screen. The alert card uses the Alerts tab's selected time range, review state, severity, and search; it reports matching alert and host counts and shows the first four host groups. Its Alerts count card follows the same selection. Each chart shows numeric Y-axis values with its unit, and hovering shows the sampled time and value. When no alerts exist, the status card shows the highest current host score. The four alert-host rows open their host workspace. Network **Rename** opens an inline name editor. **More run details** reveals firewall impact. The sortable Modules table is in Metadata; the **Modules** action in a high-CPU warning opens it there.

Uptime is elapsed wall-clock time since this Slips run started and freezes at the recorded analysis end time for completed runs. The header shows the run name, computer name, monitored interface, network name, version, state, and uptime. Its visible address line lists every current IPv4 and IPv6 address on the monitored interfaces, including IPv6 link-local, local, global, and temporary addresses. Long lists wrap without truncation. Addresses refresh with the lightweight network heartbeat on every tab, so changing networks or IPv6 addresses does not require visiting Overview. **Run details** opens Metadata for the full run facts, including branch and commit. Parsed runtime messages remain in **Logs**.

The first Overview response is deliberately lightweight even when `-p` retains a large Redis history. It reads the constant-time evidence counter and does not scan historical profile/time-window keys. Exact evidence attribution for each module is deferred behind **Load evidence counts** in Metadata; opening **Evidence** likewise loads the retained evidence records only when that tab is requested. Performance-history charts use their separate bounded endpoint.

With **Current network only**, Overview reuses its exact network evidence count
for up to thirty seconds instead of rereading every stored evidence JSON on
each refresh. The cache holds at most eight network/connection selections,
separates different databases and recorded network visits, and shares work
between browser tabs. The Evidence table still queries its selected filters
directly. Browser titles show the run name and matching alert count without
requesting host or evidence totals.
Backend status and active-tab data
continue to refresh every five seconds. All this work stays in the web server;
capture and detection processing require no additional lookups or writes.

Overview finds the four leading alert hosts by reading alert totals first and checking linked severity from highest to lowest until the visible rows are known. The grouped Alerts view calculates host totals once and looks up linked severity in indexed batches. Hosts uses the source and destination flow indexes for last-seen sorting and score indexes for past peak values. Existing run databases receive the score indexes when Slips next initializes their SQLite schema.
The ARP view reads its latest evidence in timestamp order from the evidence type index, so opening that tab does not sort every matching record.

The header uses a one-second heartbeat written by the Slips-owned history collector, not HTTP reachability to the retained web server. A clean backend shutdown marks disconnection immediately; an unexpected loss is detected after 15 seconds without a heartbeat. While disconnected, the indicator and last uptime are red, the status reads **Disconnected from backend**, and uptime remains frozen at the final heartbeat even though historical API pages remain available.

Overview also shows the run-wide estimated firewall impact: packets and flows
observed from blocked source IPs during recorded enforcement intervals, plus
evidence created for those IPs while blocked. Zeek captures ingress packets
from the interface before the iptables INPUT hook drops them, so an attempted
connection can be counted without reaching a local service.

The **Current host load** card describes the whole machine, not only the Slips process. **CPU** and **Memory** are the current host-wide utilization percentages. **Load 1 / 5 / 15m** is the operating system load average over the previous 1, 5, and 15 minutes: the average number of tasks that were runnable or waiting in uninterruptible I/O. It is not a percentage. Compare it with the host's logical CPU count; for example, a sustained load of 8 means roughly one task per logical CPU on an 8-CPU machine when the workload is CPU-bound, while it indicates queued work on a 4-CPU machine. The runtime charts below are different: their CPU and resident-memory series measure only the Slips process tree.

**Recent growth** is the short-term increase in this run's `flows.sqlite` file size, displayed as bytes per second. The collector compares the current file size with its preceding storage sample, normally about five seconds earlier, divides the positive size difference by elapsed wall-clock time, and reports zero when the file became smaller. It measures disk-file growth, not flows processed per second, packet throughput, or network bandwidth. SQLite WAL writes and checkpoints can make the value briefly show zero or jump, so use it as a recent disk-consumption estimate rather than an exact sustained rate. **flows.sqlite** is its current file size; **Output disk** reports utilization and remaining free space for the filesystem containing this run's output directory.

The **Current host load** card describes the whole machine, not only the Slips process. **CPU** and **Memory** are the current host-wide utilization percentages. **Load 1 / 5 / 15m** is the operating system load average over the previous 1, 5, and 15 minutes: the average number of tasks that were runnable or waiting in uninterruptible I/O. It is not a percentage. Compare it with the host's logical CPU count; for example, a sustained load of 8 means roughly one task per logical CPU on an 8-CPU machine when the workload is CPU-bound, while it indicates queued work on a 4-CPU machine. The runtime charts below are different: their CPU and resident-memory series measure only the Slips process tree.

**Recent growth** is the short-term increase in this run's `flows.sqlite` file size, displayed as bytes per second. The collector compares the current file size with its preceding storage sample, normally about five seconds earlier, divides the positive size difference by elapsed wall-clock time, and reports zero when the file became smaller. It measures disk-file growth, not flows processed per second, packet throughput, or network bandwidth. SQLite WAL writes and checkpoints can make the value briefly show zero or jump, so use it as a recent disk-consumption estimate rather than an exact sustained rate. **flows.sqlite** is its current file size; **Output disk** reports utilization and remaining free space for the filesystem containing this run's output directory.

Internal worker threads share Redis PID bookkeeping with processes but are not
shown as standalone modules. Their work and resource use belong to the parent
module row.

CPU, resident memory, and processed flows per second are sampled from the complete Slips process tree every second. CPU is a percentage of total host capacity. Exact samples are retained for 24 hours. Complete old minutes are transactionally compacted into permanent average, maximum, and flow-total rollups. Charts support 5 minutes, 15 minutes, 1 hour, 24 hours, and Full run.
Flow totals use exact profiler counter deltas rather than assuming every sample is exactly one second apart. Existing web history databases are upgraded in place when the module starts.

### Alerts

Alerts opens with **50% for the alert lists and 50% for the right details pane**,
excluding the divider widths. With multiple lists open, they share the left
half; the rightmost investigation gets the other half. Entering the Alerts tab,
reloading the page, or opening a different pane layout restores that split.
You can resize the panes during a visit; automatic refreshes keep your chosen
widths. Old saved Alerts widths no longer override the opening layout.

Alerts opens with an **Alerts grouped by host** pane and an empty selection pane. The first divider is resizable immediately. Choose a host to open its **Alerts for this host** timeline, then choose an alert to open its score, network, linked evidence, whitelist control, and original record. Alert rows summarize all linked evidence types and their counts. Selecting an evidence card opens its investigation in a resizable fourth pane beside the alert. **All alerts** shows the individual alert list directly and opens alert and evidence details beside it. Dividers can be dragged or adjusted with the left and right arrow keys. Closing evidence returns to the same alert; closing an alert returns to its list.

Opening an alert fetches its full record by exact alert ID through the indexed
alert lookup. The general search remains available for finding alerts by host,
type, or description, but is not used to load one alert's linked evidence.

The third pane has **Back to alerts** and a close button. Both return to the
selected host's alert timeline at the same scroll position. If an alert is
opened from a full-width evidence record, its drawer offers **Back to
evidence**; the underlying evidence page and its scroll position remain open.
Following an evidence link from that alert and going back restores the alert
drawer and then the original evidence record.

Both alert lists have sort controls and a reverse-order button. Host sorting covers latest alert, address, severity, score, alert and evidence counts, and label. The selected host's alerts can be sorted by time, severity, score, label, evidence count, and ID. These choices apply before cursor paging.

Search stays visible in the host pane; its funnel icon opens grouping, review,
severity, time range, and whitelisted-evidence visibility in a filter popup.
Time choices include 5 minutes, 15 minutes, Live (the last hour), longer intervals, Full run, and a custom interval. On the first visit,
if Live has no alert hosts but the run has saved alerts, the tab switches to
24 hours, 7 days, or Full run based on the newest alert time and says so.
Older servers without that timestamp switch to Full run. An empty
range also offers a **Show full run alerts** button. Once the user chooses a
range, Slips keeps that choice. Individual alerts load 50 at a time, with
**Load more** for older alerts. The middle pane includes a short description
from each alert's newest linked evidence without loading every full evidence
record. The selected host and alert stay open while the list refreshes.

Severity chips offer **All** and inclusive thresholds such as
**High+** (high and critical), **Low+** (low through critical), and **Info+**
(all levels). The filter applies to the host list and the selected host's
alert timeline before paging.

### Evidence

ICMP evidence and triggering flows show **ICMP type** and **ICMP code**, never
source or destination ports. Zeek puts these values in its `sport` and `dport`
fields, so those original field names remain visible in raw flow JSON. New
evidence stores explicit `icmp_type`/`icmp_code` fields. Older saved evidence
is corrected when displayed without changing the original stored record.

The Evidence tab keeps the group or record table on the left and a group summary and full-height record table beside it. Before selection, the record pane summarizes evidence types and the highest local host scores from the loaded page; type bars filter the table. Selecting a group opens 50 records in the selected sort order, with **Load more** for the next page. P2P reports show their origin and reporting peer on each row. Selecting a record from either table opens a resizable third pane with triggering flows, review and whitelist controls, Copy ID, and original JSON. The run header and tabs remain visible; closing the third pane returns to the same group and scroll position. Previous and next move through the loaded records. Evidence selected inside Alerts opens in the fourth Alerts pane; evidence opened from a host retains its table beside the investigation.

With a record open, the default widths are approximately **25% groups, 25%
records, and 50% details**. Both dividers support dragging and arrow keys.
The browser remembers these widths separately from the two-pane view, across
record changes and page reloads. Old automatically saved 5%/5% widths are
discarded. The inspector stacks its internal columns when space is limited.

**Type** grouping combines matching evidence across hosts. Its alert-link count
uses the selected time range and filters, and only the visible groups are
counted for each page. Recent ranges use the evidence time index so a large
history does not delay the current view. Full-run Type grouping uses a
type-ordered evidence index and counts alert links from two ordered indexes.

The evidence inspector initially loads **20 triggering flow UIDs**. **Load more triggering flows** loads the next page, including related protocol records; evidence with more than 1,000 UIDs remains fully accessible. The count distinguishes loaded, unavailable, and recovered flows. Connection and protocol tab contents are built when selected, and complete JSON is formatted only when expanded. Closing or switching records cancels the previous flow request. A durable record without flow IDs returns immediately instead of scanning Redis history. The browser also renders older unpaged API responses in batches of 20 until the server is restarted. This applies in the Evidence, Alerts, and Hosts workspaces, including Device + type groups.

The evidence page places the detection summary, threat, score, and confidence above the triggering flows. Each flow shows its endpoints and metrics, with tabs for the connection and every related protocol record. Additional stored values appear in a compact table, omitting fields already shown above; empty fields can be revealed and the complete original JSON stays available. The side column retains the evidence ID, timestamps, network, source module, attacker and victim, P2P reporting peers, alert links, and the evidence-specific whitelist editor. Whitelist editors start collapsed on the evidence, alert, and Whitelists tabs; selecting Whitelist for a host opens its editor directly. The editor offers quick values from the linked flows, including request URIs. Excluded evidence still explains its matching whitelist rule. Flow recovery and missing-flow explanations remain visible when raw records have expired or lack usable UIDs.

New ARP findings show the saved target counts, prior source-specific contacts,
observed replies and observed application traffic. `ARP_DISCOVERY` is
informational and does not add to alert scores. The pane uses the thresholds
and counts saved with the finding; older `ARP_SCAN` records retain their legacy
rule explanation. See [ARP scan detection](arp_scans.md) for the distinction
between familiar-neighbour refreshes, broad discovery and possible scans.

ARP protocol cards show **Source IP** on the left and **Destination IP** on the
right in equally sized fields, including narrow detail panes. Operation and
hardware addresses follow below. Both IPs open the host
workspace. They remain visible when only the ARP protocol record was retained;
they are not repeated in the additional-fields table.

The Evidence filter popup switches between host-and-type, type, host, and individual records. Search, threat, score, alert-link, time-range, and excluded-record filters use the server's bounded queries. The compact group response avoids concatenating evidence IDs and counting linked flows that are not shown in the group table; it retains the persisted exclusion and alert-link counts needed there. The right panel never loads every record in a large group at once.

Evidence and Hosts also offer **All** and inclusive **High+**,
**Medium+**, **Low+**, **Info+**, and **Critical+** filters. Host thresholds
use each host's highest threat level; evidence thresholds include qualifying
records before grouping and pagination.

The range controls initially use **Live** so opening a tab while Overview is still loading cannot accidentally start a full-run query. Once the input source is known, offline captures switch to **Full run** and refresh the active tab. Polling begins after each tab request completes so a slower first response is not canceled and restarted by the refresh timer.

### Metadata

Metadata keeps the run version, branch, and commit beside the monitored device's interface and IPv4/IPv6 addresses. Other captured run fields are available under **More**. The disclosure stays open or closed during automatic refreshes until you toggle it. The Modules table now lives below these cards and refreshes while this tab is open. It can be sorted and filtered by module name. CPU appears as a percentage and bar, while memory shows MiB with host-memory percentage on hover. **Load evidence counts** adds the Evidence column on demand; it avoids scanning retained evidence during the initial page load. The table scrolls inside the tab without moving the shared header.

### Logs

The Logs tab opens with **Log history → This run**. It shows only timestamped or newly observed messages between
this Slips process's start and its recorded end, if it has finished. Restarting
with the same output directory does not make old messages look current. The
Overview and module error counts use the same boundary. Error times are wall-clock
times, including when Slips is analyzing an old capture.

Select **All retained runs** to browse older imported messages in that output
directory. This is separate from the detection archive selector: detection
archives contain findings, not runtime logs. Imported messages remain in the
web history database until its retention cleanup removes them; selecting
history does not reread rotated text logs. If the run start cannot be found,
the current view stays empty and explains how to open retained history.

The **Source** column identifies the original log file, including in the event
drawer. Ordinary `slips.log` messages are informational by default; warnings
and failures receive the corresponding displayed severity. Informational
messages do not increase the Overview's module-error count.

Timestamped entries retain their original date. Historical daemon output without
a timestamp displays **Time not recorded** under **All retained runs** and is
excluded from **This run**. Newly appended undated messages use the collector's
observation time, marked **≈** with an explanatory date tooltip. Their actual
emission time is unavailable.

Select any row to open a console-style investigation panel with
the complete timestamp, module, presentation severity, and raw multiline source
block. Traceback rows also show the final exception when one is available.
Colors highlight severity, paths, and IP addresses
without rewriting the stored log. Keyboard users can open a selected row with
Enter.
Click any table heading to sort events in the selected log history by time, displayed level,
module, or message before the bounded page is selected.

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
Every Firewall table heading sorts the corresponding active blocks or history events before the history page is selected.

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

The **P2P Graph** tab shows report delivery from left to right:
**reporting peer → report about a host → recipient**. The middle cards are
reports, not devices receiving an attack. A peer can appear on both sides
when it sends and receives reports. Identities use authenticated peer IDs;
known IPs and stored host names make them easier to recognize. Hover over
a peer for its full ID.

Select a card or arrow, with a click or Enter/Space, to inspect its messages.
The right pane lists message times, evidence types and confidence. A report can
be sent now about a detection recorded before the current connection. The graph
filters by message time; host evidence filters by original detection time.
Such reports are marked in the detail pane. Selecting
a message shows the supplied detection descriptions, network source and
destination, reporting peer, recipient and expandable JSON with Copy JSON.
**Open local evidence** and **Open local alerts** open the reported host's
existing investigation view with **Full run** selected. When **This connection** hides a sent report's original detection, these buttons
and reported-host links widen the view to include that history. A seven-day or
full-run view already includes earlier visits to the same network. A toast explains the scope change; the saved browser
default is preserved. Other reports retain the selected network scope.
These buttons show findings stored by this Slips;
they do not imply that a remote peer supplied its alert records or flow data.

Search matches peer IDs, IPs, known names, reported hosts, evidence names and
descriptions. Direction, peer, evidence type and time filters narrow the graph
without extra database queries. The shared **Current network only** setting in tab filters
also applies by recorded network membership, across earlier visits. Reset filters
restores the 24-hour view. Use the route limit, zoom buttons, Fit width and
the graph's scroll area for larger views. Selection survives refreshes, and
unchanged data keeps the existing graph and detail nodes.

This is a view of exchanges recorded by this Slips. Received messages confirm
arrival here; sent messages identify their intended recipient. Broadcasts
appear once as **All peers**, without inventing individual deliveries. Traffic
between two remote peers is visible only if recorded here. Older stored
reports whose original packet was discarded say **Evidence type unavailable**.
The graph does not reconstruct missing evidence or alert content.

The graph reads the latest 1,000 retained telemetry messages and up to 200
recent stored reports inside this run's start/end boundaries. These are
retained samples, not a complete lifetime audit. The default shows the 12
most recently active matching routes; choose 24 or 48 to see more. At most
48 routes and 96 arrows are drawn. The layout has no physics simulation or
animation and reuses unchanged output. Its lightweight endpoint does not
load trust/reliability history, calculate trust or scan evidence databases.
Host names refresh in bounded batches, and local host details are fetched
only when opened. Capture, profiling and the P2P protocol are unchanged.

### P2P

The P2P tab combines current Redis connectivity with the persistent local P2P trust database. Its compact header shows the local Pigeon identity and listen address, with copy controls. Summary cards show connected and known peers, report and request counts, and average reliability. The peers table retains each peer's ID, IP, connection state, trust, reliability, report count, and last seen time. The adjacent **Peer reliability history** chart plots the same metric as the table's **Reliability** column, with three decimal places on its numeric axis and hover values. It keeps Live, 1-hour, 24-hour, 7-day, and full-history ranges. Full history starts at the peer's first recorded detection and samples the whole reliability timeline, keeping each peer's first and latest measured reliability; no reliability value is invented before the first measurement or for a missing measurement. Selecting a peer filters the message table; selecting it again or clearing the filter restores all peers.
Every peers-table heading is sortable, including connectivity, trust, reliability, report count, and last seen time.
History charts use indexed seeks capped at about 2,000 actual samples per metric, including each peer’s first and latest samples. Refreshing connectivity does not rescan the full history or redraw unchanged plots. The browser title uses the run name without polling peer or host totals.

Peer IDs appear shortened in tables, message details, and chart labels; hover
shows the full ID and the copy controls retain it. The IP column prefers an
authenticated TCP endpoint or the newest usable peer IP. Loopback updates
from Pigeon do not replace a known remote address. The table calculates Trust
from the latest stored reliability, local reputation and learned agreement credit; a dash means those
inputs are unavailable. Reliability is Pigeon's connectivity measure, ranging
from 0 to 1. Trust also includes the local assessment of the peer, so these
columns need not have the same value. With no local assessment (confidence
zero), the current formula gives `Trust = 0.7 × Reliability / 2`: reliability
`1.000` therefore gives trust `0.350`. The separate **Peer trust history** chart plots calculated trust on a 0 to
0.85 scale, using the same peer colors and time-range selector. Both charts share
the same time bounds and aligned time ticks, including when one history starts
later or updates less frequently. Negative trust values remain available in
the table and sample tooltips; chart lines are clipped at the zero baseline. The P2P module
saves actual trust, reliability, IP and network context every minute while a
peer is connected, even when the web tab is closed. These samples survive
restarts in the permanent trust database and expire after the configured
`detection_history.active_days` (90 days by default). Trust history starts
when this sampling feature is installed; earlier values are not reconstructed
from today’s reputation. Offline peers stop at their last recorded sample.
Pigeon accepts both padded and shortened gateway MAC addresses from macOS
when verifying the peer's local network. Interactions on a different or
disconnected network do not penalize reliability. A stable value can be
correct when the measured reliability and local assessment remain unchanged;
receiving more reports alone does not increase the peer's base trust. Updates
received within the same second retain their insertion order, so the table,
chart and trust model use the same latest measurement.
The table labels trust as **Communication only** when no local assessment is
available, or **Local assessment** otherwise. Hover to see each contribution,
their sum and the local assessment's confidence. The equation is also shown
below the charts. Communication alone is limited to 0.35, so a stable, reachable
peer can correctly stay near 0.34. Higher uptime does not validate reports;
the separate **Report accuracy** column shows agreed targets and detector-specific
TP/FP adjustments. A learned agreement increase is shown below trust, for example
**+0.025 from agreement**, and included in newly saved plot points. It requires
matching first-hand local evidence and at least two distinct peer IDs whose
reports arrived before our first local detection of that target.
Each peer ID and target IP can earn it only once, even across restarts, networks
or detector versions. It is capped at +0.20 and halves over 30 days; analyst FP
reviews withdraw the contribution. See [peer agreement settings](P2P.md#learning-from-local-detections-and-peer-agreement).
Automatic TP accuracy rewards also require receipt before our first local
detection, including rewards supported by signatures or reviews of local
evidence. Only an explicit TP review of the received peer report itself can
override late arrival; it does not grant an agreement bonus.
Old local detections lose influence after the first hour, using
`local_p2p.local_reputation_half_life_hours` (24 hours by default). Their confidence
halves each interval, so an old test cannot keep its full penalty indefinitely.
The worker, table and newly recorded trust samples apply the same aging; saved
evidence and earlier plot samples remain unchanged. A new detection has full
weight immediately. See [P2P trust and recovery](P2P.md#recovery-after-an-old-local-detection).

The reports and message activity table combines bounded send/receive telemetry with retained reports from the current run. Filter chips show all messages, reports, requests, or connection changes. The Show menu also keeps received reports, sent reports, and blame reports available. Every column is sortable; Load more exposes the remaining retained rows. Selecting a row opens its content beside the table, including Copy JSON. When only the trust database record survives, the detail view shows its stored report fields and identifies the missing original message. An enabled module with zero connected peers is shown as healthy and listening.

Message counters begin when telemetry-capable P2P code starts. Reliability history can span earlier runs because `permanent/p2p_trust_runtime/trustdb.db` is persistent; both the received-report total and each peer's received-report count include only reports from this run. Previously known peers remain visible as offline until a live authenticated connection is reported.

Pigeon adds the running Slips version to every Go-to-Python message. The P2P module also accepts unversioned messages only on its dedicated local Pigeon channel so an older bundled binary cannot silently disconnect the data pipeline. Authenticated libp2p TCP 5-tuples are stored in Redis as individually expiring records and removed from live state on disconnect. The web tab derives connected/offline status from those same live records, while `peer_info` and the persistent trust database retain historical identity, reliability, peer-IP mappings, and reports. The local identity and listen address come from Pigeon's Redis `multiAddress`, with `p2p.log` used only as a fallback for older runs.

### Configuration

The Configuration tab reads the YAML snapshot copied to
`output/<run>/metadata/` when this run started. It shows six quick facts, a
section navigator, and a compact table with the setting name, captured value,
complete YAML path, explanation, and shipped default where available. Search
matches names, keys, values, and explanations across sections. The All,
Changed, and Secrets filters narrow the section navigator and table. Changed
compares the captured value with the current `config/slips.yaml` file, so the
comparison can change after an update even though the captured value does not.
View YAML opens the captured structure with secret values redacted.
Each configuration table heading sorts the settings in its selected section. Secret values remain redacted during sorting.

The **Detection** section also explains how these settings work together:

- Each eligible evidence contributes **threat value × confidence**. Threat values
  are info 0, low 0.2, medium 0.5, high 0.8 and critical 1. Confidence is 0–1.
- **ATL** is the sum of those contributions for one host and time window since
  the previous alert. Whitelisted evidence, received P2P reports and evidence
  already included in an alert are excluded. After an alert, the total resets;
  the alert retains its triggering score.
- For live capture, **RATL = ATL × active risk weight**, and an alert is created
  when **RATL ≥ risk_accumulated_threat_level**. The low/medium/high weights are
  shared risk levels that increase after alerts; they are separate from an
  individual evidence's threat level. The highest reached weight applies across
  hosts. A higher multiplier or lower threshold makes Slips more sensitive.
- For PCAP/log analysis, an alert is created when
  **ATL ≥ evidence_detection_threshold × interval_seconds / 60**. Here `interval_seconds` is the captured `parameters.time_window_width` value.
  The analysis interval is in seconds. This comparison does not use the risk weight.
- **popup_alerts** controls desktop notifications, without changing detection.

The explanation shows captured weights and thresholds, plus calculated examples
when the required numeric values are present. Missing values are explicitly
marked rather than replaced with today's defaults. These are the run's captured
YAML values; startup overrides may change effective runtime settings.

This is the configuration supplied to the run, not the current repository
file. A setting omitted from the snapshot can still use a built-in default in
Slips. Values whose names indicate API keys, passwords, private keys, secrets,
authentication tokens, or credentials are shown as configured but are never returned to the
browser.

### Whitelists

Findings from the optional [service anomaly detector](service_anomaly_detection.md)
appear as `ANOMALOUS_FLOW` evidence from `anomaly_detection_services`. Their
descriptions explain a newly active local service after host training, which
unfamiliar computer connected, why the hour is unusual, or why
a completed connection was unusually short or long. Linked flow details retain
the original Zeek UID. Alert creation
continues to use the normal Slips score threshold.

The Whitelists tab shows what the run actually parsed. Local IP, request URI,
domain, organization, and MAC rules come from the run's Redis whitelist hashes, with
the captured `metadata/*.conf` file as an offline fallback. Each row explains
whether the rule applies to a source, destination, or either side and whether
it suppresses flows, evidence/alerts, both, or only enforcement. The table is
searchable and can be filtered by rule type.

The source cards also show whether local and online whitelisting were enabled,
the captured local filename, the configured online benign-domain source and
limit, its refresh period, and the number of domains currently present in the
shared cache. The latter is explicitly current cache state because that cache
can be refreshed independently of an already completed run.

While Slips is running, use **Add a whitelist rule** in the Whitelists tab,
or **Whitelist future matches from this evidence** in an individual evidence
drawer. The evidence editor suggests source and destination IPs, exact
IP:port pairs, and `*:port` rules from the evidence and linked flows. It also
offers HTTP Host, TLS server name, DNS names and observed MAC addresses.
For example, click **icanhazip.com** to select **Domain / HTTP host** with
**Destination** and **Future evidence and alerts**. This keeps the flow visible.
Switching between IP and domain rules preserves the selected **Evidence type**.
Quick suggestions reserve space for observed source and destination IPs, so
domain names cannot push those addresses out of the visible chips. Up to eight
chips are shown; all observed choices remain available in the value field.
Domain rules cover the entered name and its subdomains, not its parent or
siblings; `api.example.com` does not exempt `other.example.com`. Observed HTTP
hosts remain attached to HTTP traffic evidence even without a captured DNS lookup.
Explicit protocol names take precedence over cached IP names during flow matching;
HTTP traffic evidence also preserves its observed host during enrichment. This
avoids exempting unrelated requests to a shared CDN address.
A port-only rule applies to that port on any IP, so choose its source or
destination side carefully. Rules can suppress future evidence and alerts
(the default), flows, or both. Existing evidence and alerts remain in the
record. All five existing rule kinds are available: **IP or port**,
**Domain / HTTP host**, **Organization**, **MAC address**, and **Request URI**.
Organizations are limited to the engine's supported names shown in the editor.
Evidence-type conditions apply to IP and domain rules. Destination-port
conditions apply only to IP rules. Organization and MAC rules cover all
evidence types. Blocking-only rules require
an individual IP. New rules become active in running workers within a few seconds;
worker-local filters refresh at most once every two seconds.
Web-added rules of every kind appear in the Whitelists table with a **Remove**
action.
Choose an **Evidence type** to limit an IP or domain rule to one detection, for example
`192.168.1.10` as source of `ARP_SCAN` evidence, or `ab.chatgpt.com` as the
destination of `HTTP_TRAFFIC` evidence. These scoped rules suppress
only that evidence type; they do not hide its flows or other detections.

To combine a source IP, destination port and evidence type, enter the source IP
without a port, fill **Destination port (optional)**, keep **Future evidence and alerts**,
and choose the **Evidence type**. Filling the destination port selects
**Source** automatically. For example, source `192.168.1.163`, destination port
`902`, and type `UNKNOWN_PORT` saves:

```csv
ip,192.168.1.163->*:902,src,alerts,UNKNOWN_PORT
```

Only evidence matching all three conditions is excluded from alert scoring;
flows remain available. The destination IP and source port can be anything.
Other whitelist rules still apply independently. Leave the destination port
empty for an unrestricted destination port, or select **All evidence types**
to omit that condition. IPv6 sources are supported. ICMP has no ports and cannot
match this condition. The table shows the **Destination port** and a **Remove**
action for each web-added rule, so different ports can be managed separately.
Restart Slips once after upgrading to load this feature. Until the updated
backend is running, the new field stays disabled with a restart explanation.

Choose **Blocking only (keep alerts)** to preserve flow analysis, evidence,
scores and alerts while preventing firewall blocking and ARP poisoning of an
individual IP. Select **All evidence types** first if using a scoped evidence
editor. This mode requires **Both sides**, without a port or evidence type,
because enforcement isolates the entire target IP. The editor saves:

```csv
ip,192.168.1.128,both,blocking
```

The same rule can be entered directly in the configured whitelist file.
Running enforcement checks detect file changes at most once every two seconds;
adding a rule also removes existing Slips firewall blocks and stops repeated
poisoning. Removing the rule permits future enforcement without automatically
re-blocking the host. After updating the Python code, restart Slips once to
load this feature. Restart also refreshes any old alert/flow suppression rules
replaced by editing the file; those other rules remain independent.

Choose **Request URI** to suppress an exact request path and query independently
of host, IP and port. A `/` rule covers that path across all hosts. To allow one
HTTP host instead, choose **Domain / HTTP host**; full URLs are not domain rules.
URI rules drop matching future HTTP records before detection. For
AirPlay discovery, enter `/info?txtAirPlay&txtRAOP RTSP/1.`; Zeek records
this RTSP request in `http.log` as an HTTP/0.9 URI and tags the related
`conn.log` record as `airplay-info`. Slips drops that tagged connection only
when the exact AirPlay URI rule is enabled, preventing connection detectors
from reporting the same request. The rule is saved as
`uri,/info?txtAirPlay&txtRAOP RTSP/1.,both,flows` in the configured whitelist
file. Other traffic to the same host or port remains visible. URI suppression
requires Slips to launch Zeek with its bundled scripts; imported logs cannot
gain the connection tag retroactively.

Zeek `notice.log` records may omit a connection UID. Slips assigns such a
notice a synthetic UID before storing it, so evidence from the notice can
open the notice record. An aggregate notice about many SSH connections still
cannot identify those individual sessions unless Zeek supplies their UIDs.
Raw flow retention protects unlinked flows for at least
`size_min_age_minutes` (60 minutes by default) under size pressure, then
prunes them before evidence-linked flows. Linked flows stay protected for
`ordinary_hours` after their latest evidence. The size target is soft while
these protected flows remain. Existing evidence with an empty UID cannot be
relinked to a specific flow from the notice alone.

The web interface writes these rules into the configured local whitelist file,
between marked comments, so they survive Slips restarts and are visible in the
same file as manually entered rules. On the next edit, any rules from an older
`.web.conf` sidecar are moved into that marked section.
Slips also keeps a private `.bak` copy beside the configured file. If the
configured file disappears, startup or the running process restores that copy
before loading or saving rules.
If neither file exists, startup stops instead of silently running without the
local whitelist. Ordinary `#` comments, including comma-separated explanatory
text, are ignored safely; commented valid rules retain their existing removal
semantics. Startup also stops if the file has lost web-managed rules
that are still in the backup, without overwriting either copy. Web edits
recover from the same copy and never create a new
partial whitelist in place of a missing configured file. Keep an additional
copy of any personal whitelist outside the repository before replacing a
checkout. Existing evidence and alerts are historical records.
With an `alerts` or `both` rule, new matching evidence is excluded from scoring
and alerts and is hidden by default; click **Show Whitelisted Evidence** to include it. A `blocking`
rule keeps evidence eligible for scoring and alerts. Saving
changes requires enabled local whitelisting and an active
Slips run. Remote browser connections must use the password-protected web
interface; an unprotected web interface accepts these changes only locally.
The optional fifth column in a local IP or domain whitelist line is the canonical
evidence type, for example `ip,192.168.1.10,src,alerts,ARP_SCAN` or
`domain,ab.chatgpt.com,dst,alerts,HTTP_TRAFFIC`.

The Evidence **Severity** dropdown defaults to **All**, followed by
**Critical+**, **High+**, **Medium+**,
**Low+**, and **Info+**. **All** has no record or group count in its label;
counts remain beside the Evidence heading and in the table footer. Each `+`
includes that level and all more severe levels.
Previously saved exact-level selections use the corresponding `+` filter.
Changing between **Device + type**, **Type**, **Device**, and **None** preserves
the selected threat filter; changing the threat filter preserves the grouping.

### Host score history

The host workspace plots the real detector score recorded after each evidence
is processed for the selected profile IP. Scores are never combined across
MAC-derived host aliases because Slips accumulators are IP-specific. Interface,
standard-input, and CYST runs plot RATL; finite input runs plot ATL. The chart
includes the configured alert threshold, the last score and peak score in each
bounded server-side interval, and detected drops.
The dotted orange vertical markers identify a new score time window or a score
drop; hover over a marker to see its time and reason.
When a device has several addresses, its heading prefers IPv4. The score plot
shows one IP-specific score series with its source address beside the title;
it chooses an address with saved score samples in the selected range when the
highlighted address has none.
Score lines break across periods without stored samples, and the caption gives
the longest gap. A gap alone does not establish whether the host was silent or
the capture missed traffic; inspect retained flows and capture statistics.
An analysis-period change appears as a score reset, alongside a drop after an
alert resets the accumulator. The host range selector also controls this
plot.

Evidence Handler now saves the exact ATL and RATL values it calculated for each
processed evidence directly into SQLite. It keeps the captured values when an
alert resets the live accumulator. This adds one indexed update per evidence,
not per flow, and does not depend on the web collector's once-per-minute log
recovery. A short PCAP run therefore retains its score history before it ends.
Older missing snapshots can be recovered from `alerts/alerts.json`; recovery
fills missing values without replacing canonical evidence or existing scores.

For a finite PCAP or Zeek-directory analysis, the current remainder stays on the
capture's clock. It is not appended at today's date, which would compress an old
capture's history into the edge of a multi-year chart. A lone current reading is
shown as a point, rather than an invented flat history line.

Evidence creation and evidence scoring are separate pipeline stages. The plot
therefore reports how many durable evidence records have a persisted score
sample. A host can have many evidence records and a current score of zero when
those records are still waiting for Evidence Handler processing, when an
alert reset the accumulator, when a new time window started, or when records
predate score persistence. Missing samples are reported explicitly and are
never replaced with scores calculated by the web interface.

### Alerts and evidence

Alerts come from durable SQLite. The default view groups alerts by host. **All alerts** shows individual alerts, bounded to 100 rows per page. Each row shows the exact Slips score at threshold crossing and the configured threshold. Grouping by host shows alert count, evidence-link count, latest alert time, highest threat, peak threshold-crossing score, and labels. Selecting a host aggregate shows its newest individual alerts; selecting an individual alert shows related evidence and the counts of every linked detection type.

Alert and Evidence rows show the saved network name where the detection occurred. For live interface capture, the web interface uses the monitored interface's recorded network state at the detection time, including recent network changes. This identifies local detections between host sightings and IPv6 link-local traffic on the captured interface. For older detections, it matches the host and timestamp against permanent host-profile observations, so an address reused on separate networks is attributed to the right network. Detections without a matching network record are labeled **Unknown network (not recorded)**; grouped records that span known network changes show **Multiple networks**.

**Current host score** is the remaining accumulator after any alert resets.
**Host score then**, in evidence details, is the accumulated host score captured
when that evidence was processed; it is not the evidence's individual
contribution. A missing snapshot is shown as **Unavailable**, never as zero.
A saved zero remains zero. Hourly summaries preserve this distinction too; older
summaries that collapsed missing values to zero are invalidated and rebuilt
through the existing bounded maintenance queue.

For example, a Low ARP finding with confidence 0.8 contributes `0.2 × 0.8 = 0.16`.
With threshold 1.2, eight contributions reach 1.28 and generate an alert, after
which the accumulator resets. If 82 findings produce ten groups of eight, the
two remaining findings leave a current score of 0.32. The saved alert score of
1.28 and current score of 0.32 describe different moments.

Evidence also includes records that did not cross the alert threshold. Individual rows show the exact accumulated score Slips recorded when the evidence was processed; grouped rows show the highest recorded score in the group. The default table is **Group by host and type**, bounded to 100 rows per page, and shows evidence, triggering-flow, alert-link, and whitelist-exclusion counts. **Individual evidence** remains available from the display selector. Selecting an aggregate shows its newest individual evidence. Selecting an individual record groups each triggering UID into one primary **flow** (the conn.log-style connection) and a separate **Related protocol flows** section containing alternative-flow records such as DNS, HTTP, TLS, SSH, DHCP, files, and notices. Each available connection and protocol flow shows when it was observed, using the browser's local time for wall-clock timestamps. Hover over a timestamp, including compact table clocks, relative ages and chart labels, to see its full calendar date, time and UTC offset in the browser's timezone. Relative captures without an original calendar date show their capture-relative time instead.

The module column is provenance recorded by the Slips module that submitted the evidence, not a web-interface guess based on evidence type. New evidence stores this `source_module` in Redis, `flows.sqlite`, and the evidence `Note` in `alerts.json`. Runs created before this field existed retain the legacy type-based module label.

Received P2P findings lead with their original evidence type, such as
**Unknown port**, and carry a separate **From P2P** marker in Hosts and Evidence.
Type grouping and filtering use that reported type. Mixed local/P2P groups say
**Includes P2P**. Selecting a received finding shows the peer's detection
description, time, detector and supplied protocol/ports before the sender's
report information. It does not try to load the peer's flows from the local
capture. The original report and its peer ID, score and confidence remain
available in the record details.

The P2P evidence headline starts with the reported source, destination and
service when these are known. For example: **192.168.1.163 connected to unknown
port 55000/TCP on 192.168.1.170**. The lines below label **Source**,
**Destination**, and **Reported by** separately, with clickable IPs and host
names. The reporting peer is the Slips sending the finding; it is not
necessarily either connection endpoint. Missing endpoints are labeled as not
supplied; a report's subject is not assumed to be its source.

P2P details separate **Network activity reported** (source → destination) from
**Report delivery** (reporting Slips ⇢ receiving Slips). Both diagrams use
explicit role labels and show supplied IPs and ports, with clickable host names.
The report receiver is labeled **This Slips**; its current IP is not presented
as its historical address. Missing endpoints stay unknown. Older standard
unknown-port descriptions can supply a labeled reconstruction, without changing
the stored evidence. An unknown-port finding explains that an unrecognized
service alone does not establish an attack. See [P2P](P2P.md) for the example
where one reporter uses separate Ethernet and Wi-Fi addresses.

In the P2P activity table, **Detection / message** shows the actual detection
types for reports and blames. The selected report shows readable detection
details above the peer facts and full packet JSON. Older reports that lack a
type or description explicitly say that it was not supplied. Senders need the
updated code to include the added description and port fields; old reports
cannot gain information that was never transmitted. See [P2P](P2P.md) for
report storage and compatibility.

When Evidence Handler finds a whitelisted attacker or victim, the evidence is
retained for investigation but deliberately excluded from the host score and
from alert formation. These rows show **Whitelisted** under **Score handling**,
and their score cell shows **Excluded** instead of **Pending**. The evidence
drawer identifies the matching attacker or victim, value, direction, and local
rule whenever those details can be reconstructed. Grouped Evidence and the
host workspace show how many records were excluded. New runs persist this
decision with the evidence in `flows.sqlite`; older active runs use Slips'
existing `whitelisted_evidence` decision set while it remains available.
When sorting the Evidence table by Slips score, excluded rows stay together
after numeric scores in both ascending and descending order, including across
pages. A host/type group with any excluded evidence follows the same rule
because its score cell displays **Excluded**.

Whitelisted evidence is hidden by default. Click **Show Whitelisted Evidence**
to include it. The button then reads **Hide Whitelisted Evidence**, which hides
those records again. This shared preference is remembered across page reloads.
The choice is shared by Alerts, Evidence, the Host workspace, and ARP detections.
New evidence-type rules take effect as soon as they reach Redis, even while a
worker's local IP filter refresh is pending. Existing detections and alerts
remain in the run history. The Alerts tab stays on the selected time range;
when Live has no alerts, use **Show full run alerts** to inspect older ones.
Each Slips run also loads its configured local whitelist into its own Redis
database at startup, even when another run is updating the shared organization
files.
Slips commits each new evidence row to `flows.sqlite` before notifying Evidence
Handler. This ordering lets the handler persist its whitelist decision even
when it processes the notification immediately. Older runs affected by the
previous publish-before-insert race may contain a small number of incorrectly
unexcluded records beside correctly excluded records for the same rule; those
stored decisions require repair separately and are not changed by upgrading
the code alone.
Hiding excluded records filters evidence before
grouping and pagination; a host/type group still appears when it also contains
scored evidence. In the Host workspace, historical traffic linked only to
excluded evidence is hidden as well. Flows linked to scored evidence and flows
with no evidence remain visible. Alerts are already formed only from scored
evidence, so their list is unchanged. Opening an Evidence group keeps the same
filter. The toggle changes displayed lists;
stored records and run totals remain available when whitelisted evidence is shown.
Flows discarded by the profiler's flow whitelist were never stored
and cannot appear in either view.

New `MALICIOUS_IP_FROM_P2P_NETWORK` evidence names every peer ID that reported
the address in its description. When the trust database has no reporter ID,
the description explicitly says that the reporting peer is unavailable. The
Evidence and Host tables also show **Reporting peers** for both new and older
P2P evidence, using reporter IDs retained in the permanent P2P trust database.
For older evidence, this column identifies peers that reported the same IP;
the original evidence did not record which subset contributed to its score.
Older `P2P_REPORT` descriptions are clarified when served by the web API: the
peer is identified as the sender, the host IP as the subject of its reputation
report, and the absence of victim or attack details is made explicit. Stored
evidence is not rewritten.

The displayed score is not calculated by the web interface. For interface,
standard-input, and CYST runs it is Slips' risk-adjusted accumulated threat
level (RATL), compared with `detection.risk_accumulated_threat_level`. For
finite file analyses it is Slips' accumulated threat level (ATL), compared
with `detection.evidence_detection_threshold × time-window minutes`. Values
are rendered as `score / threshold`, and the score columns are sortable.

Protocol activity is rendered as labeled fields instead of connection metrics. For example, DNS shows the queried name and type, response code such as `NXDOMAIN`, answers, and TTLs; HTTP shows method, host, URI, response status, user agent, body sizes, MIME types, and response file IDs; TLS shows server name, version, validation, cipher, and certificate fields. Other supported protocols have equivalent structured fields, with a readable generic field view for unknown types. Complete flow and protocol-flow records remain available in separately labeled JSON expanders. Alert to evidence to flow drill-down remains available after Redis time windows expire.

TLS validation text comes from the captured protocol log. Opening an old run
does not check its certificate against today's date. With calendar timestamps,
the page labels this **Validation at capture time**. If a log reports an
expired or not-yet-valid certificate but only has relative times such as
`T+00:04:14`, the page shows **Certificate dates unknown** with a neutral
badge. Without the original calendar date, that time-based result cannot be
interpreted reliably. The original message remains visible under **Original
validation in log** and in JSON. Other failures, such as self-signed
certificates or an untrusted issuer, are still shown as failures.

**Suspected TLS provider impersonation** (`TLS_PROVIDER_IMPERSONATION`)
checks the certificate's claimed provider against known server domains and
networks. New findings are high threat and belong to the server presenting
the certificate; the description also identifies the connecting client.
Known provider domains hosted on CDNs are accepted. Provider data can be
incomplete, so this is a suspected false identity, separate from certificate
expiry or a hostname mismatch. Older `INCOMPATIBLE_CN` records are displayed
as **TLS provider mismatch** and retain their recorded threat,
profile and scores. Opening saved results does not reclassify them.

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

Host activity includes retained evidence and alerts as well as traffic. Recent
findings keep their host visible after raw flows expire or Redis profiles are
cleared. Host and grouped device pages use the same activity timestamps and capture
clock; refreshing an identity cache does not move an old finding into a new
network connection.

When opening a run or `--view` output, Slips repairs missing inventory entries
from that output's saved findings. Recovery preserves existing names and MACs,
uses original finding times, and reads batches of at most 5,000 records. The
web worker continues incrementally during its normal identity refreshes, with
fixed per-table checkpoints. Recovery updates only the derived web inventory;
it does not rerun analysis or modify the saved findings. Browser filter requests
use the repaired index rather than rebuilding it on every refresh.

The Hosts tab opens as a compact inventory sized to the available browser height. It shows every host in the first server page, then loads more pages automatically as you scroll until every host matching the selected time range and filters is visible. **Load more** is also available in the footer. The footer shows how many of the matching hosts have loaded. Sorting stays on the server. Search stays visible; the filter popup contains threat and scope chips, review, time range, and **Only with alerts**; these filter the inventory, and the alerts-only filter is applied before server paging. **Columns** reveals hostname, TI feeds, and current score when needed. The table combines MAC with vendor and threat with the past peak score, including a marker for the alert threshold. **Export CSV** exports the loaded rows.
All inventory headings, including the optional TI feeds column, sort the matching hosts before paging. TI feed sorting reads cached feed names only when that column is selected.
The first refreshed page is displayed immediately; revalidating additional
previously loaded pages does not delay it. Finding counts, peak scores, and
threats are aggregated together before sorting. Full-history aggregates use
the existing covering evidence index; bounded ranges use the profile/time
index. These reads add no indexes or work to packet processing.
When already scrolled into a larger inventory, a routine refresh keeps the
rendered rows in place until its loaded pages are ready, preserving the scroll
position. A filter or network change still replaces stale rows.

With **Current network only**, inventory membership and Last seen use actual
flow, detection, or discovery observations. Refreshing cached metadata or
learning a hostname cannot make an old host current. New packet observations
are kept separately in `permanent/host_profiles/hosts.sqlite`; older runs can
still establish activity through retained flows, detections, and saved sightings
from earlier sessions on the same network.
An ARP request confirms its sender, not that its unanswered target is present.
Slips saves the requested target and requester as a fact on that capture network
without counting the target as an observed host.
An IP sighting without a matching network-scoped MAC or name must not inherit a
device identity learned on another network. Older raw flows may have expired
under flow retention even while a saved sighting remains. Refreshing the
inventory replaces every loaded page, so an old row beyond the first page does
not survive a filter or network change. Device grouping includes only addresses
observed on the selected network and within the selected time range.
For a live interface capture, the operating system verifies which current
IPv4 and IPv6 addresses belong to the monitored interface's MAC. Those
addresses form one Device even after roaming or address rotation leaves more
than 16 historical addresses for its MAC. This includes the interface's own
global IPv6 addresses. A shared next-hop MAC alone does not merge remote hosts.
This verification is confined to web requests and is not used to reassign
historical names or group an ended capture with the computer's current IPs.

The current network identifies where Slips captured the traffic. An endpoint
outside the local subnet can still appear when traffic involving it was
observed from this network; this does not assert that the endpoint belongs to
the local subnet. The Host workspace names the capture network explicitly.
Older network identities remain available under **History · saved identity
clues from all networks**, without supplying the current network summary. With
**Current network only** off, the host subtitle explicitly says **Saved network:
… · full history**. That saved network describes the address's identity history,
not the Wi-Fi connection currently shown in the page header. A
previously selected host with no observations in the selected network and time range shows
an explanation and empty scoped activity.

Following an IP from a host's evidence or traffic opens that address with a **Back** button. Back restores the previous host, selected evidence and record navigation, activity filters, time range, paging, review draft and scroll position. This also works when the destination has no Slips host profile. The investigation trail retains up to twelve hosts; after returning to its start, **Hosts** returns to the inventory. Starting another inventory investigation or switching runs clears the trail.

Selecting a host opens a three-column workspace. The left column holds identity and permanent network names, the center places the score plot above **Alerts**, **Evidence**, and **Flows** tabs, and the right column holds peers and protocols. The traffic plots sit below the activity tabs. A host with alerts opens on Alerts; otherwise it opens on Evidence when evidence exists, or Flows when neither exists. Alerts and Evidence are filtered to the selected profile IP, use the selected time range, and retain investigation links and cursor paging. Each column scrolls internally so the shared navigation stays visible. **Whitelist** opens a rule editor beside the host, with its IP filled in and **Both sides** selected. Suppression and evidence type remain editable. For a grouped device, a checkbox can save one rule for each known address; addresses learned later need their own rules. Rules use the existing persistence mechanism and the run's configured whitelist file, including a custom personal whitelist path.

The host header keeps the score and **Whitelist** action visible. Its filter menu contains the time range, custom dates, current network and interface scope, and the option to show whitelisted evidence. The menu badge and summary show which filters are active.

Once a host is open, its selected range and activity filters carry to other hosts while browsing. Opening the first host clears searches and threat filters left over from a previous run. **Back** restores each earlier host's own view.

The host activity tabs provide **Group by** and **Threat** controls. Alerts can be grouped by linked evidence type, threat, module, or review state. Evidence can be grouped by type, threat, module, or score handling. Flows can be grouped by protocol, direction, peer, label, state, or linked evidence threat. Group headings and counts describe the loaded page; pagination remains available for the rest of the selected range. Threat filters, including **High+**, **Low+**, and **Info+**, apply to all records in the selected range before paging. For flows, threat means the highest threat of evidence linked to that flow; an unlinked flow has no linked threat and does not match a threat filter. The flow table displays this linked threat. Evidence search matches its displayed type, module, threat, confidence, handling, flow and alert counts, description, and reporting information, including type names entered with spaces instead of underscores.

Alerts, Evidence, and Flows tabs use stable names without total badges.
The active view shows its own filtered count next to its records.

For a grouped device, the flow table uses the same server-verified address set as the
traffic cards and plots. A device selected through an old IPv4 address can have
all its current traffic on another IPv4 address or on IPv6; those flows remain
visible, with their original addresses and direction. The table footer states
the number of addresses in its device scope. Single-IP view continues to show
only flows involving the selected IP. Grouping adds no extra flow query or
polling work; filtering still happens before server-side pagination.

Opening a host or device from the inventory copies its selected time range,
including custom start and end times, into the detail workspace. The Alerts
and Evidence summary cards, peak score, highest evidence threat, score plot,
and activity tables use that range and the current-network selection.
Hiding whitelisted evidence also excludes it from the peak, threat,
and evidence count. Select **Full run** to inspect earlier findings. The
first two summary boxes show **Current score** and **Peak score** in large,
colored text, before alerts and traffic totals. Current score is the active
time-window score; peak is the highest saved score in the selected range.
Each value includes the alert threshold. For a grouped device, the host header
shows every associated IPv4 and IPv6 address in full. It uses the available width and wraps addresses,
identity details, and controls onto additional lines when needed. The address
list updates when the host refreshes, including newly learned IPv6 addresses.

Opening or reopening a host starts its activity tables with all threat levels and no
activity search. These narrowing filters are not restored from browser storage
or carried into another host or a new analysis. Filters you choose while
inspecting the current host remain active through refreshes and activity-tab
switches. Grouping and sorting remain saved. An explicit notice shows active
search and threat filters, the matching count, and the number of records in the
selected range. A filtered Alerts or Evidence tab shows matching/available
counts, such as **0 / 93**, instead of suggesting that the host has no evidence.
**Clear activity filters** clears that activity tab's search and threat filter
while retaining grouping and sorting. A medium-threat evidence record can
exist without an alert: an alert requires the accumulated Slips score to
reach its configured threshold.

The host list combines current Redis metadata with persisted last-known identity, so hosts that expired from Redis remain visible when their observations match the selected scope. It shows the MAC vendor beside the MAC address when Slips has identified one; vendor names can be searched. Inventory can be filtered by local/public scope and by the highest evidence threat in its selected time range and network scope. The displayed threat and the threat filter use the same evidence records. **No evidence** is a status for hosts without findings in that scope, not an additional Slips threat level; these hosts appear under All but do not match Info+, Low+, or any other threat filter. Informational evidence is Info, not a benign verdict. The compact threat column shows the highest real score persisted after evidence processing for that exact profile IP in the selected scope. The score bar marks the configured alert threshold, while hovering shows the current active time-window score from Redis. The optional current-score column can be enabled from **Columns**. Both scores are sortable server-side.

An IP mentioned in Evidence can be a destination without its own Slips
profile. Selecting such an IP shows an explanation in the Host workspace;
when the captured configuration uses `analysis_direction: out`, it explains
that Slips profiled only the source of the flow. It does not create a host
profile for an address Slips ignored.

The selected host workspace includes:

- **Review**, **Labels**, **Name**, and **Note** in the Identity card. **Mark or name this host** / **Edit host review and identity** opens the editor for the current permanent profile. Review marks are Unmarked, To analyze, Under review, and Reviewed; up to ten custom labels and an analyst note can be saved. The inventory has sortable Review and Labels columns, a review-mark filter, and search across labels, saved names and notes before paging. These fields are included in its CSV export. Review marks, labels, name and note are saved together in one transaction. Review marks and labels persist across restarts in the permanent host database and follow a verified device MAC; a reused private IP on another network does not inherit another device's mark. Marking a host does not relabel its flows or whitelist its traffic. Editors for older network profiles remain in **Networks and names**. A saved custom name and note remain in `permanent/host_profiles/hosts.sqlite` across Slips runs. When a MAC is known, names and notes are assigned to that MAC across its observed IPv4, IPv6, and network changes. The editor displays the MAC. Reusing the original IP with a different MAC does not transfer the name; a matching mDNS hostname cannot override a different known MAC. When both MACs are unknown, a device mDNS hostname such as `cherry.local` can carry the saved name and note only when address-record owners establish that hostname for both addresses. A DNS question and flat answer list do not establish that relationship. Service discovery names and random UUID names are not used as device identities. Clearing both fields clears the linked device name. Hosts without a usable MAC or device hostname retain names only on their exact network profile;
- the displayed name beside the IP and in the Name row. This may be a saved user name, or a name learned from DNS or another source. A user name always takes priority;
- MAC and vendor metadata, the exact profile IP, hostname, DNS, scope, and cached threat intelligence. Empty Redis fields do not replace saved identity clues. For this computer during a live interface capture, the detail pane reads its MAC from the operating system's monitored interface, and new permanent observations save that MAC for the computer's IPv4 and IPv6 addresses; the host and alert tables also show cached rDNS (or the most related DNS domain) and the TI feeds that contain the IP;
- total and inbound/outbound flow and byte counts, plus packet, evidence, and alert totals;
- inbound/outbound flow and byte plots;
- protocol/application distribution and top peers;
- compact related alerts and a full-width, sortable evidence table showing time, threat, type, module, confidence, triggering-flow count, alert links, and description; its search box matches every stored evidence field, including raw evidence attributes, triggering flow UIDs, and linked alert IDs. **Filters for this host** beside the search groups matching records by detection type across the entire selected host and range, with collapsible sections and exact counts. The same menu filters by local or P2P source and threat. Other grouping choices organize the current page only;
- newest historical flows with cursor navigation into older traffic.

Every related-evidence and flow-table heading is sortable across the selected host and time range. The flow sort uses indexed fields where available and reads stored protocol details when sorting ports, connection state, or duration. The Whitelists table also sorts by every displayed column, including whether a rule can be removed.

IP labels throughout the web interface use the saved user name first, then a
learned hostname, DNS or reverse DNS name, and finally the MAC vendor followed
by “device” when no name is available. The IP stays visible beside the label.

The background host-profile module learns MAC ownership from DHCP, explicit
ARP sender/target hardware fields, and Ethernet endpoints on the captured
local link. A zero ARP target hardware address or broadcast Ethernet address
does not identify the target device. Routed endpoints do not inherit the
gateway's MAC. The monitored computer's operating-system MAC takes precedence
over conflicting capture metadata. Repeated identical MAC observations are
written at most once per minute per network/IP; changes are recorded immediately.
The in-process MAC cache is capped at 4,096 entries. These writes stay in the
background module, outside the main analysis loop.

### MAC address administration

Every structured MAC display uses a small colored **L** (locally administered)
or **U** (universally administered) marker beside the address. Hover over the
marker or address for the full explanation. The inventory gives the vendor
name priority, followed by the MAC and marker. This also applies to host
headers, Identity cards, saved MAC clues, router addresses, whitelist rules,
ARP poisoning tables, and MAC fields in flow details. The host/device APIs
include `mac_address_type`, and the Hosts CSV includes the same field. Search
the inventory for **locally administered** or **universally administered**.
These values are derived from existing MACs, including retained snapshots;
no database migration or external lookup is needed.

IEEE defines the second least significant bit of the first octet as the
Universal/Local (U/L) bit. For `A2:D7:7B:FA:6A:55`, `A2` is binary
`10100010`: `0xA2 & 0x02 = 0x02`, so the address is **Locally administered**.
The least significant bit, I/G, is zero, so it is an individual/unicast
address. Unicast first octets ending in hexadecimal `2`, `6`, `A`, or `E`
have the local bit set.

Local administration can mean a private/randomized Wi-Fi address, a manual
assignment, or a virtual interface. **The bits cannot prove randomization.**
The web explanation makes that limit explicit. With U/L zero, the label is
**Universally administered**; this describes the address format and does not
prove that the address is authentic or unchanged. Group addresses have **B**
(broadcast) or **M** (multicast) markers; all-zero addresses use **0** and invalid
addresses use **?**. Their explanations are also available on hover.

IP Info skips manufacturer-prefix lookup for locally administered and group
addresses; their prefixes do not establish an IEEE hardware manufacturer.
Classification does not change detection scores, whitelists, saved names,
or grouping by an exact observed device MAC. It adds no database writes or
network calls to the main analysis loop.

References: [IEEE EUI/OUI/CID guidelines](https://standards-support.ieee.org/hc/en-us/articles/4888705676564-Guidelines-for-Use-of-Extended-Unique-Identifier-EUI-Organizationally-Unique-Identifier-OUI-and-Company-ID-CID)
and [RFC 9797, Section 2](https://www.rfc-editor.org/rfc/rfc9797.html#section-2).

New live captures load `zeek-scripts/mdns-identity.zeek`, which retains each
mDNS A/AAAA record's owner and address in `slips_mdns_bindings`. Slips uses
these bindings for mDNS identity, independently of the DNS question and the
packet's source. Queries containing known answers and records with zero TTL
cannot establish a binding. Each DNS log record retains at most 64 bindings.
The host profile module stores them as `mdns_hostname` facts; old `mdns_name`
facts remain visible in saved history as question associations with unverified
ownership, and cannot transfer an analyst's name or note to another device.
Explicit names and notes already saved for an exact network profile or MAC
remain intact. With **Current network only**, labels use that network's
annotations; a newer metadata refresh from another network cannot hide the
saved name or lend it to a reused address. Older imported logs without
record-owner fields still support
these explicit names and MAC identities; mDNS name transfer waits for an
owner record on the originally named profile and the new address. The browser
accepts corrected or cleared names from the server instead of keeping an old
cached user name indefinitely.

Identity storage stays in the separate `host_profile` process, using its
existing bounded batches and caches. Replaying retained flow rows selects
network settings at the packet timestamp; if that history is unavailable,
the identity stays on an unidentified run profile instead of being assigned
to today's network. No per-flow identity database access is added to the main
Slips process or profiler. Restart Slips to load the updated Zeek policy.

DNS resolution context is shown as structured fields: domains pointing to the selected IP, the hosts that requested those resolutions, and the latest observation time and flow UID. Resolver addresses are clickable and open their host workspace.

Local addresses with the same verified MAC are combined automatically for traffic, alerts, and evidence when the backend supports grouping. Otherwise, traffic, scores, alerts, and evidence match only the selected Slips profile IP. The score chart continues to show the representative IP's own Slips accumulator. Rows show normalized direction, peer, addresses, ports, protocol/application, state, duration, packets, bytes, label, UID, and expandable raw details.

Selecting a host flow opens the resizable investigation panel with the same flow cards used in evidence details: named source and destination endpoints, ports, connection metrics, compact additional fields, a copyable UID, and expandable complete JSON. Related DNS, HTTP, TLS, and other protocol records sharing that UID load only when the panel opens, in pages of 20. The first related protocol record is selected automatically when available; flows without related records show the connection tab. **Load more protocol records** keeps additional records accessible without enlarging the initial host-table response and preserves your selected tab. Protocol tabs and JSON are built only when selected or expanded. Closing or switching the panel cancels the request; connection details remain readable if loading related records fails. The panel supports both themes and narrow widths.

Native horizontal and vertical port-scan evidence links at most 20 contributing
non-established connection UIDs. The interface identifies this limit when a
scan is opened; other evidence types retain all of their triggering-flow links.
Selecting scan evidence therefore shows a bounded sample of attempted connections.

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

### Connection attribution

`DIFFERENT_LOCALNET` describes a connection involving a private address outside
the monitored subnet. For A connecting to B, Slips stores a **high** finding on
A's profile with source direction, and an **info** finding on B's profile with
destination direction. These are two perspectives on the same flow, linked as
related evidence. Each host gets one finding for that flow, never both severities.
Connections to the same IP are ignored.

For example, `192.168.1.163` connecting to `172.17.0.1:6668` creates a high finding
for the connecting host `192.168.1.163` and an informational finding for the receiving host
`172.17.0.1`. The informational finding does not say that `172.17.0.1` initiated the
connection. Investigation labels identify the connecting and receiving hosts,
while triggering flows retain their original source-to-destination order.

Ownership and severity are set in the detector before storage, so host scores
and exported records use the same roles. Existing stored results remain unchanged;
rerun recorded input into a new output directory for corrected results. See
[connections outside the local subnet](detection_modules.md#connections-outside-the-local-subnet)
for the subnet selection and severity rules.

### Optional browser regression check

`tests/unit/zeek_scripts/test_mdns_identity.py` replays isolated packets through
installed Zeek and the Slips parser and identity store. It covers mixed address
record owners, IPv4 and IPv6 aliases, known-answer queries, expired records,
ordinary DNS, and the 64-binding bound. It skips if Zeek or Scapy is unavailable.
It does not capture from a live interface.

`tests/unit/modules/web_interface/test_browser.py` uses Playwright and an installed Chrome to exercise the shipped HTML, JavaScript and styles against isolated API fixtures. It checks a grouped device record with 1,051 linked flows, protocol tabs, lazy JSON, flow paging, close/reopen, and saving host marks, labels and notes. It also checks the contextual host whitelist request and current-network inventory refresh across multiple loaded pages, including the separation of current observations from saved network history. It skips when Playwright or Chrome is unavailable; neither is required to run Slips. The regular server tests verify durable persistence, configured whitelist-file writes, and filtering independently of browser availability.

### Network catch-up

The P2P tab separates local summaries available to share from incidents actually
received from peers. Its sortable Requests and replies table shows incoming
and outgoing requests, their scope, peers, and the records carried in replies.
Queuing a message to Pigeon is distinct from receiving a peer's reply.
The panel also includes catch-up progress, original-author incident history,
expiry and withdrawals, Continue catch-up/Check again, sortable columns and
copyable JSON details. Transfers use a dedicated table; the peer inventory uses
the full panel width. Section titles, column headers and rows have distinct
styles in both themes. Empty request history stays collapsed. Trust calculation
and catch-up explanations remain available in expandable help. P2P Graph includes accepted catch-up deliveries. Historical imports do
not increase current host scores. See [network catch-up](p2p_catchup.md) for
configuration, protection requirements, retention and coverage limits.

Navigation tabs use names without totals. Counts remain inside each view beside the data and its active filters. Alert lists emphasize the IP in blue, place the smaller device name beneath it, and color the score by threat level. Grouped rows align the score and alert count/time together on the right; individual rows put identity before supporting details. Full timestamps remain available on hover. Reviews sit at the bottom of alert and evidence inspectors, after related evidence or triggering flows, metadata, whitelist controls and JSON. Evidence review spans the inspector below both content columns. Loading flows or saving a review preserves this ordering.

P2P Graph gives each visible IP its own color, shared across reporting peer, reported host and recipient roles, including this Slips' IP. Equivalent IPv6 spellings share a color. Colors survive refreshes and filtering; the browser retains at most 3,000 identity colors. Clicking a peer highlights its routes; clicking a report opens its details. Neither action hides boxes. Clicking the peer again or using **Clear selection** removes the highlight without changing filters or zoom. The controls above the graph apply filtering and limit the number of displayed routes.

Public IPs without DNS names can use their cached ASN organization as a display label, identified as **ASN organization** on hover. If that cache entry is absent, the web checks locally cached organization IP ranges and labels a match **Organization IP range**. It uses the most specific matching range and leaves equal-specificity ownership conflicts unnamed. These labels do not create reverse DNS records or change whitelist rules; matching a configured organization whitelist does not require DNS or ASN enrichment. The lookups run in the web process and make no external requests.

Hidden controls stay hidden even when toolbar layout rules set their display mode. Detection archives hide export and disable editing. The loading indicator keeps an invisible reserved slot so polling does not move the header.

### Loading large retained histories

Live pages use the capture clock directly. They do not scan old evidence and
alerts just to find the newest timestamp. Saved runs continue to use their own
recorded timestamps. Hosts first finds addresses with activity in the selected
range, then resolves their latest observation; inactive retained profiles do not
trigger repeated historical lookups. Connection queries expose their earliest
session boundary to SQLite's time indexes while preserving each interface's
independent reconnection boundary.
Indexing a new flow also adds its observed source IP to the Hosts inventory,
without waiting for the next identity snapshot or for a detector to emit evidence.
Existing names and MAC metadata are preserved. Destination addresses alone do not
create host entries, so an unanswered probe does not invent an observed host.
Network membership uses an expression index containing the recorded network,
interface, time and list metadata. Grouped lists resolve membership once and
reuse its IDs for counts, groups and host statistics. Joins preserve SQLite's
choice of covering and timestamp indexes, including the latest address in a
device group. Lists do not repeatedly decode full evidence JSON or force a
lookup of every large record. Existing detection databases receive the index
once during schema initialization; installing it on a large history can take
longer than a normal startup.

The web collector stores each parsed flow's interface in a compact companion
table. Upgrading an existing history resets its indexing checkpoint once and
rebuilds this metadata in the usual bounded batches. Until indexing catches up,
queries can recover missing interfaces from the raw record. Interface metadata
is removed when its flow index entry expires. This work runs in the web history
collector and does not add detection work to capture or profiling.

Connection-scoped alerts start from alert/evidence links and use indexed
membership checks, rather than scanning all retained evidence for each host.
Current-connection host activity seeks also include the connection's earliest
time boundary. Each interface still retains its own network and reconnection
boundary.

API access entries in `web_interface/server.log` include request duration in
seconds. JSON responses also expose `Server-Timing: app;dur=...` in milliseconds
for the browser's Network tools, so server work can be distinguished from
transfer or rendering delays.

Overview's **Evidence retained · full run** card reads the maintained run total.
It does not recount every record's network membership before rendering the page.
**Load evidence counts** still loads exact counts for the selected network and
per-module attribution explicitly. The card then reads **Evidence**. Alert groups
and the investigation tabs continue to use the selected network and range.
