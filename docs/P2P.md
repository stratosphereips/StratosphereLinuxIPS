# P2P

A peer must not report a reputation score or blame about its own known IP.
Slips rejects incoming self reports before storing evidence or passing blame
to the trust model, and does not answer peer queries about its own IP. When a
peer's IP has not yet been learned, the receiver cannot establish that the
report is a self report from the peer ID alone.

The P2P module makes Slips be a peer in a peer to peer network of computers in the local network. The peers are only in the local network and they communicate using multicast packets. The P2P module is a highly complex system of data sharing, reports on malicious computers, asking about IoC to the peers and a complex trust model that is designed to resiste adversarial peers in the network. Adversarial peers are malicious peers that lie about the data being shared (like saying that a computer is maliciuos when is not, or that an attacker is benign).

This module was designed and partially implemented in a [Master Thesis](https://dspace.cvut.cz/handle/10467/90252) on CTU FEL by [Dita Hollmannova](https://www.linkedin.com/in/dita-hollmannova/). The goal was to enable Slips instances in a local network to share detections and collectively improve blocking decisions. While the thesis succeeded in creating a framework and a trust model, the project is far from stable. The final implementation in Slips was finished by Alya Gomaa.

This readme provides a shallow overview of the code structure, to briefly document the code for future developers. The whole architecture was thoroughly documented in the thesis itself, which can be downloaded from the link above.

The basic structure of the P2P system is (i) an Slips P2P module in python (called Dovecot), and (ii) a P2P communication system done in Golang (called Pigeon).


## Pigeon

Pigeon is written in golang and is developed in an independent repository from Slips, but is included as a submodules of Slips repository. [https://github.com/stratosphereips/p2p4slips](https://github.com/stratosphereips/p2p4slips)

Pigeon handles the P2P communication in the network using the libp2p library, and provides a simple interface to the Slips module. A compiled
Pigeon binary is included in the module for convenience.

Pigeon uses the JSON format to communicate with the module or with other Pigeons. For details on the communication
format, see the thesis.

***Version compatibility***: pigeons older than 1.1.24 use a different mDNS wire protocol than newer ones, so old and new pigeons cannot discover each other on the network. All peers must be upgraded together.

## Docker direct use
You can use Slips with P2P directly in a special docker image by doing:

```
docker pull stratosphereips/slips
docker run -it --rm --net=host --cap-add=NET_ADMIN stratosphereips/slips
```

For the p2p to be able to listen on the network interfaces
and receive packets you should use ```--cap-add=NET_ADMIN```

## Installation

Install Go before building Pigeon. On macOS, you can use `brew install go`.
The pinned `p2p4slips/go.mod` requires Go 1.25.7 and requests the Go 1.26.8
toolchain; Go may download that toolchain during the first build.

From the Slips repository root, check out the pinned submodule revision and
build its binary:

```
git submodule update --init p2p4slips
go -C p2p4slips build -buildvcs=false
```

When starting with P2P enabled, Slips tries to build a missing Pigeon
executable if the submodule is checked out. If startup fails, the P2P tab
shows the stopped worker and the Logs tab has the error.

Rebuild after updating the submodule, then restart Slips to run the new binary.
`git submodule update` changes the source files but does not replace a compiled
`p2p4slips/p2p4slips` binary.


***NOTE***

If you installed the p2p4slips submodule anywhere other than slips main directory, remember to add it to PATH
by using the following commands:

```
echo "export PATH=$PATH:/path/to/StratosphereLinuxIPS/p2p4slips/" >> ~/.bashrc
source ~/.bashrc
```

## Usage in Slips

The P2P module is disabled by default in Slips.

To enable it, change ```use_p2p=no``` to ```use_p2p=yes``` in ```config/slips.yaml```

Local Pigeon uses the dedicated TCP port configured by
```local_p2p.listen_port``` (default ```6668```). It no longer scans the
ephemeral port range for an available listener.

Pigeon filters discovered addresses to the directly connected subnets of
interfaces that are currently up. A peer can advertise Wi-Fi, Ethernet,
loopback and Docker addresses together; only locally reachable network
addresses become dial candidates or saved discovery endpoints. The transport
also checks every outgoing dial, including addresses learned later through
libp2p identification, so an advertised foreign Docker bridge such as
`172.17.0.1` cannot be contacted from an unrelated Wi-Fi subnet. Network
membership is checked at dial time and follows interface changes. Loopback
dials require an explicitly configured loopback listen address for local
development. These checks run in Pigeon, outside Slips' capture/flow path.
Slips rebuilds an older Pigeon binary when this policy is missing. If rebuilding
fails, it leaves P2P stopped and reports the failure; capture continues normally.

Pigeon (the Go peer daemon) stores every exact TCP 5-tuple of an
authenticated libp2p connection directly in redis, in the
```p2p:connections``` set, adding it on connect and removing it on
disconnect. Slips never inspects or annotates a flow to identify these
connections; instead, UNKNOWN_PORT detection, ML inference, network
discovery (port scan) evidence, and alert scoring/blocking each check a
flow's 5-tuple against that set (via the ```is_p2p_related_flow``` DB
function) and skip it if it matches. Other ports and connections from the
same peer IP continue through normal analysis.

The P2P module refreshes the local authenticated-connection records every
minute while Pigeon still lists the exact tuple, so a quiet connection does
not appear offline just because no connect event was repeated. A received
peer message also marks its authenticated sender active for 15 minutes. A
disconnect removes the connection immediately; the active list is cleared
when the P2P module starts and stops.

When a computer returns to a network, [network catch-up](p2p_catchup.md)
receives fresh warnings and bounded incident history from supporting peers.
Original authors, observation times, expiry and withdrawals are preserved.
Historical imports do not become new local alerts or repeated trust credit.

## Scores, trust, and blames

Slips and Pigeon exchange a maliciousness score from 0 (benign) to 1
(malicious), with confidence from 0 to 1. The thesis uses a signed local
peer-behavior score instead: +1 means benign and -1 means malicious. Before
computing peer trust, Slips converts its local maliciousness score `m` to
`1 - 2m`. With Pigeon's reliability `r`, local confidence `c`, and the thesis
reliability weight of 0.7, peer trust is
`(0.7r + (1 - 2m)c) / 2`. A higher local maliciousness score therefore
reduces trust. The wire format and stored peer reports remain on the existing
0-to-1 maliciousness scale.

A peer can connect before its first reliability measurement arrives. During
that interval Slips keeps the connection active and skips calculating trust
for that peer. Missing reliability is unknown, not zero. Trust calculation
starts once a measurement is available.

These values are model scores, not calibrated probabilities. The P2P web
table labels the report value as maliciousness: 1 is fully malicious and 0
is a benign assessment. Informational observations assert neither benign
nor malicious behavior. They do not update the local assessment used for
peer trust, including when a profile or time window is created. On upgrade,
historical local zero-score rows are retained as informational records and
excluded from trust calculations. A stored flow's default `benign` label is
not a benign assessment used by P2P.

The thesis formula's calculated trust ranges from -0.5 to 0.85 with a
reliability weight of 0.7. Even a benign assessment with confidence 1 and
reliability 1 produces trust 0.85. Without a local benign or malicious
assessment, reliability 1 produces trust 0.35.

#### Why trust can stay near 0.3

In Dita Hollmannová's thesis, section 3.2, equation 3.1, good communication is
only one input to trust. For example, reliability 0.978 with no local assessment
gives `0.7 × 0.978 / 2 = 0.3423`. More successful interactions can move reliability
toward 1, but their contribution to trust stops at 0.35. A peer does not earn
unlimited trust by staying online. A flat value near 0.34 can therefore mean
communication is consistently working, rather than that updates have stopped.

The P2P table labels this case **Communication only** when no agreement credit
has been earned either. Hover over the value for
the communication and local-behavior contributions, their sum, and the local
assessment's confidence. The web, P2P report evaluation, and history sampling
use the same calculation. The plot includes the learned agreement increase
described below. **Report accuracy** separates agreed targets from TP/FP reviews.
Being reachable or repeating reports alone earns no agreement credit.

An explicit benign assessment can raise base trust above 0.35; learned agreement
credit can raise the displayed trust above this communication baseline too. A malicious
assessment reduces it. Missing evidence, informational observations and a flow's
default `benign` label do not establish benign behavior. The formula permits a
benign assessment, but ordinary Slips detections primarily supply malicious
observations: a quiet peer normally remains in the communication-only case.
Confirmed and rejected reports can still change the detector-specific trust
used when evaluating those reports, as described below.

#### Recovery after an old local detection

An old detection previously kept its full penalty for as long as it remained
in the validation database. The P2P worker now reduces confidence in old local
assessments of a reporting peer. The first hour keeps full confidence. After
that, confidence is multiplied by `2 ** (−age / half_life)`, where age is the
time beyond that first hour. This implements the fading idea discussed in
section 8.1.5 of Dita's thesis; it is an extension of the original equation.

Set `local_p2p.local_reputation_half_life_hours` in `config/slips.yaml` to choose
how many hours halve the remaining confidence. The default is 24. For example,
an assessment with confidence 1 has confidence 0.5 after 25 hours and 0.25 after
49 hours. Larger values keep past detections influential longer. Values must
be positive; invalid values use 24 hours. Restart Slips to apply a change.

The P2P worker, report evaluator and web all use the same decay. A new malicious
observation has full weight immediately. Aging returns trust toward the
communication-only baseline; it does not create a benign observation or learn
a tested port as normal. It affects only how the reporter is weighted, not the
evidence's severity, saved review, host alert score or outgoing fresh reports.
No evidence or old trust samples are deleted or rewritten. Confirmed/false
report adjustments retain their separate 30-day half-life described below.

Only locally produced detections update the local score used to evaluate a
reporter. A peer's report is retained as evidence, but cannot raise its own
reporter's local score or be sent back as a first-hand assessment. After an
upgrade, earlier local-score rows are treated as unknown because they may
contain peer-derived findings; new local detections replace those rows.
Cached network opinions and Redis peer-trust values are invalidated so the
corrected model can recalculate them from retained reports and reliability.

### Reliability when changing networks

Pigeon measures reliability only while its peer belongs to the current
local network. The live capture interface must still have the host IP
recorded by Slips; the peer's address must be in one of that interface's
subnets. The gateway MAC and subnet identify the network, so another Wi-Fi
network with the same private address range does not count as the same
network. An authenticated connection establishes a peer's membership.

Failures while disconnected, on another network, or without an identifiable
gateway do not change reliability. Measurement resumes after an
authenticated connection on the current network. Being offline remains a
connectivity state; it is not automatically a reliability failure.
Measured zero reliability is sent explicitly, while a peer with no measured
interactions does not overwrite its previously stored reliability.

Peer interaction history and the last confirmed network are retained in
`pigeon.peerstore.json` inside the permanent P2P runtime directory. Pigeon
restarts when the monitored gateway or subnet changes, including when the
host retains the same IP address. Network settings are refreshed every
five seconds; an interface that has already lost its recorded IP pauses
ratings immediately.

A report shares an assessment. A blame is the same assessment plus a request
to consider blocking. Slips stores it as a report, then compares the weighted
network opinion with its own local opinion. The current policy forwards a
block request when their equally weighted sum reaches 0.5. A blame alone does
not bypass that check, although one sufficiently strong report can reach the
threshold. Local blames send the current local score and confidence.

An IP's [blocking-only whitelist rule](usage.md#blocking-whitelist) also
prevents firewall blocking and ARP poisoning requested through P2P. Peer
reports, detections and alerts remain available; the exemption applies to the
target IP at enforcement time.

At startup, the P2P trust database migrates older peer address records to
keep the newest endpoint for each peer. This lets existing installations use
authenticated endpoint updates without resetting their trust history. If
SQLite is temporarily locked during report compaction, P2P retries the
compaction later and keeps the peer online.

P2P is only available when running slips in you local network using an interface. (with -i <interface>)

You don't have to do anything in particular for the P2P module to work, just enable it and Slips will:
1- Automatically find other peers in the network (and remember them even if they go offline for days)

2- Ask the group of peers (the network) about what they think of some IoC

3- Group the answers and give Slips an aggregated, balanced, normalized view of the network opinion on each IoC

4- Send blame reports to the whole network about attackers

5- Receive blame reports on attackers from the network, balanced by the trust model

6- Keep a trust score on each peer, which varies in time based on the interactions and quality of data shared

## Project sections

The project is built into Slips as a module and uses Redis for communication. Integration with Slips
is seamless, and it should be easy to adjust the module for use with other IPSs. The
following code is related to Dovecot:

 - Slips, the Intrusion Prevention System
 - Dovecot module, the module for Slips
 - Pigeon, a P2P wrapper written in golang
 - Dovecot experiments, a framework for evaluating trust models (optional)

## Dovecot experiments

Experiments are not essential to the module, and the whole project runs just fine without them. They are useful for
development of new trust models and modelling behavior of the P2P network.

To use the experiments, clone
the https://github.com/stratosphereips/p2p4slips-experiments repository into
`modules/p2p_trust/testing/experiments`.

The experiments run independently (outside of Slips) and start all processes that are needed, including relevant parts
of Slips.
The code needs to be placed inside the module, so that necessary dependencies are accessible.
This is not the
best design choice, but it was the simplest quick solution.

## How it works:

Slips interacts with other slips peers for the following purposes:

### Blaming IPs

If slips finds that an IP is malicious given enough evidence, it blocks it and tells other peers that this IP is malicious and they need to block it. this is called sending a blame report.

When a locally generated alert crosses the detection threshold, Slips sends a
blame for the alerted IP. It never blames one of its own addresses or repeats
an alert derived from a peer report. Positive local evidence is shared as a
reputation report even when another peer's opinion is cached; repeated reports
for the same IP and severity are limited to one every five minutes.

The P2P dashboard counts received report and blame messages from the selected
time window's message telemetry. The trust database compacts raw reports after
30 seconds, so its remaining raw rows are not a reliable message counter.

### Receiving Blames

When slips receives a blame report from the network,
which means some other slips instance in th network set an evidence about
an IP and is letting other peers know about it.

Slips then generates an evidence about the reported IP and takes the report into consideration
when deciding to block the attacker's IP.



### Asking the network about an IP

Whenever slips sees a new IP, it asks other peers about it, and waits 3 seconds for them to reply.

The network then replies with a score and confidence for the IP. The higher the score the more malicious this IP is.

Once we get the score of the IP, we store it in the database,
and we alert if the score of this IP is more than 0 (threat level=info).
New peer-network alerts use only replies received for that lookup. The alert
description lists each peer that replied, with its latest known IP address,
for example `peer-id (192.0.2.10)`. This list is not a list of all connected
peers. Old reports and disconnected peers remain in the trust database for
history, but do not contribute to a new lookup's score or reporter list.
The web interface labels older alerts that used all-time reporter lists as
historical. Multicast, unspecified, loopback, and limited broadcast IPs are
not sent for peer reputation checks or shared as malicious IP reports; this
includes the mDNS multicast address `224.0.0.251`.

The persistent local P2P runtime directory is stored under the directory configured by ```parameters.permanent_dir``` in ```config/slips.yaml```. By default, this is ```permanent/p2p_trust_runtime/```.

The persistent trust database creates indexes for report, peer, and
reputation lookups at startup. This keeps opinion checks from scanning the
entire database as its report history grows. On an existing large database,
the indexes are built once during startup; subsequent starts reuse them.

The trust database stores only the latest Slips local reputation score and
confidence for each IP. The score reflects the highest local threat level
in the current run. Older snapshots were not used for opinion lookups;
they only made `trustdb.db` grow continuously. On startup, existing databases
are migrated by retaining the row with the newest timestamp for each IP, then
the database is vacuumed and its WAL is checkpointed. Older scores are kept
as legacy data but excluded from new trust decisions because they may contain
peer-derived findings. Do not
delete `permanent/p2p_trust_runtime/trustdb.db` to reclaim space: Slips performs
the migration without resetting peer reports or reputation.

Slips compacts stored IP reports in batches of up to 1,000 rows every five
seconds. New reports stay raw for at least 30 seconds so the current lookup
can identify its replies. For each reported IP, peer ID, and reporter IP at report time, it
keeps the report count and score/confidence totals. The trust calculation
still uses each peer's current reliability and the reporter IP's current
reputation, so new peer information continues to affect past reports. Reports
whose peer IP cannot yet be resolved stay in the raw table and continue to be
considered normally. Aggregation preserves the opinion formula; only ordinary
floating-point rounding at machine precision can differ. After the existing
backlog is processed, Slips attempts one vacuum to reclaim disk space. Keep
the database; deleting it would discard the peer reports and trust history.
Back it up before the first run with compaction if you need a recoverable
original copy.


### Answering the network's request about an IP

Slips answers with a recent, local malicious observation. Informational,
peer-derived, rejected and conflicting observations cannot be used as local
confirmation. If none remains, Slips does not send an assessment. This is
unknown behavior, not a benign verdict. Reports and blames include optional
evidence type, module, detection time, method, and a detector code fingerprint.
Older peers can still exchange the original score/confidence messages.

### Report accuracy and analyst feedback

Agreement between identical detectors is not independent verification. Slips
groups related error sources conservatively: for example, DNS detectors share
one dependency group and threat-intelligence lookups share another. Different
Slips versions do not establish independence. Ordinary agreement can earn the
smaller peer-wide reward described below, but does not certify a TP.
Automatic independent validation requires
matching local evidence of the same type within one hour, a different dependency
group, and a local signature, integrity or honeypot method with confidence at
least 0.9 and maliciousness at least 0.8. Peer-derived findings cannot provide
this confirmation. These checks reduce correlated errors; they cannot prove
that a detection or an authenticated peer is correct.
During blame evaluation, a peer assessment from the local detection's dependency
group is excluded from the additional network contribution unless independently
validated or reviewed. Identical local and remote rules therefore do not supply
two confirmations to cross the block threshold.

### Learning from local detections and peer agreement

Slips increases trust when it independently detects behavior that at least two
authenticated peer IDs report. The two peers include the reporter being rated;
one local detection and one remote peer alone are not enough. The target IP,
evidence type, and network must match. Protocol and destination port must also
match when both records contain them. All contributing detection times must
fit inside the configured window. Default confidence is at least 0.8 for the
local detection and each report. Informational observations, peer-derived
local evidence and untyped legacy reports do not supply this confirmation.

Only reports **received before this Slips first detected the target locally**
can earn agreement credit or supply a peer witness. Receipt order is allocated
by this Slips in SQLite; a peer's claimed detection time cannot backdate its
arrival. Repeated local observations, restarts and reconnects preserve the
first-local boundary. Copied reports arriving afterwards earn no agreement
credit. Older credits without verifiable receipt order no longer contribute;
their lifetime reward reservations remain, so they cannot be earned again.
A singleton sequence and at most 100,000 first-local target records bound this
extra storage. Once full, new targets cannot earn automatic agreement credit.
The same ordering requirement applies to positive trust learned from independent
signature/integrity verification or reviews of matching local evidence. A late
copy can be accurate without earning the sender a reward. Existing automatic
credits lacking valid early receipt order no longer increase trust, while their
lifetime target reservations remain. An explicit TP review of the received
peer report itself can still grant reviewed accuracy credit; reviewing our own
local detection does not grant this exception. Removing that explicit verdict
also removes its exception. FP penalties apply regardless of arrival order.
Slips records local evidence before broadcasting it, so copying its outgoing
report cannot beat that target's persisted local boundary.

Each qualifying **peer ID and target IP** earns +0.025 once, across runs,
networks, evidence types and detector versions. A separate persistent
`positive_targets` ledger reserves that lifetime reward. Repeated reports,
new versions, a new output directory, or moving to another network cannot
award it again or renew its earning time. Original supporting records are
retained, so replacing a peer's latest report does not lose the earned case.
Older network-scoped credits are deduplicated when read or reused.

The agreement increase applies to the peer's report trust and is included in
the P2P table and newly recorded trust history. For example, a communication
baseline of 0.350 becomes 0.375 after one agreed target. Eight fresh targets
reach the maximum +0.20 increase. Rewards halve over 30 days, using their
original earning times. Positive agreement and detector-specific review
adjustments together cannot add more than +0.20 to a report's base trust.
They cannot override a strong current local malicious assessment of the peer.

Agreement is shown as **Agreed**, separately from **TP** and **FP**. It does not
train a detector or become independent confirmation for combining duplicate
rules in a blocking decision. FP, Expected behavior and conflicting reviews
override the supporting case and remove its agreement contribution. Clearing
a verdict can restore the same case, with its original earning time. Incoming
reports are evaluated before awarding any credit from that report.

Configure `local_p2p.report_agreement` in `config/slips.yaml`, then restart:

| Setting | What it does and why |
| --- | --- |
| `enabled` | Enable this learning path, default `true`. `false` removes its contribution without deleting the ledger. |
| `min_peers` | Distinct authenticated peer IDs, including the reporter; default 2, allowed 2–50. The local detection is always required in addition. Higher values require broader agreement. |
| `min_confidence` | Minimum confidence for every local and remote witness, default 0.8, allowed 0–1. Higher values avoid rewarding weak detections. |
| `window_seconds` | Maximum time span covering the local detection and matching reports, default 3600, allowed 1–86400. A shorter window requires closer observations of the same behavior. |
| `trust_credit` | Increase per unique peer/target case, default 0.025, allowed 0–0.05. Larger values learn faster; the total increase remains capped at 0.20. |

Invalid settings keep their defaults. Matching and ledger writes run in the
P2P worker, using bounded per-target lookups. The capture/profiler flow path
does no agreement matching and performs no extra database work.

The existing web **Review this alert/evidence** controls also provide validation:

- **True positive** confirms a malicious detection.
- **False positive** and **Expected behavior** reject it for P2P learning.
- **In review**, **Inconclusive**, **Unreviewed**, and an alert's **Resolved**
  status without a verdict provide no correctness assessment.
- Conflicting alert/evidence verdicts suspend credit. Editing or clearing a
  verdict recalculates its contribution. Deleting a review withdraws it; deleting
  evidence also withdraws its associated feedback. Shared evidence preserved
  during alert deletion retains its own review.

A TP alert containing several evidence types does not certify every component
detector. Review individual evidence to identify which detections were correct.
This restriction affects P2P learning; the existing `human_review` flow export
continues to include the user's alert verdict without changing Slips's original
flow label.

Feedback is saved atomically with the web review in the run's SQLite outbox.
The web applies it immediately when possible; otherwise the P2P process retries.
Existing saved reviews are imported incrementally, without scanning flow data.
Applied revisions invalidate cached network opinions even when the web and P2P
processes are separate. Data is kept in
`<parameters.permanent_dir>/p2p_trust_runtime/report_validation.sqlite` and
survives Slips restarts. Analyst notes stay in the review database and are never
sent to peers.

The thesis's base trust and signed-score conversion remain unchanged. An
additional report-accuracy adjustment is specific to the authenticated peer,
evidence type and detector fingerprint. One validated target IP can contribute
only once per peer during the ledger's lifetime, across networks, detector
versions and repeated reports; correcting its verdict changes that contribution
without renewing its age. Each TP contributes +0.05 and each FP −0.10, with a
30-day half-life and a total adjustment limited to [−0.30, +0.20]. Effective
report trust remains within [−0.5, 0.85]. Positive credit cannot override a strong
local malicious assessment of the reporter. The P2P table shows report accuracy
separately from learned peer trust and communication reliability; hover for each type
and detector version's adjustment.

The once-per-host restriction limits positive rewards. A later rejected report
still incurs a penalty, even if that peer previously reported the same host
correctly. Negative cases are deduplicated per target, evidence type and code
version, and are also reversible; earning a positive reward does not make later
false reports exempt from review.

Reviewed detector confidence is discounted by `(TP + 1) / (TP + FP + 1)`, using
distinct target IPs in the current network. Repeated reviews about the same
target do not multiply the count. A detector without feedback starts at weight
1. This weight is a conservative heuristic, not a calibrated probability. Legacy
reviews without a detector fingerprint can supply negative feedback, but cannot
certify a new implementation. Default `benign` labels on stored flows provide
neither positive nor negative training examples.

For the additional corroboration path, Slips counts at most one blame per
authenticated peer and dependency group. Support is the sum of
`max(0, effective_trust) × adjusted_confidence × maliciousness`; support at least
0.85 can forward a blame to the existing blocking pipeline. Multiple peers
repeating the same detector cannot increase this support. Legacy reports remain
usable in the existing opinion calculation, but cannot earn detector-specific
credit or establish independent corroboration. Fresh reports and blames are
scoped to the receiver's network, so reused private IPs on another network do
not share their decision history.

### How peer reports affect alerts

Incoming `P2P_REPORT` evidence records preserve the reported IP, peer, severity,
and confidence for inspection, but do not increase the host's accumulated threat
score or trigger an alert by themselves. When Slips observes a flow involving an
IP judged malicious by the peer network, it records one
`MALICIOUS_IP_FROM_P2P_NETWORK` finding for that flow. Both categories stay
visible as evidence but do not change Slips's own score for the reported IP.
This keeps the network's opinion separate from the local score used to judge
reporters and to answer other peers.

A report also carries the original evidence type, a short detection description,
the source and destination IPs, and the protocol and ports when the sender has them. For example, the web shows
**Unknown port — From P2P**, followed by what the peer detected. The sending
peer, reported IP, score, confidence, detection time and detector remain
available. The reporting peer is not automatically the victim of the detection.
A score of zero means the peer considers the reported IP benign.

The detail pane shows two separate diagrams. **Network activity reported** puts
the original source on the left and destination on the right, with their ports.
**Report delivery** shows the reporting Slips sending its finding to the
receiving Slips. A report about A does not mean A connected to the receiver,
and the reporter is not automatically the destination. Detection time and
message receipt time are shown separately. This view is shared by Evidence,
Hosts, Alerts and the P2P activity inspector.

For example, A can connect to B's Wi-Fi address, while B reports the connection
from its Ethernet address to C. Those two addresses still belong to B. An
unknown-port finding means the sender did not recognize the destination service;
it does not by itself prove an attack or that the service was malicious.

New senders include validated IPv4/IPv6 endpoints with their original source
and destination roles. Missing endpoints remain labeled as not supplied. For
older `UNKNOWN_PORT` reports with the original standard description, the web
can reconstruct the destination and protocol from that text, and the source
from the reported host, because that detector reports the connecting source.
It explicitly labels this reconstruction and does not apply it to other
detection types. This display does not change the saved report or invent
missing flow records. Restart sending Slips to include endpoints in new reports;
the diagram itself only needs a page refresh.

The P2P tab shows the reported detection before the report/request message
details. Selecting a report shows its detection descriptions first, then the
peer information and complete packet JSON. In Hosts and Evidence, received
findings appear under their original types with a **From P2P** label. A group
containing local and received findings says **Includes P2P**. A packet containing
several detections creates a separate evidence record for each detection; the P2P
activity table still shows the one packet and all its supplied detections.

Descriptions are limited to 1,024 characters per detection, with at most 16
detections per packet. Raw flows, packet contents and analyst review notes are
not included. A receiver accepts reports from older senders that supply only
the previous fields. When a type or description is absent, the web says it was
not supplied. It does not infer an attack from the reputation score.

Internally, received evidence keeps its `P2P_REPORT` type in the original JSON
so it cannot become a local observation, raise the local score or be shared
back as a new local detection. The indexed database type used for web grouping
and filtering holds the reported detection type. Opening an existing active
database updates these index fields once where the original type was saved;
it preserves evidence IDs and original JSON. Web refreshes do not repeatedly
parse all report history to find these types.

The evidence-type selector in the whitelist editor keeps `P2P_REPORT` for
received findings, preserving the existing rule behavior for peer reports.
Showing **Unknown port — From P2P** does not turn that report into a local
unknown-port observation.

Restart receiving Slips to load the new handling and reload the web page.
Sending peers also need the updated code and a restart to send descriptions
and port details. Older saved reports can show only the information retained:
they show **Type unavailable** when the type was not saved or the original
packet has expired. A retained packet without a type says **Type not supplied**.

The DNS high-entropy TXT detector ignores `.local` mDNS service discovery
answers. Pigeon advertises encoded peer addresses through these local TXT
records, and their entropy alone is not evidence of DNS tunneling.

## Logs

Slips contains a minimal log file for reports received by other peers and peer updates in
```output/p2p_reports.log```

Routine received reports, peer requests, and P2P message details are written to
Slips log files without filling the main terminal. Invalid peer messages and
other P2P errors remain visible in the terminal.

For a more detailed p2p logs, for example (peer ping pongs, peer lists, errors, etc.)
you can enable p2p.log in slips.yaml by setting ```create_p2p_logfile``` to ```yes```
and a ```p2p.log``` will be available in the output dir

Slips rotates the p2p.log every 1 day by default, and keeps the logs of 1 past day only.

When the local web interface is enabled, its **P2P** tab shows live peer
connectivity, local identity, bounded message activity, reports received in the
current time window, and persistent peer trust and reliability evolution.


## Limitations

For now, Slips only supports requests, reports, and blames about IPs.

Domains, URLs, or hashes are not supported, but can easily be added in the future.


## TLDR;

Slips only shares scores and confidence (numbers) generated by slips about IPs to the network,
no private information is shared.

## Visual report delivery

The web **P2P Graph** tab connects reporting peers, reports about hosts and
recipients. Filter and select a route to inspect its evidence, packet and
reported network activity, or open local evidence and alerts for that host.
It shows exchanges recorded by this Slips, with broadcasts identified
separately. See [P2P Graph](web_interface.md#p2p-graph) for controls,
retention limits and performance bounds.
