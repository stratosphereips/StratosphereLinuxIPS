# P2P

The P2P module makes Slips be a peer in a peer to peer network of computers in the local network. The peers are only in the local network and they communicate using multicast packets. The P2P module is a highly complex system of data sharing, reports on malicious computers, asking about IoC to the peers and a complex trust model that is designed to resiste adversarial peers in the network. Adversarial peers are malicious peers that lie about the data being shared (like saying that a computer is maliciuos when is not, or that an attacker is benign).

This module was designed and partially implemented in a [Master Thesis](https://dspace.cvut.cz/handle/10467/90252) on CTU FEL by [Dita Hollmannova](https://www.linkedin.com/in/dita-hollmannova/). The goal was to enable Slips instances in a local network to share detections and collectively improve blocking decisions. While the thesis succeeded in creating a framework and a trust model, the project is far from stable. The final implementation in Slips was finished by Alya Gomaa.

This readme provides a shallow overview of the code structure, to briefly document the code for future developers. The whole architecture was thoroughly documented in the thesis itself, which can be downloaded from the link above.

The basic structure of the P2P system is (i) an Slips P2P module in python (called Dovecot), and (ii) a P2P communication system done in Golang (called Pigeon).


## Table of contents

- [Pigeon](#pigeon)
- [Docker direct use](#docker-direct-use)
- [Installation](#installation)
- [Usage in Slips](#usage-in-slips)
- [Scores, trust, and blames](#scores-trust-and-blames)
  - [The two score scales](#the-two-score-scales)
  - [Reliability when changing networks](#reliability-when-changing-networks)
  - [Reports and blames](#reports-and-blames)
  - [A peer must not report about its own IP](#a-peer-must-not-report-about-its-own-ip)
- [Learning what happened while a peer was away](#learning-what-happened-while-a-peer-was-away)
  - [What you need](#what-you-need)
  - [What happens on return](#what-happens-on-return)
  - [What is shared](#what-is-shared)
  - [Investigating peer states using the web interface](#investigating-peer-states-using-the-web-interface)
  - [Automatic protection](#automatic-protection)
  - [Catch-up configuration](#catch-up-configuration)
  - [Catch-up in the web interface](#catch-up-in-the-web-interface)
- [Project sections](#project-sections)
- [Dovecot experiments](#dovecot-experiments)
- [How it works:](#how-it-works)
  - [Blaming IPs](#blaming-ips)
  - [Receiving Blames](#receiving-blames)
  - [Asking the network about an IP](#asking-the-network-about-an-ip)
  - [Answering the network's request about an IP](#answering-the-networks-request-about-an-ip)
  - [Report accuracy and analyst feedback](#report-accuracy-and-analyst-feedback)
  - [Learning from local detections and peer agreement](#learning-from-local-detections-and-peer-agreement)
  - [How peer reports affect alerts](#how-peer-reports-affect-alerts)
- [Logs](#logs)
- [Limitations](#limitations)
- [TLDR;](#tldr)
- [Visual report delivery](#visual-report-delivery)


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

1. Install Go. On macOS, you can use `brew install go`.
   - The pinned `p2p4slips/go.mod` requires Go 1.25.7 and asks for the Go
     1.26.8 toolchain. Go may download that toolchain during the first build.
2. From the Slips repository root, get the pinned submodule version and build
   its binary:

   ```
   git submodule update --init p2p4slips
   go -C p2p4slips build -buildvcs=false
   ```

   If P2P is enabled and the binary is missing, Slips tries to build it, and
   prints the error if that fails.

3. After you update the submodule, build again and restart Slips to run the
   new binary. `git submodule update` changes the source files, but it does
   not replace a compiled `p2p4slips/p2p4slips` binary.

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

Which addresses Pigeon connects to:

- Pigeon only keeps discovered addresses that are inside the directly
  connected subnets of interfaces that are up right now.
- A peer can advertise its Wi-Fi, Ethernet, loopback and Docker addresses
  together. Only the addresses that can be reached locally are dialed or
  saved as discovery endpoints.
- Every outgoing dial is checked too, including addresses learned later
  through libp2p identification. So a Docker bridge of another machine, such
  as `172.17.0.1`, cannot be contacted from an unrelated Wi-Fi subnet.
- The check happens at dial time, so it follows interface changes.
- Loopback dials need a loopback listen address that was configured
  explicitly. This is for local development.
- These checks run in Pigeon, outside the capture and flow path of Slips.
- Slips rebuilds an older Pigeon binary that does not have these checks. If
  the build fails, P2P stays stopped and Slips reports the failure. Capture
  continues normally.

Pigeon (the Go peer daemon) stores every exact TCP 5-tuple of an
authenticated libp2p connection directly in redis, in the
```p2p:connections``` set, adding it on connect and removing it on
disconnect. Slips never inspects or annotates a flow to identify these
connections; instead, UNKNOWN_PORT detection, ML inference, network
discovery (port scan) evidence, and alert scoring/blocking each check a
flow's 5-tuple against that set (via the ```is_p2p_related_flow``` DB
function) and skip it if it matches. Other ports and connections from the
same peer IP continue through normal analysis.

How Slips knows a peer is still connected:

- Every minute, the P2P module refreshes the local records of authenticated
  connections, as long as Pigeon still lists the exact tuple. A quiet
  connection does not look offline just because no new connect event came.
- A received peer message also marks its authenticated sender as active for
  15 minutes.
- A disconnect removes the connection immediately.
- The active list is cleared when the P2P module starts and when it stops.

Catching up after being away:

- When a computer returns to a network, [network catch-up](#learning-what-happened-while-a-peer-was-away)
  gets recent warnings and a limited incident history from the peers that
  support it.
- The original authors, observation times, expiry and withdrawals are kept.
- Received history does not become new local alerts, and does not earn trust
  credit again.

P2P is only available when running slips in you local network using an interface. (with -i <interface>)

You don't have to do anything in particular for the P2P module to work, just enable it and Slips will:
1- Automatically find other peers in the network (and remember them even if they go offline for days)

2- Ask the group of peers (the network) about what they think of some IoC

3- Group the answers and give Slips an aggregated, balanced, normalized view of the network opinion on each IoC

4- Send blame reports to the whole network about attackers

5- Receive blame reports on attackers from the network, balanced by the trust model

6- Keep a trust score on each peer, which varies in time based on the interactions and quality of data shared

## Scores, trust, and blames

### The two score scales

| Where | Scale |
| --- | --- |
| Messages between Slips and Pigeon, and stored peer reports | Maliciousness from 0 (benign) to 1 (malicious), with confidence from 0 to 1. |
| Inside the thesis trust formula | A signed score for how a peer behaves locally: +1 is benign and -1 is malicious. |

- Before it computes peer trust, Slips converts its local maliciousness score
  `m` to `1 - 2m`.
- With the reliability `r` from Pigeon, the local confidence `c`, and the
  reliability weight 0.7 from the thesis, peer trust is
  `(0.7r + (1 - 2m)c) / 2`.
- So a higher local maliciousness score lowers trust.
- These values are model scores, not calibrated probabilities.

What counts as a local assessment:

- The P2P web table labels the report value as maliciousness: 1 is fully
  malicious and 0 is a benign assessment.
- Informational observations say neither benign nor malicious. They do not
  update the local assessment used for peer trust, also not when a profile or
  time window is created.
- On upgrade, old local rows with score zero are kept as informational
  records and left out of trust calculations.
- The default `benign` label of a stored flow is not a benign assessment for
  P2P.

A peer without a reliability value yet:

- A peer can connect before its first reliability measurement arrives.
- Until then Slips keeps the connection active and does not calculate trust
  for that peer.
- A missing reliability means unknown, not zero.
- Trust calculation starts when a measurement is available.

Values the formula can give, with the reliability weight 0.7:

| Case | Trust |
| --- | --- |
| Lowest and highest possible | -0.5 to 0.85 |
| Benign assessment with confidence 1, reliability 1 | 0.85 |
| No local benign or malicious assessment, reliability 1 | 0.35 |

#### Why trust can stay near 0.3

In Dita Hollmannová's thesis (section 3.2, equation 3.1), good communication
is only one input to trust.

- Example: reliability 0.978 with no local assessment gives
  `0.7 × 0.978 / 2 = 0.3423`.
- More successful interactions can move reliability toward 1, but their part
  of the trust stops at 0.35.
- A peer does not earn unlimited trust by staying online.
- So a flat value near 0.34 can mean that communication keeps working well.
  It does not have to mean that updates stopped.

In the web interface:

- The P2P table labels this case **Communication only** when no agreement
  credit was earned either.
- Hover over the value to see the communication part, the local-behavior
  part, their sum, and the confidence of the local assessment.
- The web, the P2P report evaluation and the history samples use the same
  calculation.
- The plot includes the learned agreement increase described below.
- **Report accuracy** shows agreed targets separately from TP/FP reviews.
- Being reachable, or repeating reports, earns no agreement credit.

What moves trust away from that value:

- An explicit benign assessment can raise the base trust above 0.35.
- Learned agreement credit can also raise the displayed trust above it.
- A malicious assessment lowers it.
- Missing evidence, informational observations, and the default `benign`
  label of a flow do not show benign behavior.
- The formula allows a benign assessment, but normal Slips detections mostly
  give malicious observations. So a quiet peer normally stays in the
  communication-only case.
- Confirmed and rejected reports can still change the trust used for one
  detector when those reports are evaluated, as described below.

#### Recovery after an old local detection

Before, an old detection kept its full penalty for as long as it stayed in
the validation database. Now the P2P worker lowers the confidence of old
local assessments of a reporting peer:

- The first hour keeps full confidence.
- After that, confidence is multiplied by `2 ** (−age / half_life)`, where
  age is the time after that first hour.
- This is the fading idea from section 8.1.5 of Dita's thesis. It is an
  addition to the original equation.

Half-life:

- It takes 24 hours to halve the remaining confidence. This value is fixed and
  can't be changed in the config file.
- Example: an assessment with confidence 1 has confidence 0.5 after 25 hours
  and 0.25 after 49 hours.

What the fading does and does not do:

- The P2P worker, the report evaluator and the web all use the same fading.
- A new malicious observation has full weight immediately.
- Fading moves trust back toward the communication-only value. It does not
  create a benign observation, and it does not learn a tested port as normal.
- It only changes how much the reporter counts. It does not change the
  severity of the evidence, the saved review, the host alert score, or new
  outgoing reports.
- No evidence and no old trust samples are deleted or rewritten.
- Adjustments from confirmed or false reports keep their own 30-day
  half-life, described below.

Only local detections count:

- Only detections made locally update the local score used to judge a
  reporter.
- A peer's report is kept as evidence. It cannot raise the local score of its
  own reporter, and it is not sent back as a first-hand assessment.
- After an upgrade, earlier local-score rows are treated as unknown, because
  they may contain evidence that came from peers. New local detections
  replace those rows.
- Cached network opinions and the peer-trust values in Redis are cleared, so
  they are calculated again from the kept reports and reliability.

### Reliability when changing networks

When reliability is measured:

- Pigeon measures reliability only while the peer belongs to the current
  local network.
- The live capture interface must still have the host IP that Slips recorded,
  and the address of the peer must be in one of the subnets of that
  interface.
- The gateway MAC and the subnet identify the network. Another Wi-Fi network
  with the same private address range is not the same network.
- An authenticated connection shows that a peer is a member of the network.

When it is not measured:

- Failures while disconnected, on another network, or without a gateway that
  can be identified do not change reliability.
- Measuring starts again after an authenticated connection on the current
  network.
- Being offline is a connectivity state. It is not automatically a
  reliability failure.
- A measured reliability of zero is sent explicitly. A peer with no measured
  interactions does not overwrite its stored reliability.

What is saved:

- The peer interaction history and the last confirmed network are kept in
  `pigeon.peerstore.json` inside the permanent P2P runtime directory.
- Pigeon restarts when the monitored gateway or subnet changes, also when the
  host keeps the same IP address.
- Network settings are read again every five seconds. An interface that
  already lost its recorded IP pauses the ratings immediately.

### Reports and blames

- A report shares an assessment.
- A blame is the same assessment plus a request to consider blocking.
- Slips stores a blame as a report. Then it compares the weighted network
  opinion with its own local opinion.
- A block request is forwarded when the sum of the two, each with the same
  weight, reaches 0.5.
- A blame alone does not skip that check, but one strong enough report can
  reach the threshold.
- Local blames send the current local score and confidence.

Whitelist:

- A [blocking-only whitelist rule](usage.md#blocking-whitelist) for an IP
  also stops firewall blocking and ARP poisoning requested through P2P.
- Peer reports, detections and alerts stay available. The rule applies to the
  target IP at the moment of blocking.

Database upgrade at startup:

- The P2P trust database migrates older peer address records and keeps the
  newest endpoint for each peer. Existing installations can then use
  authenticated endpoint updates without resetting their trust history.
- If SQLite is locked for a moment while reports are being merged, P2P tries
  again later and keeps the peer online.

### A peer must not report about its own IP

- A peer must not send a reputation score or a blame about its own known IP.
- Slips rejects such incoming reports before it stores evidence or passes the
  blame to the trust model.
- Slips does not answer peer queries about its own IP.
- When the IP of a peer is not known yet, the receiver cannot tell from the
  peer ID alone that a report is about the peer itself.

## Learning what happened while a peer was away

When Slips comes back to a network, **network catch-up** asks the connected
Slips peers for the warnings that it missed.

- It first gets the recent reports of malicious behavior and the corrections,
  and then a short history of incidents.
- It does not replay old accusations as new detections.
- To use it, enable local P2P as usual. Catch-up is on by default inside local
  P2P.

### What you need

- The receiving computer and every peer that answers need the updated Python
  code and a Pigeon (`p2p4slips`) build that includes commit `f5b44ba`
  ("Add signed bounded peer network catch-up transport") or any later commit.

### What happens on return

1. Slips authenticates the peer and identifies the monitored network by both
   the router MAC **and** the subnet.
2. Slips asks up to three peers that support catch-up for the current warnings
   and withdrawals.
3. Slips fetches the history in small pages, with recent incidents before older
   ones.
4. Slips saves its position for each peer and network.
5. On the next return, Slips asks for the current state again and fetches only
   the history records that changed. After a short disconnect, it waits for 60
   seconds first.

### What is shared

Peers share short summaries of detections. They do not share packet contents
or full flow records.

History records that Slips receives do not do any of the following:

- They do not raise the current score of a host.
- They do not train a model.
- They do not give trust credit to the peer that sent them.

### Investigating peer states using the web interface

The web interface shows three states for the reports that peers send: recent,
history and withdrawn. You can see them in **Incidents received from peers**
in the web interface.

**Recently observed**

- A peer's report says that the peer caught an attacker doing something bad,
  for example a port scan or an SSH brute-force attempt. The report names the
  attacker's IP address and the kind of attack.
- A report is "recently observed" when the peer last saw that attacker doing
  it within the last 15 minutes.
- The label only tells you when the peer last saw the attack. The attack may
  already have stopped.

**History**

- History means older reports from peers. These are attacks that peers saw
  more than 15 minutes ago but that are still inside the history window. By
  default, the window is seven days.
- A report that has expired stays in the history, so you can still read it.
  Slips cannot use an expired report to ask for a firewall block.
- If Slips was away for a week, it first gets the newest reports. Then it gets
  the summaries of older attacks, but only for the part of the week that peers
  still remember.
- Slips stops fetching when it reaches a transfer or storage limit. It then
  marks the history as partial in the web interface, so you know some older
  reports are missing.
- No answer from a peer, or an empty history, does not mean the network was
  safe. The peer may simply have been offline or may have forgotten the
  older reports.

**Withdrawn (corrections)**

- A withdrawn report is a report that its author takes back because it turned
  out to be wrong.
- This happens when an analyst looks at the evidence behind the report and
  marks it as one of the following: a false positive (the traffic was not an
  attack), expected behavior (normal for that network), a true negative, or
  conflicting evidence.
- The author then sends a newer version of the report marked as withdrawn.
  Slips receives it during catch-up and shows the report as withdrawn instead
  of as an active warning.
- Only the peer that wrote a report can withdraw it. Other peers cannot cancel
  someone else's report.

### Automatic protection

Catch-up can ask for a **temporary firewall block** when firewall blocking is
already running. It never turns blocking on by itself and never asks for ARP
poisoning.

With the default settings, catch-up asks the firewall to block an attacker's
IP address only when all of the following are true:

- **The reports must be strong and recent.**
  - They have not expired.
  - Their threat level is high or critical.
  - Their original confidence is at least 0.9.
  - The peer saw the malicious behavior at most five minutes ago.
- **Someone must confirm the attack.** One of these two must be true:
  - Slips has a recent local confirmation from a signature, integrity or
    honeypot detection, with a maliciousness of at least 0.8 and a confidence
    of at least 0.9.
  - At least two different authors listed in `protection.peer_ids` sent
    reports, and their detections do not depend on each other. Copies of one
    report, and several versions of the same rule, do not count as separate
    detections.
- **A private IP address must still belong to the same device.**
  - The local MAC address that the report author saw directly must match the
    MAC address that this Slips sees now for that IP address.
  - The gateway MAC address of a routed packet, or an old private IP address
    alone, does not tell who has that IP address today.

Note: **Some targets are never blocked.**
  - These are this computer and the current router.
  - The firewall's blocking-only whitelist and the normal blocking settings
    still apply.

Which peers can support a block:

- The default list of peer IDs is empty. So finding a new peer, or having a
  peer that communicates well, is not enough to block without a local
  confirmation.
- One accepted peer can still give you visible warnings and history.

How long a block lasts and who owns it:

- A block coming from a peer lasts at most five minutes. It is shorter when the supporting
  observations are older.
- The firewall saves who owns the block and when it expires in its existing
  saved unblock schedule.
- A block that Slips made by itself or that someone made by hand has priority.
  Catch-up cannot take it over.
- A withdrawal, or leaving the network, asks the firewall to remove only the
  block that this catch-up decision owns. Other blocks by the current slips instance stay.
- The firewall worker removes expired blocks even if P2P stops.
- A normal shutdown removes the firewall rules that catch-up owns.
- If the whole Slips process is killed, the firewall worker applies the saved
  expiry when it starts again. Kernel rules do not expire by themselves while
  Slips is not running.
- At most 32 catch-up protection requests can be active on one network.

Limits of trust:

- A signature proves who sent a report. It does not prove the report is true.
- Several newly found peer IDs can belong to one attacker.
- Listing a peer in `protection.peer_ids` means that you decide to trust it.
- Leave the list empty to always require a local evidence confirmation from your slips instance before acting on peer reports.

### Catch-up configuration

- The settings are under `local_p2p.catch_up` in `config/slips.yaml`.
- Restart Slips to apply changes.
- These settings do not change capture or profiling.

| Parameter | Default | What it does and why |
| --- | --- | --- |
| `enabled` | `true` | Starts catch-up automatically when local P2P connects. `false` turns off requests and replies, and Slips no longer tells other peers that it supports catch-up. |
| `history_days` | `7` | Slips asks for and keeps at most this many days of incident history. Minimum 1, maximum 30. If the value is not a number, Slips uses the default. Raise it if Slips is often away for longer. A higher value uses more storage. |
| `protection.enabled` | `true` | Allows the checks in [Automatic protection](#automatic-protection) when a firewall worker is already running. `false` keeps the warnings and the history, but catch-up never asks for a block. |
| `protection.peer_ids` | `[]` | Authenticated author IDs that may support a block without a local confirmation. At least two authors, whose detections do not depend on each other, are needed. An empty list means that a local confirmation is always needed. A peer that forwards a record does not get the rights of its author. |

#### Fixed limits

These values are technical, so they can't be changed in the config file. They
are set in `modules/p2p_trust/catchup_settings.py`.

| Limit | Value | What it does and why |
| --- | --- | --- |
| Recently observed | 15 minutes | The maximum age of the last malicious observation for a warning to be sent in the first group. |
| Recent history | 24 hours | Incidents of this period are sent before the older history. This only sets the order of the transfer. |
| Peers asked | 3 | Peers that support catch-up are chosen before peers that do not. |
| Pages in transit | 2 | Page requests that can wait for an answer at the same time. |
| Page size | 50 records and 65536 bytes | The limit that is reached first ends the page. Pigeon (written in Go) also limits the size of the encoded page. |
| Incident size | 8192 bytes | One signed incident. This limits the details that a peer can send. |
| Outgoing speed | 64 KiB per second | Shared by all peers. A short burst of a few pages is allowed. |
| History from one peer | 2 MiB | When Slips reaches this amount, it marks the history as partial. Continuing the catch-up allows the same amount again. |
| Stored incidents | 10000 records | For all networks together. One author can use only a part of it. When the limit is reached, Slips refuses new records. |
| Journal size | 64 MiB | When the journal reaches this size, Slips refuses new incidents. New revisions of stored incidents, and the removal of expired ones, still work. |
| Reconnect wait | 60 seconds | A connection that keeps dropping does not cause full downloads again and again. |
| Page retries | 10, 2 seconds apart | A page without an answer is asked again. After the last retry (about 22 seconds) the transfer pauses. A valid answer resets the retries for the next page. Retries never raise the download limits. |

### Catch-up in the web interface

**P2P → Network catch-up**

- For each peer, it shows the progress, the accepted and skipped records, the
  bytes transferred, and when collection started. It also shows whether the
  history is partial and whether the peer does not support catch-up.
- **Continue catch-up** asks for one more transfer of the same limited size
  after a timeout or after a transfer limit was reached.
- **Check again** asks a peer that already finished for newer summaries.
- A request first shows **Queued**. It shows **Receiving** when the worker
  starts it.
- Offline peers cannot answer until they reconnect.
- These buttons use `POST /api/p2p-catchup/resume` with
  `{"peer": "full-peer-id"}`. A GET request does not change the transfer
  state.
- A failed request is shown next to the action. It does not mark the whole
  dashboard as unavailable.
- A paused transfer shows why it paused, for example no answer after the
  last retry, or the history limit was reached.

**P2P Graph**

- It includes the accepted catch-up deliveries and keeps the original author
  separate from the delivering peer.
- Forwarded copies do not add witnesses, raise host scores or give trust
  credit.
- The graph keeps only a limited number of messages, so older delivery edges
  can disappear from it. The saved incident summaries stay in catch-up.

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

When Slips sends a blame or a report:

- When an alert that Slips generated itself crosses the detection threshold,
  Slips sends a blame for the alerted IP.
- It never blames one of its own addresses.
- It never repeats an alert that came from a peer report.
- Local evidence with a positive score is shared as a reputation report, even
  when the opinion of another peer is cached.
- Repeated reports for the same IP and severity are limited to one every five
  minutes.

Counting received messages:

- The P2P dashboard counts received report and blame messages from the
  message log of the selected time window.
- The trust database merges raw reports after 30 seconds, so the raw rows
  that are left are not a good message counter.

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

Which replies are used:

- A new peer-network alert uses only the replies received for that lookup.
- The alert description lists each peer that replied, with its latest known
  IP address, for example `peer-id (192.0.2.10)`. This is not a list of all
  connected peers.
- Old reports and disconnected peers stay in the trust database as history.
  They do not add to the score or the reporter list of a new lookup.
- The web interface labels older alerts, which listed every reporter ever
  seen, as historical.
- Multicast, unspecified, loopback and limited broadcast IPs are never sent
  for peer reputation checks or shared as malicious IP reports. This includes
  the mDNS multicast address `224.0.0.251`.

The persistent local P2P runtime directory is stored under the directory configured by ```parameters.permanent_dir``` in ```config/slips.yaml```. By default, this is ```permanent/p2p_trust_runtime/```.

#### The trust database

Indexes:

- The trust database creates indexes for report, peer and reputation lookups
  at startup. Without them, opinion checks would read the whole database as
  the report history grows.
- On an existing large database the indexes are built once during startup.
  Later starts reuse them.

Local reputation scores:

- The trust database stores only the latest Slips local reputation score and
  confidence for each IP.
- The score follows the highest local threat level in the current run.
- Older snapshots were not used for opinion lookups. They only made
  `trustdb.db` grow all the time.
- On startup, an existing database is migrated: for each IP the row with the
  newest timestamp is kept, then the database is vacuumed and its WAL is
  checkpointed.
- Older scores are kept as old data but are left out of new trust decisions,
  because they may contain evidence that came from peers.
- Do not delete `permanent/p2p_trust_runtime/trustdb.db` to free space. Slips
  does the migration without resetting peer reports or reputation.

Merging stored reports:

- Slips merges stored IP reports in batches of up to 1,000 rows every five
  seconds.
- New reports stay as raw rows for at least 30 seconds, so the current lookup
  can find its replies.
- For each reported IP, peer ID and reporter IP at report time, Slips keeps
  the report count and the totals of score and confidence.
- The trust calculation still uses the current reliability of each peer and
  the current reputation of the reporter IP. So new information about a peer
  still affects past reports.
- Reports whose peer IP is not known yet stay in the raw table and are used
  as usual.
- Merging gives the same opinion as before. Only normal floating-point
  rounding can differ.
- After the old rows are processed, Slips tries one vacuum to free disk
  space.
- Keep the database. Deleting it throws away the peer reports and the trust
  history.
- If you need to be able to go back to the original, back it up before the
  first run that merges reports.

### Answering the network's request about an IP

- Slips answers with a recent, local, malicious observation.
- Informational observations, observations that came from peers, and rejected
  or conflicting ones cannot be used as a local confirmation.
- If nothing is left, Slips does not send an assessment. This means
  "unknown", not "benign".
- Reports and blames can also carry the evidence type, module, detection
  time, method, and a fingerprint of the detector code. These are optional.
- Older peers can still exchange the original score and confidence messages.

### Report accuracy and analyst feedback

Two peers running the same detector do not confirm each other.

- Slips groups detectors that can make the same mistake. For example, the
  DNS detectors are in one dependency group and the threat-intelligence
  lookups are in another.
- Different Slips versions do not count as separate detectors.
- Normal agreement can earn the smaller reward for the whole peer described
  below, but it does not confirm a TP.

Automatic confirmation by a separate detector needs all of these:

- matching local evidence of the same type within one hour
- a different dependency group
- a local signature, integrity or honeypot method
- confidence at least 0.9 and maliciousness at least 0.8

More rules:

- Evidence that came from peers cannot give this confirmation.
- These checks reduce errors that several detectors share. They cannot prove
  that a detection or an authenticated peer is right.
- When a blame is evaluated, a peer assessment from the same dependency group
  as the local detection is left out of the extra network support, unless it
  was confirmed by a separate detector or reviewed. So the same rule running
  locally and remotely does not count as two confirmations to cross the block
  threshold.

### Learning from local detections and peer agreement

Slips raises trust when it detects by itself a behavior that at least two
authenticated peer IDs also report.

What must match:

- The two peers include the reporter being rated. One local detection and
  one remote peer alone are not enough.
- The target IP, the evidence type and the network must match.
- The protocol and destination port must match too, when both records have
  them.
- All the detection times must fit inside a window of one hour.
- The confidence is at least 0.8 for the local detection and for each
  report.
- Informational observations, local evidence that came from peers, and old
  reports without a type do not count.

The report must arrive first:

- Only reports **received before this Slips first detected the target
  locally** can earn agreement credit or count as a peer witness.
- This Slips gives each report its arrival order in SQLite. The detection
  time a peer claims cannot move its arrival back.
- Repeated local observations, restarts and reconnects keep the time of the
  first local detection.
- Copied reports that arrive later earn no agreement credit.
- Slips saves local evidence before it broadcasts it. So a peer that copies
  our outgoing report cannot arrive before our own first detection.
- The same order is required for trust earned from confirmation by a separate
  signature or integrity detector, and from reviews of matching local
  evidence. A late copy can be correct without earning its sender a reward.
- An explicit TP review of the received peer report itself can still give
  reviewed accuracy credit. Reviewing our own local detection does not.
  Removing that verdict also removes the credit.
- FP penalties apply whatever the arrival order.

Older credits and storage:

- Older credits whose arrival order cannot be checked no longer raise trust.
  Their once-only reward for the target stays used, so it cannot be earned
  again.
- The extra storage is one sequence counter and at most 100,000 records of
  first local detections. When it is full, new targets cannot earn automatic
  agreement credit.

The reward:

- Each **peer ID and target IP** that qualifies earns +0.025 once, for all
  runs, networks, evidence types and detector versions.
- A separate saved `positive_targets` table records that the reward was
  given.
- Repeated reports, new versions, a new output directory, or moving to
  another network cannot give it again or renew the time it was earned.
- The original supporting records are kept, so replacing the latest report of
  a peer does not lose the earned case.
- Older credits that were stored per network are counted once when read or
  reused.

How the increase is applied:

- It is added to the report trust of the peer. It is included in the P2P
  table and in newly recorded trust history.
- Example: a communication-only trust of 0.350 becomes 0.375 after one agreed
  target.
- Eight new targets reach the maximum increase of +0.20.
- Rewards halve every 30 days, counted from the time they were earned.
- Agreement and the review adjustments for one detector together cannot add
  more than +0.20 to the base trust of a report.
- They cannot outweigh a strong current local malicious assessment of the
  peer.

Agreement and reviews:

- Agreement is shown as **Agreed**, separately from **TP** and **FP**.
- It does not train a detector. It does not count as a confirmation by a
  separate detector when duplicate rules are combined for a blocking
  decision.
- FP, Expected behavior and conflicting reviews win over the supporting case
  and remove its agreement credit.
- Clearing a verdict can bring the same case back, with the time it was first
  earned.
- An incoming report is evaluated before any credit from that report is
  given.

`local_p2p.report_agreement.enabled` in `config/slips.yaml` turns this
learning on or off. The default is `true`. `false` removes its effect without
deleting the saved rewards. Restart Slips to apply a change.

The other values are fixed:

| Rule | Value |
| --- | --- |
| Different authenticated peer IDs needed, including the reporter. The local detection is needed too. | 2 |
| Minimum confidence of the local detection and of every report | 0.8 |
| Longest time between the local detection and the matching reports | 1 hour |
| Trust added for each new peer and target case. The total increase stays limited to 0.20. | 0.025 |

- Matching and saving run in the P2P worker, with a limited lookup for each
  target.
- The capture and profiler flow path does no agreement matching and no extra
  database work.

#### Reviews in the web interface

The existing web **Review this alert/evidence** controls also count:

- **True positive** confirms a malicious detection.
- **False positive** and **Expected behavior** reject it for P2P learning.
- **In review**, **Inconclusive**, **Unreviewed**, and an alert with status
  **Resolved** and no verdict say nothing about whether it was correct.
- Conflicting alert and evidence verdicts pause the credit.
- Editing or clearing a verdict calculates its effect again.
- Deleting a review withdraws it. Deleting evidence also withdraws its
  feedback.
- Shared evidence that is kept when an alert is deleted keeps its own review.

Alerts with several evidence types:

- A TP alert with several evidence types does not confirm every detector in
  it. Review the single evidence to say which detections were correct.
- This only affects P2P learning. The existing `human_review` flow export
  still includes the alert verdict of the user, and the original flow label
  of Slips is not changed.

How feedback is saved:

- Feedback is saved together with the web review, in one step, in the SQLite
  outbox of the run.
- The web applies it immediately when it can. If not, the P2P process tries
  again.
- Existing saved reviews are imported a few at a time, without scanning flow
  data.
- Applied revisions clear the cached network opinions, also when the web and
  P2P are separate processes.
- The data is in
  `<parameters.permanent_dir>/p2p_trust_runtime/report_validation.sqlite` and
  is kept when Slips restarts.
- Analyst notes stay in the review database and are never sent to peers.

#### The report-accuracy adjustment

The base trust from the thesis and the signed-score conversion are not
changed. On top of them there is a report-accuracy adjustment for each
authenticated peer, evidence type and detector fingerprint:

| What | Value |
| --- | --- |
| Each TP | +0.05 |
| Each FP | −0.10 |
| Half-life | 30 days |
| Total adjustment | Limited to [−0.30, +0.20] |
| Report trust after the adjustment | Stays within [−0.5, 0.85] |

- One confirmed target IP counts only once per peer, for as long as the saved
  rewards exist, for all networks, detector versions and repeated reports.
- Correcting its verdict changes its effect without renewing its age.
- A positive credit cannot outweigh a strong local malicious assessment of
  the reporter.
- The P2P table shows report accuracy separately from learned peer trust and
  communication reliability. Hover to see the adjustment of each type and
  detector version.

Penalties:

- The once-per-host rule only limits rewards.
- A later rejected report still gets a penalty, even if that peer reported
  the same host correctly before.
- Penalties are counted once per target, evidence type and code version, and
  can also be undone.
- Earning a reward does not protect later false reports from review.

Weight of a reviewed detector:

- The confidence of a reviewed detector is multiplied by
  `(TP + 1) / (TP + FP + 1)`, counting different target IPs in the current
  network.
- Repeated reviews about the same target do not raise the count.
- A detector without feedback starts at weight 1.
- This weight is a careful rule of thumb, not a calibrated probability.
- Old reviews without a detector fingerprint can give negative feedback, but
  cannot confirm a new implementation.
- Default `benign` labels on stored flows are not used as examples, neither
  good nor bad.

#### Blames supported by several peers

- For this extra path, Slips counts at most one blame per authenticated peer
  and dependency group.
- Support is the sum of
  `max(0, effective_trust) × adjusted_confidence × maliciousness`.
- Support of at least 0.85 can forward a blame to the existing blocking
  pipeline.
- Several peers repeating the same detector cannot raise this support.
- Old-format reports still work in the existing opinion calculation. They
  cannot earn credit for one detector and cannot count as separate support.
- New reports and blames belong to the network of the receiver. So the same
  private IPs on another network do not share their decision history.

### How peer reports affect alerts

- Incoming `P2P_REPORT` evidence keeps the reported IP, peer, severity and
  confidence so you can inspect them. It does not raise the accumulated
  threat score of the host and does not trigger an alert by itself.
- When Slips sees a flow with an IP that the peer network judged malicious,
  it records one `MALICIOUS_IP_FROM_P2P_NETWORK` evidence for that flow.
- Both kinds stay visible as evidence, but do not change the score Slips
  itself has for the reported IP.
- This keeps the opinion of the network separate from the local score that
  is used to judge reporters and to answer other peers.

What a report carries:

- the original evidence type and a short description of the detection
- the source and destination IPs
- the protocol and ports, when the sender has them
- the sending peer, reported IP, score, confidence, detection time and
  detector

How to read it:

- Example: the web shows **Unknown port — From P2P**, followed by what the
  peer detected.
- The reporting peer is not automatically the victim of the detection.
- A score of zero means the peer considers the reported IP benign.

#### The two diagrams in the detail pane

| Diagram | What it shows |
| --- | --- |
| **Network activity reported** | The original source on the left and the destination on the right, with their ports. |
| **Report delivery** | The reporting Slips sending its evidence to the receiving Slips. |

- A report about A does not mean A connected to the receiver, and the
  reporter is not automatically the destination.
- Detection time and message arrival time are shown separately.
- Evidence, Hosts, Alerts and the P2P activity inspector all use this view.
- Example: A can connect to the Wi-Fi address of B, while B reports the
  connection from its Ethernet address to C. Both addresses still belong
  to B.
- Unknown-port evidence means the sender did not recognize the destination
  service. It does not by itself prove an attack, or that the service was
  malicious.

Source and destination of a report:

- New senders include validated IPv4/IPv6 endpoints with their original
  source and destination roles.
- Missing endpoints are labelled as not supplied.
- For older `UNKNOWN_PORT` reports with the original standard description,
  the web can work out the destination and protocol from that text, and the
  source from the reported host, because that detector reports the connecting
  source. The web labels this clearly, and does not do it for other detection
  types.
- This display does not change the saved report and does not make up missing
  flow records.
- Restart the sending Slips to include endpoints in new reports. The diagram
  itself only needs a page refresh.

#### Where received reports show up

- The P2P tab shows the reported detection before the details of the report
  or request message.
- Selecting a report shows its detection descriptions first, then the peer
  information and the complete packet JSON.
- In Hosts and Evidence, received evidence appears under its original type
  with a **From P2P** label.
- A group with both local and received evidence says **Includes P2P**.
- A packet with several detections creates a separate evidence record for
  each detection. The P2P activity table still shows the one packet with all
  its detections.

Limits:

- A description has at most 1,024 characters per detection, and a packet has
  at most 16 detections.
- Raw flows, packet contents and analyst review notes are not included.
- A receiver accepts reports from older senders that only send the previous
  fields.
- When a type or description is missing, the web says it was not supplied.
  It does not guess an attack from the reputation score.

How received evidence is stored:

- Received evidence keeps its `P2P_REPORT` type in the original JSON. So it
  cannot become a local observation, raise the local score, or be shared back
  as a new local detection.
- The indexed type in the database, used for grouping and filtering in the
  web, holds the reported detection type.
- Opening an existing active database updates these index fields once, where
  the original type was saved. Evidence IDs and the original JSON are not
  changed.
- Web refreshes do not parse the whole report history again and again to
  find these types.
- The evidence-type selector in the whitelist editor keeps `P2P_REPORT` for
  received evidence, so existing rules for peer reports keep working.
- Showing **Unknown port — From P2P** does not turn that report into a local
  unknown-port observation.

After an upgrade:

- Restart the receiving Slips to load the new handling, and reload the web
  page.
- Sending peers also need the updated code and a restart to send
  descriptions and port details.
- Older saved reports can only show what was kept:
  - **Type unavailable** when the type was not saved or the original packet
    has expired.
  - **Type not supplied** when the packet is still there but has no type.

mDNS and the DNS TXT detector:

- The DNS high-entropy TXT detector ignores `.local` mDNS service discovery
  answers.
- Pigeon advertises encoded peer addresses in these local TXT records. Their
  entropy alone is not evidence of DNS tunneling.

## Logs

Slips contains a minimal log file for reports received by other peers and peer updates in
```output/p2p_reports.log```

- Routine received reports, peer requests and P2P message details go to the
  Slips log files. They do not fill the main terminal.
- Invalid peer messages and other P2P errors are still printed in the
  terminal.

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

The web **P2P Graph** tab connects reporting peers, reports about hosts, and
recipients.

- Filter and select a route to see its evidence, packet and reported network
  activity, or open the local evidence and alerts for that host.
- It shows the exchanges recorded by this Slips. Broadcasts are marked
  separately.
- See [the P2P part of the web interface docs](web_interface.md#p2p) for more
  about the P2P tab.
