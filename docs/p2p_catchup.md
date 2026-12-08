# Learning what happened while a peer was away

When Slips comes back to a network, **network catch-up** asks the connected
Slips peers for the warnings that it missed.

- It first gets the recent reports of malicious behavior and the corrections,
  and then a short history of incidents.
- It does not replay old accusations as new detections.
- To use it, enable local P2P as usual. Catch-up is on by default inside local
  P2P.

## Contents

- [What you need](#what-you-need)
- [What happens on return](#what-happens-on-return)
- [What is shared](#what-is-shared)
- [Investigating peer states using the web interface](#investigating-peer-states-using-the-web-interface)
- [Automatic protection](#automatic-protection)
- [Configuration](#configuration)
- [Web interface](#web-interface)

## What you need

- The receiving computer and every peer that answers need the updated Python
  code and a Pigeon (`p2p4slips`) build that includes commit `f5b44ba`
  ("Add signed bounded peer network catch-up transport") or any later commit.

## What happens on return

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

## What is shared

Peers share short summaries of detections. They do not share packet contents
or full flow records.

History records that Slips receives do not do any of the following:

- They do not raise the current score of a host.
- They do not train a model.
- They do not give trust credit to the peer that sent them.

## Investigating peer states using the web interface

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

## Automatic protection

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
  - At least two different authors listed in `protection.peer_ids` sen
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

## Configuration

- The settings are under `local_p2p.catch_up` in `config/slips.yaml`.
- Restart Slips to apply changes.
- These settings do not change capture or profiling.

| Parameter | Default | What it does and why |
| --- | --- | --- |
| `enabled` | `true` | Starts catch-up automatically when local P2P connects. `false` turns off requests and replies, and Slips no longer tells other peers that it supports catch-up. |
| `history_days` | `7` | Slips asks for and keeps at most this many days of incident history. Minimum 1, maximum 30. If the value is not a number, Slips uses the default. Raise it if Slips is often away for longer. A higher value uses more storage. |
| `protection.enabled` | `true` | Allows the checks in [Automatic protection](#automatic-protection) when a firewall worker is already running. `false` keeps the warnings and the history, but catch-up never asks for a block. |
| `protection.peer_ids` | `[]` | Authenticated author IDs that may support a block without a local confirmation. At least two authors, whose detections do not depend on each other, are needed. An empty list means that a local confirmation is always needed. A peer that forwards a record does not get the rights of its author. |

### Fixed limits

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

## Web interface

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

**P2P Graph**

- It includes the accepted catch-up deliveries and keeps the original author
  separate from the delivering peer.
- Forwarded copies do not add witnesses, raise host scores or give trus
  credit.
- The graph keeps only a limited number of messages, so older delivery edges
  can disappear from it. The saved incident summaries stay in catch-up.
