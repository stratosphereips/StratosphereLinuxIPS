# Learning what happened while a peer was away

When Slips comes back to a network, **network catch-up** asks the connected
Slips peers for the warnings it missed.

- It gets recent malicious observations and corrections first, then a short
  history of incidents.
- It does not replay old blames as new detections.
- Enable local P2P as usual. Catch-up is on by default inside local P2P.

## Contents

- [What you need](#what-you-need)
- [What happens on return](#what-happens-on-return)
- [What is shared](#what-is-shared)
- [Recent warnings, history and corrections](#recent-warnings-history-and-corrections)
- [Automatic protection](#automatic-protection)
- [Configuration](#configuration)
- [Web interface](#web-interface)
- [Files and processing limits](#files-and-processing-limits)
- [How it was tested](#how-it-was-tested)

## What you need

- The receiving computer and every peer that answers need the updated Python
  code and the updated Pigeon submodule.
- Pigeon says in its hello message that it supports catch-up. Transfers use
  the separate `/slips/1.0/catchup/1` stream protocol.
- Older peers keep exchanging the usual live reports. They are shown as not
  supporting catch-up.
- Slips checks the installed Pigeon binary for `-catchup-version` and rebuilds
  it when needed. If the build fails, Slips turns catch-up off and keeps the
  usual live P2P running.

## What happens on return

1. **Check the peer and the network.**
   - Slips authenticates the peer.
   - It identifies the monitored network by the router MAC **and** the subnet.
   - Unknown or disconnected networks do not start an exchange. A known
     private address range alone is not enough.
2. **Ask for current warnings and withdrawals.**
   - Slips asks up to three peers that support catch-up.
   - The original author signs each incident record. A peer that forwards a
     record cannot change the signed content, and does not count as one more
     witness.
3. **Fetch history in small pages.**
   - Recent incidents come before older ones.
   - Inside each period, higher threat levels come before lower ones.
   - Withdrawals come first.
   - The sender answers from a fixed snapshot, so new detections that arrive
     in the middle do not make a page skip records.
4. **Remember where it stopped.**
   - Slips saves its position for each peer and network.
   - On a later return, it asks for the current state again and fetches only
     the history records that changed.
   - Short disconnects wait for the configured cooldown.
   - If the snapshot expired or the sender's journal changed, that transfer
     starts again, with the same size limits.

## What is shared

Peers share short summaries of detections. Packet contents and full flow
records are not shared.

How a summary is built:

- One summary joins the repeated observations of the same source, behavior and
  service on one network.
- A known change of the source MAC starts a separate summary.
- Different protocols, ports and behaviors stay in separate summaries.
- A summary keeps the first and last observation times and the number of
  observations. The number is only extra information, it does not count as
  extra votes.
- A sending peer keeps only its latest revision of each summary.

What received history does not do:

- The incident journal is separate from the evidence database of the run.
- **Received historical records do not raise current host scores, do not train
  a model, and do not earn peer agreement credit.**
- The original observation times, expiry and confidence stay the same when a
  record is received again or forwarded.

## Recent warnings, history and corrections

**Recently observed**

- By default, "recently observed" means the malicious behavior was seen in
  the last 15 minutes.
- This is the time of the last observation. It does not prove the attack is
  still going on.
- A peer can renew a summary only when it sees new local malicious evidence.
  Forwarding the summary, reconnecting, or keeping an old block does not renew
  it.

**History**

- The default history window is seven days.
- An expired warning stays in the history inside that window, but it cannot
  be used to ask for protection.
- After a week away, Slips first gets the newest warnings, then the incident
  summaries for the part of the week that peers still have.
- Slips stops at the transfer and storage limits and shows that the history is
  partial.
- No answer, or an empty history, does not mean the network was safe.

**Corrections (withdrawals)**

- When an analyst marks the supporting local evidence as false positive,
  expected behavior, true negative or conflicting, the author sends a newer
  revision marked as withdrawn during catch-up.
- Only the original author can withdraw its own report.
- Receivers keep the withdrawal and reject older revisions.
- Slips keeps the withdrawals, and the list of revisions it already saw, for
  the whole accepted history window plus a margin for clock differences. It
  does not drop them to make room for more reports.

**What was collected before the upgrade**

- The journal starts collecting when this feature is first used.
- Old feedback databases that do not have the router and subnet of the network
  are not assigned to the current network.
- The web shows when collection started, so you can see that there is nothing
  from before the upgrade.
- Existing captures and detection archives are not scanned when Slips joins a
  network.

## Automatic protection

Catch-up can ask for a **temporary firewall block** when firewall blocking is
already running. It never turns blocking on by itself and never asks for ARP
poisoning.

With the default settings, all of these must be true:

| Check | What is required |
| --- | --- |
| The reports | Not expired, threat level high or critical, original confidence at least 0.9, and the malicious behavior was seen at most five minutes ago. |
| Who confirms | Either a recent local confirmation by a signature, integrity or honeypot detection with maliciousness at least 0.8 and confidence at least 0.9, **or** at least two listed author peer IDs (see `protection.peer_ids`) whose detections do not depend on each other. Copies of a report and several versions of the same rule do not count as separate detections. |
| Private target | The local MAC that the report author saw directly must match the MAC this Slips sees now for that IP. The gateway MAC of a routed packet, or an old private IP alone, does not tell who has that IP today. |
| Never blocked | This computer and the current router. The blocking-only whitelist of the firewall and the normal blocking settings still apply. |

Who can support a block:

- The default list of peer IDs is empty. So discovering a peer, or a peer
  that communicates well, is not enough to block without a local confirmation.
- One accepted peer can still give you visible warnings and history.

How long a block lasts and who owns it:

- A block lasts at most five minutes. It is shorter when the supporting
  observations are older.
- The firewall saves who owns the block and when it expires, in its existing
  saved unblock schedule.
- A local or manual Slips block wins. Catch-up cannot take it over.
- A withdrawal, or leaving the network, asks to remove only the block that
  this catch-up decision owns. Other blocks stay.
- The firewall worker removes expired blocks even if P2P stops.
- A normal shutdown removes the rules that catch-up owns.
- If the whole Slips process is killed, the saved expiry is applied when the
  firewall worker starts again. Kernel rules do not expire by themselves while
  Slips is not running.
- At most 32 catch-up protection requests can be active on one network.

Limits of trust:

- A signature proves who sent a report. It does not prove the report is true.
- Several newly discovered peer IDs can belong to one attacker.
- Listing a peer in `protection.peer_ids` is your decision to trust it. Listed
  authors that work together can still lie.
- Leave the list empty to always require a local confirmation.

## Configuration

- The settings are under `local_p2p.catch_up` in `config/slips.yaml`.
- Restart Slips to apply changes.
- These settings do not change capture or profiling.
- Number settings have a minimum of 1. A value that is not a number uses the
  default.

| Parameter | Default | What it does and why |
| --- | --- | --- |
| `enabled` | `true` | Start catch-up automatically when local P2P connects. `false` turns off requests, replies, and telling other peers that catch-up is supported. |
| `fresh_minutes` | `15` | How old the last malicious observation can be for a warning to be sent in the first group. A higher value shows older warnings early. It does not change the separate five-minute limit for protection. |
| `recent_hours` | `24` | Incidents from this many hours are sent before older history. This only sets the order of the transfer. It is not model training and not how long a block lasts. |
| `history_days` | `7` | Ask for and keep at most this many days of incident history. Maximum 30. Raise it for longer absences. It uses more storage. |
| `max_peers` | `3` | Maximum number of peers to ask. Peers that support catch-up are picked before peers that do not. More peers cover more, and cost more transfer work. Maximum 16. |
| `parallel_pages` | `2` | Maximum number of page requests waiting for an answer at the same time. Lower it on a small computer. Maximum 4. |
| `page_records` | `50` | Maximum records in one page. The byte limit can end a page earlier. Smaller pages let live P2P work run between pages. Maximum 50. |
| `page_bytes` | `65536` | Maximum size of one decoded page, including the signatures. Values below 32768 become 32768 and values above 65536 become 65536. Pigeon (Go) also limits the encoded page before it reads it into memory. |
| `record_bytes` | `8192` | Maximum size of one signed incident. This limits the descriptions and other details a peer can send. Maximum 8192. |
| `transfer_kib_per_second` | `64` | Outgoing transfer limit in KiB per second, shared by all peers. A short burst of a few pages is allowed. Lower it to reduce catch-up traffic. |
| `initial_transfer_mib` | `2` | How many MiB of history to download automatically from each peer. When it is reached the history is marked partial. Resume allows the same amount again. |
| `max_records` | `10000` | Maximum incident summaries kept, for all networks together. Maximum 100000. One author can only use a part of it. A new revision replaces its older record. When it is full, new records are refused. Slips does not drop the list of revisions it already saw to make room. |
| `max_store_mib` | `64` | Maximum size of the incident journal before new incidents are refused. Maximum 512. New revisions of stored incidents and removal of expired ones still work. Leave a little room for the SQLite WAL file and the transfer state. |
| `reconnect_cooldown_seconds` | `60` | Wait this long before another automatic exchange after a short reconnect. This stops a connection that keeps dropping from causing full downloads again and again. |
| `protection.enabled` | `true` | Allow the checks in [Automatic protection](#automatic-protection) when a firewall worker is already running. `false` keeps warnings and history, and catch-up never asks for a block. |
| `protection.peer_ids` | `[]` | Authenticated author IDs that are allowed to support a block without a local confirmation. At least two authors with detections that do not depend on each other are needed. Empty means a local confirmation is always needed. A peer that forwards a record does not get the rights of its author. |

## Web interface

**Peer labels**

- A label shows the IP address when known and a short peer ID, for example
  `192.168.1.170 · QmejkJgt…3GTWQu`.
- Hover to see the full ID. The expandable JSON and **Copy JSON** keep the
  full IDs.
- This is the same for progress, requests, replies, and the details of the
  original author and the forwarding peer.

**P2P → Network catch-up**

- For each peer it shows: progress, accepted and skipped records, bytes
  transferred, when collection started, and whether the history is partial or
  the peer does not support catch-up.
- **Continue catch-up** asks for one more transfer of the same limited size
  after a timeout or a transfer limit.
- **Check again** asks a peer that already finished for newer summaries.
- A request first shows **Queued**, then **Receiving** when the worker starts
  it.
- Offline peers cannot answer until they reconnect.
- The action uses `POST /api/p2p-catchup/resume` with
  `{"peer": "full-peer-id"}`. A GET does not change the transfer state.
- A failed request is shown next to the action. It does not mark the whole
  dashboard as unavailable.

**Layout**

- The transfer table has separate columns for peer identity, progress,
  accepted and skipped counts, received bytes and actions.
- Section titles and column headers have different styles, and tables scroll
  inside their sections.
- An empty **Requests and replies** section stays collapsed. A new exchange
  opens it automatically.
- **How catch-up works** explains local summaries and received history once,
  so it is not repeated in each row.

**Requests and replies**

- Lists the incoming and outgoing catch-up messages of the current run and
  network: who asked, whether they asked for recent warnings or history, and
  how many records each reply had.
- Click a reply to see the hosts, behaviors and original authors it carried.
- Click a request to see its history start and request ID.
- Outgoing messages are labelled as queued to Pigeon, because being queued
  does not prove they were delivered. A received reply proves the peer
  answered.
- The list uses the newest 100 catch-up messages that are still in the
  existing 1,000-message P2P activity log.

**Your own summaries**

- Your own detection summaries are shown as **local summaries available to
  share**.
- Storing them does not send them, and the time they were stored is not a
  time of reception.
- They do not appear in **Incidents received from peers**.
- With no connected peers and no exchanges, the panel says so. It does not
  suggest that a transfer happened.

**Incidents received from peers**

- The table separates recently observed, historical or expired, and withdrawn
  records.
- It shows original confidence, last observed, author and delivering peer.
- Columns can be sorted.
- Click a row to see:
  - the source and the affected host and service
  - the path from the author, to the forwarding peer, to this Slips
  - the original times and the time it was received
  - expandable JSON with **Copy JSON**
- Temporary firewall decisions are labelled as requests with an expiry. They
  are not proof that the rule was installed.

**P2P Graph**

- Includes the accepted catch-up deliveries, and keeps the original author
  separate from the delivering peer.
- Forwarded copies do not add witnesses, host score or trust credit.
- The graph has a limited message history, so older delivery edges can
  disappear from it. The saved incident summaries stay in catch-up.

## Files and processing limits

| What | Details |
| --- | --- |
| Journal file | `<parameters.permanent_dir>/p2p_trust_runtime/catchup.sqlite` |
| What it holds | Indexed incident revisions, short-lived snapshots, the transfer state for each network and peer, and the protection decisions that catch-up owns. |
| How long it lives | It is kept when the output folder changes and when Slips restarts. |
| Signature check | Pigeon checks the signature of the original author. It uses the libp2p signed-envelope format with a signature domain that only Slips uses. |
| Checks in Pigeon | Limits on encoded and decoded page size, read deadlines, and limits on signature checks per peer and in total. |
| Checks in Python | Network, request nonce, position in the snapshot, record size, original times, expiry and revision, all before a record is accepted. |
| Size limits | Transfers, queues, snapshots, peer state and storage all have a maximum size. Expired data is removed in small batches. |
| Where the work runs | In the P2P and firewall workers. Nothing new is looked up, waited for or called for each flow in the core. |

The original design, with more attack scenarios, is in
[p2p_catchup_plan.md](p2p_catchup_plan.md).

## How it was tested

Test with real Pigeon processes, 29 October 2026:

- A Mac and both StratoGuest RPis (`strato-slips-1` and `strato-slips-2`)
  exchanged signed records. Each used a separate test Redis.
- Each RPi supplied a recent observation, a two-day-old observation and a
  withdrawal. The Mac received all six.
- The Mac then disconnected, and came back after two more incidents were
  added. It kept the first six without duplicates and received the two new
  ones.
- Forwarded records kept their original author.
- Both final transfers completed.
- The test processes were removed without stopping the live captures that
  were already running, and without changing their configurations and
  whitelists.

Automated tests:

- The Python tests chosen for this feature passed (965 tests).
- The browser test covered incident states, sorting, original author versus
  forwarding peer, transfer resume and **Copy JSON**.
- The Go tests covered forged signatures, forwarding, page size limits and
  telling peers that catch-up is supported.
- The tests use made-up incident records. They do not measure detection
  accuracy or the speed of a full capture.
