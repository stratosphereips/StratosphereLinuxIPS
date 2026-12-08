# Proposed P2P catch-up when returning to a network

**Status:** this is the original design proposal, not user documentation.

- For what was built, the settings, the protection rules and the limits, see
  [Learning what happened while a peer was away](p2p_catchup.md).
- This page keeps the reasons behind the design and the test scenarios that
  were proposed. Some parts here were proposed and may differ from what was
  built.

## Contents

- [Goal](#goal)
- [What Slips had before catch-up](#what-slips-had-before-catch-up)
- [Exchange on arrival](#exchange-on-arrival)
- [What is sent](#what-is-sent)
- [Recent warnings and priorities](#recent-warnings-and-priorities)
- [Protection and lying peers](#protection-and-lying-peers)
  - [Blocking](#blocking)
  - [Private and public IPs](#private-and-public-ips)
  - [More checks](#more-checks)
  - [What we reuse from libp2p](#what-we-reuse-from-libp2p)
- [Resource limits and where the work runs](#resource-limits-and-where-the-work-runs)
- [Web presentation](#web-presentation)
- [Delivery and test plan](#delivery-and-test-plan)

## Goal

When a Slips computer returns to a network:

- learn about recent attacks from the peers that stayed online
- deliver new warnings first, and keep useful history
- never let old or repeated reports become new reasons to block
- run in the P2P workers, without slowing down capture, parsing or profiling

## What Slips had before catch-up

- Pigeon discovers peers and uses authenticated libp2p Noise connections over
  TCP. Slips receives the authenticated peer identities and connection
  updates.
- Slips shares local detections and sends blames for alerts it generated
  itself. It can ask for an opinion about one IP, but it has no exchange for
  catching up when it arrives.
- `GoDirector.process_evaluation_score_confidence()` records incoming reports
  with the time they were received. Sending an old blame again through this
  path would lose its real age, and evidence and blocking would use the wrong
  time.
- `ReportValidator.get_local_opinion_of_target()` normally answers from local observations
  of the last hour. Older stored history is not a catch-up feed.
- The trust database merges older reports into score and count totals. These
  totals cannot give back single incidents, expiry or withdrawals.
- The existing agreement credits, detector dependency groups and analyst
  feedback should be reused. Replaying history must never earn agreement
  credit again.

Relevant code:

- `modules/p2p_trust/p2p_trust.py`
- `modules/p2p_trust/utils/go_director.py`
- `modules/p2p_trust/trust/report_validator.py`
- `modules/p2p_trust/trust/trustdb.py`
- `p2p4slips/peer/peer.go`

## Exchange on arrival

1. **Start.** Detect an authenticated peer connection on the monitored
   network. Start a catch-up session on first arrival, on restart, or on
   return to that network. A reconnect cooldown stops short connection
   failures from causing floods.
2. **Ask a few peers.** Ask up to three peers for short inventories. Known
   peers go first, with one place kept for a newly discovered peer when there
   is one. Transfer at most two pages at the same time, with one bandwidth
   limit shared by all peers.
3. **Current state first.** Ask for the current warnings and withdrawals
   first. Start processing the first page as soon as it arrives. Do not wait
   for all peers or for the history.
4. **Then history.** Fetch the missing incident summaries from the time away.
   A saved position avoids downloading the same records again. The receiver
   decides how far back to look, so a peer cannot choose an unlimited history
   window.
5. **Live reports keep working.** Pause history transfers when live work is
   waiting. Save the accepted progress and resume after an interruption.

How the exchange is addressed:

- It is sent only to the arriving peer. It is not broadcast again to the
  whole network.
- Peers agree on protocol support for inventory and page requests and replies.
- Peers without this support keep the existing live messages. They are shown
  as not able to provide catch-up, and they are not punished for it.

```mermaid
sequenceDiagram
    participant R as Returning computer
    participant P as Known network peers
    R->>P: Request current warnings and history coverage
    P-->>R: Fresh warnings, corrections and available coverage
    R->>R: Verify author, age, duplicates and trust
    R->>P: Request missing incident summaries in small pages
    P-->>R: Limited history with original observation times
    R->>R: Show history; evaluate eligible fresh warnings separately
```

An inventory contains:

- the snapshot identifier
- the original authors in it
- counts by priority
- the time range it covers, and the gaps where nothing was kept
- how to continue, and whether the result was cut short

Rules for pages:

- Pages follow a fixed order inside one snapshot, and a snapshot lives for a
  limited time.
- A lost or expired position asks for a new snapshot with the same limits. It
  never asks for an unlimited replay.
- A count or a signature does not prove that a lying sender told everything
  it knows.
- Always fetch the current state on return, even when the history position is
  up to date. A new expiry, correction or withdrawal can change the answer
  without a new attack.
- Lower-priority history gets a small reserved part of the transfer, so that
  ongoing live traffic cannot hide corrections forever.

## What is sent

Send short incident summaries. Do not send every evidence record or the flow
that triggered it.

- Group repeated local observations by network, target identity, behavior,
  protocol and destination service.
- Keep the victim or the affected service when known.
- Different behaviors stay separate. A changed target identity starts a new
  incident.
- Incident counts describe observations. They never multiply trust.

Each signed record contains:

- Original author peer ID and public-key identity, incident ID and revision.
- The network at the time of the observation, the target IP, and the verified
  host identity when there is one. Also the affected host and service, the
  source and destination roles, and the direction.
- Evidence type, detector identity and version, confidence, threat, and a
  short factual description. Links to the original local evidence and alert
  IDs when there are any.
- First and last malicious observation times, issue time, and expiry.
- State: observed, withdrawn or expired. An author can withdraw its own
  report after correcting a false positive. It cannot withdraw the report of
  another author.
- A signature that covers all these fields, with a signature domain that only
  Slips uses.

Times:

- Store the time of reception separately.
- Arrival, reconnection, forwarding or a new signature does not change the
  last observation time.
- Renewal needs new local evidence of the reported behavior. A normal
  connection, or a block that is still installed, does not prove that the
  attack continues.

Forwarded records:

- Keep the original signed bytes.
- Record both the original author and the delivering peer.
- Ten forwarding peers are still one source.
- Unknown authors can add history. A record forwarded by a trusted peer does
  not get the trust of that peer.
- If the author can be reached, ask it for its latest revision before a
  forwarded record is considered for blocking.

## Recent warnings and priorities

Proposed first policy, to be tested and made configurable:

| Class | Selection | What the receiver does |
| --- | --- | --- |
| Corrections | A new withdrawal or revision that affects a stored record or a block | Process quickly. Recompute only the decisions that this record supports. |
| Fresh warnings | Malicious behavior observed within 15 minutes | Show immediately. Can go on to more checks, with a stricter age limit for blocking. |
| Recent incidents | Last observed within 24 hours | Fetch high and critical first, then other relevant alerts. Warn, but do not block automatically from history. |
| Older history | Within seven days | Short summaries and counts, newest and most severe first. Details on demand. |
| Too old to act on | Older than what the receiver allows for acting | Keep as history while it is inside the kept period. Downloading it never makes it valid for acting again. |

About "fresh":

- "Fresh" means recently observed. It does not prove that the attack is still
  going on. The web must show the last observation time.
- Lower the confidence with age when calculating how much a report supports
  an action now. Do not change the saved original confidence or threat.
- The receiver's own expiry limit still applies, even if the sender claims a
  longer lifetime.
- Reject timestamps that are too far in the future. Records with clock
  problems are set aside and shown, and are never treated as fresh.

Example after a week away:

- The receiver learns that one host scanned the network yesterday, and that
  another host was seen exploiting SMB two minutes ago.
- The second warning is processed first.
- Thousands of old scan records become one incident summary for each author,
  behavior and target, with counts and the available details.
- An old report that was never resolved is shown as unresolved, not as still
  going on.

Missing history:

- If the requested week is longer than what peers kept, show the missing time
  range.
- No response, expired data, an empty inventory or a partial transfer does
  not mean the network was safe.

## Protection and lying peers

Catch-up storage is separate from the current local detection scores.
Received history does not:

- cross today's host alert threshold
- train benign behavior
- reward a peer
- enter the all-time score totals used for blocking

### Blocking

- One accepted peer report can show a warning immediately.
- Automatic protection needs a separate decision. It uses only fresh reports
  from the current network that were not withdrawn.
- Proposed rule for blocking:
  - high or critical behavior
  - confidence at least 0.9
  - last malicious observation within five minutes
  - and either a local confirmation that qualifies, or enough trusted
    agreement under the existing detector dependency rules of Slips
- Two unknown peer IDs, or two copies of the same detector output, are not
  enough by themselves.
- The existing whitelists and the blocking settings of the user apply.
  Catch-up does not turn on firewall blocking or ARP poisoning when they are
  disabled.

Block leases:

- A lease is a temporary block tied to one decision. The receiver owns it. It
  ends unless new support renews it.
- Use short leases, five minutes at first.
- Renew a lease only from new observations that qualify.
- On expiry or withdrawal, compute the support again. Release only the lease
  that this decision owns, and keep manual or local blocks that are not
  related.
- Until lease ownership and support tracking exist, catch-up should warn and
  keep history, without automatic blocking.

### Private and public IPs

- A private IP may have been given to another device during the absence.
- Old reports about a private IP stay tied to their original network and to
  the host identity that was observed.
- Use the identity of a neighbor that was observed directly and verified,
  when there is one. Never use the gateway MAC of a routed packet.
- An old IP alone is not enough to know which device has it today, so it
  cannot be used for blocking.
- Fresh reports about public IPs also need an expiry, because public
  addresses can change owners.

### More checks

- **Signatures and replies**
  - Verify the signature of the author and tie public keys to peer IDs.
  - Tie inventory and page replies to the authenticated requester, a random
    request nonce, the network, and the expected snapshot.
  - Check the schema, lengths, times and quotas before accepting records.
- **Duplicates and replays**
  - Keep one signed revision per author and incident.
  - Keep the data used to reject replays, and the withdrawal records, for at
    least the whole time window in which a replay would be accepted, plus a
    margin for clock differences.
  - Save the revision and sequence state across restarts. A lost journal
    needs an explicit new generation and a full new exchange of state. A new
    generation does not give new trust.
- **Network identity**
  - A network fingerprint says which network a record belongs to. The gateway
    MAC and subnet do not prove that the network is the real one.
  - Known peer identities help to recognize a network on return. Managed
    installations can configure an explicit network identity and a list of
    approved peers.
  - A match that is not clear cannot be used to block from history.
- **Several peers**
  - Ask several peers. Prefer peers known from before, but do not let the
    first one that answers decide the whole picture.
  - Keep disagreements and signed revisions that contradict each other, so
    they can be inspected.
  - Silence is not a benign vote. A peer saying "resolved" does not withdraw
    the report of another source.
- **Who sent it is not whether it is true**
  - Keep the authentication of the connection separate from trust in the
    content. A signature proves who wrote a record, not that it is true.
  - Many new peer IDs can belong to one attacker.
  - Strong automatic blocking against coordinated fake identities needs
    approved (pinned) peers or a local check. Open discovery alone cannot
    give that.
- **Rate limits**
  - Limit by authenticated peer, by connection and in total. Count invalid
    signatures and repeated reconnects too.
  - Limits per IP alone do not work on networks where peers share an address.
  - Bad or new peers must not use up all the processing or storage before
    known peers.

### What we reuse from libp2p

- Use the signed-envelope design of libp2p. Do not create a new signature
  format. Its
  [signed envelope specification](https://github.com/libp2p/specs/blob/master/RFC/0002-signed-envelopes.md)
  defines how to verify the key of the author and how to keep signature
  domains separate.
- The libp2p
  [security considerations](https://libp2p.io/docs/security-considerations/)
  separate authentication from authorization and explain the fake-identity
  problem.
- Its
  [Gossipsub security specification](https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.1.md)
  has useful examples for inventories with a maximum size, limited resending
  and using different peers.
- Pigeon currently uses direct streams. Following these ideas does not need
  replacing it with Gossipsub.

## Resource limits and where the work runs

Proposed starting limits. They are not measured performance promises.

In what was built, only `enabled` and `history_days` from this table are
settings. The other limits are fixed in the code, see
[the fixed limits](p2p_catchup.md#fixed-limits).

| Setting under proposed `local_p2p.catch_up` | First value and purpose |
| --- | --- |
| `enabled` | true when local P2P is enabled. Catch up automatically. |
| `fresh_minutes` | 15. Which warnings count as recently observed and go first. |
| `recent_hours` | 24. Send the details of recent incidents earlier. |
| `history_days` | 7. Limits the default time away that is covered and how long history is kept. |
| `max_peers` | 3. Compare peers without asking the whole network at once. |
| `parallel_pages` | 2. Limit the transfer and verification work done at the same time. |
| `page_records` | 50. Maximum records in a page, before the byte limit is applied. |
| `page_bytes` | 65536 decoded bytes. Reject pages that are too big before allocating memory or decoding. |
| `record_bytes` | 8192. Maximum size of a signed record, including its text and details about the detection. |
| `transfer_kib_per_second` | 64 in total. Keep catch-up from using most of the network or CPU. |
| `initial_transfer_mib` | 2. Stop the automatic history transfer at a limit that is shown and can be resumed. |
| `max_records` | 10000 in total for all kept networks. Stop the records from growing forever. |
| `max_store_mib` | 64. Maximum size of the catch-up store, including replay and withdrawal state. |
| `reconnect_cooldown_seconds` | 60. Avoid full exchanges when a connection keeps dropping. |

Sharing the limits:

- Give each peer a part of these limits, inside the totals.
- Process small batches and let other work run between them.
- When storage fills, first replace old revisions with their newer ones and
  remove old history. Keep withdrawals and replay protection before optional
  history.
- If the needed state does not fit, refuse more records and show that the
  history is partial. Do not forget the protection and then accept an old
  replay.

Storage:

- Keep a size-limited journal of incidents and transfers in the permanent P2P
  runtime directory. A restart or a new output folder then does not lose the
  position for the network.
- Index by network, priority, observation time, and author and revision.
- Do not scan detection archives on every join. Do not add lookups for each
  flow to the core.
- Build the summaries in the P2P worker, from the existing local evidence and
  alert notifications.
- A detector that needs to renew an incident that continues can send a small
  update from its own worker. Normal packet traffic cannot renew it
  automatically.

Pigeon:

- Pigeon must limit the size on the wire and set read deadlines before its
  current newline-based buffering.
- Limit the encoded size as well as the decoded size. Do not allow compressed
  catch-up data at first.
- Python checks happen too late to protect a Go stream reader that has no
  size limit.
- Catch-up queues must not delay live P2P messages, and must not keep
  unlimited state in Redis.

## Web presentation

Add a **Network catch-up** section inside P2P with:

- **State:** connecting, receiving current warnings, receiving history, up to
  date with the peers that answered, partial, unsupported, or no peers
  available.
- **Progress:** arrival time, requested time range, verified time range that
  is available, peers used, counts, bytes, last progress, and a cancel/resume
  or load-more action. "Up to date" never promises that every attack on the
  network is known.
- **Fresh warnings above historical incidents.** Rows show source, target,
  behavior, affected host and service, threat, original confidence, last
  observed, received, expiry, author count, and the action taken with its
  reason.
- **Separate badges** for received during catch-up, forwarded, expired,
  disputed and withdrawn. Keep both the author and the delivering peer.
- **One small diagram** of who observed and reported what, and to whom. P2P
  Graph can filter catch-up traffic and expand a batch into its incident
  summaries. Forwarding edges do not become more witnesses.
- **History shown apart** from today's local evidence and alert counts. A
  warning that becomes current P2P evidence links to the original signed
  record and keeps both the detection time and the time of reception.

Privacy:

- Do not send the packet contents or full flow records that triggered a
  detection by default. This keeps the transfer small and stops catch-up
  from becoming bulk sharing of captures.
- Only authenticated peers that the local sharing policy accepts can ask for
  inventories or history.

## Delivery and test plan

Steps:

1. Add size-limited incident storage, original timestamps, expiry and
   withdrawals. Test these without network transfers.
2. Add the catch-up exchange sent only to the arriving peer: agreed protocol
   support, size-limited framing, signed authors, inventories, pages in a
   fixed order, progress that can be resumed, and compatibility with older
   peers.
3. Add the P2P web progress, coverage, history and graph integration. Ship
   the warning and history behavior before allowing catch-up to block.
4. Add fresh agreement between detectors, target-identity checks and owned
   block leases. Enable automatic protection only after these checks pass.

Scenarios to test:

- **Time away:** a return after minutes and after a week.
- **Peers:** no peers, one known peer, many peers, old or unsupported peers,
  several peers returning at the same time.
- **Networks and addresses:** changing networks with the same private ranges,
  DHCP giving an IP to another device.
- **Interruptions:** restart and lost positions, packet loss, slow streams,
  partial transfer recovery, author offline with signed forwarded records.
- **Corrections:** false-positive withdrawal, reports that contradict each
  other.
- **Attacks:** fake identities, replay and going back to an older revision,
  changed signatures, forged future times, frames that are too big, floods of
  new incident IDs.
- **Limits:** gaps in the kept history, storage full.

What to verify:

- Catch-up and replay cannot, again and again, raise trust or the current
  host score.
- They cannot renew an expired record, get around a whitelist, turn on
  disabled blocking, or remove a block that is not related.
- Measure capture throughput, queue sizes and memory during a large catch-up
  made on purpose, on Linux, macOS and Raspberry Pi.
- Set a measurable limit for the acceptable loss of throughput before
  enabling the feature. The design does not claim zero overhead before it is
  measured.
