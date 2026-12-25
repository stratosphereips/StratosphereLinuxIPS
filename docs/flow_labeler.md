# Flow labeler

The `flow_labeler` module labels every conn flow and ARP record Slips stores as
malicious or benign, using Slips' own alerts. Modules that learn from traffic
can train on these labels when the traffic has no ground truth, for example on
a live interface.

The module is disabled by default. To enable it, set `enabled: true` in the
`flow_labeler` section of `config/slips.yaml`.

**Contents**

- [How a window is labeled](#how-a-window-is-labeled)
- [Where the labels are stored](#where-the-labels-are-stored)
- [Reading the labels](#reading-the-labels)
- [Labels vs ground truth](#labels-vs-ground-truth)
- [Settings](#settings)
- [Limits](#limits)


## How a window is labeled

- Time is split into windows of `window_seconds` (5 minutes by default),
  starting when the module starts.
- A window holds the flows Slips stored in its database during it.
- A flow is malicious when the evidence of an alert cites its uid. Every other
  flow of the window is benign.
- IP addresses are never used, so an alert labels only the flows its evidence
  cites, not everything its IP did.
- Alerts can come late, so a window is labeled only after `wait_windows` more
  windows have ended.
- Alerts raised from `lookback_windows` windows before the window started until
  the moment it is labeled are used. The earlier ones are needed because Zeek
  writes a connection when it ends, so an alert can cite a flow before Slips
  stores it.
- Evidence from the modules in `ignored_modules` never labels a flow. List a
  module there when it learns from these labels and also raises evidence, so it
  never learns from its own detections.

For example, with the defaults the flows stored between 10:00 and 10:05 are
labeled at 10:10, using the alerts raised between 09:55 and 10:10.


## Where the labels are stored

- In the `alert_labels` table of `<output_dir>/databases/flows.sqlite`, one row
  per flow: its `uid`, its `label` (`malicious` or `benign`) and the
  `window_end` of its window.
- They are kept apart from the ground truth that labeled datasets bring
  (`ground_truth_label`), so a module never mistakes one for the other.
- A label is deleted together with its flow, when flow retention deletes the
  flow, and never earlier. See [How Slips forgets the past](data_retention.md).


## Reading the labels

After each window is labeled, the module publishes a message in the
`new_window_flows_labeled` channel:

```json
{"window_start": 1796810400.0, "window_end": 1796810700.0, "malicious": 41, "benign": 3079}
```

A module that subscribed to this channel then reads that window's flows with
their labels:

```python
if message := self.get_msg("new_window_flows_labeled"):
    window = json.loads(message["data"])
    for flow, label in self.db.get_alert_labeled_flows(window["window_end"]):
        flow = self.classifier.convert_to_flow_obj(flow)
```


## Labels vs ground truth

To show how good the labels are, the module compares them with the ground truth
of the flows, when there is one. It writes one line per window to
`<output_dir>/flow_labeler/alert_labels_vs_ground_truth.log`:

```
2026/12/09 10:00:00 - 2026/12/09 10:05:00 | malicious 41 | benign 3079 | with ground truth 3120 | TP 38 FP 3 TN 3070 FN 9 | precision 0.927 recall 0.809 F1 0.864
```

- The ground truth of a flow is its label in a labeled Zeek file. The `label`
  setting of the `parameters` section is not used, because it applies to every
  flow, also on a live interface where nothing is known about the traffic.
- Malicious is the positive class: TP is a malicious flow labeled malicious.
- Flows without a ground truth, or with one that is neither benign nor
  malicious (for example `Background`), are not compared.
- When no flow has a ground truth, for example on a live interface, the line
  ends after the number of flows with ground truth.


## Settings

All settings are in the `flow_labeler` section of `config/slips.yaml`.

| Setting | Default | What it does |
|---|---|---|
| `enabled` | `false` | Runs the module. |
| `window_seconds` | `300` | Length of a window, in seconds. |
| `wait_windows` | `1` | How many more windows to wait for late alerts before a window is labeled. |
| `lookback_windows` | `1` | How many windows before a flow's window an alert can be raised and still label it. |
| `ignored_modules` | `[federated_nn_detector]` | Modules whose evidence never labels a flow. `federated_nn_detector` learns from these labels. |


## Limits

- Flows stored before the module started, and the windows not labeled yet when
  Slips stops, get no labels, except in the flow retention case below.
- Some detections cite only a sample of their flows, so the rest are labeled
  benign. For example, port scan and ARP scan evidence cite at most 20 flows
  each.
- Keep `(wait_windows + 1) × window_seconds` well below
  `size_min_age_minutes` of `flow_retention` (60 minutes). Above it, flow
  retention may delete flows of a full database before they are labeled.
- Flow retention judges a flow's age by its start time, so it can delete a very
  long connection right after Slips stores it. If that was the newest flow, the
  database gives its row number to the next flow, and the labeler can miss that
  flow. When no flow comes before the window ends, the labeler instead labels
  the unlabeled flows still stored, also those stored before it started. This
  only happens in very quiet networks.
- The windows follow the clock, not the flow timestamps. Slips reads a pcap or
  a Zeek file much faster than real time, so all of its flows land in a few
  windows, and most of its alerts come after those windows are labeled. The
  labels of a file are therefore mostly benign. The module is meant for live
  traffic.
