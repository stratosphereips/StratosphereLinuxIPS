# Federated NN detector

The `federated_nn_detector` learns to tell malicious flows from benign ones
from the labels the [flow labeler](flow_labeler.md) gives each window, together
with the other Slips peers it meets over local P2P. Every peer trains a small
neural network on its own traffic, and the peers send each other what they
learned. A peer whose own detections see little can then still recognize what
its peers saw. The module sets evidence for the flows the merged model of all
peers finds malicious.

The module runs when the flow labeler and local P2P are both on: set
`enabled: true` in the `flow_labeler` section and `use_p2p: true` in the
`local_p2p` section of `config/slips.yaml`, and run Slips on an interface. To
turn it off while they are on, add `federated_nn_detector` to
`modules: disable`.

**Contents**

- [How it learns](#how-it-learns)
- [The model](#the-model)
- [Merge rules](#merge-rules)
- [Evidence](#evidence)
- [Comparing the models with the ground truth](#comparing-the-models-with-the-ground-truth)
- [Settings](#settings)
- [Limits](#limits)


## How it learns

Each time the flow labeler announces a labeled window, the module:

1. Reads the window's conn flows and ARP records with their labels.
2. Trains its local model, when the window has both malicious and benign
   flows. It keeps all flows of the smaller class and as many flows of the
   other, picked at random, so both classes count the same. Then it trains
   `local_training_epochs` steps and fine-tunes `finetune_epochs` more. A
   window with one label is not trained on.
3. Sends its model to the peers, as it was before the fine-tune.
4. Merges its model with the latest model of every peer, using the
   `merge_rule`, and fine-tunes the merged model on the kept flows when the
   window was trained on. Models that never trained are not merged, see
   [Evidence](#evidence).

The merged model checks every conn flow and ARP record Slips reads until the
next window, then it is thrown away and merged again. The local model never
takes the merged one, so it only ever learns from this peer's traffic. Windows
the local model wasn't trained on are still merged, so a peer that only sees
benign traffic still gets its peers' models.


## The model

- **Input**: 18 features of a conn flow or an ARP record, such as ports,
  packets, bytes, protocol and duration. They are scaled with a global scaler
  in `modules/federated_nn_detector/artifacts/global_scaler.json`, fit once on
  the published [security datasets for testing](https://github.com/stratosphereips/security-datasets-for-testing).
  Every peer scales the same way, so a flow means the same to every model.
- **Network**: a fixed random projection to 256 numbers with a LeakyReLU, a
  hidden layer of 16 units with a ReLU, and an output of 2 (benign,
  malicious). The projection is in `artifacts/random_projection.npy` and never
  learns. The hidden and the output layer learn, and they are what peers send
  each other.
- **Training**: one AdamW step per epoch on the whole batch. Every peer starts
  from the same weights, because averaging models that started apart doesn't
  work.


## Merge rules

| `merge_rule` | How the models are combined |
|---|---|
| `average` | The average of our model and every peer's model. |
| `proximity` | Each layer of each model weighs more the closer it is to ours. |
| `distance_weighted` | Our model keeps half. The peers share the other half in proportion to how far their models are from ours. |
| `trust_weighted` | Our model weighs 1 and each peer's model weighs `(trust + 1) / 2`, where trust is what `p2p_trust` computes for the peer, between -0.5 and 0.85. Peers with no trust yet are left out, as if they had sent no model. |


## Evidence

Only the merged model checks flows, never the local one. For each flow the
merged model finds malicious, except Slips' own P2P connections, the module sets
a `FEDERATED_NN_MALICIOUS_FLOW` evidence: threat level low, confidence 0.1, with
the flow's source IP as the attacker.

A model that never trained predicts nothing, so it is never merged: peers whose
model never trained are left out, as if they had sent no model, and while our
own model never trained, the average of the peers' models stands in for it.
There is no merged model, and nothing is checked, until a peer has sent a model
that trained. A Slips without such peers sets no evidence.

`config/slips.yaml` lists `federated_nn_detector` in the flow labeler's
`ignored_modules`, so the module's own evidence never labels a flow it learns
from. Keep it there. Its evidence still adds to the hosts' scores, so it can
help raise an alert whose other evidence labels flows.


## Comparing the models with the ground truth

For each window, the module writes one line to
`federated_nn_detector/models_vs_ground_truth.log` in the output directory. The
local and the merged model are scored on the window's flows before they train
on them, against the ground truth of labeled datasets. A model that never
trained, or a merged model that doesn't exist, shows as `none`. Flows without a
ground truth are not counted, so on live traffic the line ends with
`with ground truth 0`. For example:

```
2026/12/09 10:00:00 - 2026/12/09 10:05:00 | malicious 41 | benign 3079 | trained on 82 flows | merged with 2 peers | with ground truth 3120 | local TP 40 FP 6 TN 3067 FN 7 F1 0.860 | merged TP 43 FP 4 TN 3069 FN 4 F1 0.915
```


## Settings

In the `federated_nn_detector` section of `config/slips.yaml`.

| Setting | Default | Meaning |
|---|---|---|
| `merge_rule` | `average` | How our model and the peers' models are combined, see [Merge rules](#merge-rules). |
| `learning_rate` | `0.015` | How fast the models learn. |
| `local_training_epochs` | `15` | Training steps on each window's flows. |
| `finetune_epochs` | `5` | Extra steps that fit our model and the merged model to our own flows. 0 turns them off. |


## Limits

- The models live in memory. When Slips restarts, they start over.
- A peer keeps the latest model of every peer it heard from, also after that
  peer leaves the network.
- Any peer's model that trained and has the right shape is merged, so one peer
  can skew or take over the merged model, and with it this module's evidence.
  No merge rule prevents it: `trust_weighted` only lowers a distrusted peer's
  weight, and while our model never trained, a lone trained peer's model is
  the merged model whatever its trust.
- The labels come from Slips' alerts, so the module learns what Slips and its
  peers detect, including their mistakes.
- The module works on the flow labeler's windows, so the labeler's limits
  apply too. It is meant for live traffic.
