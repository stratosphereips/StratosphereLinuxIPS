# HTTPS Anomaly Detection Module

This document describes how the `https_anomaly_detector` module detects anomalies from TLS/HTTPS traffic in Slips.

![HTTPS anomaly detection example](images/Slips-AD-example.png)

## Goal

Detect unusual HTTPS behavior per host, using:

- Hourly behavior changes (volume and novelty patterns).
- Flow-level deviations (for known servers).
- Adaptive baselines that update over time, with poisoning resistance.

## Input data used

The module subscribes to SSL/TLS events and reads related connection metadata from DB for the same UID.

Main fields used:

- SSL: `uid`, destination IP, `server_name` (SNI), `ja3`, `ja3s`, `dport`, `sport`
- Conn (correlated): destination IP, total bytes, timing info

Connections matching an evidence whitelist rule for Anomalous Flow are
excluded from this detector's hourly counts, linked flows, and baseline.
Other connections in the same hour are still evaluated. Evidence rules
leave captured traffic available in the flow history.

## Traffic-time logic

All detection windows are based on **traffic timestamps** (packet/log time), not wall clock time.

This keeps behavior consistent for:

- live interface capture,
- live Zeek folder input,
- offline PCAP,
- offline Zeek logs.

## Features

The module computes per-host hourly features:

- `ssl_flows`: number of SSL flows in the hour.
- `unique_servers`: number of distinct destination servers.
- `new_servers`: number of servers not seen before for that host.
- `ja3_changes`: number of new JA3 variants seen per server in the hour.
- `known_server_avg_bytes`: mean bytes for flows to already-known servers.

Flow-level feature:

- `bytes_to_known_server`: per-server bytes deviation on each flow.

## Baseline and training

Each host has independent models.

### Training phase (`training_hours > 0`)

The module learns each host separately for `training_hours` hours, and assumes
that this traffic is normal.

- Only clock hours with HTTPS traffic count. An hour is counted when it closes,
  usually when a record from another hour arrives.
- Use whole numbers. Fractions are cut off, so `0.5` becomes `0`.

During training:

- no detection decisions are emitted from hourly z-score rules before training ends,
- normal averages and variation are learned using `training_fit_method`.

Training fit technique is selected by `training_fit_method`:

- `training_fit_method = welford` -> Welford benign fit.
- `training_fit_method = ewma` -> EWMA-style training adaptation.

When `training_fit_method = ewma`, `training_alpha` controls strength:

- higher `training_alpha` = faster adaptation,
- lower `training_alpha` = slower adaptation.

`training_alpha` is ignored with `welford`. With `ewma`, a value of `1` makes the
learned average equal to the newest value. It does not give all values equal
weight.

### No explicit training (`training_hours = 0`)

Detection starts immediately using online adaptation.

Special fallback only for `ja3_changes`:

- if hourly `ja3_changes < ja3_min_variants_per_server`, that hourly count is
  not checked. Despite its name, this limit applies to the total of new client
  TLS fingerprints across all of the host's servers.

Skipping training does not skip `min_baseline_points`: number checks still need
earlier measurements. A new server or new server TLS fingerprint is reported
without waiting for them.

## Scoring

Each modeled feature uses robust scoring in three explicit steps:

1. Transform heavy-tail signals: `y = log(1 + x)` (`log1p`) for non-negative count/bytes features.
2. Estimate robust center/scale on recent transformed values:
   - `m = median(y)`
   - `MAD = median(|y - m|)`
   - `sigma_robust = max(1.4826 * MAD, min_std_floor)`
3. Score deviation:
   - `z_robust = |y_t - m| / sigma_robust`

Why this is used:

- HTTPS counts and byte volumes are typically right-skewed and heavy-tailed,
- mean/std-only scoring overreacts to bursts and underreacts after outliers,
- `log1p + median/MAD` is more stable under non-Gaussian traffic.

Thresholds:

- empirical thresholds calibrated from benign training when `training_hours > 0`,
- otherwise defaults (`hourly_zscore_threshold`, `flow_zscore_threshold`).

Calibration rule:

- per measurement type, collect difference scores from the training traffic,
- set threshold to high benign quantile (`empirical_threshold_quantile`, default 0.995),
- fallback to defaults if training data is insufficient.

## Adaptation states

After each hour closes, the module chooses model update mode.

Update event semantics:

- `training_fit`:
  initial benign baseline fit while `trained_hours < training_hours`;
  uses `training_fit_method`; only `ewma` uses `training_alpha`.
- `baseline_update`:
  normal post-training adaptation; uses EWMA with `baseline_alpha`.
  In ADWIN mode, this is used when ADWIN does not signal drift.
- `drift_update`:
  post-training drift adaptation; uses EWMA with `drift_alpha`.
  In ADWIN mode, this is used only after ADWIN drift signal and small/drift-like classification.
- `suspicious_update`:
  post-training conservative adaptation; uses EWMA with `suspicious_alpha`.
  In ADWIN mode, this is used only after ADWIN drift signal and suspicious classification.

When `use_adwin_drift=false`:

1. `training_fit`
   During initial training: learn using `training_fit_method`.

2. `drift_update`
   If anomaly score is small (`hourly_score <= adaptation_score_threshold`) and flow anomaly count is small (`<= max_small_flow_anomalies`), update with `drift_alpha`.

3. `suspicious_update`
   Otherwise update with `suspicious_alpha` (much smaller), to limit poisoning.

For normal non-anomalous periods outside training, per-feature EWMA uses `baseline_alpha`.

### ADWIN drift trigger (`use_adwin_drift=true`)

If `use_adwin_drift=true` and `river` is installed, ADWIN is the only drift trigger in both paths:

- **Hourly path**: ADWIN receives each raw hourly feature stream.
- **Flow path**: ADWIN receives each raw per-flow signal stream.
- ADWIN drift detected -> classify as `drift_update` or `suspicious_update` using existing thresholds.
- No ADWIN drift -> use `baseline_update` (`baseline_alpha`), even if anomalies exist.
- During training, ADWIN also receives the raw values, so it has examples when training ends.

Why raw signals:

- drift is a distribution change in the observed variables, so ADWIN tracks the raw feature streams directly,
- z-scores are still used for anomaly magnitude and evidence reasons, but not as the primary drift input.

Performance note:

- hourly ADWIN cost scales with hourly feature count,
- flow ADWIN cost scales with per-flow signal count,
- both are constant-time scalar updates and usually lightweight.

Current tuned defaults for faster ADWIN reaction:

- `adwin_delta: 0.01`
- `adwin_clock: 1`
- `adwin_grace_period: 5`
- `adwin_min_window_length: 5`

## New server vs JA3 behavior

- `new_servers` is modeled as an hourly statistical feature and adapted over time.
- `new_server` can also appear as a direct flow-level novelty reason.
- `ja3_changes` is handled statistically at hourly level (with fallback gate only when training is zero).
- `new_ja3s` can appear as direct flow-level novelty reason.

## Confidence and threat level

Each detection computes confidence score `[0,1]` from multiple factors:

- anomaly severity,
- persistence in recent history,
- baseline quality,
- multi-signal agreement.

Mapped levels:

- low / medium / high confidence

Threat level used in evidence:

- `low` for low or medium confidence
- `medium` for high confidence

## Evidence format

Each description starts with a short sentence, followed by what was observed.
For example:

> Unusual hourly HTTPS activity from 192.168.1.26. 734 encrypted connections
> (usual: 4.9); 67 different servers (usual: 3.2); 1 previously unseen server
> (usual: <1); 390 new client encryption patterns across servers (usual: 3.8).

- "usual" is the learned average for the host, or for that server when one
  connection's bytes are checked. Counts below one show as `<1`.
- A value can be unusual because it went up or down.
- "Client encryption patterns" are TLS client fingerprints (JA3). Each one counts
  once per server, so the same fingerprint at two servers counts twice. It is not
  the number of applications.
- "Server encryption handshake pattern" is a server TLS fingerprint (JA3S).
  Neither pattern means that a certificate changed.
- Evidence about one connection names the destination, when known.
- Data amounts include sent and received bytes, in units such as B, KiB or MiB.
- The exact values, usual values, difference scores (z-scores), limits and
  confidence details are in `detection_details.https_anomaly` in the evidence
  JSON. Hourly evidence also has the start and end of the hour.
- Evidence saved earlier keeps its old wording.

## Configuration keys

Set these under `https_anomaly_detector` in `config/slips.yaml`, or in the file
passed with `-c`, and restart Slips. The
[service anomaly detector](service_anomaly_detection.md) has its own section.

| Word | Meaning |
| --- | --- |
| Learning | Remembering normal measurements to compare with later traffic. |
| Difference score | How far a measurement is from usual, compared with how much it normally varies. It is not bytes, seconds or the chance of an attack. |
| ADWIN | A method that compares older and newer measurements to find a lasting change. |
| TLS fingerprint | A summary of how software sets up an encrypted connection. JA3 is for the client, JA3S for the server. |

The values below are the ones in `config/slips.yaml`. They are also the defaults
for missing keys, except `training_hours` (default `24`) and `baseline_alpha`
(default `0.1`).

### Training and warning limits

| Setting | Value | What it does |
| --- | --- | --- |
| `training_hours` | `2` | Hours with HTTPS traffic to learn for each host before creating evidence. Whole numbers only. `0` skips training. |
| `training_fit_method` | `welford` | How training learns averages and variation. `welford` weighs all values equally, `ewma` favors recent ones. |
| `training_alpha` | `1` | Weight of each new value with `ewma`, from `0.001` to `1`. Higher follows changes faster. Ignored with `welford`. |
| `hourly_zscore_threshold` | `3.0` | Difference score needed to report an hourly count or byte amount, when training gave no limit. Higher reports less. |
| `flow_zscore_threshold` | `3.5` | Difference score needed to report the bytes of one connection to a known server, when training gave no limit. Higher reports less. |
| `min_baseline_points` | `6` | Earlier measurements needed before checking numbers: hours for hourly checks, connections to that server for byte checks. |
| `empirical_threshold_quantile` | `0.995` | Sets limits from the difference scores seen in training. `0.995` is the 99.5th percentile. Higher usually reports less. With fewer than 10 training values, the fixed limits above are used. |
| `ja3_min_variants_per_server` | `3` | Only with `training_hours: 0`. New client fingerprints a host needs in an hour, across all servers, before that count is checked. |

### How learning follows changes

A weight sets how much a new measurement changes what was learned. Higher means
faster. Weights do not decide whether evidence is created.

| Setting | Value | What it does |
| --- | --- | --- |
| `adaptation_score_threshold` | `2.0` | Highest total difference score that still counts as a small change. `max_small_flow_anomalies` must also be met. Without ADWIN, single connections only use that count. |
| `baseline_alpha` | `0.5` | Normal weight after training, from `0.001` to `1`. With ADWIN, used while it finds no lasting change, even for unusual values. Without ADWIN, used for connections with nothing unusual. |
| `drift_alpha` | `0.05` | Weight for a small change, from `0.001` to `1`. |
| `suspicious_alpha` | `0.005` | Weight for a suspicious change, from `0` to `1`. Keep it small so suspicious traffic is learned slowly. `0` does not learn it. |
| `max_small_flow_anomalies` | `1` | Most unusual connections in an hour for a small change. For a single connection, the most unusual reasons. |

With ADWIN enabled, `drift_alpha` and `suspicious_alpha` are only used after it
finds a lasting change.

### ADWIN and logging

ADWIN counts measurements, not seconds or packets: one per closed hour for hourly
values, and one per connection for connection values.

| Setting | Value | What it does |
| --- | --- | --- |
| `use_adwin_drift` | `true` | Uses ADWIN to find lasting changes. If `false`, or the `river` package is missing, weights are chosen from the scores and counts. Checks run either way. |
| `adwin_delta` | `0.01` | How easily ADWIN accepts a change. Higher reports changes sooner. |
| `adwin_clock` | `1` | Looks for a change every this many measurements. Higher costs less work but notices changes later. |
| `adwin_grace_period` | `5` | Measurements needed before ADWIN looks for changes. |
| `adwin_min_window_length` | `5` | Measurements needed in both the older and the newer group. Higher is less fooled by noise but reacts later. |
| `log_verbosity` | `3` | Module log detail: `0` none; `1` detections, learning changes, start and stop; `2` also hourly summaries; `3` also every connection and learning update. It does not affect detection. |

Reference:

- River ADWIN: https://riverml.xyz/latest/api/drift/ADWIN/
- Data transformations for skew/heavy tails: https://otexts.com/fpp3/transformations.html
- Robust scale (MAD): https://en.wikipedia.org/wiki/Median_absolute_deviation

## Operational logs

The module log is rotated using these `detection_history` settings:

| Setting | Default | Meaning |
| --- | --- | --- |
| `log_max_size_mb` | `64` | Size in MB at which the log is rotated. |
| `log_backup_count` | `30` | Number of rotated files kept. |
| `archive_retention_days` | `30` | Days a rotated file is kept. |

- A log that is already too big is rotated at the next write.
- On network interfaces, old rotated files are also deleted while nothing is
  being logged.
- `detection_history.enabled: false` turns rotation off.
- To log less, lower `log_verbosity`, for example to `1`.

The module logs key events such as:

- flow arrivals,
- hour close and computed features,
- training fit updates,
- drift updates,
- suspicious updates,
- detections and emitted evidence.
