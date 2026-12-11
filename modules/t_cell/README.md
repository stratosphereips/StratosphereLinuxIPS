# T Cell Module

`modules/t_cell/t_cell.py` implements an immune-inspired responder for Slips.

It does not modify detector modules. Instead, it subscribes to the shared
`evidence_added` channel, reads the centrally assigned `evidence_signal`, and
creates one T Cell per:

- responsible IP
- regex type
- normalized antigen value

Main behavior:

- `PAMP` and `DAMP` evidence with an extracted antigen can create a cell
- only accepted regex matches start recognition. unmatched cells stay mature
- `DAMP` gets a weaker priming profile, with stricter later thresholds and a
  shorter waiting window
- `DAMP` antigen matching only moves `0 - mature` cells; waiting cells are
  rechecked separately
- antigens are extracted from evidence fields plus linked DNS/HTTP/SSL altflows
- accepted regexes come from the existing RegexGenerator SQLite store
- `evidence.profile.ip` is the related host context, while containment and
  T-cell ownership use the evidence's responsible IP
- stored `DAMP` observations raise the danger pressure used by
  co-stimulation and context for the same responsible IP, and each new DAMP
  reevaluates waiting cells on that responsible IP
- optional decision tracing writes a separate JSONL audit file showing which
  evidence IDs contributed to threshold calculations
- co-stimulation and context scores decide whether the cell becomes tolerant,
  activates, requests containment, or stores memory
- state `1 - antigen-recognized` and state `3 - activated` can each wait for
  at most one configured Slips time window, multiplied by the priming
  profile's `state_wait_timeout_factor` (default `1.0` for `PAMP`, `0.5` for
  `DAMP`), before timing out to `2 - anergic` or `0 - mature`; waiting cells
  are explicitly marked as `waiting for co-stimulation` or
  `waiting for context`
- once a cell reaches `5 - memory`, later matching evidence keeps it in memory
  without emitting repeated `memory_stored` actions
- containment reuses the existing `new_blocking` payload shape
- all T Cell state is stored in its own SQLite DB and log file

Slow generated regexes:

- Matching and scoring each generated regex has a time limit of 10 ms.
- A regex that goes over it is skipped and logged once. T Cell goes on with
  the other regexes.
- The same regex is skipped right away for the next evidence. This also
  covers regexes saved by older Slips versions.
- Each worker remembers at most 256 slow regexes.

## State Machine

```mermaid
stateDiagram-v2
    [*] --> S0

    state "0 - mature" as S0
    state "1 - antigen-recognized" as S1
    state "2 - anergic" as S2
    state "3 - activated" as S3
    state "4 - effector" as S4
    state "5 - memory" as S5

    S0 --> S1 : PAMP or DAMP + antigen + regex match
    S0 --> S0 : no regex match, no antigen, or neither PAMP nor DAMP
    S2 --> S0 : anergy TTL expired
    S1 --> S3 : co-stimulation threshold met
    S1 --> S1 : later PAMP or DAMP re-check
    S1 --> S2 : co-stimulation timeout
    S3 --> S4 : context -> contain
    S3 --> S5 : context -> remember
    S3 --> S3 : later PAMP or DAMP re-check
    S3 --> S0 : context timeout
    S4 --> S4 : later PAMP -> contain, limited by cooldown
    S4 --> S5 : later PAMP -> remember
    S5 --> S5 : later matching evidence retained
```

Artifacts:

- module log: `<run_output_dir>/t_cell/t_cell.log`
- optional trace file: `<run_output_dir>/t_cell/t_cell_trace.jsonl`
  The configured trace path is always forced under the t_cell module output
  directory.
- module DB: `<run_output_dir>/t_cell/data/t_cell.sqlite` with the
  `t_cell.store_dir` value shipped in `config/slips.yaml`
  - without that key, it is `<run_output_dir>/t_cell/t_cell.sqlite`
  - if `t_cell.persistent_store_dir` is set, live runs store it under
    `parameters.permanent_dir` instead
- offline HTML report: `<run_output_dir>/t_cell_report.html`

## Local HTML Report

Use the included offline report generator to build a static HTML page from a
completed or running Slips output directory:

```bash
./venv/bin/python modules/t_cell/analyze_t_cell.py \
  --run-output-dir output/<run>
```

By default it writes:

```text
output/<run>/t_cell_report.html
```

Open that HTML file locally in a browser. If you want a different filename,
pass `--out <path-to-html>`.

The report reads the T Cell SQLite DB first, then enriches the page with the
module log and decision trace when those files exist. That means it still gives
useful summaries when `log_verbosity` is `1` or `2`, and becomes more detailed
when verbosity `3` or decision tracing is enabled.

What the report tells you:

- whether the run was dominated by `PAMP`, `DAMP`, or both
- which evidence types, responsible IPs, targets, and antigens drove the run
- which T-cell state transitions happened and how many times
- which cells are currently waiting, activated, anergic, effector, or memory
- why thresholds were crossed when decision tracing was enabled
- which raw observations reached the T Cell module, even when log verbosity was
  low

See [docs/t_cell_module.md](../../docs/t_cell_module.md) for the full design,
configuration, formulas, and DB schema.
