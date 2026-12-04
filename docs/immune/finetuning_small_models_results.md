### Small Fine-Tuned Models: Evaluation Results

**Summary:** Fine-tuned Qwen3.5-0.8B and Qwen3-0.6B models do the same job as our earlier Qwen2.5-1.5B model at less than half its size. They are judged on real Slips incidents for incident summarization and for cause and risk analysis. On cause and risk the small models lead the ranking: Qwen3-0.6B scores 30.10/60 and Qwen3.5-0.8B 29.79, level with GPT-4o (29.63) and ahead of Qwen2.5-1.5B (28.51). On summaries they match Qwen2.5-1.5B (17.38 and 16.85 vs 17.49 out of 40) and stay 2–3 points behind GPT-4o and GPT-4o-mini. Qwen3.5-0.8B is the model to deploy, for three reasons. It loses nothing to quantization (its 4-bit GGUF file scores the same as at full precision). It is the most stable on large incidents. It processes an incident in 2.2–2.3 minutes on a Raspberry Pi 5 with llama.cpp, 2–3× faster than with Ollama.

**Models:** [stratosphere/qwen3.5-0.8b-slips-immune-summarization](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-summarization), [stratosphere/qwen3.5-0.8b-slips-immune-risk](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-risk)  
**Judge:** gpt-oss-120b | **Incidents evaluated:** 47 (summary), 67 (cause and risk) | **Date:** 2026-11-21

---

### Index
- [Evaluation Setup](#evaluation-setup)
- [Judge Protocol](#judge-protocol)
- [Summary Task Results](#summary-task-results)
- [Risk Task Results](#risk-task-results)
- [Performance by Category](#performance-by-category)
- [Performance by Complexity](#performance-by-complexity)
- [Impact of Quantization](#impact-of-quantization)
- [Full Precision (BF16)](#full-precision-bf16)
- [Raspberry Pi 5 Performance](#raspberry-pi-5-performance)
- [Deployment Recommendation](#deployment-recommendation)
- [Key Findings](#key-findings)
- [Known Limitations](#known-limitations)
- [Data and Reproducibility](#data-and-reproducibility)

---

### Evaluation Setup

All models answer the same held-out incidents from real Slips sessions, never used in training, given in the compact DAG text format used in deployment:

| Task | Incidents | Malware | Normal | Max score |
|------|-----------|---------|--------|-----------|
| Summary | 47 | 45 | 2 | 40 (4 criteria × 10) |
| Cause and risk | 67 | 62 | 5 | 60 (cause 30 + risk 30) |

Nine models answer every incident:

| Group | Models |
|-------|--------|
| Cloud references | GPT-4o, GPT-4o-mini |
| Untuned open models | Qwen2.5-1.5B, Qwen2.5-3B, Qwen3-0.6B, Qwen3.5-0.8B |
| Fine-tuned | Qwen2.5-1.5B (earlier model), Qwen3-0.6B, Qwen3.5-0.8B |

The fine-tuned models are evaluated in four settings:

| Setting | Served with | Purpose |
|---------|-------------|---------|
| NF4 | bitsandbytes 4-bit, as trained | Main comparison with the reference models |
| GGUF q4_k_m, q5_k_m, q8_0 | Ollama 0.19 | The files deployed on the Pi, both merges (standard and dq) |
| GGUF without system prompt | Ollama 0.19 | Control run for the default system prompt in the Modelfile |
| BF16 (summary only) | Transformers, full precision | Quality before any compression |

"dq" is the adapter merged into the dequantized 4-bit base instead of the full-precision base (see [Small Models Training Procedure](finetuning_small_models_procedure.md)). All answers use greedy decoding, up to 4,096 input tokens, and an output limit of 1,024 tokens for summaries and 512 for cause and risk. In total the judge produced more than 6,700 scores.

---

### Judge Protocol

Script: [`evaluate_pointwise.py`](https://github.com/stratosphereips/Slips-tools/blob/main/alert_summary/evaluate_pointwise.py), analysis: [`analyze_pointwise.py`](https://github.com/stratosphereips/Slips-tools/blob/main/alert_summary/analyze_pointwise.py)

This evaluation uses a new pointwise protocol, replacing the listwise one used for the earlier models:

| | Earlier protocol (listwise) | This evaluation (pointwise) |
|---|---|---|
| Answers per judge call | 5 together, ranked against each other | 1, model name hidden |
| Scores | relative ranking, one loose 1–10 score for summaries | absolute scores on anchored criteria |
| Temperature | 0.3 | 0 |
| Input shown to the judge | DAG cut at 6,000 characters for risk | full DAG |

Absolute scores let new models be added later without re-judging the others. The criteria (each 1–10) are evidence coverage, severity assessment, grouping and conciseness, and translation and clarity for summaries. Cause and risk have three criteria each. Win rate is the share of incidents where a model has the top score (ties shared); mean rank is the average position among the 9 models.

**Judge selection.** We piloted `gpt-oss-120b` and `qwen3.8-flash-next` on 10 incidents × 5 models. Both produced valid scores for every answer and ranked the models in the same order (Spearman correlation 0.74 for summaries, 0.67 for risk). `gpt-oss-120b` was twice as fast (about 19 s per call) and is an open model of known size.

**Judge noise.** Even at temperature 0, adding one line to the judge's prompt moved some single GPT-4o summary scores by up to 11 points. Averages over 47 incidents are stable, but **differences below about 1 point are not meaningful**.

**Summary rubric revision (`pointwise-v2`).** The first summary rubric ranked the **untuned** Qwen3.5-0.8B first (24.6/40) and GPT-4o-mini third (17.8). The cause: the DAG input is already formatted much like the expected output, and the untuned models copied it. Share of summary event text found word for word in the DAG (shared 5-word sequences):

| Model | Copied from the DAG |
|-------|---------------------|
| GPT-4o / GPT-4o-mini | 1.2% / 2.3% |
| Qwen2.5 1.5B / 3B (untuned) | 9.8% / 8.8% |
| Fine-tuned Qwen2.5-1.5B, Qwen3-0.6B, Qwen3.5-0.8B | 8–10% |
| Qwen3-0.6B (untuned) | 49.3% |
| Qwen3.5-0.8B (untuned) | 64.3% |

The judge also treated the DAG's severity labels as ground truth, although Slips assigns them automatically and the task asks the model to reassess them. On an incident of 24 IGMP multicast events labelled HIGH, GPT-4o relabelled them as INFO and got 2/10 on severity; the untuned Qwen3.5-0.8B kept HIGH and got 9/10. The revised rubric changes three things:

1. The DAG's severity labels are declared automatic, not ground truth.
2. The judge sees how much of the summary is copied from the DAG.
3. *Clarity* becomes *Translation and Clarity*: restating the DAG's technical descriptions scores 1–3.

With `pointwise-v2`, the IGMP incident moved from 2 to 9 (GPT-4o) and from 9 to 2 (untuned Qwen3.5-0.8B). All 423 summary judgments were re-run. The cause and risk rubric (`pointwise-v1`) did not have this problem and was kept.

**Format penalty.** Some Qwen3-0.6B GGUF files leave the prompt's severity placeholder unfilled (`Severity breakdown: [Your calculated breakdown, ...]`), and the judge did not penalize it, even when told to. `evaluate_pointwise.py` detects leftover template text and `analyze_pointwise.py` sets the severity score of those answers to 1 (and caps two other criteria if an event line is also a placeholder). All summary scores in this document include the penalty; the judge's raw scores are kept.

---

### Summary Task Results

> **Evaluation basis:** fine-tuned models merged and served in NF4, as trained. 47 incidents, rubric `pointwise-v2`.

| Rank | Model | Score (/40) | Evidence | Severity | Grouping | Translation | Win Rate | Mean Rank |
|------|-------|-------------|----------|----------|----------|-------------|----------|-----------|
| 1 | GPT-4o-mini | 20.74 | 3.00 | 3.96 | 6.13 | 7.66 | 29.8% | 3.14 |
| 2 | GPT-4o | 19.53 | 3.21 | 3.98 | 5.66 | 6.68 | 27.7% | 3.83 |
| 3 | **Qwen2.5-1.5B fine-tuned** | **17.49** | 2.79 | 3.49 | 5.09 | 6.13 | 12.8% | 4.65 |
| 4 | **Qwen3.5-0.8B fine-tuned** | **17.38** | 2.57 | 3.49 | 4.94 | 6.38 | 4.3% | 4.50 |
| 5 | **Qwen3-0.6B fine-tuned** | **16.85** | 2.98 | 3.32 | 4.72 | 5.83 | 1.1% | 4.99 |
| 6 | Qwen3-0.6B untuned | 16.64 | 4.70 | 2.96 | 4.51 | 4.47 | 9.6% | 4.83 |
| 7 | Qwen3.5-0.8B untuned | 15.96 | 5.09 | 3.11 | 3.96 | 3.81 | 12.8% | 5.19 |
| 8 | Qwen2.5-3B untuned | 13.19 | 2.15 | 2.34 | 3.89 | 4.81 | 2.1% | 6.43 |
| 9 | Qwen2.5-1.5B untuned | 11.19 | 1.98 | 1.91 | 3.47 | 3.83 | 0.0% | 7.46 |

The three fine-tuned models are level with each other (16.85–17.49, within the judge's noise): models two and two and a half times smaller than Qwen2.5-1.5B write summaries of the same quality. The cloud models remain 2–3 points ahead.

The total gain from fine-tuning over the untuned small models looks small (+0.2 for Qwen3-0.6B, +1.4 for Qwen3.5-0.8B), but it hides a change of behaviour. The untuned models score high on evidence coverage (4.7–5.1) because they copy the DAG; the fine-tuned ones rewrite it. Translation and clarity, the criterion that matters most to the reader, rises from 3.81 to 6.38 for Qwen3.5-0.8B and from 4.47 to 5.83 for Qwen3-0.6B.

Evidence coverage is low for every model (2–3/10): the judge penalizes the IPs and counts that grouping removes, although the task asks for grouping. This lowers all scores alike and does not change the ranking.

---

### Risk Task Results

> **Evaluation basis:** fine-tuned models merged and served in NF4, as trained. 67 incidents, rubric `pointwise-v1`.

| Rank | Model | Cause (/30) | Risk (/30) | Combined (/60) | Win Rate | Mean Rank |
|------|-------|-------------|------------|----------------|----------|-----------|
| 1 | **Qwen3-0.6B fine-tuned** | **17.37** | 12.73 | **30.10** | 23.9% | 2.95 |
| 2 | **Qwen3.5-0.8B fine-tuned** | 16.72 | **13.07** | **29.79** | 18.2% | 3.28 |
| 3 | GPT-4o | 16.61 | 13.01 | 29.63 | 24.4% | 3.15 |
| 4 | GPT-4o-mini | 16.37 | 12.84 | 29.21 | 16.2% | 3.76 |
| 5 | **Qwen2.5-1.5B fine-tuned** | 16.15 | 12.36 | **28.51** | 10.7% | 3.86 |
| 6 | Qwen2.5-3B untuned | 12.33 | 12.31 | 24.64 | 3.0% | 6.69 |
| 7 | Qwen2.5-1.5B untuned | 12.91 | 11.04 | 23.96 | 1.5% | 7.04 |
| 8 | Qwen3-0.6B untuned | 13.04 | 10.78 | 23.82 | 0.0% | 7.19 |
| 9 | Qwen3.5-0.8B untuned | 14.16 | 9.28 | 23.45 | 2.2% | 7.09 |

Both small fine-tuned models are level with GPT-4o and slightly ahead of Qwen2.5-1.5B (+1.3 to +1.6). Fine-tuning adds about 6 points out of 60 over the untuned versions, which take the last four places. Unlike the earlier Qwen2.5-1.5B risk model, the risk score no longer lags behind the reference models: Qwen3.5-0.8B has the highest risk score of all nine models.

---

### Performance by Category

**Summary (/40):**

| Category | Count | GPT-4o-mini | GPT-4o | Qwen2.5-1.5B FT | Qwen3.5-0.8B FT | Qwen3-0.6B FT |
|----------|-------|-------------|--------|-----------------|-----------------|---------------|
| Malware | 45 | 20.82 | 19.04 | 17.89 | 17.53 | 17.22 |
| Normal | 2 | 19.00 | 30.50 | 8.50 | 14.00 | 8.50 |

**Cause and risk (combined /60):**

| Category | Count | GPT-4o-mini | GPT-4o | Qwen2.5-1.5B FT | Qwen3.5-0.8B FT | Qwen3-0.6B FT |
|----------|-------|-------------|--------|-----------------|-----------------|---------------|
| Malware | 62 | 29.13 | 29.63 | 28.58 | 29.79 | 30.06 |
| Normal | 5 | 30.20 | 29.60 | 27.60 | 29.80 | 30.60 |

Malware incidents dominate both test sets, so the overall rankings are essentially the malware rankings. On cause and risk the small models keep their level on normal traffic. On summaries the fine-tuned models score lower on the 2 normal incidents (8.5–14.0 vs 30.5 for GPT-4o); with 2 incidents this is an indication, not a result.

---

### Performance by Complexity

Incidents grouped by number of events: Simple < 500, Medium 500–1999, Complex ≥ 2000.

**Summary (/40):**

| Complexity | Incidents | GPT-4o-mini | GPT-4o | Qwen2.5-1.5B FT | Qwen3.5-0.8B FT | Qwen3-0.6B FT | Qwen3.5-0.8B dq q8_0 |
|------------|-----------|-------------|--------|-----------------|-----------------|---------------|----------------------|
| Simple | 31 | 21.10 | 19.58 | **20.52** | 18.26 | 19.03 | 19.00 |
| Medium | 7 | 19.57 | 19.00 | 13.86 | **16.57** | 14.14 | 15.43 |
| Complex | 9 | 20.44 | 19.78 | 9.89 | **15.00** | 11.44 | 16.11 |

**Cause and risk (combined /60):**

| Complexity | Incidents | GPT-4o-mini | GPT-4o | Qwen2.5-1.5B FT | Qwen3.5-0.8B FT | Qwen3-0.6B FT | Qwen3.5-0.8B dq q8_0 |
|------------|-----------|-------------|--------|-----------------|-----------------|---------------|----------------------|
| Simple | 44 | 28.70 | 29.20 | 28.95 | 29.61 | **29.75** | 29.61 |
| Medium | 8 | 29.38 | 29.50 | 30.25 | 29.50 | **30.75** | 29.50 |
| Complex | 15 | 30.60 | 30.93 | 26.27 | 30.47 | **30.80** | 28.93 |

The cloud models are flat across complexity; the small models are not. On summaries, Qwen2.5-1.5B is the best small model on simple incidents (20.52, close to GPT-4o-mini) but falls to 9.89 on complex ones. Qwen3-0.6B follows the same pattern. **Qwen3.5-0.8B degrades the least** (18.26 → 15.00), and its deployed q8_0 file keeps that profile. On cause and risk both small models hold their level on complex incidents (30.5–30.8), while Qwen2.5-1.5B drops to 26.27. Large incidents approach the 4,096-token input budget, which is the main weakness of every fine-tuned model.

---

### Impact of Quantization

> **Evaluation basis:** GGUF files served with Ollama 0.19, same prompts and limits as above. Both merges: standard (adapter merged into the full-precision base) and dq (merged into the dequantized 4-bit base). NF4 is the setting used in training.

**Cause and risk (combined /60):**

| Model | Merge | q4_k_m | q5_k_m | q8_0 | NF4 |
|-------|-------|--------|--------|------|-----|
| Qwen3.5-0.8B | standard | 29.27 | 28.82 | 28.90 | 29.79 |
| Qwen3.5-0.8B | dq | 27.97 | 28.99 | 29.45 | 29.79 |
| Qwen3-0.6B | standard | 27.22 | 27.39 | 26.25 | 30.10 |
| Qwen3-0.6B | dq | 28.12 | 28.97 | 28.31 | 30.10 |
| Qwen2.5-1.5B | standard (published) | 29.13 | 28.96 | 29.07 | 28.51 |
| Qwen2.5-1.5B | dq | 28.46 | 28.52 | 29.33 | 28.51 |

References: GPT-4o 29.63, GPT-4o-mini 29.21.

**Summary (/40; in brackets, answers with unfilled template text):**

| Model | Merge | q4_k_m | q5_k_m | q8_0 | NF4 |
|-------|-------|--------|--------|------|-----|
| Qwen3.5-0.8B | standard | 17.83 | 16.11 | 17.62 | 17.38 |
| Qwen3.5-0.8B | dq | 17.81 | 16.79 | 17.91 | 17.38 |
| Qwen3-0.6B | standard | 15.96 (27) | 20.30 | 20.02 | 16.85 |
| Qwen3-0.6B | dq | 13.83 (21) | 14.68 (7) | 16.11 (39) | 16.85 |
| Qwen2.5-1.5B | standard (published) | 16.06 (5) | 16.79 | 18.19 | 17.49 |
| Qwen2.5-1.5B | dq | 15.77 (1) | 17.45 | 19.02 | 17.49 |

References: GPT-4o 19.53, GPT-4o-mini 20.74.

- **Qwen3.5-0.8B quantizes cleanly.** All six files stay close to NF4 on both tasks (risk 28.0–29.5 vs 29.8, summary 16.1–17.9 vs 17.4), and none leaves template text unfilled.
- **Qwen3-0.6B is unreliable for summaries.** Some files write the best small-model summaries (20.0–20.3), others leave the severity line unfilled in 7 to 39 of 47 answers, with no relation to the quantization level. For cause and risk it needs the dq merge (28.1–29.0 instead of 26.3–27.4).
- **The quantization level matters less than the model and the merge.** Differences between q4, q5 and q8 of the same model are mostly within the judge's noise.
- **The default system prompt in the Modelfile is neutral.** Without it, scores move by at most ±0.75 points, in no consistent direction.

---

### Full Precision (BF16)

> **Evaluation basis:** summary models served unquantized (BF16), both merges. Differences are paired over the 47 incidents, with 95% intervals. The risk models were not evaluated in BF16.

| Summary model (/40) | BF16 standard | BF16 dq | dq q8_0 | dq q5_k_m | dq q4_k_m |
|---------------------|---------------|---------|---------|-----------|-----------|
| Qwen2.5-1.5B | 16.13 | **21.94** | 19.02 | 17.45 | 15.77 |
| Qwen3.5-0.8B | 18.19 | 17.51 | 17.91 | 16.79 | 17.81 |
| Qwen3-0.6B | **18.70** | 15.32 (35) | 16.11 (39) | 14.68 (7) | 13.83 (21) |

References: GPT-4o 19.53, GPT-4o-mini 20.74.

- **At full precision, Qwen2.5-1.5B with the dq merge is the best small model:** 21.94, level with GPT-4o (+2.4 ± 2.6) and above its standard merge (+5.8 ± 1.8), with all four criteria improving. A second inference run produced the same 47 answers and the same score. **Quantization takes most of it away:** −2.9 ± 2.0 at q8_0 and −6.2 at q4_k_m. On the Pi it ends up where Qwen3.5-0.8B is.
- **Qwen3.5-0.8B loses nothing.** Its BF16 scores (17.5–18.2) are within noise of all its quantized files (16.8–17.9).
- **The better merge depends on the model and the task.** The dq merge helps the Qwen2.5-1.5B summary model and the Qwen3-0.6B risk model, makes no difference for Qwen3.5-0.8B, and hurts the Qwen3-0.6B summary model (35 of 47 answers with the severity line unfilled). Both merges should be built and evaluated.

---

### Raspberry Pi 5 Performance

Scripts: [`rpi_bench/`](https://github.com/stratosphereips/Slips-tools/tree/main/unsloth-scripts/rpi_bench)

> **Evaluation basis:** Raspberry Pi 5, 8 GB RAM, 4 Cortex-A76 cores, NVMe storage, no active cooling. 18 GGUF files (3 models × 2 tasks × 3 quantization levels, dq merge), same files on Ollama 0.19 and llama.cpp `llama-server`. The 5 incidents closest to the median size (about 2,300 tokens per summary request, 1,840 per cause or risk request), exact prompts of the quality evaluation, greedy decoding, 4 threads, 8,192-token context, no prompt cache. One incident = summary + cause + risk requests.

**Time per incident:**

| Model | Runtime | q4_k_m | q5_k_m | q8_0 |
|-------|---------|--------|--------|------|
| Qwen3.5-0.8B | llama.cpp | **2.3 min** | 2.5 min | **2.2 min** |
| Qwen3.5-0.8B | Ollama | 5.4 min | 6.0 min | 5.2 min |
| Qwen3-0.6B | llama.cpp | 3.1 min | 3.0 min | 2.6 min |
| Qwen3-0.6B | Ollama | 8.2 min | 8.7 min | 8.0 min |
| Qwen2.5-1.5B | llama.cpp | 3.7 min | 4.0 min | 5.0 min |
| Qwen2.5-1.5B | Ollama | 7.5 min | 8.9 min | 7.8 min |

**Speed (prompt / generation tokens per second) and memory:**

| Model | Runtime | q4_k_m | q5_k_m | q8_0 | Peak RAM |
|-------|---------|--------|--------|------|----------|
| Qwen3.5-0.8B | llama.cpp | 98.5 / 10.8 | 88.1 / 10.4 | 117.2 / 8.4 | 2.0–2.5 GB |
| Qwen3.5-0.8B | Ollama | 31.6 / 6.4 | 27.3 / 6.5 | 33.4 / 5.5 | 1.5–1.8 GB |
| Qwen3-0.6B | llama.cpp | 93.8 / 7.5 | 85.2 / 7.1 | 108.7 / 6.3 | 3.6–4.0 GB |
| Qwen3-0.6B | Ollama | 16.0 / 6.8 | 15.0 / 6.6 | 16.4 / 5.8 | 1.6–1.8 GB |
| Qwen2.5-1.5B | llama.cpp | 49.9 / 7.7 | 41.5 / 7.0 | 35.4 / 5.0 | 2.7–3.9 GB |
| Qwen2.5-1.5B | Ollama | 16.0 / 7.8 | 13.4 / 7.0 | 16.8 / 5.4 | 1.3–1.9 GB |

llama.cpp is 1.6–3.1× faster than Ollama per incident with the same file and prompt. Almost all of the difference is in prompt processing, which dominates on the Pi (about 2,000 tokens in, 100–500 out): time to first token is 61–146 s with Ollama and 17–55 s with llama.cpp. llama.cpp uses more memory (up to 4 GB), well within 8 GB.

**Generation speed with a long context** (`llama-bench`, q4_k_m, tokens/s after 2,048 tokens):

| Model | KV cache per token | Empty context | Flash attention off | Flash attention on |
|-------|--------------------|---------------|---------------------|--------------------|
| Qwen3-0.6B | ~115 KB | 23.6 | **13.3** | 7.0 |
| Qwen3.5-0.8B | ~12 KB | 13.7 | **13.0** | 11.2 |
| Qwen2.5-1.5B | ~28 KB | 9.8 | **9.1** | 8.0 |

Qwen3-0.6B is the smallest model but has the largest attention cache per token (28 layers with 8 key-value heads), and loses almost half its speed on long prompts. Qwen3.5-0.8B uses full attention in only 6 of its 24 layers and barely slows down, which makes it the fastest model on the Pi. Flash attention, on by default in `llama-server`, slows generation on the Pi's CPU: turning it off (`-fa off`) is faster for every model (+90% Qwen3-0.6B, +16% Qwen3.5-0.8B, +14% Qwen2.5-1.5B). The per-incident times above were measured with the default and are pessimistic for llama.cpp.

**Other observations:**
- **Repetition loop:** on one incident with many near-identical reconnection events, the Qwen3.5-0.8B q4_k_m and q5_k_m summaries repeat a line until the 1,024-token limit, in both runtimes and in the quality evaluation (already reflected in the scores). The q8_0 file does not.
- **Heat:** without active cooling the Pi stayed at 75–78 °C and reached 83–84 °C during the longest runs, where it started throttling.
- **Runtimes are not interchangeable:** with greedy decoding, only 4 of 135 answers were identical between Ollama and llama.cpp. The quality scores come from Ollama answers.

---

### Deployment Recommendation

| Setting | Recommendation |
|---------|----------------|
| Model | **Qwen3.5-0.8B**, for both summary and cause/risk |
| Quantization | **q4_k_m** (529 MB) where memory is tight, **q8_0** (812 MB) otherwise; same time on the Pi (2.2–2.3 min per incident), and q8_0 avoids the repetition loop |
| Runtime | **llama.cpp** `llama-server` with `-fa off`, not Ollama (2–3× faster per incident) |
| Output limit | Always set: 1,024 tokens for summaries, 512 for cause/risk |
| Hardware | Raspberry Pi 5 (8 GB) with a heatsink or fan |

Not recommended: **Qwen3-0.6B**, whose summaries are unreliable once quantized and which slows down the most on long incidents. **Qwen2.5-1.5B** works, but on the Pi it brings no quality gain over Qwen3.5-0.8B, is twice the size and 1.6–2.3× slower; its advantage only exists at full precision, on a GPU.

---

### Key Findings

1. **Smaller models, same quality.** Fine-tuned Qwen3.5-0.8B and Qwen3-0.6B match Qwen2.5-1.5B on summaries (17.38 and 16.85 vs 17.49) and beat it on cause and risk (29.79 and 30.10 vs 28.51), level with GPT-4o (29.63). The same training recipe transfers to models two to two and a half times smaller.

2. **Fine-tuning teaches translation, not just format.** On cause and risk it adds about 6 points out of 60. On summaries the total gain is small, but the untuned models copy 49–64% of the DAG while the fine-tuned ones copy 8–10%, and translation and clarity rises from 3.8 to 6.4 for Qwen3.5-0.8B.

3. **An automatic judge must be told what the task is.** The first summary rubric rewarded copying the DAG and ranked an untuned model first. Making the judge aware of copying and of automatic severity labels (`pointwise-v2`) fixed the ranking, and a code-level format check was needed for unfilled template text the judge did not notice.

4. **Qwen3.5-0.8B survives quantization and large incidents.** Its 4-bit file scores the same as its full-precision model, and it degrades the least on complex incidents (summary 18.26 → 15.00, while Qwen2.5-1.5B falls from 20.52 to 9.89).

5. **Full-precision quality does not reach the Pi.** Qwen2.5-1.5B with the dq merge reaches 21.94/40 in BF16, level with GPT-4o, but loses 2.9–6.2 points once quantized. Quality claims for edge deployment must be measured on the deployed file.

6. **On the Pi, the runtime and the architecture matter more than size.** llama.cpp is 1.6–3.1× faster than Ollama, and Qwen3.5-0.8B's small attention cache makes it faster than the smaller Qwen3-0.6B. An incident takes 2.2–2.3 minutes with the recommended setup.

---

### Known Limitations
- **Small, imbalanced test set:** 47 summary incidents (45 malware) and 67 cause/risk incidents (62 malware). Behaviour on benign traffic is not characterized, and differences below about 1 point are within the judge's noise. Mitigation: extend the test set with normal-traffic incidents before the next model comparison.
- **Single judge:** all scores come from `gpt-oss-120b`, and the rubric revision showed how much scores depend on the judge's instructions. Mitigation: the raw judgments are published so the scores can be re-checked with a second judge.
- **Long incidents:** all fine-tuned models are weakest on the largest incidents, about a third of the training records were dropped for exceeding the training limit, and 4 of the 47 summary prompts exceed the 8,192-token context. Mitigation: DAG pre-summarization or training at a longer sequence length ([Slips-tools #39](https://github.com/stratosphereips/Slips-tools/issues/39)).
- **Prompt format mismatch:** the summary models were trained with the instructions in the system message and evaluated with a longer prompt carrying them in the user message, kept for comparability with the earlier model. Mitigation: re-evaluate with the training prompt format ([Slips-tools #32](https://github.com/stratosphereips/Slips-tools/issues/32)).
- **Not yet measured:** judge scores for the llama.cpp answers, the cause/risk models in BF16, and Pi times with flash attention off. Mitigation: tracked in [Slips-tools #28](https://github.com/stratosphereips/Slips-tools/issues/28) and [#42](https://github.com/stratosphereips/Slips-tools/issues/42).
- **One device:** all Pi measurements are on a single Raspberry Pi 5 (8 GB) without active cooling. Mitigation: repeat the timings with a fan and on a 4 GB board.

---

### Data and Reproducibility

| Resource | Content |
|----------|---------|
| [stratosphere/immune-small-models-eval](https://huggingface.co/datasets/stratosphere/immune-small-models-eval) | Model answers for every setting (NF4, GGUF, BF16) |
| [`alert_summary/results/pointwise/`](https://github.com/stratosphereips/Slips-tools/tree/main/alert_summary/results/pointwise) | Raw judgments (`{summary,risk}_gpt-oss-120b.jsonl.gz`) and per-model reports |
| `alert_summary/datasets/standalone_*_eval.json.gz` | Answers of the reference models |
| [`unsloth-scripts/rpi_bench/`](https://github.com/stratosphereips/Slips-tools/tree/main/unsloth-scripts/rpi_bench) | Raspberry Pi measurements and the exact prompts |

Inference: `run_finetuned_inference.py --prompt-format merged` (summary) and `run_finetuned_inference_risk.py` (risk), against `serve_model_small.py` (NF4, BF16) or Ollama (GGUF). Training-machine run scripts: [`unsloth-scripts/small_models/`](https://github.com/stratosphereips/Slips-tools/tree/main/unsloth-scripts/small_models). Judge `gpt-oss-120b` served by e-infra.cz; Raspberry Pi with Ollama 0.19.0 and llama.cpp commit `8fc0376`. Evaluation runs between 2026-10-27 and 2026-11-21.

---

For training details, see [Small Models Training Procedure](finetuning_small_models_procedure.md).  
For the earlier listwise methodology, see [Fine-Tuning Evaluation Methodology](finetuning_evaluation.md).  
For quantization of the earlier Qwen2.5-1.5B models, see [Quantization and Deployment](finetuning_quantization.md).  
Full report in Slips-tools: [MODEL_EVALUATION_REPORT.md](https://github.com/stratosphereips/Slips-tools/blob/main/unsloth-scripts/MODEL_EVALUATION_REPORT.md).
