### Deploying the Fine-Tuned Models with Slips

**Summary:** This guide explains how to run the fine-tuned Slips Immune models next to Slips on a Raspberry Pi 5 and connect them to Slips. The model files (GGUF) are downloaded from Hugging Face and served locally with llama.cpp (recommended) or Ollama. Slips' `llm_proxy` module is then configured to send its requests to the local server. The full path (Slips → `llm_proxy` → `llama-server`) was tested on a Raspberry Pi 5: 18 of 18 alerts summarized, about one minute per summary. The recommended setup is Qwen3.5-0.8B at q4_k_m or q8_0, served by `llama-server` with flash attention off. It processes a full incident (summary, cause and risk) in 2.2–2.3 minutes on a Pi 5 and uses 2–3 GB of RAM per model.

**Recommended model:** [stratosphere/qwen3.5-0.8b-slips-immune-risk](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-risk), [stratosphere/qwen3.5-0.8b-slips-immune-summarization](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-summarization)  
**Runtime:** llama.cpp `llama-server` (Ollama 0.19 or later also supported) | **Hardware:** Raspberry Pi 5, 8 GB

---

### Index
- [Overview](#overview)
- [Requirements](#requirements)
- [Choosing a Model](#choosing-a-model)
- [Step 1 — Download the Model](#step-1--download-the-model)
- [Step 2a — Serve with llama.cpp (recommended)](#step-2a--serve-with-llamacpp-recommended)
- [Step 2b — Serve with Ollama](#step-2b--serve-with-ollama)
- [Step 3 — Connect the Model to Slips](#step-3--connect-the-model-to-slips)
- [Step 4 — Verify](#step-4--verify)
- [Raspberry Pi Recommendations](#raspberry-pi-recommendations)
- [Known Limitations](#known-limitations)

---

### Overview

```
Slips modules (alert_summary, ...)
        │  llm_request / llm_response channels
        ▼
llm_proxy module ── backend alias ──► local model server (llama-server :8080 or Ollama :11434)
                                              │
                                              ▼
                                     fine-tuned GGUF model
```

Slips does not load the model itself. The `llm_proxy` module keeps a queue of requests from other Slips modules and sends them to one or more **backends**, each a named connection to a model server. The `alert_summary` module, which writes one analyst summary per Slips alert, picks a backend from its `allowed_backends` list. Supported providers are `ollama` (Ollama's `/api/chat`), `openai` (any OpenAI-compatible `/chat/completions` endpoint, including `llama-server`), and `anthropic`.

---

### Requirements

| Component | Requirement |
|-----------|-------------|
| Device | Raspberry Pi 5, 8 GB RAM, 64-bit OS, NVMe storage recommended, heatsink or fan |
| Slips | Installed on the Pi, see [Installing Slips on the RPI](installing_slips_in_the_rpi.md) |
| Runtime | llama.cpp (`llama-server`), or Ollama 0.19 or later |
| Download tool | `huggingface_hub` (`pip install -U huggingface_hub`, provides the `hf` command) |
| Disk | 0.5–0.8 GB per Qwen3.5-0.8B GGUF file |

---

### Choosing a Model

| Model | File (q4_k_m / q8_0) | Time per incident on the Pi (llama.cpp) | Quality | Recommendation |
|-------|----------------------|-------------------------------------------|---------|----------------|
| **Qwen3.5-0.8B** | 529 MB / 812 MB | 2.3 / 2.2 min | Risk ~28–29.5/60, summary ~17–18/40; loses nothing to quantization | **Recommended** |
| Qwen2.5-1.5B | ~1 GB / 1.6 GB | 3.7 / 5.0 min | Same as Qwen3.5-0.8B once quantized | Works, larger and slower; on ollama.com |
| Qwen3-0.6B | — | 3.1 / 2.6 min | Unstable summaries once quantized | Not published |

- **q4_k_m** where memory is tight, **q8_0** otherwise: both take about the same time on the Pi, and q8_0 avoids a repetition loop seen on one incident at q4_k_m and q5_k_m.
- There are two models, one per task: `-risk` (cause analysis and risk assessment) and `-summarization` (incident summary). Both fit in memory at the same time.

Quality and speed figures are from [Small Models: Evaluation Results](finetuning_small_models_results.md).

---

### Step 1 — Download the Model

```bash
mkdir -p ~/models && cd ~/models
hf download stratosphere/qwen3.5-0.8b-slips-immune-risk \
    gguf/qwen3.5-0.8b-slips-immune-risk-Q4_K_M.gguf --local-dir .
hf download stratosphere/qwen3.5-0.8b-slips-immune-summarization \
    gguf/qwen3.5-0.8b-slips-immune-summarization-Q4_K_M.gguf --local-dir .
# Files: ~/models/gguf/qwen3.5-0.8b-slips-immune-{risk,summarization}-Q4_K_M.gguf
```

Replace `Q4_K_M` with `Q5_K_M` or `Q8_0` for the other quantization levels.

---

### Step 2a — Serve with llama.cpp (recommended)

Build `llama-server` on the Pi:

```bash
git clone https://github.com/ggml-org/llama.cpp ~/llama.cpp && cd ~/llama.cpp
cmake -B build
cmake --build build --config Release -j 4 --target llama-server
```

Start one server per model:

```bash
~/llama.cpp/build/bin/llama-server -m ~/models/gguf/qwen3.5-0.8b-slips-immune-risk-Q4_K_M.gguf \
    -c 8192 -n 512 --temp 0 -fa off -t 4 --host 127.0.0.1 --port 8080
```

| Option | Value | Why |
|--------|-------|-----|
| `-c` | 8192 | Context: up to 4,096 input tokens plus the answer, with margin |
| `-n` | 512 (risk), 1024 (summary) | Output limit; always set it, a looping answer otherwise runs until the context is full |
| `--temp` | 0 | Greedy decoding, as in the evaluation |
| `-fa off` | | Flash attention is on by default and slows generation on the Pi's CPU (+16% speed with it off for Qwen3.5-0.8B, +90% for Qwen3-0.6B) |
| `-t` | 4 | One thread per Cortex-A76 core |
| `--host` | 127.0.0.1 | Serve only to the local Slips |

The chat template embedded in the GGUF file adds the default system prompt used in training, so no extra prompt setup is needed. To serve the summarization model at the same time, start a second server on another port (for example `--port 8081`).

---

### Step 2b — Serve with Ollama

The Qwen3.5-0.8B models are not on ollama.com, so the Ollama model is created from the downloaded file with a Modelfile. The Modelfile reproduces the training conditions: plain ChatML, the default system prompt, and an output limit (Ollama's OpenAI endpoint ignores the `max_completion_tokens` request parameter).

```bash
cd ~/models/gguf
cat > Modelfile <<'EOF'
FROM ./qwen3.5-0.8b-slips-immune-risk-Q4_K_M.gguf

SYSTEM """You are Qwen, created by Alibaba Cloud. You are a helpful assistant."""

TEMPLATE """{{ if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{ end }}<|im_start|>user
{{ .Prompt }}<|im_end|>
<|im_start|>assistant
{{ .Response }}<|im_end|>
"""

PARAMETER stop "<|im_end|>"
PARAMETER stop "<|endoftext|>"
PARAMETER num_ctx 8192
PARAMETER num_predict 512
EOF
ollama create stratosphere/qwen3.5-0.8b-slips-immune-risk:q4_k_m -f Modelfile
```

Use `num_predict 1024` for the summarization model. The published Qwen2.5-1.5B models can be pulled directly, for example `ollama pull stratosphere/qwen2.5-1.5b-slips-immune-risk:q5_k_m`.

With the same file and prompt, Ollama is 1.6–3.1× slower than llama.cpp on the Pi, mainly in prompt processing (time to first token 61–146 s vs 17–55 s), but uses less memory (1.5–1.8 GB vs 2.0–2.5 GB for Qwen3.5-0.8B).

---

### Step 3 — Connect the Model to Slips

In `config/slips.yaml`, enable `llm_proxy`, add a backend for the local server, and select it in `alert_summary`.

**llama.cpp backend** (`openai` provider; Slips requires an API key for this provider, `llama-server` ignores it):

```yaml
llm_proxy:
  enabled: true
  default_backend: immune-qwen35
  worker_threads: 1
  backends:
    immune-qwen35:
      provider: openai
      model: qwen3.5-0.8b-slips-immune-risk
      base_url: http://127.0.0.1:8080/v1
      api_key: local
      timeout: 300

alert_summary:
  enabled: true
  allowed_backends: [immune-qwen35]
```

**Ollama backend:**

```yaml
    immune-qwen35-ollama:
      provider: ollama
      model: stratosphere/qwen3.5-0.8b-slips-immune-risk:q4_k_m
      base_url: http://127.0.0.1:11434
      timeout: 300
```

- `worker_threads: 1` sends one request at a time. On the Pi, parallel requests to the same model server only share the 4 cores.
- `timeout` and `alert_summary.llm_response_timeout_seconds` (300 by default) must cover a full request on the Pi. With Ollama, increase both if summaries end with timeout errors.
- The `alert_summary` module sends `llm_max_tokens` (220 by default) with each request; the server's own limit (`-n` or `num_predict`) still applies as a safety cap.

---

### Step 4 — Verify

Check the model server:

```bash
curl -s http://127.0.0.1:8080/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Explain in one sentence what a port scan is."}],"max_tokens":60}'
```

Run Slips on a bundled capture that raises alerts (`alert_summary` only runs on alerts, not on single evidence; `test7-malicious.pcap`, for example, produces evidence but no alert in Slips 1.1.24). With the Docker image, `--net=host` lets Slips reach the model server on `127.0.0.1`, and the edited `slips.yaml` is mounted into the container:

```bash
mkdir -p output
docker run --rm --net=host \
  -v $PWD/slips.yaml:/StratosphereLinuxIPS/config/slips_llm.yaml:ro \
  -v $PWD/output:/StratosphereLinuxIPS/output \
  stratosphereips/slips:latest \
  /StratosphereLinuxIPS/slips.py -c config/slips_llm.yaml \
    -f dataset/test18-malicious-ctu-sme-11-win/zeek-labeled -o output/test18
cat output/test18/alerts/alerts_summary.log
```

Each Slips alert gets one summary paragraph in `alerts/alerts_summary.log`, or a one-line error entry if the request failed. The operational logs `alert_summary/alert_summary.log` and `llm_proxy/llm_proxy.log` (`log_verbosity` 2 or 3) show which backend was used, the estimated prompt size, and when each request was sent and answered.

> **Slips version:** use the `develop` branch or a Slips release newer than 1.1.24. In Slips 1.1.24 and earlier, file input (`-f`) stops `alert_summary` before all alerts are summarized, so most entries in `alerts_summary.log` end as `LLM summary unavailable` or are missing ([Slips #2239](https://github.com/stratosphereips/StratosphereLinuxIPS/issues/2239), fixed in [#2240](https://github.com/stratosphereips/StratosphereLinuxIPS/pull/2240)). See [Known Limitations](#known-limitations).

**Tested on a Raspberry Pi 5** (8 GB, NVMe, official Slips Docker image 1.1.24, `llama-server` with the Qwen3.5-0.8B risk model q4_k_m, configuration as in Step 3, and a one-function change to `alert_summary` that was later replaced by the fix in [Slips #2240](https://github.com/stratosphereips/StratosphereLinuxIPS/pull/2240)):

| Measure | Result |
|---------|--------|
| Alerts raised on `test18-malicious-ctu-sme-11-win` | 18 |
| Summaries written | 18 of 18, no errors |
| Prompt size per alert | 1,007–1,624 tokens (no recursive reduction needed) |
| Time per summary (request to written entry) | 40–71 s, median 60 s |
| Summary length | 65–115 words |
| `llama-server` memory | ~3.0 GB resident |
| Temperature | 55 °C, no throttling |

Example summary from this run:

> The current alert indicates a suspicious connection to an unknown destination port (5888/TCP) from an internal IP (192.168.1.107), with multiple reconnection attempts to the same external IP (66.63.168.35), suggesting potential unauthorized access or data exfiltration. [...] The repeated reconnection attempts and connection to a non-standard port warrant further investigation into the legitimacy of the connection and potential security risks.

Re-tested with Slips `develop` including the fix ([#2240](https://github.com/stratosphereips/StratosphereLinuxIPS/pull/2240)) and no other change: on the same capture Slips raised 25 alerts and summarized all 25 (36–65 s per summary, median 43 s), then exited on its own.

The summaries are generated one at a time, so a burst of alerts is summarized with a delay of about one minute per alert.

---

### Raspberry Pi Recommendations
- **Cooling:** without active cooling the Pi reached 83–84 °C during long runs and started throttling. Use a heatsink or fan for continuous use.
- **Memory:** each Qwen3.5-0.8B model needs 2.0–3.0 GB with llama.cpp (3.0 GB resident in the end-to-end test). Both models together with Slips fit in 8 GB; check free memory before adding more models.
- **One runtime per model file:** even with greedy decoding, llama.cpp and Ollama produce different answers for the same file. The published quality scores were measured with Ollama answers.
- **Keep the output limit:** on one incident with many near-identical events, the q4_k_m and q5_k_m summary files repeat a line until the limit. The q8_0 file does not.

---

### Known Limitations
- **Slips' prompt differs from the training prompt:** the `alert_summary` module builds its own prompts (grouped evidence, recursive reduction of large alerts, recent history), while the models were trained on the compact DAG format. The default `slips.yaml` uses the Qwen2.5-1.5B risk model for this module. Mitigation: training on the Slips request format is planned ([Slips-tools #36](https://github.com/stratosphereips/Slips-tools/issues/36)).
- **Summaries lost in Slips 1.1.24 and earlier (fixed):** with file input (`-f`), these versions stop `alert_summary` and `llm_proxy` when the input is processed, before `evidence_handler`, which keeps raising alerts from its backlog, and without waiting for replies already requested from the model. On the Pi, where a reply takes about a minute, no alert got a summary: in v1.1.24, 6 of 19 alerts were written as `LLM summary unavailable` and 13 never reached the module; in `develop` before the fix, 3 of 25 and 22. Live capture (`-i`) is mostly unaffected, but a stop or an update loses the summaries in progress. Mitigation: fixed in [Slips #2240](https://github.com/stratosphereips/StratosphereLinuxIPS/pull/2240) (the LLM modules now stop after `evidence_handler` and finish their pending work); use `develop` or the next Slips release. Details in [Slips #2239](https://github.com/stratosphereips/StratosphereLinuxIPS/issues/2239).
- **Two model files for two tasks:** cause/risk and summary are separate models. Mitigation: run both servers, or use the unified Qwen2.5-1.5B model, which handles all tasks in one file ([Unified Fine-Tuned Model: Evaluation Results](finetuning_unified_results.md)).

---

For model quality and Raspberry Pi measurements, see [Small Models: Evaluation Results](finetuning_small_models_results.md).  
For how the models are trained, see [Small Models Training Procedure](finetuning_small_models_procedure.md).  
For how deployed models are kept up to date, see [Model Maintenance and Update Strategy](finetuning_maintenance.md).
