### Small Models Fine-Tuning: Dataset and Training Procedure

**Summary:** Qwen3-0.6B and Qwen3.5-0.8B are fine-tuned for the same two tasks as the Qwen2.5-1.5B models (incident summarization, and cause and risk analysis), with exactly the same datasets and training recipe. Only the base model changes. Qwen3.5-0.8B also needs LoRA adapters on its linear-attention layers. Each model gets two adapters, one per task, and each training run takes 7–28 minutes. The main finding came after training. For very small models the standard QLoRA merge can lose part of the fine-tuning, so a merge into the dequantized 4-bit weights (`merge_dequant.py`) was added. Three GGUF export fixes were needed: dropping the MTP head, an output limit in the Modelfile, and the default system prompt. The Qwen3.5-0.8B models are published in BF16 and GGUF (q4_k_m, q5_k_m, q8_0); the q4_k_m file is half the size of the Qwen2.5-1.5B one.

**Models:** [stratosphere/qwen3.5-0.8b-slips-immune-summarization](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-summarization), [stratosphere/qwen3.5-0.8b-slips-immune-risk](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-risk)  
**Base models:** Qwen3-0.6B, Qwen3.5-0.8B | **Reference:** Qwen2.5-1.5B | **Date:** 2026-10-26 (training), 2026-10-29 (export)

---

### Index
- [Motivation](#motivation)
- [Base Models](#base-models)
- [Dataset](#dataset)
- [Training](#training)
- [Adapter Merge](#adapter-merge)
- [GGUF Export](#gguf-export)
- [Published Models](#published-models)
- [Key Findings](#key-findings)
- [Known Limitations](#known-limitations)
- [Reproducing the Runs](#reproducing-the-runs)

---

### Motivation

The Qwen2.5-1.5B models ([Summarization Training Procedure](finetuning_summarization_procedure.md), [Risk Assessment Training Procedure](finetuning_risk_procedure.md)) run on the reference device, a Raspberry Pi 5 with 8 GB of RAM, a 4-core ARM CPU and no GPU. They are close to its limit: the 4-bit GGUF file is about 1 GB and a typical incident takes minutes. Qwen3 and Qwen3.5 are newer model families with more capability per parameter, and Qwen3.5 has an architecture that keeps long inputs cheap. The question for this work:

> Can a model two or three times smaller, trained in exactly the same way, do the same job as the Qwen2.5-1.5B models?

To keep the comparison fair, only the base model changes. Datasets, prompts, hyperparameters and training length are identical to the Qwen2.5-1.5B runs.

---

### Base Models

| | Qwen2.5-1.5B (reference) | Qwen3-0.6B | Qwen3.5-0.8B |
|---|---|---|---|
| Size vs reference | 1× | 2.5× smaller | 2× smaller |
| Attention | full attention, 28 layers | full attention, 28 layers | hybrid: 6 full-attention + 18 linear-attention layers |
| Tokenizer | Qwen2.5 (152k) | same as Qwen2.5 | new (248k) |
| Extras | — | thinking mode (disabled) | vision encoder, multi-token-prediction (MTP) head |
| Unsloth base | `unsloth/Qwen2.5-1.5B-Instruct` | `unsloth/Qwen3-0.6B` | `unsloth/Qwen3.5-0.8B` |

- **Qwen3-0.6B** is the cleanest comparison: it shares the Qwen2.5 tokenizer, so its training loss is directly comparable with the reference.
- **Qwen3.5-0.8B** is the most promising for the Pi: its linear-attention layers keep a fixed-size state, so memory per input token is much smaller, which matters when every incident is a prompt of a few thousand tokens. It is also the least standard model (different tokenizer, unused vision encoder, extra prediction head).

---

### Dataset

The SFT datasets of the Qwen2.5-1.5B models are reused without changes:

| Task | Train | Eval (held out) | Dataset | How it was built |
|------|-------|-----------------|---------|------------------|
| Summary | 461 incidents | 52 | [stratosphere/immune-summary-sft-dataset](https://huggingface.co/datasets/stratosphere/immune-summary-sft-dataset) | [Summarization Training Procedure](finetuning_summarization_procedure.md) |
| Cause and risk | 1,328 records (cause and risk interleaved) | 148 | [stratosphere/immune-risk-sft-dataset](https://huggingface.co/datasets/stratosphere/immune-risk-sft-dataset) | [Risk Assessment Training Procedure](finetuning_risk_procedure.md) |

Prompt format: ChatML, no thinking tags, loss computed on the answer only.

---

### Training

Script: [`train_small.py`](https://github.com/stratosphereips/Slips-tools/blob/main/unsloth-scripts/train_small.py) (a copy of `train_qwen.py` that reads the chat format from the config). Training follows the general procedure in [Fine-Tuning Approach](finetuning_procedure.md), with the configuration of the Qwen2.5-1.5B risk model for both tasks:

| Parameter | Value |
|---|---|
| Max sequence length | 4096 |
| LoRA rank (`r`) / alpha | 64 / 64 |
| LoRA dropout | 0.0 |
| RSLoRA | enabled |
| LoRA targets | q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj |
| Extra LoRA targets (Qwen3.5 only) | in_proj_qkv, in_proj_z, out_proj (linear-attention layers) |
| Epochs | 3 |
| Learning rate | 2e-5, cosine, 20 warmup steps |
| Weight decay | 0.01 |
| Batch size (effective) | 16 (1 × grad accum 16) |
| Optimizer | adamw_8bit |
| Precision | BF16 |
| Quantization (training) | 4bit (QLoRA) |
| Hardware | single GPU, 46 GB VRAM (e-infra.cz) |

```bash
cd unsloth-scripts/
python3 train_small.py --config config_summary_qwen3.5-0.8b.yaml
python3 train_small.py --config config_risk_qwen3.5-0.8b.yaml
# Outputs: qwen3.5_0.8b_{summary,risk}_finetuned/ (adapter) + ..._merged_16bit/ (standard merge)
```

In Qwen3.5, the default LoRA targets exist only in the 6 full-attention layers: with them alone only 4% of the model would be adapted. The linear-attention projections are added so every layer gets an adapter. The vision encoder is not adapted.

**Training results:**

| Model | Task | Trainable params | Records used (train / eval) | Time | Final train loss | Final eval loss |
|-------|------|------------------|-----------------------------|------|------------------|-----------------|
| Qwen2.5-1.5B (reference) | summary | — | ~301 / — | — | 0.217 | **0.196** |
| Qwen3-0.6B | summary | 40.4M | 301/461 / 34/52 | 7 min | 0.201 | 0.203 |
| Qwen3.5-0.8B | summary | 40.9M | 299/461 / 34/52 | 13 min | 0.194 | **0.178** |
| Qwen2.5-1.5B (reference) | risk | — | ~912 / — | — | 1.057 | **1.198** |
| Qwen3-0.6B | risk | 40.4M | 912/1328 / 96/148 | 14 min | 1.123 | 1.270 |
| Qwen3.5-0.8B | risk | ~41M | 908/1328 / 96/148 | 28 min | 0.948 | **1.173** |

Qwen3-0.6B ends slightly above the reference on both tasks (summary 0.203 vs 0.196, risk 1.270 vs 1.198); with the same tokenizer this is a direct comparison. Qwen3.5-0.8B has the lowest eval loss on both tasks, but its tokenizer is different, so the losses are only indicative; answer quality is measured in the [evaluation results](finetuning_small_models_results.md). Qwen3.5 trains about 2× slower than Qwen3, because its linear-attention layers do not use optimized kernels in this setup. About a third of the records exceed the 4,096-token limit and are dropped, as in the reference runs.

---

### Adapter Merge

Script: [`merge_dequant.py`](https://github.com/stratosphereips/Slips-tools/blob/main/unsloth-scripts/merge_dequant.py)

The first GGUF files of the Qwen3-0.6B risk model scored about 3 points (out of 60) below the same model served in 4-bit, at every quantization level, including the nearly lossless q8_0. The loss happened before quantization. Running the merged model on 12 incidents with greedy decoding, and counting the specific IPs and ports cited in each cause analysis:

| How the merged Qwen3-0.6B risk model was run | Specific IPs/ports per answer | Words |
|---|---|---|
| 4-bit (NF4), as during training and evaluation | 1–5 (mean 3.0) | ~190 |
| 16-bit (fp16), standard merge | 0 (one answer 1) | ~150 |
| 16-bit (bf16), standard merge | 0 (one answer 1) | ~145 |
| GGUF q8_0 via Ollama (6 incidents), standard merge | 0 | ~140 |
| 16-bit, dq merge | ~2 | ~175 |

**Cause:** with QLoRA the adapter is trained on the **4-bit** base, but the standard merge (Unsloth's `merged_16bit`) adds it to the **original 16-bit** weights, which are close but not equal. For a 0.6B model the difference changes the behaviour. Serving the merged model in 4-bit again hid the problem.

**Fix:** `merge_dequant.py` merges the adapter into the **dequantized 4-bit weights** used in training (the "dq merge"). For Qwen3.5-0.8B, whose base is quantized at load time by Unsloth, the `--unsloth` option loads the adapter exactly as in training and rebuilds the 186 quantized layers, keeping the vision encoder and MTP head unchanged.

```bash
# Qwen3-0.6B (pre-quantized 4-bit base): ADAPTER_DIR BASE_16BIT OUT_DIR
python3 merge_dequant.py qwen3_0.6b_risk_finetuned unsloth/Qwen3-0.6B qwen3_0.6b_risk_dq
# Qwen3.5-0.8B (quantized at load time): --unsloth ADAPTER_DIR MERGED_16BIT_DIR OUT_DIR
python3 merge_dequant.py --unsloth qwen3.5_0.8b_risk_finetuned \
    qwen3.5_0.8b_risk_finetuned_merged_16bit qwen3.5_0.8b_risk_dq
```

The dq merge is not always the better one: it fixed the Qwen3-0.6B risk model, made no difference for Qwen3.5-0.8B, and at full precision the better merge depends on the model and the task (see [Full Precision (BF16)](https://stratospherelinuxips.readthedocs.io/en/develop/immune/finetuning_small_models_results.html#full-precision-bf16)). Both merges should be built and evaluated ([Slips-tools #30](https://github.com/stratosphereips/Slips-tools/issues/30)).

---

### GGUF Export

Script: [`quantize_to_ollama_small.sh`](https://github.com/stratosphereips/Slips-tools/blob/main/unsloth-scripts/quantize_to_ollama_small.sh). The general conversion procedure is in [Quantization and Deployment](finetuning_quantization.md).

| Model | q4_k_m | q5_k_m | q8_0 |
|---|---|---|---|
| Qwen3-0.6B | 379 MB | 424 MB | 610 MB |
| Qwen3.5-0.8B | 505 MB | 552 MB | 775 MB |
| Qwen2.5-1.5B (reference) | 986 MB | 1.1 GB | 1.6 GB |

Three fixes were needed. None of the problems raises an error; each would silently change the deployed model:

| Problem | Symptom | Fix |
|---------|---------|-----|
| Qwen3.5 MTP head (used only for speculative decoding, not fine-tuned) | The llama.cpp converter exports it as an extra layer; Ollama 0.19 refuses to load the file | Export without it (`--no-mtp`) |
| Ollama's OpenAI endpoint ignores `max_completion_tokens` | One request generated 81,920 tokens in almost 8 minutes | Output limit in the Modelfile (`--num-predict`: 1,024 summary, 512 risk) |
| Training chat template inserts Qwen's default system prompt when a request has none | The risk models were trained with it, but the Modelfile copied from the Qwen2.5 models lacked it | Default system prompt added to the Modelfile (`SYSTEM`); effect on scores within ±0.75 points |

```bash
./quantize_to_ollama_small.sh --model-dir qwen3.5_0.8b_risk_dq \
    --name stratosphere/qwen3.5-0.8b-slips-immune-risk --num-predict 512 --no-mtp
# Builds q4_k_m, q5_k_m and q8_0 and registers them in the local Ollama; --push publishes
```

The system prompt fix also applied to the published Qwen2.5-1.5B summary and risk models on Ollama, which were rebuilt and republished.

---

### Published Models

> **[stratosphere/qwen3.5-0.8b-slips-immune-summarization](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-summarization)**  
> **[stratosphere/qwen3.5-0.8b-slips-immune-risk](https://huggingface.co/stratosphere/qwen3.5-0.8b-slips-immune-risk)**

Each repository contains the BF16 weights (dq merge, loadable as a text-only model with Transformers), the GGUF files (q4_k_m, q5_k_m, q8_0), the LoRA adapter, the training configuration, and a model card with the exact prompts.

Qwen3-0.6B is not published: its summary model is unstable once quantized (some files leave parts of the output template unfilled) and it slows down the most on long incidents. Its configurations are in the Slips-tools repository.

---

### Key Findings

1. **The recipe transfers to smaller models unchanged.** No new data and no new hyperparameters were needed; only Qwen3.5's linear-attention layers needed extra LoRA targets. Final eval losses are within 0.08 of the reference (Qwen3-0.6B) or below it (Qwen3.5-0.8B).

2. **Training is cheap.** Each adapter trains in 7–28 minutes on a single GPU, so retraining for new data or new base models is not a bottleneck.

3. **Merging is not a formality for very small models.** The standard QLoRA merge lost the specific evidence in the Qwen3-0.6B risk answers (from about 3 IPs/ports per answer to 0). Merging into the dequantized 4-bit weights restores it, but is not better in every case, so both merges must be built and evaluated.

4. **Export details matter as much as training.** The MTP head, the output limit and the system prompt each changed the deployed model without any error. The Modelfile must reproduce the training conditions, not only load the weights.

---

### Known Limitations
- **Long incidents dropped from training:** about 31% of the records exceed the 4,096-token training limit and are silently dropped; they are the longest and most complex incidents. Kept for a like-for-like comparison with the reference. Mitigation: a longer training sequence length ([Slips-tools #39](https://github.com/stratosphereips/Slips-tools/issues/39)), and training on the grouped, recursively reduced request format that Slips uses for large alerts ([#36](https://github.com/stratosphereips/Slips-tools/issues/36)).
- **Summary targets wrapped in code fences:** about a third of the summary training targets are wrapped in Markdown code fences, and the models learn to emit them. Mitigation: strip the fences in the next dataset version ([Slips-tools #40](https://github.com/stratosphereips/Slips-tools/issues/40)).
- **Losses not comparable across tokenizers:** Qwen3.5-0.8B uses a different tokenizer, so its lower loss is only indicative. Mitigation: model quality is measured with the LLM judge in the [evaluation results](finetuning_small_models_results.md).
- **Unified model on Ollama not yet fixed:** the default system prompt fix is still pending for the unified Qwen2.5-1.5B model. Mitigation: rebuild and republish its tags ([Slips-tools #29](https://github.com/stratosphereips/Slips-tools/issues/29)).

---

### Reproducing the Runs

All scripts are in [`unsloth-scripts/`](https://github.com/stratosphereips/Slips-tools/tree/main/unsloth-scripts) in Slips-tools; the run scripts used on the training machine are in [`small_models/`](https://github.com/stratosphereips/Slips-tools/tree/main/unsloth-scripts/small_models).

**Environment:** single GPU with 46 GB of VRAM; torch 2.14.1+cu130, unsloth 2026.10.8, transformers 5.17.0, trl 1.15.0. Export with Ollama 0.19.0 and llama.cpp.

| Config | Base model | Adapter | Merged 16-bit model |
|--------|-----------|---------|---------------------|
| `config_summary_qwen3-0.6b.yaml` | `unsloth/Qwen3-0.6B` | `qwen3_0.6b_summary_finetuned` | `qwen3_0.6b_summary_finetuned_merged_16bit` (1.2 GB) |
| `config_risk_qwen3-0.6b.yaml` | `unsloth/Qwen3-0.6B` | `qwen3_0.6b_risk_finetuned` | `qwen3_0.6b_risk_finetuned_merged_16bit` (1.2 GB) |
| `config_summary_qwen3.5-0.8b.yaml` | `unsloth/Qwen3.5-0.8B` | `qwen3.5_0.8b_summary_finetuned` | `qwen3.5_0.8b_summary_finetuned_merged_16bit` (1.7 GB, incl. vision encoder) |
| `config_risk_qwen3.5-0.8b.yaml` | `unsloth/Qwen3.5-0.8B` | `qwen3.5_0.8b_risk_finetuned` | `qwen3.5_0.8b_risk_finetuned_merged_16bit` (1.7 GB, incl. vision encoder) |

Reference values for Qwen2.5-1.5B are read from the `trainer_state.json` of the published models (`config_summary_4096_20gb.yaml`, `config_risk_4096_20gb.yaml`).

---

For evaluation results, see [Small Models: Evaluation Results](finetuning_small_models_results.md).  
For the general pipeline, see [Fine-Tuning Approach](finetuning_procedure.md).  
For GGUF conversion and Ollama deployment, see [Quantization and Deployment](finetuning_quantization.md).  
Full report in Slips-tools: [SMALL_MODELS_FINETUNING.md](https://github.com/stratosphereips/Slips-tools/blob/main/unsloth-scripts/SMALL_MODELS_FINETUNING.md).
