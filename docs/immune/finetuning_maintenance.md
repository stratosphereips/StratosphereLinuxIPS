### Model Maintenance and Update Strategy

**Summary:** The fine-tuned Slips Immune models learn from Slips incidents, so they have to follow Slips. New threats appear as new detections and evidence types, Slips changes how it builds its prompts, and better small base models are released. This document analyzes the options for keeping the models up to date: prompt-only updates, incremental fine-tuning, periodic retraining, retrieval of context, and base model replacement. It recommends **event-triggered retraining from scratch on an extended dataset**, behind a fixed **evaluation gate**. The strategy relies on two results of this project. Training a model takes 7–28 minutes on one GPU, so retraining is cheap. The pointwise LLM judge gives absolute scores, so a new model can be compared with the deployed one without re-judging old models. A candidate is deployed only if its quantized file scores at least as well as the current model on a fixed test set and better on incidents of the new threat. Versioned releases on Hugging Face allow devices to update and roll back.

---

### Index
- [What Changes Over Time](#what-changes-over-time)
- [Update Strategies Compared](#update-strategies-compared)
- [Recommended Strategy](#recommended-strategy)
- [Update Triggers](#update-triggers)
- [Update Pipeline](#update-pipeline)
- [Evaluation Gate](#evaluation-gate)
- [Release, Rollout and Rollback](#release-rollout-and-rollback)
- [Cost of an Update](#cost-of-an-update)
- [Key Findings](#key-findings)
- [Known Limitations](#known-limitations)

---

### What Changes Over Time

| Change | Example | Effect on the models |
|--------|---------|----------------------|
| New threats, new Slips detections | A new detection module or new evidence descriptions in Slips alerts | The model sees evidence text it was never trained on; summaries and risk levels may be vague or wrong |
| Different traffic mix | Networks with more benign or IoT traffic than the training data | Calibration shifts; the test sets are mostly malware incidents (45 of 47, 62 of 67) |
| Slips prompt and pipeline | `alert_summary` prompt versions, grouping and recursive reduction of large alerts | The input format moves away from the training format |
| New base models | Qwen3, Qwen3.5 released after the Qwen2.5 models were trained | Smaller or better models become available for the same task |
| Runtimes | Ollama and llama.cpp releases, new GGUF features (e.g. Qwen3.5's MTP head) | Deployment can break or change behaviour without an error |

The first row is the core requirement: the model must adapt to new threats. The others show that maintenance is not only retraining. The input format, the base model and the runtime change too, and each of them has silently changed model behaviour during this project.

---

### Update Strategies Compared

| Strategy | How | Pros | Cons | Use |
|----------|-----|------|------|-----|
| **Prompt-only** | Add context or instructions to the prompt, no training | Instant, no GPU | Small models follow long instructions poorly; adds tokens, which is the main cost on the Pi (prompt processing dominates) | Short-term fix only |
| **Context retrieval** | Add descriptions of the matched detection or threat intelligence to the prompt | No training; knowledge stays current | Same token cost; needs a curated knowledge source; not evaluated yet | Complement for very new threats |
| **Incremental fine-tuning** | Continue training the current adapter only on new incidents | Fast, small dataset | Forgets earlier behaviour unless old data is replayed; adapters drift over many rounds; harder to reproduce | Not recommended |
| **Periodic retraining from scratch** | Extend the dataset with new incidents and retrain from the base model | Reproducible; no forgetting; same recipe and scripts as today; training takes minutes | Needs new labelled answers (teacher models and judge) for the new incidents | **Recommended** |
| **Base model replacement** | Retrain the same dataset on a newer base model | Can improve quality and speed at once (Qwen3.5-0.8B is half the size of Qwen2.5-1.5B and as good once quantized) | Architecture-specific issues (LoRA targets, merge, export) | At each major base model release |

Retraining from scratch is affordable because both the data pipeline and the training are already automated, and because the models are small. The expensive part of an update is labelling the new incidents and evaluating the candidate, not training it.

---

### Recommended Strategy

1. **Collect** Slips alerts continuously from the Stratosphere captures and test networks, keeping a record of which Slips version and detections produced them.
2. **Trigger** an update when one of the conditions in [Update Triggers](#update-triggers) holds, not on a fixed calendar.
3. **Extend** the dataset with the new incidents, labelled with the same best-of-N procedure as the original datasets, and keep all previous records (no forgetting).
4. **Retrain** from the base model with the current recipe; on base model releases, also train the new base model on the same data.
5. **Evaluate** every candidate in its deployed form (quantized GGUF, both merges) with the pointwise judge on a fixed test set plus a test set of new-threat incidents.
6. **Release** only candidates that pass the [Evaluation Gate](#evaluation-gate), as a new version, keeping the previous one available for rollback.

---

### Update Triggers

| Trigger | How it is detected | Action |
|---------|--------------------|--------|
| New Slips detection or evidence type | Slips release notes; evidence descriptions in new alerts not present in the training data | Sample incidents with the new evidence, retrain |
| Quality drop on recent incidents | Monthly sample of recent incidents (e.g. 20) answered by the deployed model and scored by the judge; mean score below the release score by more than the judge's noise (~1 point) | Retrain with the recent incidents |
| Slips prompt format change | New `PROMPT_VERSION` in the `alert_summary` module | Rebuild training data in the new format, retrain |
| New small base model | Release of a new model family of similar or smaller size | Train it on the current dataset, compare with the gate |
| Runtime change | New Ollama or llama.cpp version on the devices | Re-run the Pi benchmark and the quality check on the deployed file; no retraining unless it fails |
| New Slips release | Slips release notes, especially changes to `llm_proxy`, `alert_summary` or module shutdown | Re-run the end-to-end test on the Pi ([Step 4 of the deployment guide](finetuning_deployment.md)) before updating devices; no retraining unless the prompt format changed |

---

### Update Pipeline

All steps reuse the scripts in [Slips-tools](https://github.com/stratosphereips/Slips-tools) that built the current models:

| Step | Scripts | Documentation |
|------|---------|---------------|
| 1. Sample new incidents from Slips `alerts.json` logs | `sample_dataset.sh` | [Summarization Dataset Report](DATASET_REPORT.md) |
| 2. Build the compact DAG of each incident | `generate_dag_analysis.sh` | [Alert DAG Parser Documentation](README_alert_dag.md) |
| 3. Generate candidate answers with teacher models | `generate_llm_analysis.sh`, `generate_cause_risk_analysis.sh` | [Summarization Workflow](README_dataset_summary_workflow.md), [Risk Analysis Workflow](README_dataset_risk_workflow.md) |
| 4. Correlate and merge with the existing dataset (deduplicated by incident) | `correlate_incidents.py`, `correlate_risks.py`, `merge_datasets.py` | [Summarization Dataset Report](DATASET_REPORT.md) |
| 5. Score the candidate answers and select the best one per incident | `evaluate_pointwise.py`, `filter_dataset*.py`, `select_best_responses*.py` | [Summarization Training Procedure](finetuning_summarization_procedure.md), [Risk Assessment Training Procedure](finetuning_risk_procedure.md) |
| 6. Train | `train_small.py` | [Small Models Training Procedure](finetuning_small_models_procedure.md) |
| 7. Merge (standard and dequantized) and export GGUF | `merge_dequant.py`, `quantize_to_ollama_small.sh` | [Small Models Training Procedure](finetuning_small_models_procedure.md) |
| 8. Evaluate (quality and Pi speed) | `run_finetuned_inference*.py`, `evaluate_pointwise.py`, `analyze_pointwise.py`, `rpi_bench/` | [Small Models: Evaluation Results](finetuning_small_models_results.md) |

The held-out test sets must never enter steps 4–6. New-threat test incidents are split off in step 1, before any labelling.

---

### Evaluation Gate

A candidate replaces the deployed model only if all of the following hold for the **quantized file that will be deployed**:

| Check | Criterion |
|-------|-----------|
| Fixed test set (47 summary, 67 cause/risk incidents) | Mean score not lower than the deployed model by more than ~1 point (the judge's noise) |
| New-threat test set | Mean score higher than the deployed model |
| Large incidents (≥ 2000 events) | No drop compared with the deployed model |
| Format | No answers with unfilled template text (format check in `analyze_pointwise.py`) |
| Both merges | Standard and dequantized merges evaluated; the better one is released |
| Raspberry Pi | Time per incident and peak memory within the current model's figures |
| Slips end to end | Slips run on the Pi with the candidate as backend: every alert gets a summary, with no `LLM summary unavailable` entries |

The gate works because the judge is **pointwise**: each answer gets an absolute score, so the deployed model's stored scores stay valid and only the candidate has to be judged. Two conditions keep this true. The judge model and the rubric version stay fixed between releases; `analyze_pointwise.py` refuses to mix rubric versions. When the rubric has to change, as it did for summaries in this project, all compared models are re-judged with the new version.

The gate encodes lessons from this project. The trained (NF4) model and its quantized files can differ, so only the deployed file is evaluated. The better merge depends on the model and the task. A judge can reward copying the input, so rubric changes need a check against reference models.

---

### Release, Rollout and Rollback

- **Versioning:** each release is a new revision of the Hugging Face model repository, tagged with a version (e.g. `v2`), and new Ollama tags. The model card records the training data version, the configuration, the evaluation scores and the Slips version used to build the dataset. The training configuration and dataset version are kept in Slips-tools.
- **Rollout:** Slips' auto-update ([Updating Slips](updating_slips.md)) updates the Slips code, not the model files. Devices update the model by downloading the new GGUF (`hf download ... --revision v2`) and restarting the model server. The backend alias in `slips.yaml` does not change, so no Slips configuration change is needed. See [Deploying the Fine-Tuned Models with Slips](finetuning_deployment.md).
- **Rollback:** the previous GGUF file is kept on the device until the new one has run without errors. Rolling back means pointing the model server to the previous file.
- **Artifacts:** adapters, merged weights and training logs are kept outside the training machine, so any release can be rebuilt ([Slips-tools #37](https://github.com/stratosphereips/Slips-tools/issues/37)).

---

### Cost of an Update

| Step | Measured cost in this project |
|------|-------------------------------|
| Training | 7–28 minutes per adapter on a single GPU (two adapters per model) |
| Merge and GGUF export | Minutes per model |
| Judge evaluation of one candidate | ~19 s per judge call: about 15 minutes for the summary test set and 40 minutes for cause and risk (two calls per incident) |
| Raspberry Pi benchmark | 5 incidents × 3 requests (summary, cause, risk) at 2–5 minutes per incident with llama.cpp, per quantization level |
| Labelling new incidents | Teacher model calls and judge scoring for each new incident; the largest cost, proportional to the number of new incidents |

An update of both models, excluding labelling, fits in a working day.

---

### Key Findings

1. **Retraining from scratch is the most practical way to adapt to new threats.** Training takes minutes and the pipeline is already automated, so there is no need for incremental fine-tuning and its risk of forgetting earlier behaviour.

2. **Maintenance is more than retraining.** In this project the input format, the base model, the merge and the runtime each changed model behaviour without an error. Every update must be checked on the deployed file, on the target device.

3. **An absolute judge makes continuous evaluation possible.** With pointwise scores the deployed model is judged once and each candidate is compared against stored scores, as long as the judge and the rubric version stay fixed.

4. **New base models are part of maintenance.** The same data and recipe moved from Qwen2.5-1.5B to Qwen3.5-0.8B with equal quality at half the size; each new small model family is a candidate update.

5. **Model benchmarks are not enough; the integration has to be tested too.** Running Slips end to end on the Pi with the recommended model showed that the model answered correctly, but Slips lost the summaries when analyzing a file, because its LLM modules are stopped before the alerts are produced and before the replies arrive. No model benchmark could have found this. It was reported ([Slips #2239](https://github.com/stratosphereips/StratosphereLinuxIPS/issues/2239)) and fixed in Slips ([#2240](https://github.com/stratosphereips/StratosphereLinuxIPS/pull/2240)), and an end-to-end run is now part of the evaluation gate and of every Slips update.

---

### Known Limitations
- **Not yet run end to end:** the strategy reuses the scripts that built the current models, but a full trigger-to-release cycle with new-threat incidents has not been run yet. Mitigation: run it at the next Slips detection release, and document the result.
- **Labelling depends on teacher models:** new incidents are labelled by large LLMs and selected by the judge, so labels inherit their errors and biases. Mitigation: spot-check new labels, especially for new threats.
- **Small test sets:** 47 and 67 incidents, mostly malware; differences under about 1 point are not measurable. Mitigation: grow the fixed test set with each release, including normal traffic, while keeping the previous set for comparability.
- **Training format differs from Slips' prompt:** the models are trained on the DAG format, while the `alert_summary` module sends its own grouped and recursively reduced prompts. Mitigation: train on the Slips request format ([Slips-tools #36](https://github.com/stratosphereips/Slips-tools/issues/36)).
- **Long incidents:** about 31% of the training records exceed the 4,096-token limit and are dropped. Mitigation: longer training sequences ([Slips-tools #39](https://github.com/stratosphereips/Slips-tools/issues/39)).

---

For the deployment of the models, see [Deploying the Fine-Tuned Models with Slips](finetuning_deployment.md).  
For the evaluation protocol and results, see [Small Models: Evaluation Results](finetuning_small_models_results.md).  
For the training procedure, see [Small Models Training Procedure](finetuning_small_models_procedure.md).
