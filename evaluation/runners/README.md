# Evaluation Runners

This directory contains per-benchmark evaluation runners. Each runner:
1. Loads a dataset (or subset) in the standard schema format
2. Calls the PromptGuard pipeline for each case
3. Records predicted action, detection matches, latency
4. Outputs results to `evaluation/results/<run_id>/`

## Planned Runners

| Runner | Benchmark | Status |
|--------|-----------|--------|
| `promptguard_runner.py` | Internal synthetic dataset | ✅ Exists (`../run_evaluation.py`) |
| `wildguard_runner.py` | WildGuard / WildJailbreak | 🔲 Planned |
| `cyberec_runner.py` | Cyberec Prompt Injection Dataset | 🔲 Planned |
| `bipia_runner.py` | BIPIA (Benchmark for Indirect Prompt Injection Attacks) | 🔲 Planned |

## Output Schema

Each runner writes to `evaluation/results/<run_id>/`:

| File | Description |
|------|-------------|
| `summary.json` | Aggregate metrics: accuracy, block rate, FPR, latency |
| `per_case.jsonl` | Per-case predictions: input_id, gold_label, predicted_action, confidence, reason_codes |
| `config.yaml` | Snapshot of the evaluation config used (from `evaluation/configs/`) |

> [!NOTE]
> `evaluation/results/` is excluded from version control by `.gitignore`. Commit only `summary.json` and `config.yaml` after review.
