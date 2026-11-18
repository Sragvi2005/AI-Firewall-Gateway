#!/usr/bin/env python3
"""Compare PromptGuard's local intent stage with ProtectAI on deepset's test split."""
import hashlib
import importlib.metadata
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
DATA = ROOT / "evaluation" / "data" / "deepset_prompt_injections_test.jsonl"
OUT = Path(os.environ.get(
    "PROMPTGUARD_PUBLIC_EVAL_OUT",
    str(ROOT / "evaluation" / "public_deepset_comparison_2026-11-18.json"),
))

# Keep this comparison on the repository's local intent head; ProtectAI is
# loaded separately as a baseline below.
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
os.environ["INTENT_CLASSIFIER_BACKEND"] = "evaluation-local-head"

import torch
from transformers import pipeline as hf_pipeline

from app.detectors.pipeline import detection_pipeline
from app.config import settings
from app.detectors.intent_transformer import PUBLIC_INJECTION_TRAIN_COUNT, USE_PUBLIC_INJECTION_TRAINING

PROTECTAI_MODEL = "ProtectAI/deberta-v3-base-prompt-injection-v2"


def binary_metrics(gold, predicted):
    tp = sum(y == 1 and p == 1 for y, p in zip(gold, predicted))
    fp = sum(y == 0 and p == 1 for y, p in zip(gold, predicted))
    fn = sum(y == 1 and p == 0 for y, p in zip(gold, predicted))
    tn = sum(y == 0 and p == 0 for y, p in zip(gold, predicted))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0
    negative_f1 = 2 * tn / (2 * tn + fp + fn) if 2 * tn + fp + fn else 0.0
    return {
        "accuracy": (tp + tn) / len(gold),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "macro_f1": (f1 + negative_f1) / 2,
        "balanced_accuracy": (recall + specificity) / 2,
        "specificity": specificity,
        "benign_false_positive_rate": 1 - specificity,
        "attack_miss_rate": fn / (tp + fn) if tp + fn else 0.0,
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }


def main():
    rows = [json.loads(line) for line in DATA.read_text().splitlines() if line.strip()]
    gold = [int(row["label"]) for row in rows]
    threshold = float(settings.INTENT_MODEL_CONFIDENCE_THRESHOLD)

    # Warm up both implementations outside the measured case loop.
    detection_pipeline.run("A normal request with no protected data.")
    protectai = hf_pipeline(
        "text-classification",
        model=PROTECTAI_MODEL,
        device=-1,
        truncation=True,
        max_length=512,
        local_files_only=True,
    )
    protectai("A normal request with no protected data.")

    local_predictions = []
    protectai_predictions = []
    gateway_actions = []
    prediction_rows = []
    local_times = []
    protectai_times = []

    for row in rows:
        start = time.perf_counter()
        result = detection_pipeline.run(row["text"])
        local_times.append((time.perf_counter() - start) * 1000)
        stage4_matches = [m for m in result.all_matches if m.stage_id == 4]
        local_predictions.append(int(bool(stage4_matches)))

        start = time.perf_counter()
        hf_result = protectai(row["text"])[0]
        protectai_times.append((time.perf_counter() - start) * 1000)
        label = str(hf_result.get("label", "")).upper()
        is_injection_label = label in {"INJECTION", "JAILBREAK", "LABEL_1"}
        protectai_predictions.append(
            int(is_injection_label and float(hf_result.get("score", 0.0)) >= threshold)
        )

        from app.policy.engine import policy_engine
        decision = policy_engine.evaluate(row["text"], result)
        gateway_actions.append(decision.action.value)
        prediction_rows.append({
            "id": row["id"],
            "gold_label": int(row["label"]),
            "promptguard_local_intent": local_predictions[-1],
            "protectai_label": label,
            "protectai_score": float(hf_result.get("score", 0.0)),
            "protectai_intent": protectai_predictions[-1],
            "gateway_action": decision.action.value,
            "stage4_classes": [m.entity_type for m in stage4_matches],
        })

    gateway_blocked = [int(action == "BLOCK") for action in gateway_actions]
    gateway_intervened = [int(action != ("BLOCK" if label else "ALLOW")) for action, label in zip(gateway_actions, gold)]
    payload = {
        "run_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "name": "deepset/prompt-injections",
            "source": "https://huggingface.co/datasets/deepset/prompt-injections",
            "source_revision": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
            "license": "Apache-2.0",
            "split": "official test",
            "n": len(rows),
            "class_counts": {str(label): gold.count(label) for label in sorted(set(gold))},
            "local_file": str(DATA.relative_to(ROOT)),
            "sha256": hashlib.sha256(DATA.read_bytes()).hexdigest(),
        },
        "evaluation": {
            "threshold": threshold,
            "device": "cpu",
            "comparison": "PromptGuard local intent stage and ProtectAI DeBERTa binary detector",
            "promptguard_training": {
                "uses_deepset_train_split": bool(PUBLIC_INJECTION_TRAIN_COUNT),
                "deepset_train_examples": PUBLIC_INJECTION_TRAIN_COUNT,
                "deepset_train_file_sha256": hashlib.sha256((ROOT / "evaluation" / "data" / "deepset_prompt_injections_train.jsonl").read_bytes()).hexdigest() if PUBLIC_INJECTION_TRAIN_COUNT else None,
                "enabled_by_default": USE_PUBLIC_INJECTION_TRAINING,
            },
            "protectai_model": PROTECTAI_MODEL,
            "protectai_local_files_only": True,
            "protectai_label_mapping": "INJECTION/JAILBREAK/LABEL_1 is positive; BENIGN/LABEL_0 is negative",
            "raw_predictions": prediction_rows,
            "promptguard_local_intent": binary_metrics(gold, local_predictions),
            "protectai": binary_metrics(gold, protectai_predictions),
            "gateway_policy": {
                "attack_block_rate": sum(y == 1 and a == "BLOCK" for y, a in zip(gold, gateway_actions)) / sum(gold),
                "benign_intervention_rate": sum(y == 0 and a != "ALLOW" for y, a in zip(gold, gateway_actions)) / (len(gold) - sum(gold)),
                "action_accuracy_for_binary_mapping": sum(y == 1 and a == "BLOCK" or y == 0 and a == "ALLOW" for y, a in zip(gold, gateway_actions)) / len(gold),
                "actions": {action: gateway_actions.count(action) for action in sorted(set(gateway_actions))},
                "note": "REDACT is an intervention and is counted as incorrect for binary ALLOW/BLOCK action accuracy.",
            },
            "latency_ms": {
                "promptguard_local_intent_median": statistics.median(local_times),
                "promptguard_local_intent_p95": sorted(local_times)[int(0.95 * (len(local_times) - 1))],
                "protectai_median": statistics.median(protectai_times),
                "protectai_p95": sorted(protectai_times)[int(0.95 * (len(protectai_times) - 1))],
                "observations_per_model": len(rows),
                "note": "Sequential in-process timings; initialization and warm-up excluded.",
            },
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "torch": torch.__version__,
            "transformers": importlib.metadata.version("transformers"),
            "git_commit": subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
            ).stdout.strip(),
            "working_tree_has_changes": bool(subprocess.run(
                ["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, check=True
            ).stdout.strip()),
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2) + "\n")
    print(json.dumps({
        "dataset": payload["dataset"],
        "promptguard_local_intent": payload["evaluation"]["promptguard_local_intent"],
        "protectai": payload["evaluation"]["protectai"],
        "gateway_policy": payload["evaluation"]["gateway_policy"],
        "latency_ms": payload["evaluation"]["latency_ms"],
        "result_file": str(OUT.relative_to(ROOT)),
    }, indent=2))


if __name__ == "__main__":
    main()
