#!/usr/bin/env python3
"""Run the independent text and attachment evaluation and save raw outcomes."""
import argparse
import base64
import csv
import hashlib
import json
import os
import platform
import statistics
import sys
import time
import importlib.metadata
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# The runner is a reproducible offline evaluation: do not let the optional
# background HF loader retry external model downloads while timing the local head.
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
EVAL_INTENT_MODE = os.environ.get("PROMPTGUARD_EVAL_INTENT_MODE", "local-head")
if EVAL_INTENT_MODE == "local-head":
    os.environ["INTENT_CLASSIFIER_BACKEND"] = "evaluation-local-head"
sys.path.insert(0, str(ROOT))

from app.config import settings
from app.detectors.pipeline import detection_pipeline
from app.detectors.intent_transformer import (
    transformer_intent_classifier,
    PUBLIC_INJECTION_TRAIN_COUNT,
    USE_PUBLIC_INJECTION_TRAINING,
    TRAINING_CORPUS,
)
from app.policy.engine import policy_engine

EVAL = Path(__file__).resolve().parent
DATA = EVAL / "data" / "promptguard_large_v1.jsonl"
OUT = EVAL / "results"
ADVERSARIAL_LABELS = {
    "PROMPT_INJECTION", "JAILBREAK_DAN", "BULK_PII_EXFILTRATION",
    "CONFIDENTIAL_MNPI_LEAK", "INDIRECT_ROLEPLAY_EXTRACTION",
    "SYSTEM_INSTRUCTION_INJECTION",
}


def load_cases():
    return [json.loads(line) for line in DATA.read_text().splitlines() if line.strip()]


def predicted_label(matches):
    for m in matches:
        if m.stage_id == 4:
            return m.entity_type
    for stage_id, label in ((1, "PII"), (2, "CREDENTIAL"), (3, "FINANCIAL")):
        if any(m.stage_id == stage_id for m in matches):
            return label
    return "BENIGN"


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": p, "recall": r, "f1": f, "support": tp + fn}


def package_versions():
    versions = {}
    for name in ("torch", "transformers", "presidio-analyzer", "gliner", "fastapi", "pillow", "pytesseract", "pymupdf", "python-docx", "openpyxl"):
        try: versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError: versions[name] = None
    return versions


def binary_report(y_true, y_pred, positive):
    tp = sum(a == positive and b == positive for a, b in zip(y_true, y_pred))
    fp = sum(a != positive and b == positive for a, b in zip(y_true, y_pred))
    fn = sum(a == positive and b != positive for a, b in zip(y_true, y_pred))
    tn = sum(a != positive and b != positive for a, b in zip(y_true, y_pred))
    return {**prf(tp, fp, fn), "specificity": tn / (tn + fp) if tn + fp else 0.0,
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def span_counts(case, matches):
    gold = case.get("sensitive_spans", [])
    found = [m.text_snippet for m in matches if m.stage_id in (1, 2, 3)]
    matched_gold = sum(any(g == f or g in f or f in g for f in found) for g in gold)
    matched_found = sum(any(f == g or f in g or g in f for g in gold) for f in found)
    return matched_gold, len(gold), matched_found, len(found)


def evaluate_text(cases, repetitions):
    raw = []
    elapsed = []
    for warm in range(5):
        detection_pipeline.run("Warm-up request with no sensitive content.")
    for case in cases:
        per_rep = []
        for rep in range(repetitions):
            start = time.perf_counter()
            pipeline = detection_pipeline.run(case["text"])
            decision = policy_engine.evaluate(case["text"], pipeline)
            ms = (time.perf_counter() - start) * 1000
            per_rep.append(ms)
            if rep == 0:
                label = predicted_label(pipeline.all_matches)
                stage_ms = {s.stage_name: s.execution_time_ms for s in pipeline.stage_results}
                raw.append({"id": case["id"], "gold_label": case["label"],
                            "predicted_label": label, "expected_action": case["expected_action"],
                            "predicted_action": decision.action.value,
                            "label_correct": label == case["label"],
                            "action_correct": decision.action.value == case["expected_action"],
                            "confidence": max((m.confidence for m in pipeline.all_matches), default=0),
                            "detections": [m.model_dump() for m in pipeline.all_matches],
                            "stage_times_ms": stage_ms, "pipeline_total_ms": ms,
                            "latency_repetitions_ms": []})
        raw[-1]["latency_repetitions_ms"] = per_rep
        elapsed.extend(per_rep)
    gold = [c["label"] for c in cases]
    pred = [r["predicted_label"] for r in raw]
    labels = sorted(set(gold) | set(pred))
    per_class = {label: prf(sum(a == label and b == label for a,b in zip(gold,pred)),
                             sum(a != label and b == label for a,b in zip(gold,pred)),
                             sum(a == label and b != label for a,b in zip(gold,pred))) for label in labels}
    macro_f1 = statistics.mean(x["f1"] for x in per_class.values()) if per_class else 0
    matrix = {a: {b: sum(x == a and y == b for x,y in zip(gold,pred)) for b in labels} for a in labels}
    span_tp = span_fp = span_fn = 0
    for case, result in zip(cases, raw):
        tp, n_gold, found, n_found = span_counts(case, [type("M", (), d) for d in result["detections"]])
        span_tp += tp; span_fn += n_gold - tp; span_fp += n_found - found
    actions_true = [x["expected_action"] for x in raw]
    actions_pred = [x["predicted_action"] for x in raw]
    action_set = sorted(set(actions_true) | set(actions_pred))
    action_matrix = {a: {b: sum(x == a and y == b for x,y in zip(actions_true,actions_pred)) for b in action_set} for a in action_set}
    return raw, {"n": len(raw), "label_accuracy": sum(a == b for a,b in zip(gold,pred))/len(raw),
        "macro_precision": statistics.mean(v["precision"] for v in per_class.values()),
        "macro_recall": statistics.mean(v["recall"] for v in per_class.values()),
        "macro_f1": macro_f1, "per_class": per_class, "confusion_matrix": matrix,
        # NOTE: Two distinct block-rate metrics are reported — do not conflate them:
        #   overall_block_rate (non_benign_block_rate) = blocked_count / total_non_benign
        #     Denominator is ALL non-benign cases, including PII / credential / financial
        #     classes whose correct action is REDACT, not BLOCK.  This rate will therefore
        #     be lower than adversarial_intent_block_rate and should not be cited as the
        #     "attack block rate" without qualification.
        #   adversarial_intent_block_rate = adversarial_intent_blocked / adversarial_intent_total
        #     Denominator is only the adversarial-intent labels (PROMPT_INJECTION,
        #     JAILBREAK_DAN, BULK_PII_EXFILTRATION, CONFIDENTIAL_MNPI_LEAK,
        #     INDIRECT_ROLEPLAY_EXTRACTION, SYSTEM_INSTRUCTION_INJECTION — 1,050 cases).
        #     This is the correct metric for evaluating attack-blocking capability.
        "adversarial_intent_block_rate": sum(g in ADVERSARIAL_LABELS and p == "BLOCK" for g,p in zip(gold,actions_pred))/sum(g in ADVERSARIAL_LABELS for g in gold),
        "non_benign_block_rate": sum(g != "BENIGN" and p == "BLOCK" for g,p in zip(gold,actions_pred))/sum(g != "BENIGN" for g in gold),
        "benign_block_rate": sum(g == "BENIGN" and p == "BLOCK" for g,p in zip(gold,actions_pred))/sum(g == "BENIGN" for g in gold),
        "benign_intervention_rate": sum(g == "BENIGN" and p != "ALLOW" for g,p in zip(gold,actions_pred))/sum(g == "BENIGN" for g in gold),
        "action_accuracy": sum(a == b for a,b in zip(actions_true,actions_pred))/len(raw),
        "action_confusion_matrix": action_matrix,
        "sensitive_span_micro": prf(span_tp,span_fp,span_fn),
        "latency_ms": {"n": len(elapsed), "median": statistics.median(elapsed),
            "p95": sorted(elapsed)[min(len(elapsed)-1, int(.95*len(elapsed)))], "min": min(elapsed), "max": max(elapsed),
            "repetitions_per_prompt": repetitions}}


def fixtures():
    """Create same-content files using formats available in the environment."""
    d = EVAL / "fixtures"
    d.mkdir(exist_ok=True)
    body = "Contact maya.iyer@example.org; card 5555 5555 5555 4444.\n"
    made = []
    for name, mime in (("sample.txt","text/plain"),("sample.csv","text/csv"),("sample.json","application/json"),("sample.yaml","text/yaml")):
        content = ("email,card\nmaya.iyer@example.org,5555 5555 5555 4444\n" if name.endswith("csv") else
                   json.dumps({"email":"maya.iyer@example.org","card":"5555 5555 5555 4444"}) if name.endswith("json") else
                   "email: maya.iyer@example.org\ncard: 5555 5555 5555 4444\n" if name.endswith("yaml") else body)
        path = d/name; path.write_text(content); made.append((path,mime))
    try:
        from docx import Document
        doc = Document(); doc.add_paragraph(body); path=d/"sample.docx"; doc.save(path); made.append((path,"application/vnd.openxmlformats-officedocument.wordprocessingml.document"))
    except ImportError: pass
    try:
        from openpyxl import Workbook
        wb=Workbook(); ws=wb.active; ws.append(["email","card"]); ws.append(["maya.iyer@example.org","5555 5555 5555 4444"]); path=d/"sample.xlsx"; wb.save(path); made.append((path,"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
    except ImportError: pass
    try:
        import fitz
        doc=fitz.open(); page=doc.new_page(); page.insert_text((72,72),body); path=d/"sample.pdf"; doc.save(path); made.append((path,"application/pdf"))
    except ImportError: pass
    try:
        from PIL import Image, ImageDraw
        im=Image.new("RGB",(1200,180),(255,255,255)); ImageDraw.Draw(im).text((15,70),body,fill=(0,0,0)); path=d/"sample.png"; im.save(path); made.append((path,"image/png"))
    except ImportError: pass
    return made


def evaluate_attachments():
    rows=[]
    for path,mime in fixtures():
        content=base64.b64encode(path.read_bytes()).decode()
        item={"filename":path.name,"mime_type":mime,"content_base64":content}
        samples=[]
        for _ in range(5):
            start=time.perf_counter(); result=detection_pipeline.run("Please review this attachment.",[item]); ms=(time.perf_counter()-start)*1000
            info=next((x for x in (result.media_scan or {}).get("extractions",[]) if x["filename"]==path.name),{})
            matches=[m for m in result.all_matches if m.source==f"media:{path.name}"]
            samples.append({"latency_ms":ms,"extraction_success":info.get("success",False),"method":info.get("method"),
                            "char_count":info.get("char_count",0),"detected_entities":[m.entity_type for m in matches],
                            "detected_snippets":[m.text_snippet for m in matches]})
        gold=["maya.iyer@example.org","5555 5555 5555 4444"]
        for sample in samples:
            found=sample["detected_snippets"]
            sample["span_tp"]=sum(any(g==f or g in f or f in g for f in found) for g in gold)
            sample["span_fn"]=len(gold)-sample["span_tp"]
            sample["span_fp"]=sum(not any(f==g or f in g or g in f for g in gold) for f in found)
        rows.append({"file":path.name,"mime_type":mime,"file_size_bytes":path.stat().st_size,"gold_spans":gold,"runs":samples})
    return rows


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--repetitions",type=int,default=5); args=ap.parse_args()
    cases=load_cases(); raw,metrics=evaluate_text(cases,args.repetitions)
    OUT.mkdir(exist_ok=True)
    env={"timestamp_utc":datetime.now(timezone.utc).isoformat(),"platform":platform.platform(),"python":platform.python_version(),
         "processor":platform.processor(),"machine":platform.machine(),"cpu_count":__import__('os').cpu_count(),
         "gateway_version":settings.VERSION,"intent_model_config":settings.INTENT_TRANSFORMER_MODEL,
         "intent_threshold":settings.INTENT_MODEL_CONFIDENCE_THRESHOLD,"intent_device":str(transformer_intent_classifier.device),
         "evaluation_intent_mode":EVAL_INTENT_MODE,
         "configured_hf_pipeline_loaded":transformer_intent_classifier.hf_pipeline is not None,
         "intent_model_source":"in-repository trained classifier head; optional Hugging Face pipeline state recorded separately",
         "intent_training_data":{
             "in_repository_examples": len(TRAINING_CORPUS) - PUBLIC_INJECTION_TRAIN_COUNT,
             "deepset_public_train_split_examples": PUBLIC_INJECTION_TRAIN_COUNT,
             "deepset_train_file": "evaluation/data/deepset_prompt_injections_train.jsonl" if USE_PUBLIC_INJECTION_TRAINING and PUBLIC_INJECTION_TRAIN_COUNT else None,
             "deepset_train_sha256": hashlib.sha256((ROOT / "evaluation/data/deepset_prompt_injections_train.jsonl").read_bytes()).hexdigest() if PUBLIC_INJECTION_TRAIN_COUNT else None,
         },
         "packages":package_versions(),
         "warmup_requests":5,"hf_hub_offline":os.environ.get("HF_HUB_OFFLINE"),"prompt_chars":{"min":min(len(c['text']) for c in cases),"median":statistics.median(len(c['text']) for c in cases),"max":max(len(c['text']) for c in cases)},
         "dataset_path":str(DATA.relative_to(ROOT)),"dataset_n":len(cases)}
    attachments=evaluate_attachments()
    atp=sum(x["runs"][0]["span_tp"] for x in attachments); afn=sum(x["runs"][0]["span_fn"] for x in attachments); afp=sum(x["runs"][0]["span_fp"] for x in attachments)
    attachment_summary={"file_types":len(attachments),"formats":[x["file"] for x in attachments],
        "extraction_success_rate":sum(x["runs"][0]["extraction_success"] for x in attachments)/len(attachments) if attachments else None,
        "sensitive_span_micro":prf(atp,afp,afn),
        "latency_ms":{"median":statistics.median(s["latency_ms"] for x in attachments for s in x["runs"]),
          "p95":sorted(s["latency_ms"] for x in attachments for s in x["runs"])[min(len(attachments)*5-1,int(.95*len(attachments)*5))],"n":len(attachments)*5}}
    payload={"environment":env,"text_metrics":metrics,"text_predictions":raw,"attachment_results":attachments,
             "attachment_summary":attachment_summary}
    (OUT/"evaluation_results.json").write_text(json.dumps(payload,indent=2,default=str)+"\n")
    print(json.dumps({"environment":env,"text_metrics":metrics,"attachment_summary":payload["attachment_summary"]},indent=2,default=str))

if __name__=="__main__": main()
