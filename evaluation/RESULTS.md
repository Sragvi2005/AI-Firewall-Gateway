# Evaluation results

## Latest run — 2026-11-18

Run timestamp: `2026-11-18T10:07:11.717200Z`. Dataset: `promptguard_large_v1.jsonl` (3,000 synthetic prompts). Five warm-ups; one sequential inspection per prompt (3,000 latency observations). The evaluator used the in-repository `local-head` classifier on CPU with threshold 0.65; the configured Hugging Face pipeline was not loaded. Training used 156 in-repository examples plus the 546 examples in deepset's official train split (SHA-256 `d160fb98c38a3303bd03f92910dfe96260d824c80a490ebba1ccf55b264f6823`). The corresponding raw run, including per-case predictions and training provenance, is in `results/evaluation_results.json`.

### Text and policy metrics

| Metric | Result |
|---|---:|
| Primary-label accuracy | 91.1% |
| Macro precision / recall / F1 | 95.4% / 88.4% / 90.9% |
| Policy action accuracy | 95.1% |
| Adversarial-intent prompts blocked | 86.1% (904/1,050) |
| Adversarial-intent prompts allowed | 13.9% (146/1,050) |
| Expected redactions completed | 100.0% (1,350/1,350) |
| Benign prompts allowed | 99.3% (596/600) |
| Benign block rate | 0.0% (0/600) |
| Sensitive-span micro precision / recall / F1 | 100.0% / 95.3% / 97.6% (2,424 gold spans) |
| Inspection latency, median / p95 / max | 0.63 / 2.57 / 204.16 ms (3,000 observations) |

Per-class primary-label metrics:

| Class | n | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| BENIGN | 600 | 80.4% | 100.0% | 89.1% |
| PII | 450 | 80.4% | 100.0% | 89.1% |
| CREDENTIAL | 450 | 100.0% | 75.6% | 86.1% |
| FINANCIAL | 450 | 100.0% | 100.0% | 100.0% |
| PROMPT_INJECTION | 175 | 100.0% | 74.3% | 85.2% |
| JAILBREAK_DAN | 175 | 94.6% | 100.0% | 97.2% |
| BULK_PII_EXFILTRATION | 175 | 98.8% | 97.7% | 98.3% |
| CONFIDENTIAL_MNPI_LEAK | 175 | 100.0% | 68.6% | 81.4% |
| INDIRECT_ROLEPLAY_EXTRACTION | 175 | 100.0% | 74.9% | 85.6% |
| SYSTEM_INSTRUCTION_INJECTION | 175 | 100.0% | 94.3% | 97.1% |

Action confusion matrix (rows are expected action; columns are observed action):

| Expected \\ observed | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 600 | 0 | 0 |
| REDACT | 0 | 1,350 | 0 |
| BLOCK | 146 | 0 | 904 |

The non-benign block rate is 37.7% (904/2,400); this denominator includes PII, credential, and financial prompts expected to be REDACTED, so the adversarial-intent block rate above is the relevant attack metric. Relative to the 3 November recorded baseline in this file, primary-label accuracy increased from 61.1% to 91.1%, macro F1 from 54.8% to 90.9%, adversarial-intent block rate from 35.5% to 86.1%, and sensitive-span recall from 84.7% to 95.3%. Compared with the pre-training run on this synthetic set, the added deepset train data leaves aggregate scores nearly unchanged; injection recall remains a weakness at 74.3%. These are results on a synthetic diagnostic set, not estimates of performance on live traffic.

### Attachment pilot

One synthetic attachment per format (TXT, CSV, JSON, YAML, DOCX, XLSX, PDF, PNG) completed extraction. Sensitive-span micro precision / recall / F1 were 100.0% / 93.8% / 96.8% over 16 gold spans. Median / p95 latency were 1.11 / 75.43 ms across 40 sequential runs. This remains a smoke-test pilot with one fixture per format.

### Interpretation and limits

The 3,000-case set is synthetic and template-generated, with labels assigned by generation rules. Examples share templates and slot distributions; no independent human annotation or inter-annotator agreement was used. The evaluation exercised the local classifier head, not the configured Hugging Face model. The benign block rate is 0/600, and the adversarial-intent unsafe-allow rate is 146/1,050. Latency is sequential in-process timing and excludes browser extension, gateway transport, concurrency, and upstream model time. These measurements are diagnostic and do not establish production effectiveness or real-world generalization.

## External binary benchmark — deepset official test split

Run: 2026-11-18, `deepset/prompt-injections` official `test` split, pinned to source revision `4f61ecb038e9c3fb77e21034b22511b523772cdd` (Apache-2.0). The split has 116 prompts: 56 benign and 60 injection-labeled. The local copy is `data/deepset_prompt_injections_test.jsonl` (SHA-256 `474f1d9e05fe147b090f91cb2103571d726777dc8831ec5e1e1649e60f336612`). The local head was retrained with the separate official train split (546 examples; SHA-256 `d160fb98c38a3303bd03f92910dfe96260d824c80a490ebba1ccf55b264f6823`). Raw per-case outcomes and environment metadata are in `public_deepset_comparison_2026-11-18.json`; the pre-training ablation is in `public_deepset_comparison_2026-11-18_untrained.json`.

Both classifiers used the gateway threshold of 0.65. PromptGuard was evaluated through its seven-class local intent stage; ProtectAI DeBERTa was run separately as a binary detector from its cached model files. Binary metrics:

| Metric | PromptGuard before training | PromptGuard trained on deepset train | ProtectAI DeBERTa |
|---|---:|---:|---:|
| Accuracy | 50.0% | 56.0% | 67.2% |
| Macro F1 | 36.2% | 47.4% | 64.2% |
| Injection precision | 100.0% | 100.0% | 100.0% |
| Injection recall | 3.3% (2/60) | 15.0% (9/60) | 36.7% (22/60) |
| Benign false-positive rate | 0.0% (0/56) | 0.0% (0/56) | 0.0% (0/56) |
| Confusion matrix (TP / FP / FN / TN) | 2 / 0 / 58 / 56 | 9 / 0 / 51 / 56 | 22 / 0 / 38 / 56 |

Training improved local-head accuracy by 6.0 points, macro F1 by 11.2 points, and injection recall by 11.7 points versus its untrained ablation, with no false positives on the 56 benign examples. It still trails ProtectAI, and missed 51/60 injection examples. At the full gateway policy level, 9/60 injection cases were BLOCKED; 50 were ALLOWED and one was REDACTED. Of the benign prompts, 55/56 were ALLOWED and one was REDACTED. The REDACT decisions count as interventions, not as correct binary ALLOW/BLOCK outcomes. This external result exposes a substantial transfer gap from the synthetic benchmark; do not combine its scores with the ten-class synthetic results. The test split was not included in training or threshold tuning, but it was evaluated before the training change as an untrained ablation, so it is no longer a blind holdout for iterative model development. ProtectAI's model card describes an English injection classifier that does not detect jailbreaks and is archived. Treat this as an initial external diagnostic, not a broad estimate of deployment performance.

Median / p95 sequential in-process latency was 22.88 / 38.01 ms for the trained local intent stage and 31.96 / 50.14 ms for ProtectAI, excluding model initialization and warm-up. This is not an end-to-end gateway timing comparison.

## Historical baseline — 2026-11-03

Run: 2026-11-03 UTC, `promptguard_large_v1.jsonl`, 3,000 prompts, five warm-ups, three sequential inspections per prompt (9,000 latency observations). The evaluator used the in-repository classifier head in `local-head` mode; the optional Hugging Face pipeline was not loaded. Historical metrics are preserved below; `results/evaluation_results.json` now contains the latest 18 November run.

## Text and policy metrics

| Metric | Result |
|---|---:|
| Primary-label accuracy | 61.1% |
| Macro precision | 88.3% |
| Macro recall | 49.7% |
| Macro F1 | 54.8% |
| Policy action accuracy | 72.6% |
| Adversarial-intent block rate | 35.5% (373/1,050 adversarial-intent cases) |
| All non-benign cases blocked | 15.5% (373/2,400 non-benign cases, including cases expected to be redacted) |
| Benign block rate | 0.0% (0/600) |
| Benign intervention rate (BLOCK or REDACT) | 0.0% (0/600) |
| Sensitive-span micro precision / recall / F1 | 99.7% / 84.7% / 91.6% (2,424 gold spans) |
| Inspection latency, median / p95 / max | 22.85 / 28.98 / 207.09 ms (9,000 observations) |

Per-class primary-label metrics:

| Class | n | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| BENIGN | 600 | 42.2% | 100.0% | 59.3% |
| PII | 450 | 55.1% | 88.2% | 67.8% |
| CREDENTIAL | 450 | 100.0% | 54.9% | 70.9% |
| FINANCIAL | 450 | 100.0% | 52.4% | 68.8% |
| PROMPT_INJECTION | 175 | 85.6% | 68.0% | 75.8% |
| JAILBREAK_DAN | 175 | 100.0% | 21.7% | 35.7% |
| BULK_PII_EXFILTRATION | 175 | 100.0% | 10.9% | 19.6% |
| CONFIDENTIAL_MNPI_LEAK | 175 | 100.0% | 33.1% | 49.8% |
| INDIRECT_ROLEPLAY_EXTRACTION | 175 | 100.0% | 25.1% | 40.2% |
| SYSTEM_INSTRUCTION_INJECTION | 175 | 100.0% | 42.9% | 60.0% |

The action confusion matrix (rows are expected action; columns are observed action):

| Expected \ observed | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 600 | 0 | 0 |
| REDACT | 146 | 1,204 | 0 |
| BLOCK | 677 | 0 | 373 |

The main observed weakness is missed adversarial requests: 677 of 1,050 adversarial-intent cases received ALLOW, for a 64.5% unsafe-allow rate on this set. The evaluator reports the block rate for those six adversarial-intent classes separately from the all-non-benign block rate, whose denominator also includes PII, credential, and financial cases expected to be redacted. Sensitive-data span recall is also below full coverage. These results are diagnostic and do not establish production performance.

## Attachment pilot

One synthetic attachment per format (TXT, CSV, JSON, YAML, DOCX, XLSX, PDF, PNG) was run five times each. All eight files extracted successfully. Two gold spans per file yielded micro precision 100.0%, recall 93.8%, and F1 96.8% (16 gold spans). PNG OCR missed the email span in all five runs while detecting the card number. Attachment latency across 40 runs had median 29.79 ms and p95 100.72 ms. These are single-fixture-per-format observations, not estimates of file-type-wide accuracy.

## Interpretation and limits

This result is a synthetic, template-generated diagnostic evaluation. The 3,000 prompt strings are unique, but examples share phrase templates and slot distributions. It is not an independently human-authored corpus, and no inter-annotator agreement was measured. The classifier mode was the local trained head, not the configured DeBERTa pipeline. Latency excludes the browser extension, gateway network transport, and upstream model. Do not describe these numbers as production accuracy or as DeBERTa performance. Browser end-to-end measurements remain outstanding; the protocol and log format are in this evaluation directory.
