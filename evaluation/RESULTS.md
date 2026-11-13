# Recorded large-set result

Run: 2026-11-03 UTC, `promptguard_large_v1.jsonl`, 3,000 prompts, five warm-ups, three sequential inspections per prompt (9,000 latency observations). The evaluator used the in-repository classifier head in `local-head` mode; the optional Hugging Face pipeline was not loaded. Machine and package details are recorded in `results/evaluation_results.json`.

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
