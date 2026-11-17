# PromptGuard: reproducibility record and manuscript replacements

Prepared 17 November 2026 from the committed workspace and a fresh rerun. This file supplies verified text for the manuscript and lists release metadata that still requires an author decision.

## 1. Frozen implementation and data

- Repository remote configured in Git: `https://github.com/Sragvi2005/AI-Firewall-Gateway.git`
- Exact Git commit: `1be014e3863aa8ef148629f184744ccefa0ddb7d` (`Evaluation tests`, 13 November 2026)
- Evaluation data: `evaluation/data/promptguard_large_v1.jsonl`, 3,000 prompts
- Dataset SHA-256: `5a0f3fcd55d33bdde7577a9b37bac6ad1174d560eff58800f07d545d59510a34`
- Evaluation runner SHA-256: `b32ac6bcef636b85fa181b0a48934a0d9a30c974aa4df79b876084a173eb37f2`
- Intent mode: in-repository `local-head`; the configured Hugging Face pipeline was not loaded
- Intent device/threshold/configured model name: CPU / 0.65 / `ProtectAI/deberta-v3-base-prompt-injection-v2` (configured Hugging Face model did not run in this evaluation)
- Run protocol: five warm-ups; three sequential inspections per prompt (9,000 latency observations); attachment pilot: one synthetic fixture per format, five runs each
- Environment: Python 3.13.7; macOS 27.2.1; arm64; 10 reported CPUs
- Package versions: torch 2.14.0; transformers 5.16.1; presidio-analyzer 2.2.364; GLiNER 0.2.29; FastAPI 0.140.9; Pillow 12.3.0; pytesseract 0.3.13; PyMuPDF 1.28.2; python-docx 1.2.0; openpyxl 3.1.5; pytest 9.1.1
- Tests rerun on this code: 47 passed in 2.97 s; 7 dependency deprecation/future warnings

The test run and benchmark ran against the commit above. The workspace has no tracked source edits; generated deliverables are under `output/`.

## 2. Fresh benchmark results

Run timestamp: `2026-11-17T16:20:17.754272+00:00` (UTC).

| Measure | Result |
|---|---:|
| Primary-label accuracy | 60.97% |
| Macro precision / recall / F1 | 88.27% / 49.64% / 54.70% |
| Policy-action accuracy | 72.43% (2,173/3,000) |
| Benign prompts allowed | 600/600 (100%) |
| REDACT expected and redacted | 1,200/1,350 (88.89%) |
| REDACT expected but allowed | 150/1,350 (11.11%) |
| Adversarial-intent prompts blocked | 373/1,050 (35.52%) |
| Adversarial-intent prompts allowed | 677/1,050 (64.48%) |
| Sensitive-span precision / recall / F1 | 100% / 84.49% / 91.59% (2,424 gold spans; approximate substring matching) |
| Text inspection latency, median / p95 / maximum | 0.658 / 28.278 / 225.286 ms (9,000 sequential in-process observations) |

Attachment pilot: eight formats completed extraction; span precision/recall/F1 were 100%/93.75%/96.77% over 16 gold spans. Median/p95 latency were 30.10/99.98 ms over 40 sequential observations. One generated file per format is a smoke test, not a file-type accuracy estimate.

The earlier 13 November report gave a median of 2.15 ms and p95 of 28.87 ms. The fresh rerun reproduces the classification/action/span counts, but its latency distribution differs (median 0.658 ms, p95 28.278 ms, max 225.286 ms). Use the fresh 17 November latency values if updating the paper to this run; do not merge latency observations from the two runs. These are in-process sequential timings, not throughput or end-to-end latency.

### Suggested replacement for the benchmark protocol/results text

> We evaluated the committed implementation at Git revision `1be014e3863aa8ef148629f184744ccefa0ddb7d` on `promptguard_large_v1.jsonl` (3,000 synthetic prompts; SHA-256 `5a0f3fcd55d33bdde7577a9b37bac6ad1174d560eff58800f07d545d59510a34`). The run used the in-repository local classifier head; the configured Hugging Face pipeline was not loaded. After five warm-up requests, each prompt was inspected three times sequentially. Primary-label accuracy was 60.97%, macro precision/recall/F1 were 88.27%/49.64%/54.70%, and policy-action accuracy was 72.43% (2,173/3,000). All 600 benign prompts were allowed. Of 1,350 prompts expected to be redacted, 1,200 were redacted and 150 were allowed. Of 1,050 adversarial-intent prompts, 373 were blocked and 677 were allowed. Approximate sensitive-span precision/recall/F1, computed by substring containment rather than exact character-offset matching, were 100%/84.49%/91.59% over 2,424 gold spans. Sequential in-process latency had a median of 0.658 ms, a 95th percentile of 28.278 ms, and a maximum of 225.286 ms across 9,000 observations. The prompts are synthetic and template-generated, with labels assigned by generation rules; these results characterize a diagnostic set and do not establish generalization to real-world traffic.

### Suggested replacement for the code-version caveat in Section 6.2

> The benchmark was run against Git revision `1be014e3863aa8ef148629f184744ccefa0ddb7d`. The evaluation runner selected the in-repository `local-head` intent mode on CPU with the configured threshold set to 0.65; the configured Hugging Face pipeline for `ProtectAI/deberta-v3-base-prompt-injection-v2` was not loaded. This run therefore characterizes the local-head execution path, not the configured Hugging Face pipeline. The repository and runner hashes, dataset hash, package versions, and per-prompt predictions are supplied in the accompanying reproducibility record.

## 3. Disputed development examples checked against the committed code

- Table 9 FP-3 prompt with `4532891048123041`: this value fails Luhn (checksum sum 74, not divisible by 10). The example's surrounding text does not contain the detector's recognized context words (`card`, `payment`, `receipt`, `charge`, or `subscript`). Running it through the committed financial detector returns no detection. It cannot be reported as a reproduced false positive for this revision; remove it or replace it with a verified example.
- Table 9 FP-4 Base64 icon: the printed `iVBORw0KGgoAAA...` sample is truncated and is not a decodable payload. The committed preprocessor only appends successfully decoded UTF-8 text to inspection; it does not block arbitrary Base64 strings by presence alone. The example does not establish a reproduced false positive as written. Remove it or document a complete payload and observed result from the pinned code.
- The 19 scenario regression tests call the detector and policy engine; they do not individually exercise HTTP response status or assert that upstream was not called. A separate generic gateway test checks an HTTP 403 response but does not prove the per-scenario upstream-forwarding claim. Revise Section 6.1 to say the suite passed its policy assertions unless separate end-to-end tests are added.

## 4. Data-availability text and release facts

Suggested replacement, conditional on the authors confirming the repository is publicly accessible and committing/publishing the new license file:

> The code and synthetic diagnostic dataset used in this study are available at `https://github.com/Sragvi2005/AI-Firewall-Gateway`, at commit `1be014e3863aa8ef148629f184744ccefa0ddb7d`. The evaluated dataset is `evaluation/data/promptguard_large_v1.jsonl` (SHA-256: `5a0f3fcd55d33bdde7577a9b37bac6ad1174d560eff58800f07d545d59510a34`). The run used Python 3.13.7 on macOS 27.2.1 (arm64), with package versions listed in the reproducibility supplement. The software is released under the MIT License; the license text is included with the source release.

The repository URL is configured as the Git remote, but public accessibility was not verified in this run. The exact evaluated commit predates the new `LICENSE` file added in the current workspace; it must be committed and pushed before claiming that this pinned public release is MIT-licensed. The copyright line uses “PromptGuard Authors”; confirm that the authors have authority to license this code and that institutional ownership does not require a different notice.

The revised PDF in Downloads was not modified because it is outside the writable workspace. Replace its `[placeholder]` and version caveat with the text above after the new license is committed/pushed and repository access is verified. Remove the sentence saying correspondence to the evaluated code version “is not independently confirmed” because this rerun is now pinned to the exact evaluated commit stated above.
