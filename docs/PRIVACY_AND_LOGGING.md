# PromptGuard Privacy and Logging Policy

> [!IMPORTANT]
> This document defines how PromptGuard handles, logs, and retains sensitive data. It must be reviewed whenever new entity types are added to any detector.

## 1. Logging Minimization Principles

PromptGuard follows a **log-minimal** approach:

- **Prompts are never logged in full.** Only the first 120 characters of the original prompt are stored in the audit log, truncated with `[TRUNCATED]`.
- **Sensitive spans are never logged raw.** Only the entity type (e.g., `EMAIL_ADDRESS`, `AWS_ACCESS_KEY`) and the character offset are logged — not the matched value.
- **Redacted prompts are logged** (they contain only placeholders, not original values).
- **Blocked prompts** are logged as `[REQUEST BLOCKED BY PROMPTGUARD FIREWALL]` — no original text.

## 2. Audit Log Schema

The audit log (`logs/audit.db` — SQLite) stores the following fields per request:

| Field | Type | Description |
|-------|------|-------------|
| `request_id` | UUID | Unique identifier for each inspection request |
| `timestamp` | ISO-8601 | When the request was processed |
| `action` | ENUM | ALLOW / REDACT / BLOCK |
| `blocked_by_stage` | TEXT | Stage name that triggered BLOCK (or NULL) |
| `entity_types_detected` | JSON | List of detected entity types (e.g., `["EMAIL_ADDRESS", "AWS_ACCESS_KEY"]`) |
| `detection_count` | INT | Total number of detection matches |
| `prompt_preview` | TEXT | First 120 chars of original prompt, truncated |
| `execution_time_ms` | FLOAT | Total pipeline execution time |

**NOT stored:** Raw prompt text, matched sensitive values, user identity (unless explicitly configured).

## 3. Data Retention

| Data | Retention Period | Storage |
|------|-----------------|---------|
| Audit log entries | 90 days (default) | `logs/audit.db` (SQLite) |
| Model weights | Indefinite (read-only) | `models/` directory |
| Evaluation datasets | Indefinite (versioned) | `evaluation/data/` |
| Evaluation results | Until manually archived | `evaluation/results/` |

> [!WARNING]
> `evaluation/results/` may contain prompt text from evaluation datasets. Do not commit these to version control. They are excluded by `.gitignore`.

## 4. PII Redaction Before Logging

Before any prompt preview is written to the audit log, it passes through the same redaction pipeline. This means even the 120-character preview replaces detected sensitive values with their placeholders.

## 5. Access Control

| Resource | Access |
|----------|--------|
| `logs/audit.db` | Gateway process only; not exposed via API |
| `evaluation/data/` | Development team only; not deployed to production |
| `models/` | Gateway process (read-only); model weights not served via API |

## 6. No Raw PII in Version Control

The following must never be committed to the repository:

- Real user prompts (even anonymized)
- Real API keys or secrets (use `sk_test_` / `TESTONLY` / `EXAMPLE` prefixes in fixtures)
- Actual PAN, Aadhaar, credit card numbers (use synthetic test values)
- Production database credentials

All test fixtures use **synthetic, non-real values** that satisfy the detection patterns but are not valid for any real service.

## 7. Chrome Extension Privacy

The Chrome extension operates entirely client-side:

- Prompts are intercepted via `fetch` hooking and sent to the local gateway.
- No prompt text is stored by the extension itself.
- The extension does not send data to any third party other than the configured gateway endpoint.
- Users can toggle protection on/off via the extension popup.

## 8. Revision History

| Date | Author | Change |
|------|--------|--------|
| 2026-11-17 | PromptGuard Team | Initial privacy policy |
