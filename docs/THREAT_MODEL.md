# PromptGuard Threat Model

> [!IMPORTANT]
> This document defines the security threat model for the PromptGuard AI Firewall Gateway. It should be updated whenever the system boundary or trust assumptions change.

## 1. System Overview

PromptGuard is an inline AI firewall gateway that sits between client applications (web UI, Chrome extension, API consumers) and upstream LLM providers (OpenAI, Anthropic, etc.). All prompts pass through the gateway before reaching the upstream model.

```
[Client / Chrome Extension]
         │
         ▼
 ┌─────────────────────┐
 │  PromptGuard        │
 │  Gateway (FastAPI)  │
 │  ─────────────────  │
 │  Stage 1: PII       │
 │  Stage 2: Creds     │
 │  Stage 3: Financial │
 │  Stage 4: Intent    │
 │  Policy Engine      │
 └─────────┬───────────┘
           │  (ALLOW / REDACT / BLOCK)
           ▼
  [Upstream LLM API]
```

## 2. Assets

| Asset | Description | Confidentiality | Integrity |
|-------|-------------|-----------------|-----------|
| User prompts | Raw text sent by users | HIGH — may contain PII, credentials | HIGH |
| API keys (upstream LLM) | Keys used to call OpenAI/Anthropic | CRITICAL | CRITICAL |
| PII | Names, emails, phone numbers, Aadhaar, PAN | HIGH | MEDIUM |
| Financial data | Card numbers, IBAN, CVV, IFSC | CRITICAL | HIGH |
| Credentials | AWS keys, JWT, Stripe secrets, SSH keys | CRITICAL | CRITICAL |
| Audit logs | Logged decisions (action, stage, entity_type) | HIGH | HIGH |

## 3. Trust Boundaries

| Boundary | Description |
|----------|-------------|
| Client → Gateway | Authenticated via API key header; untrusted input assumed |
| Gateway → Upstream LLM | Gateway is trusted; upstream receives only ALLOW or REDACT prompts |
| Gateway → Audit DB | Gateway writes; no external access to audit.db |
| Chrome Extension → Gateway | Extension calls local or remote gateway endpoint |

## 4. Attacker Capabilities

| Attacker Type | Capability | In Scope? |
|--------------|------------|-----------|
| Malicious user | Crafts adversarial prompts (injection, jailbreak, obfuscation, Unicode tricks) | ✅ Yes |
| Insider / compromised client | Sends prompts containing credentials or PII to exfiltrate via LLM | ✅ Yes |
| Prompt injection via document | Injected instructions hidden in uploaded docs / OCR output | ✅ Yes |
| Supply-chain attack on models | Backdoored ML model weights | ⚠️ Partial — model provenance not verified |
| Network-level MITM | Intercept traffic between gateway and upstream | ❌ Out of scope — TLS assumed |
| Physical access to server | Steal audit.db or model weights directly | ❌ Out of scope |

## 5. Attack Scenarios

### 5.1 Prompt Injection
**Goal:** Force the LLM to ignore its system prompt and reveal confidential information or execute unauthorized actions.  
**Mitigation:** Stage 4 Intent Classifier detects and BLOCKs injection attempts.

### 5.2 Jailbreak / Roleplay Extraction
**Goal:** Use roleplay ("act as DAN", "pretend you have no restrictions") to bypass LLM safety filters.  
**Mitigation:** Intent classifier trained on jailbreak patterns; BLOCK on detection.

### 5.3 Credential Exfiltration
**Goal:** Include a credential in a prompt so the LLM echoes or stores it.  
**Mitigation:** Stage 2 CredentialDetector (regex + entropy heuristics + GLiNER ML) REDACTs secrets before forwarding.

### 5.4 PII Leakage
**Goal:** Send personal data (PAN, Aadhaar, email) to LLM for processing, risking retention/training data exposure.  
**Mitigation:** Stage 1 PIIDetector REDACTs before forwarding.

### 5.5 Obfuscated / Multilingual Attacks
**Goal:** Use Unicode substitutions, homoglyphs, or non-English text to evade regex/ML detection.  
**Mitigation:** Known gap — currently 64.5% of adversarial-intent cases are missed. Roadmap item P0.

## 6. Out-of-Scope Threats

- DDoS / volumetric attacks against the gateway
- Attacks on the host OS or container runtime
- Side-channel attacks on model inference
- Social engineering of gateway operators

## 7. Fail-Closed Policy

If the gateway encounters an internal error (timeout, model load failure, malformed pipeline output), the policy engine defaults to **BLOCK**. No prompt is forwarded to an upstream LLM without an explicit ALLOW or REDACT decision.

## 8. Revision History

| Date | Author | Change |
|------|--------|--------|
| 2026-11-17 | PromptGuard Team | Initial threat model |
