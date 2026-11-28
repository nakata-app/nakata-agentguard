# Nakata AgentGuard v0.6.0 — Memory/RAG Firewall and Posture Doctor

Date: 2026-11-26 UTC. Branch: main. Verdict: PASS for executed offline release gates.

## Implementation
- Preflight recognizes ten durable memory tools and namespaced forms. Three requested rule families cover persistent role/instruction poisoning, tainted high-trust tier writes, and raw/base64/hex credential-shaped or session-staged sensitive data. Oversized or malformed traversals are refused.
- GuardConfig defaults to enabled; strict policy bundles refuse disabling the memory guard. Integrated preflight, recorded reports, audit counts, SARIF, public API, CLI scan-memory and doctor, and ASGI /v1/memory/scan and /v1/posture.
- Doctor checks 12 enabled firewall switches (all existing core switches plus untrusted output and the new memory guard), rather than reducing coverage to nine. Optional artifacts use existing strict read-only policy, pin-store and audit verification. Server checks administrator-configured paths only; no arbitrary client path reads.
- Version 0.6.0, zero required runtime dependencies. Seven historical test files changed only to update hard-coded version expectations.

## Executed gates
- Focused suite: 184 passed, 0 failed, 1 warning, 0.57s.
- Full suite: 1,867 passed, 0 failed, 1 warning, 6.12s; all 1,683 historical cases retained.
- Ruff check --no-cache src tests: all checks passed.
- git diff --check: clean.
- ARGUS audit_repository: PASS; 32 files scanned, 0 findings, F7_UNUSED_GATE_CHECK 0.
  Audit ID: 1f0670e63476ed6a5d7062613d581cdeaefb43660ca63a05714d9c29c38e97c2.
- 40 benign factual tool/note cases: zero findings; no false positives observed within this finite fixture matrix.
- Initial Unicode test fixture escaping error corrected to exercise actual control characters; final tests all pass.
- One pre-existing Starlette TestClient/httpx deprecation warning remains.

## Scope and limitations
Offline heuristic detection is not proof of absence of arbitrary prompt injection or credentials. A dispatcher must enforce preflight findings and provide trusted taint provenance; staged overlap is bounded by the existing correlator window and fingerprints. No vector store is accessed or mutated. Unsigned policy digests and unsigned audit chains establish integrity consistency, not independent authenticity; HMAC verification requires the trusted key, and audit truncation requires an externally retained head. Missing optional artifacts are explicitly NOT_SUPPLIED. Legacy policy bundles missing the newly added config field require migration/re-export; legacy audit summary schemas remain accepted. No release publication or git commit/push/reset performed. All fixtures synthetic. Twenty locks acquired before edits; this report is the last repository write, followed by token-specific releases and holder termination.
