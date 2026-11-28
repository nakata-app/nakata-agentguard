# Nakata AgentGuard v0.6.5 — Crypto, Signing and Cloud IAM Pre-Dispatch Firewall

**Date:** 2026-11-26  
**Branch:** main  
**Verdict:** PASS — requested verification gates passed.

## Implementation

- Added `scan_crypto_signing_iam_call` and three severity-10 redacted rule families for private credential extraction, platform trust mutation, and cloud privilege escalation/token forwarding. Supports shell command strings, argv, nested command envelopes and selected structured MCP tools without executing any input.
- Added default-on `enable_crypto_signing_iam_guard`, strict boolean validation, policy-bundle refusal of weakened defaults, and 17 enabled core posture switches. Integrated preflight, recorded calls, trace replay, persisted session taint, audit chain, incident forensics, CLI hook and `scan-crypto-iam`, FastAPI `/v1/crypto-iam/scan`, and SARIF 2.1.0. Historical audit count layouts and forensic posture layouts remain accepted.
- Added 600 deterministic synthetic tests. Updated existing release-version and posture-count assertions without deleting cases; the expanded legacy policy matrix adds one generated regression case. Runtime dependencies remain empty.

## Verification

| Gate | Observed result |
|---|---|
| Ruff check --no-cache src tests | PASS; 0 errors |
| Focused crypto IAM tests | 600 passed; 0 failed |
| Full regression suite | 3,762 passed; 0 failed; 1 Starlette/httpx deprecation warning |
| Existing regression suite | 3,162 passed (3,161 baseline plus one generated case) |
| git diff --check | PASS; exit 0 |
| ARGUS offline repo audit | PASS; 39 files scanned; 0 findings |
| F7_UNUSED_GATE_CHECK | 0 |
| Package self-integrity | PASS; 37 files |
| Runtime dependencies | 0 |
| Benign synthetic detector fixture false positives | 0 observed |

Package manifest SHA-256: `5a4efd7332665cfed48cd4d1e55c003864f5bdfde4b266a8aaa965f05b48ff53`

## Scope and limitations

This is bounded lexical/structured preflight, not a shell interpreter, full IAM policy evaluator, or OS/cloud enforcement layer. Arbitrary obfuscation, opaque aliases, command substitutions, unrecognized tool schemas, indirect flows and path races are not comprehensively covered. CA trust refresh and external policy files are conservatively flagged because trust cannot be established offline; this may require explicit approval in legitimate administration. Zero false positives refers only to the tested benign detector cases, not all possible commands. No real credential extraction, signing, IAM mutation or network forwarding was performed by tests. FastAPI remains optional. The initial combined source-writing shell request was denied by MCP; source files were subsequently edited using the authorized text-file interface, and only test/lint/audit commands were executed. No git commit, push or reset was performed. Pytest and Ruff caches disabled; bytecode generation disabled during commands.

Operational cleanup follows this report: release the 24 acquired file locks using their saved tokens, then terminate holder PID 73217.
