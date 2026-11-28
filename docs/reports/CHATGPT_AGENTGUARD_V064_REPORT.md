# Nakata AgentGuard v0.6.4 — Browser / Playwright / CDP Pre-Dispatch Firewall

**Date:** 2026-11-26  
**Branch:** main  
**Verdict:** PASS — all requested verification gates passed.

## Implementation

- Added offline, bounded browser action screening for browser-use, Playwright, Puppeteer, CDP, Chrome DevTools and Chromium/Google Chrome command envelopes.
- Three redacted severity-10 rule families cover dangerous navigation schemes and internal destinations, credential storage/CDP access, and sensitive upload or tainted credential entry. Loopback requires explicit opt-in; the generic SSRF exception is limited to recognized browser navigation tools, not arbitrary HTTP tools.
- Upload path checks include sensitive components, workspace containment and resolved symlink escape checks. Sticky session taint reuses existing persisted session provenance and survives snapshot/restore until reset.
- Integrated GuardConfig, AgentGuard preflight, recorded calls and trace replay, posture, policy bundle, audit chain, incident forensics, CLI check and scan-browser, FastAPI /v1/browser/scan, and SARIF 2.1.0. Existing audit count schemas and legacy forensic posture layouts remain accepted.
- Version 0.6.4, 16 enabled core switches, zero required runtime dependencies. Historical release-version and posture-count assertions were updated without deleting tests.

## Verification

| Gate | Observed result |
|---|---|
| Ruff check --no-cache src tests | PASS; 0 errors |
| Focused browser suite | 506 passed; 0 failed |
| Full regression suite | 3,161 passed; 0 failed; 1 Starlette/httpx deprecation warning |
| Existing regression cases | 2,655 passed, including one additional generated posture-switch case |
| git diff --check | PASS |
| ARGUS offline repository audit | PASS; 38 files scanned; 0 findings |
| F7_UNUSED_GATE_CHECK | 0 |
| Package self-integrity | PASS; 36 files |
| Runtime dependencies | 0 |

Package manifest SHA-256:
`82bc98052a475a75c52d7de1a9cc89d5c497ae10239044170413807c93e2963b`

## Scope and limitations

The scanner is a lexical pre-dispatch heuristic, not a JavaScript interpreter, browser sandbox, DNS/redirect monitor, or complete transport policy. It cannot infer credentials from opaque DOM references, guarantee coverage of arbitrary obfuscation, or eliminate path races between preflight and dispatch. The supplied benign fixture matrix passed without browser-rule false positives; this is not a universal false-positive guarantee. No browser, CDP session, network request, or credential file contents were accessed by the synthetic fixtures. Existing independent safety rules may still halt other actions. FastAPI remains optional. No git commit, push or reset was performed; no pytest or Ruff cache was requested.

Operational cleanup follows report creation: release all 25 acquired file locks using their tokens and terminate holder PID 40749.
