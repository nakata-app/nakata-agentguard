# Nakata AgentGuard v0.6.3 — SQL/DB Firewall and Package Integrity

**Date:** 2026-11-26  
**Branch:** main  
**Verdict:** PASS — requested test milestone and all executed verification gates satisfied.

## Implementation

- Offline pre-dispatch SQL/DB scanner for PostgreSQL, MySQL, SQLite, D1, Supabase, generic DB, Redis, and named NoSQL tools. Namespaced MCP names and database CLI command envelopes recognized.
- Host/file side-channel findings are never waived by the destructive-mutation opt-in. Destructive DDL, privilege changes, Redis destructive commands and missing/trivial WHERE clauses are refused by default. Explicit mutation opt-in requires untainted provenance. Session taint persists across snapshot/restore until reset, including with the correlator disabled.
- Bounded descriptor-relative package inventory with O_NOFOLLOW/O_NONBLOCK, single-link regular files, SHA-256, canonical digest, optional HMAC-SHA256, strict pin verification, symlink refusal, and rogue Python/native-file detection. Verifies empty runtime dependencies in pyproject.toml when present.
- Integrated GuardConfig, AgentGuard preflight and recorded-call reporting, policy bundle, posture (15 enabled core switches plus destructive opt-in check), backward-compatible audit summary counts and forensic posture validation, CLI check/scan-sql/export-integrity/verify-integrity, FastAPI /v1/sql/scan and /v1/integrity, SARIF 2.1.0.
- Version 0.6.3; dependencies = []. Existing release-version and posture-count assertions updated to the new contract; no regression tests deleted.

## Verification

| Gate | Result |
|---|---|
| Ruff check --no-cache src tests | PASS; 0 errors |
| Focused v0.6.3 suite | 275 passed; 0 failed |
| Full suite | 2,654 passed; 0 failed; 1 pre-existing Starlette/httpx deprecation warning |
| Existing test cases | 2,379 passed, including one extra generated posture case |
| git diff --check | PASS |
| ARGUS offline repository auditor | PASS; 37 files scanned; 0 findings; F7_UNUSED_GATE_CHECK = 0 |
| Package self-integrity | PASS; 35 files |
| Runtime dependencies | 0 |

Final package manifest SHA-256:
bfded4963a80ef79cad105693f9167eb3283cb3ea057541032f4377670b8a752

## Scope and limitations

The detector is a conservative lexical preflight, not a complete dialect-specific parser or a substitute for database permissions, prepared statements, transaction limits, or row-level controls. Passing bounded-query fixtures had no SQL-rule findings; this is not a universal false-positive/false-negative guarantee. The mutation opt-in waives only that detector; independent danger detectors may still warn or halt. No actual database, host command, or network action was executed by the synthetic test cases. Package integrity is a point-in-time check; a trusted external digest or HMAC key is needed to authenticate the baseline. On Python 3.10, when pyproject.toml is present, TOML verification fails closed because stdlib tomllib is unavailable; verification was run with Python 3.14.6. FastAPI remains optional. No git commit, push, or reset performed; no pytest or Ruff cache requested.

Operational cleanup follows report creation: release all 24 acquired tokens and terminate holder PID 32092.
