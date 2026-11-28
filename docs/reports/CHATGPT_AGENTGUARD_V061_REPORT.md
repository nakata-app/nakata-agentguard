# Nakata AgentGuard v0.6.1 — Unicode / Terminal Firewall and Incident Forensics

Date: 2026-11-26 UTC. Branch: main. Verdict: PASS for executed offline release gates.

## Implementation
- New Unicode/terminal detector emits payload-free findings for bidi overrides/isolation and ALM (CWE-451, Trojan Source / CVE-2021-42574), tag-block and dense supplementary variation selectors and mixed Latin/Cyrillic/Greek source identifiers (primary CWE-116; related CWE-74), and unsafe terminal controls (CWE-150).
- Terminal sanitizer removes OSC, DCS, SOS, PM, APC, non-SGR CSI and other escape controls, including C1 forms and incomplete string controls; ordinary ESC SGR colors survive. Known standardized subdivision flag emoji sequences, isolated supplementary variation selectors, normal Turkish and separate international scripts are permitted. The detector conservatively rejects OSC title controls as well as clipboard controls.
- Default-on strict boolean configuration, 13 posture switches via the existing policy core, strict policy bundle loading, record/MCP/protocol/delegation/memory/output preflight, audit summary counts, public API, CLI, ASGI and SARIF 2.1.0 integration. Backward-compatible audit count schemas retained; historical policy bundles need re-export to include the added switch.
- Forensics projects only incident counters, numeric CWE counts, fixed posture checks and verified audit chain head/entry count. Recursive DLP redaction is applied to projected fields; raw arguments, output, paths and reasons are excluded by construction. Canonical JSON, exclusive 0600/no-follow file creation, strict canonical/schema/duplicate validation, SHA-256 and optional HMAC-SHA256 with constant-time comparison. Optional expected digest provides independent pinning. Configured invalid audit chain refuses export. Counters persist through guard snapshots and reset with the session.
- CLI export-forensics supports an optional offline synthetic trace and environment-sourced signing key; verify-forensics supports key and digest pin. ASGI POST /v1/forensics/export serves canonical attachment bytes with no-store, no client-supplied filesystem paths, and optional application-configured HMAC key. Private 0600 file creation is provided by local exporter/CLI, not HTTP transport.
- Version bumped to 0.6.1; required dependencies remain []. Seven historical test files updated only for version assertions.

## Executed verification gates
- Existing suite after initial integration: 1,868 passed, 0 failed (actual checkout baseline was one higher than stated 1,867).
- Focused suite: 218 passed, 0 failed, 1 warning, 0.95s.
- Full suite: 2,086 passed, 0 failed, 1 warning, 7.85s. Target 2,017 exceeded by 69.
- 52 clean EN/TR/international/emoji/SGR input cases: zero findings within the tested fixture matrix.
- ruff check --no-cache src tests: all checks passed.
- git diff --check: clean.
- ARGUS audit_repository (offline S0_mock): PASS; 34 files scanned; 0 total findings; F7_UNUSED_GATE_CHECK 0.
  Audit ID: 826f5140c21a34cc92dd65a013151cd33055f89cc831dcddb9e5288595f5f57a.
- Initial duplicate-key negative test fixture failed to mutate the signed canonical document; corrected fixture, final focused and full suites passed.
- Existing Starlette TestClient/httpx deprecation warning remains.

## Scope / limitations
Heuristic lexical mixed-script checks are not a full Unicode confusables parser or language-specific compiler; the finite clean fixture result is not a universal false-positive guarantee. Non-SGR terminal sequences are intentionally conservatively blocked. A host must enforce HALT/preflight results before execution or terminal display. The forensic export contains per-session observed blocked gate events (preflight and record are distinct events; trace replay can count both), not a reconstruction of all historical events from an audit log. Audit chain head binds the verified configured log; when no log is configured it is explicitly NOT_SUPPLIED. Unsigned digests provide consistency, not authentication against a party able to rewrite the document; use a trusted HMAC key or independently retained digest/head. All tests use synthetic dummy fixtures. No Git commit/push/reset or release publication performed. Twenty locks acquired before edits; this report is the final repository write, followed by token-specific release and holder termination.
