# AgentGuard v0.5.4 — Session Exfiltration Correlator

Status: PASS (all requested offline verification gates). Branch: main.

## Implementation
- New stdlib SessionExfilCorrelator and CorrelationFlag: bounded FIFO of up to 256 source events, default 64-call correlation window, normalized SHA-256 token and line shingles of at least 24 characters; deterministic prior index, source class, and fingerprint.
- CWE-200: raw/base64/hex overlap with prior sensitive read or DLP-bearing output. CWE-359: unapproved destination after untrusted output, with exact configured SSRF-host approval for this rule only.
- Source classification for known readers, database tools, shell reads, flagged or known external output, and explicit untrusted_output provenance; scan_untrusted_output, preflight, record, reset/snapshot/restore integrated.
- Config, JSON/JSONL trace replay (scan-mcp --session-trace), optional FastAPI /v1/mcp/scan trace/output, named-session isolation, report serialization, audit summary counts and SARIF 2.1.0 integration.
- Runtime dependencies remain []; package, API, SARIF version 0.5.4. Three old hardcoded version assertions updated; no old behavioral tests removed or weakened.

## Verification (actual final runs)
| Gate | Result |
| --- | --- |
| ruff check --no-cache src tests | All checks passed (0 errors) |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider tests/test_v054_session_correlator.py -v | 132 passed, 0 failed, 1 warning (1.48s) |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider -q | 743 passed, 0 failed, 1 warning (2.56s) |
| git diff --check | clean |
| Existing test count | 611 retained |
| Local benign fixture false positives | 0 correlation flags across six local-tool cases |
| Runtime dependencies | 0 |

Warning: existing Starlette TestClient httpx deprecation; not a test failure. Tests use synthetic fixtures and reserved .invalid destinations only; no tools dispatched or network probes performed by the new tests.

## Boundaries and limitations
- Correlator state/snapshot and its findings hold digests, source class and event index, never raw source output. Legacy AgentGuard call history and full snapshot still retain call args/outputs according to existing behavior; this release does not make the entire legacy history secret-free. SHA-256 digests are not encryption.
- Bounded heuristic: 65,536 characters per field, 262,144 characters total for digest collection, 2,048 unique digests per collection, one decoding layer, recognized tool/command shapes; not comprehensive information-flow tracking, transport enforcement, DNS/redirect validation or a sandbox.
- Preflight is non-mutating: recorded calls/output ingestion age the window; caller must honor HALT/flags before dispatch. Trace replay is offline. The allowlist waives CWE-359 only, never CWE-200.
- No commits, pushes or resets. No dependency installs. All repository writes performed under per-file SVELKA locks with persistent holder PID 17636; release and holder termination follow this report.
