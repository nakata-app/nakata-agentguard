# NAKATA-AGENTGUARD v0.5.0 — Completion Report

Date: 2026-11-25
Branch: main
Baseline: v0.4.0, 134 tests
Status: GREEN (all requested gates passed)

## Delivered

- MCP firewall: canonical SHA-256 schema pins per server/name, explicit reapproval of clean changes, severity-9 rug-pull and shadowing findings, protected-name collision heuristics, Unicode/ANSI/directive/exfiltration instruction detection.
- Untrusted output scanner: role delimiters, hidden comments, invisible controls, query-bearing Markdown beacons and deterministic escaped data envelope.
- DLP: nested outbound argument and output scanning; PEM, AWS, GitHub, Slack, OpenAI, Anthropic, JWT and database URI shapes; deterministic structured redaction and optional outbound halt.
- Audit: SHA-256 JSONL chain, optional HMAC-SHA256, strict canonical JSON, regular private owner-only file checks, no-follow/nonblocking open, serialized append, fsync and fail-closed guard integration.
- Public API, CLI scan-mcp and verify-audit, optional FastAPI /v1/mcp/scan, CLI configuration flags, README, project/module/server version 0.5.0. Core dependencies remain [].
- 100 new deterministic tests with synthetic fixtures only.

## Verification

| Gate | Result |
| --- | --- |
| ruff check --no-cache src tests | PASS, 0 errors |
| Focused pytest tests/test_v050_cyber_firewall.py -v | 100 passed, 0 failed (0.51 s) |
| Full pytest -q | 234 passed, 0 failed (1.27 s) |
| Original regression tests | 134/134 passed |
| git diff --check | PASS, no output |
| Branch and version | main, 0.5.0 |
| Required dependencies | [] |

All pytest commands used PYTHONDONTWRITEBYTECODE=1, PYTHONPATH=src and -p no:cacheprovider with /opt/homebrew/bin/python3. One pre-existing Starlette TestClient/httpx deprecation warning remains; no dependency changes made. The first focused run found two database URI redaction idempotency failures; fixed and reran successfully.

## Boundaries and limitations

- Detection is heuristic, not a complete Unicode confusable database, credential inventory or LLM sandbox. Consumers must enforce HALT before dispatch, reject flagged registrations and use the sanitized output/envelope before forwarding. Server identity must be authenticated by the integration.
- Manifest pins are session-local and reset with the session. The HTTP endpoint does not accept reapproval.
- DLP warnings are default; outbound HALT and output redaction are opt-in. Legacy snapshots preserve raw arguments; keep snapshots private. Existing optional server must remain on a trusted local/authenticated boundary.
- Audit uses POSIX file operations; an externally retained head is necessary to detect truncation, and HMAC is necessary against an attacker who can rewrite the entire unsigned chain. Append verifies the existing chain, so cost grows with length.
- No git commit, push or reset performed. No dependency installation. All changes remain in the working tree.

## Peer lock

Holder PID 73401; 14 file locks acquired with the ChatGPT-AgentGuard-v050 identity. Report written after all gates; cleanup follows immediately using the original tokens.

