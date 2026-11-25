# NAKATA-AGENTGUARD v0.5.1 — Completion Report

Date: 2026-11-25
Branch: main
Baseline: c57a0d9 (v0.5.0, 234 tests)
Status: GREEN — all requested command gates passed.

## Delivered

- MCP pin store: bounded 2 MiB, owner-only 0600 regular-file loading with O_NOFOLLOW/O_NONBLOCK, hardlink and unsafe mode refusal, strict JSON duplicate-key/non-finite rejection, digest-only schema records plus server/tool identity metadata. Atomic exclusive temporary file, fsync and rename, parent directory fsync. Guard registrations serialize cooperating writers via parent directory flock, refresh pins, and preserve pins across sessions/reset/restore.
- Offline SSRF detector: nested argument URLs, metadata, private/loopback/CGNAT/link-local/multicast/non-global addresses, IPv4-mapped IPv6, legacy numeric IPv4, userinfo authorities, and dangerous schemes. Exact normalized host exceptions; metadata, invalid authorities and dangerous schemes remain non-exempt. Findings contain no raw URLs.
- Deterministic SARIF 2.1.0 exporter: AgentReport, McpFlag, DlpFinding, SsrfFlag, danger and untrusted-output findings; sorted results/rules, CWE tags, CLI --format sarif with manifest-relative artifact location.
- SDK, GuardConfig, audit findings, CLI and HTTP response integration; project/module/server version 0.5.1; dependencies remain [].
- 85 new deterministic tests, including in-process ASGI tests; no live HTTP requests or DNS queries.

## Verification

| Gate | Result |
| --- | --- |
| ruff check --no-cache src tests | PASS, 0 errors |
| Focused test_v051_ssrf_pins_sarif.py -v | 85 passed, 0 failed (0.70 s) |
| Full pytest -q | 319 passed, 0 failed (2.24 s) |
| Existing regression suite | 234/234 passed |
| git diff --check | PASS |
| Version and dependencies | 0.5.1, [] |

All pytest runs used PYTHONDONTWRITEBYTECODE=1, PYTHONPATH=src, -p no:cacheprovider and /opt/homebrew/bin/python3. One existing Starlette/httpx deprecation warning remains. Initial Ruff import ordering issue corrected and gates rerun.

## Boundaries / verification limits

- Offline URL screening is not a transport-layer firewall: DNS resolution/rebinding, redirect targets, proxies and non-URL request representations need separate enforcement. Integrators must honor HALT before dispatch.
- Pin stores require a trusted parent directory and authenticated server identity. Missing stores allow first-use pinning; this is not cryptographic tamper protection against an owner-level attacker. Register via the persistent API for cooperating writer serialization; explicit save_pins is a snapshot write. Invalid storage raises rather than silently accepting a replacement.
- SARIF structural invariants and CLI output were tested locally; official complete JSON Schema validation and actual GitHub ingestion were not exercised (no bundled schema found, no network).
- CLI preflight allow-host exceptions must be configured consistently with the daemon. Metadata is intentionally never exempt.
- No commit, push, reset, dependency installation, or cache-enabled test commands. Changes remain in working tree.

## Peer lock

Holder PID 19765; all 12 target files acquired under ChatGPT-AgentGuard-v051. This report is written last; release using original tokens and terminate holder immediately afterward.
