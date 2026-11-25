# AgentGuard v0.5.3 — Defensive supply-chain and encoded-secret guard

## Disposition: PASS (local verification)
- Repository: /Users/macmini/Projects/nakata-agentguard; branch main; starting HEAD 14ae795 (v0.5.2).
- Initial checkout clean; runtime dependencies remain [].
- Added deterministic stdlib supply_chain_guard with exact registry host matching, HTTPS and no userinfo for URLs, installer source checks, remote-script idiom checks, and bounded base64/base64url/hex decoding using existing DLP shapes. Findings contain fixed descriptions and SHA-256 fingerprints rather than raw values.
- Integrated SupplyChainFlag, default-enabled GuardConfig policy and configured registry exceptions, MCP preflight, recorded HALT, redacted danger snippets, audit counts with legacy compatibility, CLI scan-mcp/check/serve registry configuration, FastAPI preflight and record status, and SARIF CWE-829/494/200 (plus CWE-20 for scan bounds).
- Version updated to 0.5.3 in package metadata, API and SARIF. One historical test assertion was updated solely for the new version. All 443 baseline cases passed.
- New suite: 168 deterministic tests covering installers, registry policy, direct remote sources, remote-script forms, six synthetic credential shapes × three encodings × five locations, redaction, CLI, ASGI, audit compatibility and tamper checks, and zero dependencies.

## Final verification (observed)
| Gate | Result |
|---|---|
| ruff check --no-cache src tests | PASS, zero errors |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider tests/test_v053_supply_chain_guard.py -v | 168 passed, 0 failed, 1 warning (0.77s) |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider -q | 611 passed, 0 failed, 1 warning (1.92s) |
| git diff --check | PASS |
| Dependencies | [] |

The warning is an existing Starlette TestClient/httpx deprecation. No live network calls or real credentials were used in the new tests. Command strings are static synthetic fixtures, not executed. No commit, push or reset was performed.

## Policy choices and limits
- Bare trusted-host names are accepted only for exact official/configured hosts; HTTP URLs, userinfo and nonstandard HTTPS ports are rejected. This is a host allowlist, not a guarantee of TLS enforcement for trusted-host switches or package integrity.
- Direct remote package sources are flagged even for official registry hosts. Exceptions apply to registry overrides, not arbitrary package/script sources.
- Bounded offline screening is heuristic, not a full shell interpreter, network firewall or proof of absence of exfiltration. It does not resolve runtime shell variables, redirects, nested encryption/compression or arbitrary encodings. Findings and audit counts are redacted; raw arguments are still retained in the existing in-memory call history.
- Server allowlists are trusted configuration, not request-controlled.
- All 12 file locks acquired before writes using persistent holder PID 20792 and peer ChatGPT-AgentGuard-v053. Report is the last file write; token-based releases and holder termination follow report creation. No other peer locks will be modified.

