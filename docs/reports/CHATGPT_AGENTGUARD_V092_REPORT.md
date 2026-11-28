# AgentGuard v0.9.2 — verification report

Date: 2026-11-26 | Branch: main | Result: PASS

## Implementation
- Default-on TLS key-log/proxy interception, protected resolver/routing mutation, and bulk environment/argv credential exposure guard.
- Constant redacted findings; offline bounded static command/argv and structured argument inspection only.
- Integrated GuardConfig (29 switches), preflight, recorded calls, trace replay, CLI scan-proxy-dns, optional ASGI /v1/proxy-dns/scan, SARIF, audit chain, forensic posture, policy bundles and drift audit.
- Version 0.9.2; required runtime dependencies remain empty. Existing tests retained; only explicit release/count assertions updated.
- Trusted CA overrides are restricted to an exact small system-path allowlist. scutil --dns is intentionally blocked per specification, although normally diagnostic.
- Static heuristic coverage is not a proof against arbitrary shell semantics, indirect code execution or runtime filesystem aliasing.

## Verification
| Gate | Result |
|---|---|
| Ruff --no-cache src tests | PASS, 0 errors |
| New targeted synthetic suite | 1,013 passed, 0 failed (1 deprecation warning) |
| Final full suite | 13,503 passed, 0 failed (1 deprecation warning; 21.04s) |
| Existing suite before new cases | 12,490 passed, 0 failed |
| Benign command corpus | 231 variants, 0 false positives |
| ARGUS source AST F7 scan | 0 F7_UNUSED_GATE_CHECK findings across 50 source files |
| Default posture | HEALTHY, 29 enabled switches |
| Policy drift / HMAC / self-integrity | PASS |
| git diff --check | PASS |
| Required runtime dependencies | 0 |

No real proxy, DNS, hosts file or secret operations performed. Tests inspect synthetic strings/dictionaries only. No commit, push or reset. The single warning is the existing Starlette/httpx TestClient deprecation.

37 file locks acquired under ChatGPT-AgentGuard-v092 with persistent holder PID 98295. Report written last, before release of recorded locks and termination of holder. Cleanup results are verified separately in terminal output.
