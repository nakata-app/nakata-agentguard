# AgentGuard v1.0.0 GA — verification report

Date: 2026-11-26 | Branch: main | Result: PASS (specified verification gates)

## Implementation
- Default-on offline package-signature trust, sandbox confinement and WASI capability detector with three severity-10 redacted metadata rules.
- Integrated GuardConfig, preflight, recorded calls, trace replay, CLI scan-confinement, optional ASGI /v1/confinement/scan, SARIF, audit chain, forensic posture, policy bundle and policy drift. Posture derives its switches from the core policy bundle list.
- Version 1.0.0; required runtime dependencies remain empty. Existing test cases retained; explicit release and switch-count assertions updated.
- Static heuristic analysis is not a proof against arbitrary shell semantics, dynamic indirect execution, or runtime filesystem aliases. Zero false positives refers only to the synthetic benign detector corpus.

## Verification
| Gate | Result |
|---|---|
| Ruff --no-cache src tests | PASS, 0 errors |
| New targeted synthetic suite | 1,740 passed, 0 failed (1 warning; 4.91s) |
| Full suite | 15,245 passed, 0 failed (1 warning; 34.97s) |
| Benign detector corpus | 360 matrix variants, 0 false positives |
| ARGUS source AST F7 scan | 0 F7_UNUSED_GATE_CHECK findings across 51 source files |
| Default posture | HEALTHY, 30 enabled switches |
| Policy drift / HMAC / self-integrity | PASS |
| git diff --check | PASS |
| Required runtime dependencies | 0 |

The warning is the Starlette/httpx TestClient deprecation. No actual package installs, container launches, or network calls were performed by the new detector/tests; inputs are synthetic. No git commit, push or reset performed.

38 file locks acquired under ChatGPT-AgentGuard-v100 with persistent holder PID 41513. This report is written last, before release of recorded locks and termination of holder. Cleanup results are verified separately in terminal output.
