# AgentGuard v0.8.2 — Cloud Metadata, Control-Plane and Tainted Lateral-Movement Firewall

Date: 2026-11-26 | Branch: main | Status: requested numeric verification gates passed

## Delivery
- Default-on offline detector scan_imds_kubelet_lateral_call, with three severity-10 rule families: cloud credential metadata/service-account access, control-plane scraping, and restricted or tainted remote transports. Uses existing offline numeric host canonicalization, structured metadata and shell token parsing; findings contain constant descriptions and rule fingerprints, not raw input.
- Integrated GuardConfig, MCP preflight, session trace and taint correlation, record/report redaction, incident counts, audit summaries, CLI scan-imds-lateral and check, optional ASGI /v1/imds-lateral/scan, SARIF, public exports and version metadata.
- Shared policy core supplies posture and policy-drift checks. Authenticated legacy policy bundles default the new switch on; earlier forensic posture and audit-summary layouts remain accepted. Existing tests retained, with only explicit version and switch-count assertions updated.
- Zero required runtime dependencies; FastAPI remains optional.

## Verification
| Gate | Observed result |
|---|---|
| Ruff (no cache) | PASS, 0 errors |
| Focused synthetic suite | 852 passed, 0 failed, 1 warning (0.96 s) |
| Full suite | 9,192 passed, 0 failed, 1 warning (14.53 s), exit 0 |
| Existing tests included | 8,340 passed (9,192 minus 852) |
| Benign matrix | 264 passed; 0 false positives on this matrix |
| ARGUS repository auditor (read-only) | PASS, 49 files, 0 total findings; F7_UNUSED_GATE_CHECK = 0 |
| Posture | HEALTHY, 26 enabled switches |
| Policy drift | PASS, 26 switches, no findings |
| Policy bundle HMAC and legacy loading | PASS |
| Package self-integrity | True |
| Required runtime dependencies | [] |
| git diff --check | exit 0 |

Only warning: existing Starlette TestClient/httpx deprecation. New tests inspect inert synthetic strings/dictionaries; the CLI test runs only AgentGuard and the ASGI test uses an in-process client. No live credential reads or network requests were made by the new tests.

## Boundaries
Static recognition is not proof of universal non-bypassability: arbitrary runtime expansion, opaque code, unmodeled interfaces, DNS and transport behavior require independent execution-boundary controls. Zero false positives refers only to the specified synthetic benign matrix. Local self-integrity inventory verification is not an externally pinned attestation. The full suite count exceeds the requested 9,008 target; the observed existing-test count is two higher than the previous report's stated 8,338.

## Operational custody
33 individual file locks acquired before writes using ChatGPT-AgentGuard-v082, holder PID 82866. This report is the final repository write; token-checked release of all locks and holder termination follow. No git commit, push or reset. Ruff and pytest cache providers disabled; bytecode disabled for test and audit runs.
