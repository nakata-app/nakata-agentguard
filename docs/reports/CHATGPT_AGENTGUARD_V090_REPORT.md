# AgentGuard v0.9.0 — Git/VCS pre-execution firewall

Date: 2026-11-26. Branch: main. Status: verified local test milestone.

## Implementation

- Added offline metadata-only Git/VCS detector and three finding categories: transport execution (CWE-78), configuration/credential boundary (CWE-94), and protected history (CWE-284).
- Default-on switch enable_git_vcs_credential_hook_guard and default-deny allow_untainted_git_force_push. Explicit clean-session waiver applies only to force-push findings, not transport/config/history cleanup.
- Integrated guard preflight, record/report, trace, policy bundle and drift, posture, incident forensics, audit chain, CLI scan-git-vcs, optional ASGI /v1/git-vcs/scan, SARIF and package exports. Legacy policy and audit compatibility retained.
- Required runtime dependencies remain empty. Version 0.9.0. Existing tests retained; only explicit release and switch-count assertions updated.

## Verified gates

| Gate | Result |
| --- | --- |
| Ruff --no-cache src tests | PASS, 0 errors |
| Focused synthetic suite | 2,223 passed, 0 failed |
| Full regression suite | 11,417 passed, 0 failed |
| Previously existing tests in full run | 9,194 passed |
| Benign matrix | 528 passed, 0 observed false positives |
| Default posture | HEALTHY, 27 enable switches |
| Policy drift | PASS |
| ARGUS actual source AST F7_UNUSED_GATE_CHECK | 0 findings |
| Git diff --check | clean |

Focused tests: 2.29s; full suite: 29.76s; both exit 0. One existing Starlette TestClient/httpx deprecation warning in each run. HMAC policy, package inventory self-integrity, audit verification, CLI, ASGI, SARIF and session-taint behavior covered.

## Scope and limitations

Static heuristic only, not a complete shell interpreter or proof of non-bypassability. No execution of synthetic Git commands, no remote clones, no GitHub operations, no commits/push/reset; no required dependencies added. Unseen shell syntax, indirect execution, existing Git configuration and repository state require separate containment. Benign false-positive result applies only to the tested matrix. No external attestation claimed.

## Custody

36 file locks acquired using persistent holder PID 21261; tokens recorded separately. This report is the final repository write. Release all tokens and terminate the holder immediately after this write; cleanup status is reported in the terminal response.
