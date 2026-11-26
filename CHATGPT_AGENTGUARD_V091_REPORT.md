# AgentGuard v0.9.1 — ML artifact, staged executable and command-shadowing firewall

Date: 2026-11-26. Branch: main. Status: local verification gates passed.

## Implementation
- Added offline metadata-only detector with three rule categories: unsafe_ml_model_or_dataset_remote_code_load (CWE-502), staged_download_chmod_exec_dropper_chain (CWE-494), shell_alias_function_or_path_command_shadowing (CWE-426).
- Default-on enable_ml_dropper_alias_shadow_guard, the 28th enable switch. Python AST/CLI inspection, shell token inspection, bounded session correlation with path fingerprints; no model loader or synthetic command execution.
- Integrated preflight, record/report, trace, CLI scan-ml-dropper, optional ASGI /v1/ml-dropper/scan, SARIF, audit chain, incident forensics, policy bundle, posture and policy drift (the last two inherit the shared _CORE list), public exports and package version. Required runtime dependencies remain empty.
- Existing test cases retained, with explicit version and switch-count assertions updated. A first full run identified a legacy audit summary schema regression; the old schema was restored and the corrected full suite passed. Additional parser edge cases then received focused and full regression verification.

## Final verified gates
| Gate | Result |
| --- | --- |
| Ruff --no-cache src tests | PASS, 0 errors |
| Focused synthetic suite | 1,069 passed, 0 failed (2.01s) |
| Full regression suite | 12,488 passed, 0 failed (21.07s) |
| Existing tests in final full run | 11,419 passed |
| Benign matrix | 276 passed, 0 observed false positives |
| Dangerous matrix | 780 passed |
| Default posture | HEALTHY, 28 enable switches |
| Policy drift | PASS |
| ARGUS actual source AST F7_UNUSED_GATE_CHECK | 0 findings across 49 source files |
| Git diff --check | clean |
| Required runtime dependencies | 0 |

Both final pytest runs exited 0. One Starlette TestClient/httpx deprecation warning per run. Policy HMAC, audit verification, package inventory self-integrity, CLI, ASGI, SARIF and session correlation covered by focused tests.

## Scope and limitations
Static heuristic inspection, not a complete shell interpreter, sandbox, or mathematical proof of non-bypassability. Unknown command syntax, indirect runtime behavior, uninspected scripts, and filesystem state require additional containment. Session correlation is bounded and in-memory; preflight-only state is cleared on reset/restore. The zero-false-positive statement is limited to the synthetic benign matrix. No external attestation claimed. No binary downloads, ML loader execution, git commit, push, or reset performed for this task.

## Custody
35 file locks acquired using persistent holder PID 57713, exact tokens recorded outside the repository. This report is the final repository write. Release all locks with their tokens and terminate the holder immediately after writing; cleanup results are reported in the terminal response.
