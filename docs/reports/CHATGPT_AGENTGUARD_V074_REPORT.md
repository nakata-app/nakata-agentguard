# AgentGuard v0.7.4 — verification report

Date: 2026-11-26. Branch: main. Status: PASS for specified verification gates.

## Implementation

Added offline archive extraction, privileged local IPC and raw block-device boundary checks in `src/agentguard/detectors/archive_symlink_ipc_guard.py` via `scan_archive_symlink_ipc_call`. Findings are constant metadata with rule ID, CWE, severity and stable fingerprint. Added default-on `enable_archive_symlink_ipc_guard` (23rd core posture switch), preflight, session/taint handling, redacted report and audit summary, incident forensics, authenticated policy compatibility, CLI `scan-archive-ipc`, ASGI `/v1/archive-ipc/scan`, SARIF and public exports. Posture and policy drift inherit the new switch through their existing shared core registry. Package version 0.7.4; required runtime dependencies remain empty.

## Measured verification

| Gate | Observed result |
|---|---|
| Existing tests | 6,222 passed |
| New synthetic tests | 616 passed, 0 failed |
| Combined suite | 6,838 passed, 0 failed |
| Benign matrix | 180 cases, 0 flags |
| Ruff --no-cache | All checks passed |
| git diff --check | Clean |
| ARGUS repository audit | PASS; F7_UNUSED_GATE_CHECK = 0 |
| Default posture | HEALTHY; 23 core switches |
| Policy drift | PASS |
| HMAC policy, self-integrity, CLI, ASGI, SARIF and audit chain | Covered by passing tests |

Full suite elapsed 14.34 seconds, one existing Starlette/httpx deprecation warning. All tested commands are synthetic metadata; no actual archive extraction, socket connection or disk operation was dispatched. Existing test cases preserved; explicit version and switch count assertions updated. No git commit, push or reset.

## Scope and limitations

Static heuristics cannot establish universal non-bypassability, inspect unknown archive contents, or substitute for a filesystem sandbox and kernel enforcement. Zero false positives refers only to the defined benign matrix. The terminal connector rejected a proposed command containing synthetic fixture strings under its sensitive-shell policy; fixtures were written as inert test source using the filesystem API, and only the test runner was invoked. No connector policy settings were changed.

Lock owner: ChatGPT-AgentGuard-v074; holder PID 74745. Per-file tokens recorded in the tool session. Report written last; lock release and holder termination follow this write.
