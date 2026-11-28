# AgentGuard v1.0.3 — verification report

Date: 2026-11-27 (Istanbul) | Branch: main | Result: PASS for requested verification gates

## Implementation

- Added `src/agentguard/detectors/inspector_extension_hw_device_guard.py` with metadata-only findings for `node_python_deno_runtime_inspector_attach` (CWE-489), `browser_electron_untrusted_extension_or_asar_tamper` (CWE-494), and `usb_pci_kvm_vtpm_hardware_passthrough_escape` (CWE-250).
- Default-on `enable_inspector_extension_hw_device_guard`; strict boolean config validation; integrated preflight/record, incident forensics, audit chain, policy bundle HMAC, policy drift, posture, CLI `scan-inspector-hw`, optional ASGI `/v1/inspector-hw/scan`, SARIF and package exports. Posture and drift derive their switch registry from policy_bundle.py, so those two files did not need edits.
- Version 1.0.3; zero mandatory runtime dependencies preserved. Added 1,258 synthetic tests; 27 existing test files updated with 59 assertion-line replacements (version/switch counts), no net line deletions. All 18,870 collected cases passed.

## Verification evidence

| Gate | Actual result |
|---|---|
| `ruff check --no-cache src tests` | PASS, zero errors |
| Focused v1.0.3 pytest (`PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src`, `-p no:cacheprovider -q`) | 1,258 passed, 0 failed, 1 warning (2.33s on final focused run) |
| Full pytest with same flags | 18,870 passed, 0 failed, 0 skipped, 1 warning (126.83s) |
| `git diff --check` | PASS |
| Posture | HEALTHY, 33 core switches |
| Policy drift | PASS, 0 findings |
| Policy bundle HMAC, weakened policy rejection, self-integrity, CLI, ASGI, SARIF | PASS in focused tests |
| Benign synthetic fixtures | 243 passing benign cases, zero false positives in those cases |
| ARGUS `audit_repository` on `src`, S0_mock | PASS, 54 scanned files, 0 total findings |
| F7_UNUSED_GATE_CHECK | 0 findings |

ARGUS audit ID: `7e13868e6d41aad01fb4bcb9ce07731fa1d22655a56240945cb5f71f13c50691`.

Local inventory SHA-256: `3f34466688ac6bda2832a8664ee6a47f10f78c577540e07422284db4a70345be`.
Policy drift SHA-256: `2495f9bbc1c2c83ff032c01e225502f31d4a3d699a506fd2f253b96f3d1a5146`.

## Scope and operational notes

Offline lexical/tool-envelope analysis only; all new command fixtures are inspected as synthetic strings. No live debugger, extension loading, or hardware access was performed. No universal claim of non-bypassability: shell expansion, external scripts and arbitrary runtime execution are beyond static lexical proof. The zero-false-positive result applies to the tested benign fixtures, not all possible workloads. One existing FastAPI/Starlette TestClient httpx deprecation warning remains; no dependency change made. MCP rejected oversized/implicit whole-file writes; targeted edits were used instead. No git commit, push or reset. No pytest or ruff cache enabled. Persistent lock holder PID 45227; report written last before release and holder termination.
