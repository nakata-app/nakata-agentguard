# AgentGuard v0.8.0 — verification report

Date: 2026-11-26. Branch: main. Status: PASS for the specified measured gates.

## Implementation

Added offline debugger/ptrace, process credential and crash-data, and kernel/eBPF/kext mutation boundary checks in `src/agentguard/detectors/debugger_ptrace_ebpf_guard.py`. Findings contain constant rule ID, CWE, severity, description and fingerprint only. Default-on `enable_debugger_ptrace_ebpf_guard` is the 24th core posture switch. Integrated preflight, bounded session history (32 prior calls for core-limit correlation), redacted reports, audit summaries with legacy count formats accepted, incident forensics, authenticated policy migration, CLI `scan-debugger-kernel`, ASGI `/v1/debugger-kernel/scan`, SARIF, and package exports/version. Posture and policy drift use the existing shared core registry. Required runtime dependencies remain empty.

## Measured verification

| Gate | Result |
|---|---|
| Existing tests in combined suite | 6,840 passed |
| New focused synthetic tests | 760 passed, 0 failed (1.03 s) |
| Combined suite | 7,600 passed, 0 failed (13.02 s) |
| Benign matrix | 230 cases, 0 flags |
| Ruff --no-cache | All checks passed |
| git diff --check | Clean |
| ARGUS repository audit | PASS, 0 findings, F7_UNUSED_GATE_CHECK = 0 |
| Default posture | HEALTHY, 24 core switches |
| Policy drift, HMAC policy, self-integrity, CLI, ASGI, SARIF, audit chain | Passing tests |

One existing Starlette/httpx deprecation warning. The initial focused and combined runs had one fixture failure because a shell compound command was split as literal argv; the fixture was corrected to represent an explicit shell command in argv and both suites rerun successfully. Prior tests were preserved; only explicit version and switch-count assertions were updated.

## Scope

All inspected commands are inert synthetic strings and dictionaries. No debugger attachment, process-memory read, kernel module load, or similar operation was executed. Static heuristics cannot guarantee universal non-bypassability or replace OS sandbox/kernel enforcement; zero false positives refers only to the tested benign corpus. Session correlation is bounded and conservative, not a model of actual OS process state. No git commit, push or reset. No required runtime dependencies added.

Lock owner: ChatGPT-AgentGuard-v080; holder PID 17546. All 31 per-file tokens captured in the tool session. Report written last; token-based release and holder termination follow this write.
