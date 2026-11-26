# Nakata AgentGuard v0.6.6 — Container Runtime & Namespace Pre-Dispatch Firewall

**Date:** 2026-11-26  
**Branch:** main  
**Verdict:** PASS — requested verification gates passed.

## Implementation

- Added metadata-only `scan_container_runtime_call` with three severity-10, redacted finding families: `container_privileged_or_namespace_escape` (CWE-250), `container_sensitive_host_mount_or_runtime_socket` (CWE-552), and `k8s_secret_dump_or_tainted_cluster_exec` (CWE-200).
- Added default-on strict boolean `enable_container_runtime_guard`; posture now exposes 18 enabled core switches. Policy bundles refuse disabled guard defaults.
- Integrated direct preflight, MCP preflight, recorded calls, session trace and taint, audit counts, forensic CWE aggregation, CLI hook and `scan-container`, optional ASGI `/v1/container/scan`, and SARIF 2.1.0. Historical audit and forensic layouts remain supported.
- Added 412 deterministic tests; updated existing release-version and posture-count assertions without removing cases. The generated policy matrix expanded by one case.

## Verification

| Gate | Observed result |
|---|---|
| Ruff check --no-cache src tests | PASS; 0 errors |
| Focused container runtime tests | 412 passed; 0 failed |
| Full regression suite | 4,175 passed; 0 failed |
| Existing regression cases | 3,763 passed (3,762 baseline plus one generated case) |
| git diff --check | PASS; exit 0 |
| ARGUS offline repository audit | PASS; 40 files scanned; 0 findings |
| F7_UNUSED_GATE_CHECK | 0 |
| Package self-integrity | PASS; 38 files |
| Required runtime dependencies | 0 |
| Benign synthetic detector fixture false positives | 0 observed |

Package manifest SHA-256: `dd86fe50cdc1e795ad267bbd1dea88860e57de0afad0d6095de0bf8b7c910b20`

Both pytest runs emitted one existing Starlette/httpx deprecation warning. No real container, Kubernetes, namespace, credential, or host mutation operations were executed by the new tests.

## Scope and limitations

This is bounded lexical and structured metadata analysis, not a shell interpreter, container runtime enforcement layer, Kubernetes admission controller, or full manifest parser. Opaque scripts, aliases, arbitrary shell expansions, unsupported structured schemas, external manifest files, and path races are not comprehensively covered. Host-path checks use lexical normalization and local workspace resolution, which cannot establish remote runtime filesystem identity. Zero false positives refers only to tested benign detector fixtures. FastAPI remains optional. Each rule has a primary CWE; related CWE-269, CWE-22 and CWE-284 are conceptual secondary mappings, not additional emitted findings. No git commit, push or reset was performed. Pytest and Ruff caches disabled; bytecode generation disabled during Python commands.

Operational cleanup follows this report: release all 25 acquired file locks, then terminate holder PID 4422.
