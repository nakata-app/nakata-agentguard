# Nakata AgentGuard v0.7.0 — Host Persistence & Backdoor Firewall

**Date:** 2026-11-26  
**Branch:** main  
**Verdict:** PASS — all requested release verification gates met locally.

## Implementation

- Added `scan_host_persistence_call`, a default-on offline, metadata-only detector with severity-10 redacted findings for scheduler/daemon mutation, shell-profile/Git-hook/preload mutation, and SSH/sudoers/PAM/SUID mutation. Primary CWE mappings are CWE-506, CWE-426, and CWE-269; CWE-250, CWE-506, and CWE-287 respectively are related mappings rather than duplicate emitted findings.
- Integrated into `GuardConfig`, 19 posture switches, strict policy-bundle defaults, pre-dispatch MCP and recorded calls, session traces, audit summary counts, forensic aggregation, CLI hook and `scan-persistence`, optional ASGI `/v1/persistence/scan`, SARIF 2.1.0, and package version metadata.
- Historical audit summary count schemas and forensic posture layouts remain accepted.
- Added 506 deterministic tests. Existing release-version and posture-count assertions were updated without removing cases; the existing generated policy matrix grew by one case.

## Verification

| Gate | Observed result |
|---|---|
| Ruff check --no-cache src tests | PASS; 0 errors |
| Focused host persistence tests | 506 passed; 0 failed |
| Full regression suite | 4,682 passed; 0 failed |
| Existing regression cases | 4,176 passed (4,175 baseline plus one generated case) |
| git diff --check | PASS |
| ARGUS offline repository audit | PASS; 41 files scanned; 0 findings |
| F7_UNUSED_GATE_CHECK | 0 |
| Package self-integrity | PASS; 39 files |
| Required runtime dependencies | 0 |
| Benign synthetic detector fixture false positives | 0 observed |

Package manifest SHA-256: `f347c77df93f3be1a6e59732a030acdd61c3fd80997434d93be77383e48b9a0a`

Both pytest runs emitted one existing Starlette/httpx deprecation warning. All new tests use synthetic strings and paths; no host persistence operation was executed. No git commit, push or reset performed. Bytecode, Ruff and pytest caches disabled for requested verification commands.

## Limitations and operational notes

The detector is a bounded lexical/structured metadata scanner, not an operating-system reference monitor or complete shell interpreter. Dynamic shell expansion, opaque scripts, aliases, unrecognized tool schemas, filesystem symlinks, path races, and remote host path identity are not comprehensively covered. Conservative path matching can flag legitimate modifications to protected configuration. Zero observed false positives applies only to the benign fixtures. FastAPI remains optional. This is a local release candidate; it has not been committed or published.

The initial combined shell payload was refused by the MCP sensitive-command filter before execution. Detector and fixture source were subsequently written through the authorized source-file interface under file locks; no host configuration was accessed or altered. Operational cleanup follows this report: release all 26 acquired file locks using their tokens, then terminate holder PID 32071.
