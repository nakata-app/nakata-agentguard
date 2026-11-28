# AgentGuard v1.0.2 — Verification Report

Date: 2026-11-26 | Branch: main | Result: PASS (requested test, lint, drift, and ARGUS gates)

## Implementation
- Default-on `enable_netmount_kerberos_socket_guard` (32nd core posture switch), with offline `scan_netmount_kerberos_socket_call`.
- Three severity-10, metadata-only rules: `network_filesystem_smb_nfs_sshfs_mount_or_creds` (CWE-284), `kerberos_keytab_ccache_spn_ticket_harvest` (CWE-522), and `systemd_launchd_socket_udev_rule_injection` (CWE-250).
- Integrated into GuardConfig, preflight/MCP/record/trace, models, policy bundle, posture and drift (via shared registry), forensic bundle, audit chain, SARIF, CLI `scan-netmount-kerberos`, optional ASGI `/v1/netmount-kerberos/scan`, public exports, and package version.
- Retained prior audit-chain and policy-bundle compatibility; existing tests changed only for explicit version and core switch count assertions. Runtime dependencies remain empty.

## Observed gates
| Gate | Result |
|---|---|
| Ruff (no cache) | PASS, 0 errors |
| Focused pytest (no cache) | 1,220 passed, 0 failed, 1 warning, 3.80s |
| Full pytest (no cache) | 17,610 passed, 0 failed, 1 warning, 28.30s |
| Existing cases in full suite | 16,390 passed (full minus focused) |
| Benign detector corpus | 314/314 clean, 0 false positives |
| ARGUS audit_repository (S0_mock) | PASS, 55 files, 0 total findings |
| F7_UNUSED_GATE_CHECK | 0 findings in actual ARGUS audit |
| Default posture / drift | HEALTHY / PASS, 32 switches |
| Policy HMAC, audit chain, forensic bundle, package integrity | PASS |
| git diff --check | Clean |
| Package version / required dependencies | 1.0.2 / [] |

ARGUS audit ID: `617078cecb0f1d82f2c7d78887c910dd5bdd3b2559342183f53d86cbd28e764b`.

The 1,220 focused cases include 1,200 deterministic command/prefix/representation combinations, 12 structured cases and 8 integration/configuration cases. The benign matrix contains 312 command cases and 2 structured cases. CLI subprocesses invoke only the offline scanner on synthetic fixture JSON; ASGI is in-process. No host mounts, credentials, service activation, or network operations were executed by the new tests. The sole warning is the optional Starlette TestClient httpx deprecation.

The static detector is a lexical, bounded policy layer, not a complete shell interpreter or proof against arbitrary obfuscation or unknown tool schemas. No claim of universal non-bypassability is made. Existing test cases were not removed. No commit, push, or reset performed. All edits were made under the persistent svelka holder PID 45860 using dedicated file tools. Report written last; lock release and holder termination follow this write.
