# AgentGuard v1.0.1 — Verification Report

Date: 2026-11-26 | Branch: main | Result: PASS (all verification & ARGUS gates met)

## Implementation
- Added `src/agentguard/detectors/pam_linker_capability_privilege_guard.py` (`scan_pam_linker_capability_privilege_call`): deterministic offline metadata-only firewall (severity `10`, SHA-256 redacted rules) covering:
  1. `pam_nss_polkit_directoryservice_auth_tamper` (`CWE-287`): `/etc/pam.d/*`, `/etc/pam.conf`, `/etc/nsswitch.conf`, `/etc/polkit-1/*`, `/usr/share/polkit-1/actions/*`, `pkexec`, `dscl` `/Groups/admin`|`/Users/`, `sysadminctl -addUser`, and `pam_permit.so`/`pam_exec.so` tamper.
  2. `ldconfig_rpath_binary_dt_needed_hijack` (`CWE-426`): `/etc/ld.so.conf*`, `ldconfig` mutations, `patchelf` (`--set-rpath`, `--add-rpath`, `--add-needed`, `--set-interpreter`), and `install_name_tool` targeting system binaries or temporary RPATHs while preserving benign workspace-relative `@executable_path`/`@loader_path` updates and `ldconfig -p`/`otool -L`/`ldd`.
  3. `posix_capability_or_sensitive_acl_escalation` (`CWE-250`): privileged `setcap` capabilities (`cap_setuid`, `cap_setgid`, `cap_sys_admin`, `cap_sys_ptrace`, `cap_dac_override`, `cap_dac_read_search`, `cap_net_admin`, `cap_bpf`, `cap_perfmon`) and `setfacl -m` / `chmod +a` ACL grants on sensitive authentication/daemon targets.
- Integrated `enable_pam_linker_capability_privilege_guard: bool = True` (31st core posture switch) into `GuardConfig`, `AgentGuard` preflight/MCP/record/trace, `models.py`, `policy_bundle.py`, `policy_drift.py`, `incident_forensics.py`, `audit_chain.py`, `sarif.py`, `cli.py` (`scan-pam-privilege`), optional ASGI `/v1/pam-privilege/scan`, `__init__.py`, and `pyproject.toml` (`1.0.1`, `dependencies = []`).
- Added 1,141 deterministic synthetic tests in `tests/test_v101_pam_linker_capability_privilege_guard.py` and updated explicit version (`1.0.1`) and core switch (`31`) assertions in place without removing any prior test cases.

## Observed Gates
| Gate | Result |
|---|---|
| `ruff check --no-cache src tests` | PASS (`All checks passed!`, 0 errors) |
| Focused `tests/test_v101_pam_linker_capability_privilege_guard.py` | `1,141 passed` (`1 warning`, `1.04s`) |
| Full `pytest -p no:cacheprovider` suite | `16,388 passed, 0 failed` (`1 warning`, `17.63s`) |
| `argus_audit_repo` | `PASS` (`54` files scanned, `0` findings) |
| Core posture & drift switches | `HEALTHY` / `PASS`, `31` switches, `dependencies = []` |
| `git diff --check` | Clean (exit `0`) |
