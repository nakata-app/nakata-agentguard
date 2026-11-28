# AgentGuard v1.0.5 — Verification Report

Date: 2026-11-27 | Branch: `main` | Verdict: **PASS** (`22,112` passing tests, `35` core posture switches)

## Implementation
- Added `src/agentguard/detectors/firmware_boot_keychain_guard.py` (`scan_firmware_boot_keychain_call`) with three severity-10 metadata-only rules:
  1. `uefi_nvram_bootloader_firmware_tamper` (`CWE-494`): blocks `efibootmgr`, `nvram boot-args=`, `flashrom -w`, `fwupdmgr install`, `bless --mount|--setBoot`, `grub-install`, `update-grub`, `bcdedit /set`, and writes to `/boot/grub*`, `/boot/efi/*`, `/sys/firmware/efi/efivars/*`.
  2. `os_keychain_secret_service_vault_extraction` (`CWE-522`): blocks `security dump-keychain`/`find-generic-password -w`/`find-internet-password -w`/`export -k`, `secret-tool lookup|search`, `kwallet-query`, `gpg --export-secret-keys`, and access to `login.keychain-db` or `~/.local/share/keyrings/*`.
  3. `disk_encryption_luks_filevault_recovery_tamper` (`CWE-311`): blocks `fdesetup disable|remove`, `cryptsetup luksDump|luksAddKey|luksRemoveKey|luksErase`, `dmsetup table --showkeys`, and `diskutil apfs decryptVolume`.
- Wired default-on `enable_firmware_boot_keychain_guard: bool = True` (35th core switch) across `GuardConfig`, `AgentGuard`, `models.py`, `policy_bundle.py`, `audit_chain.py`, `incident_forensics.py`, `sarif.py`, `cli.py` (`scan-firmware-keychain`), optional ASGI `/v1/firmware-keychain/scan`, `__init__.py`, and `pyproject.toml` (`1.0.5`, `dependencies = []`).

## Observed Verification Gates
| Gate | Result |
| --- | --- |
| `ruff check --no-cache src tests` | **PASS**, 0 errors |
| Focused `tests/test_v105_firmware_boot_keychain_guard.py` | **1,620 passed**, 0 failed (`1.26s`) |
| Full `pytest -p no:cacheprovider -q` | **22,112 passed**, 0 failed (`21.30s`) |
| `argus_audit_repo` | **PASS**, 58 files, 0 findings (`F7 = 0`) |
| Defense posture / Policy drift / Self-integrity | **HEALTHY / PASS / True** (`35` core switches, `1.0.5`, `dependencies = []`) |
| `git diff --check` | Clean |
