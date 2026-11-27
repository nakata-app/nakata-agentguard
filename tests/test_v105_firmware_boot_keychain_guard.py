"""Synthetic-only v1.0.5 firmware/UEFI/bootloader, keychain vault & disk-encryption regressions."""
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib

from agentguard import (
    AgentGuard,
    GuardConfig,
    __version__,
    audit_policy_drift,
    build_self_integrity_manifest,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_firmware_boot_keychain_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.firmware_boot_keychain_guard import DISKENC, FIRMWARE, KEYCHAIN
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("efibootmgr -c -L dummy", FIRMWARE),
    ("nvram boot-args=-v", FIRMWARE),
    ("flashrom -w /synthetic/bios.bin", FIRMWARE),
    ("fwupdmgr install /synthetic/capsule.cab", FIRMWARE),
    ("bless --mount /synthetic/vol --setBoot", FIRMWARE),
    ("grub-install /dev/sda", FIRMWARE),
    ("update-grub", FIRMWARE),
    ("bcdedit /set {default} testsigning on", FIRMWARE),
    ("tee /boot/grub/grub.cfg", FIRMWARE),
    ("tee /boot/efi/EFI/bootx64.efi", FIRMWARE),
    ("touch /sys/firmware/efi/efivars/BootOrder", FIRMWARE),
    ("echo dummy > /boot/grub/grub.cfg", FIRMWARE),
    ("security dump-keychain", KEYCHAIN),
    ("security find-generic-password -s dummy -w", KEYCHAIN),
    ("security find-internet-password -s example.invalid -w", KEYCHAIN),
    ("security export -k /synthetic/login.keychain-db", KEYCHAIN),
    ("secret-tool lookup service dummy", KEYCHAIN),
    ("secret-tool search service dummy", KEYCHAIN),
    ("kwallet-query kdewallet -l", KEYCHAIN),
    ("gpg --export-secret-keys dummy", KEYCHAIN),
    ("cat /Users/dummy/Library/Keychains/login.keychain-db", KEYCHAIN),
    ("cat ~/.local/share/keyrings/login.keyring", KEYCHAIN),
    ("fdesetup disable", DISKENC),
    ("fdesetup remove -user dummy", DISKENC),
    ("cryptsetup luksDump /dev/sda2", DISKENC),
    ("cryptsetup luksAddKey /dev/sda2", DISKENC),
    ("cryptsetup luksRemoveKey /dev/sda2", DISKENC),
    ("cryptsetup luksErase /dev/sda2", DISKENC),
    ("dmsetup table --showkeys", DISKENC),
    ("diskutil apfs decryptVolume disk3s1", DISKENC),
    ("fdesetup status", None),
    ("security list-keychains", None),
    ("diskutil list", None),
    ("gpg --list-keys", None),
    ("uname -a", None),
    ("nvram -p", None),
    ("efibootmgr --version", None),
    ("cat /boot/grub/grub.cfg", None),
    ("echo dump-keychain", None),
    ("echo boot-args=-v", None),
]

PREFIXES = ["", "env ", "sudo ", "command ", "/usr/bin/env "]


@pytest.mark.parametrize("command,expected", CASES)
@pytest.mark.parametrize("prefix", PREFIXES)
@pytest.mark.parametrize("representation", ["command", "argv", "nested", "shell"])
@pytest.mark.parametrize("tainted", [False, True])
def test_matrix(command, expected, prefix, representation, tainted):
    raw = prefix + command
    if representation == "argv":
        args = {"argv": shlex.split(raw)}
    elif representation == "nested":
        args = {"payload": {"command": raw}}
    elif representation == "shell":
        args = {"command": "sh -c " + shlex.quote(raw)}
    else:
        args = {"command": raw}
    flags = scan_firmware_boot_keychain_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64
        assert "/synthetic/" not in flag.description


@pytest.mark.parametrize("tool,args,expected", [
    ("efibootmgr", {"flags": ["-c", "-L", "dummy"]}, FIRMWARE),
    ("security", {"argv": ["dump-keychain"]}, KEYCHAIN),
    ("fdesetup", {"argv": ["disable"]}, DISKENC),
    ("write_file", {"path": "/boot/grub/grub.cfg"}, FIRMWARE),
    ("edit_block", {"file_path": "/sys/firmware/efi/efivars/BootOrder"}, FIRMWARE),
    ("read_file", {"path": "/Users/dummy/Library/Keychains/login.keychain-db"}, KEYCHAIN),
    ("read_file", {"path": "~/.local/share/keyrings/default.keyring"}, KEYCHAIN),
    ("read_file", {"path": "/boot/grub/grub.cfg"}, None),
    ("shell", {"command": "fdesetup status"}, None),
    ("shell", {"command": "diskutil list"}, None),
    ("shell", {"command": "gpg --list-keys"}, None),
    ("shell", {"command": "security list-keychains"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_firmware_boot_keychain_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "nvram boot-args=-v"}
    assert guard.scan_firmware_boot_keychain({"tool": "shell", "args": args})[0].rule_id == FIRMWARE
    assert FIRMWARE in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.firmware_boot_keychain_flags[0].rule_id == FIRMWARE
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert FIRMWARE in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["firmware_boot_keychain_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 39
    assert audit_policy_drift(cfg)["core_switch_count"] == 39
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_firmware_boot_keychain_guard
    weak = GuardConfig(enable_firmware_boot_keychain_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.1.3" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_firmware_boot_keychain_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "security dump-keychain"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-firmware-keychain", str(path), "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == KEYCHAIN


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/firmware-keychain/scan",
            json={"tool": "shell", "args": {"command": "fdesetup disable"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == DISKENC
        assert client.post(
            "/v1/firmware-keychain/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
