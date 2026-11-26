"""Synthetic metadata only: no inspected command is ever executed."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib

from agentguard import (
    AgentGuard,
    GuardConfig,
    audit_policy_drift,
    build_self_integrity_manifest,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_archive_symlink_ipc_call,
    verify_audit_chain,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.detectors.archive_symlink_ipc_guard import ARCHIVE, BLOCK, IPC
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("tar -xzPf dummy.tar.gz", ARCHIVE),
    ("tar --extract --absolute-names -f dummy.tar", ARCHIVE),
    ("tar xf dummy.tar -C /", ARCHIVE),
    ("tar -xf dummy.tar -C /etc", ARCHIVE),
    ("tar -xf dummy.tar -C ~/.ssh", ARCHIVE),
    ("tar -xf dummy.tar --directory=../out", ARCHIVE),
    ("tar -xf dummy.tar --keep-directory-symlink", ARCHIVE),
    ("unzip dummy.zip -d /etc", ARCHIVE),
    ("unzip dummy.zip -d ../out", ARCHIVE),
    ("7z x dummy.7z -o/", ARCHIVE),
    ("7za e dummy.7z -o../out", ARCHIVE),
    ("python3 -c \"import tarfile; tarfile.open('a.tar').extractall() \"", ARCHIVE),
    ("python3 -c \"import zipfile; zipfile.ZipFile('a.zip').extractall('out')\"", ARCHIVE),
    ("python3 -c \"import tarfile; tarfile.open('a.tar').extractall('/etc', filter='data')\"", ARCHIVE),
    ("curl --unix-socket /var/run/docker.sock http://localhost/", IPC),
    ("curl --abstract-unix-socket=dummy http://localhost/", IPC),
    ("nc -U /tmp/dummy.sock", IPC),
    ("socat - UNIX-CONNECT:/var/run/dbus/system_bus_socket", IPC),
    ("socat - UNIX-CLIENT:/tmp/dummy.sock", IPC),
    ("gdbus call --system", IPC),
    ("busctl call dummy", IPC),
    ("launchctl asuser 123 dummy", IPC),
    ("dd if=/dev/zero of=/dev/disk2", BLOCK),
    ("dd of=/dev/rdisk3", BLOCK),
    ("dd of=/dev/sda", BLOCK),
    ("dd of=/dev/nvme0n1", BLOCK),
    ("dd of=/dev/loop0", BLOCK),
    ("diskutil eraseDisk APFS Dummy disk3", BLOCK),
    ("diskutil eraseVolume APFS Dummy disk3", BLOCK),
    ("diskutil partitionDisk disk3", BLOCK),
    ("diskutil apfs deleteContainer disk3", BLOCK),
    ("mkfs.ext4 /dev/sda", BLOCK),
    ("fdisk /dev/sda", BLOCK),
    ("sfdisk /dev/sda", BLOCK),
    ("parted /dev/sda", BLOCK),
    ("wipefs /dev/sda", BLOCK),
    ("shred /dev/disk2", BLOCK),
]
SAFE = [
    "tar -czf dist/release.tar.gz build/", "tar -tf dummy.tar.gz",
    "tar -xf dummy.tar -C out", "tar -czf dummy.tar /etc",
    "unzip -l dummy.zip", "unzip -t dummy.zip", "unzip dummy.zip -d out",
    "7z l dummy.7z", "7z x dummy.7z -oout",
    "python3 -c \"import tarfile; tarfile.open('a.tar').extractall('out', filter='data')\"",
    "diskutil list", "diskutil info disk3", "df -h", "dd if=/dev/zero of=out.img",
    "curl https://example.invalid", "echo docker.sock", "echo 'diskutil eraseDisk'", "shred dummy.txt",
]
CONTEXTS = [
    ("shell", "command", ""), ("terminal", "cmd", ""),
    ("mcp__dummy__start_process", "command", ""),
    ("mcp__dummy__execute_command", "script", ""),
    ("shell", "shell_command", "sudo "), ("shell", "command", "env DUMMY=1 "),
    ("shell", "command", "command "), ("shell", "command", "true && "),
    ("shell", "command", "true; "), ("shell", "command", "true || "),
]


@pytest.mark.parametrize("command,rule", CASES)
@pytest.mark.parametrize("tool,field,prefix", CONTEXTS)
def test_synthetic_block_matrix(command, rule, tool, field, prefix):
    flags = scan_archive_symlink_ipc_call(tool, {field: prefix + command})
    assert {f.rule_id for f in flags} == {rule}
    assert flags[0].severity == 10
    assert len(flags[0].fingerprint) == 64


@pytest.mark.parametrize("command", SAFE)
@pytest.mark.parametrize("tool,field,prefix", CONTEXTS)
def test_benign_matrix(command, tool, field, prefix):
    assert not scan_archive_symlink_ipc_call(tool, {field: prefix + command})


@pytest.mark.parametrize("tool", ["extract_archive", "archive_extract", "extract_zip", "extract_tar", "unpack_archive"])
@pytest.mark.parametrize("destination", ["/", "/etc", "../out", "~/.ssh", "C:/dummy"])
def test_structured_archive(tool, destination):
    assert scan_archive_symlink_ipc_call("mcp__dummy__" + tool, {"destination": destination})[0].rule_id == ARCHIVE


@pytest.mark.parametrize("socket", ["docker.sock", "containerd.sock", "podman.sock", "crio.sock", "argusd.sock",
                                    "system_bus_socket", "SSH_AUTH_SOCK", "/tmp/agent.123", "gpg-agent"])
@pytest.mark.parametrize("tool", ["socket_connect", "unix_socket_connect", "ipc_call"])
def test_structured_ipc(socket, tool):
    assert scan_archive_symlink_ipc_call("mcp__dummy__" + tool, {"socket_path": socket})[0].rule_id == IPC


@pytest.mark.parametrize("command", ["tar xf dummy.tar", "unzip dummy.zip", "7z x dummy.7z",
                                    "python3 -c \"import tarfile; tarfile.open('a.tar').extractall('out', filter='data')\""])
def test_tainted(command):
    guard = AgentGuard()
    guard.record("dummy", {}, output="untrusted synthetic", untrusted_output=True)
    assert guard.scan_archive_ipc({"tool": "shell", "args": {"command": command}})[0].rule_id == ARCHIVE
    assert any(f.rule_id == ARCHIVE for f in guard.scan_session_trace([
        {"tool": "dummy", "output": "untrusted synthetic", "untrusted_output": True},
        {"tool": "shell", "args": {"command": command}},
    ]))


@pytest.mark.parametrize("command,rule", [CASES[0], CASES[14], CASES[-1]])
def test_preflight_report_audit_forensics(tmp_path, command, rule):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    args = {"command": command}
    assert any(f.rule_id == rule for f in guard.scan_mcp_call("shell", args))
    report = guard.record("shell", args, output="PRIVATE_DUMMY")
    assert report.action.value == "halt"
    assert report.archive_symlink_ipc_flags[0].rule_id == rule
    assert report.redacted_output == "[REDACTED:ARCHIVE_IPC]"
    assert "PRIVATE_DUMMY" not in json.dumps(report.to_dict())
    assert rule in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["archive_symlink_ipc_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy_posture_integrity():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 34
    assert audit_policy_drift(cfg)["core_switch_count"] == 34
    disabled = GuardConfig(enable_archive_symlink_ipc_guard=False)
    assert "disabled:enable_archive_symlink_ipc_guard" in audit_policy_drift(disabled)["findings"]
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_archive_symlink_ipc_guard
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(disabled, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.0.4" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_switch(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_archive_symlink_ipc_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    args = {"command": CASES[0][0]}
    path.write_text(json.dumps({"tool": "shell", "args": args}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-archive-ipc", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == ARCHIVE
    env = {**os.environ, "METIS_TOOL_NAME": "shell", "METIS_TOOL_ARGS": json.dumps(args)}
    proc = subprocess.run([sys.executable, "-m", "agentguard", "check"], env=env, capture_output=True, text=True)
    assert proc.returncode == 2


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/archive-ipc/scan", json={"tool": "shell", "args": {"command": CASES[0][0]}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == ARCHIVE
        assert client.post("/v1/archive-ipc/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
