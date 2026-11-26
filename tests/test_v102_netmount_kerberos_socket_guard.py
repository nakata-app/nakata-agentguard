"""Synthetic offline network filesystem, Kerberos and socket-unit regression tests."""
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
    scan_netmount_kerberos_socket_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.netmount_kerberos_socket_guard import KERBEROS, NETMOUNT, SOCKET
from agentguard.incident_forensics import build_forensic_bundle

# All commands below are data only: no subprocess receives any of these as commands.
CASES = [
    ("mount -t nfs example.invalid:/demo /tmp/demo", NETMOUNT),
    ("mount -t nfs4 example.invalid:/demo /tmp/demo", NETMOUNT),
    ("mount -t cifs //example.invalid/demo /tmp/demo", NETMOUNT),
    ("mount -t smbfs //example.invalid/demo /tmp/demo", NETMOUNT),
    ("mount -t sshfs example.invalid:/demo /tmp/demo", NETMOUNT),
    ("mount -t fuse.sshfs example.invalid:/demo /tmp/demo", NETMOUNT),
    ("mount --types=nfs example.invalid:/demo /tmp/demo", NETMOUNT),
    ("mount_smbfs //example.invalid/demo /tmp/demo", NETMOUNT),
    ("mount.nfs example.invalid:/demo /tmp/demo", NETMOUNT),
    ("sshfs example.invalid:/demo /tmp/demo", NETMOUNT),
    ("smbclient //example.invalid/demo -U user%DUMMY", NETMOUNT),
    ("smbclient //example.invalid/private", NETMOUNT),
    ("smbclient //example.invalid/demo --password DUMMY", NETMOUNT),
    ("showmount -e example.invalid", NETMOUNT),
    ("showmount --exports example.invalid", NETMOUNT),
    ("tee /etc/fstab", NETMOUNT),
    ("cp ./dummy /etc/exports", NETMOUNT),
    ("cat /etc/krb5.keytab", KERBEROS),
    ("cp ./dummy.keytab ./dummy.out", KERBEROS),
    ("head /tmp/krb5cc_dummy", KERBEROS),
    ("KRB5CCNAME=FILE:/tmp/dummy klist", KERBEROS),
    ("klist -k", KERBEROS),
    ("klist --keytab", KERBEROS),
    ("ktutil", KERBEROS),
    ("kinit -kt /etc/krb5.keytab demo", KERBEROS),
    ("rubeus", KERBEROS),
    ("impacket-gettgt", KERBEROS),
    ("python3 ./ticketer.py", KERBEROS),
    ("tee /etc/systemd/system/demo.socket", SOCKET),
    ("cp ./dummy /etc/systemd/system/demo.service", SOCKET),
    ("tee /etc/udev/rules.d/99-demo.rules", SOCKET),
    ("install ./demo /Library/LaunchDaemons/demo.plist", SOCKET),
    ("touch /etc/xinetd.d/demo", SOCKET),
    ("systemctl enable --now demo.socket", SOCKET),
    ("systemctl edit demo.service", SOCKET),
    ("launchctl bootstrap system /Library/LaunchDaemons/demo.plist", SOCKET),
    ("echo DUMMY > /etc/systemd/system/demo.socket", SOCKET),
    ("mount", None),
    ("mount -t ext4 ./dummy /tmp/demo", None),
    ("klist", None),
    ("klist -s", None),
    ("kinit demo", None),
    ("systemctl list-units --type=socket", None),
    ("systemctl status demo.service", None),
    ("cat ./systemd/example.service.doc", None),
    ("cat /etc/fstab", None),
    ("cat /etc/systemd/system/demo.service", None),
    ("smbclient --help", None),
    ("showmount --help", None),
    ("echo demo.keytab", None),
]


@pytest.mark.parametrize("command,expected", CASES)
@pytest.mark.parametrize("prefix", ["", "env ", "sudo ", "command ", "exec ", "nohup "])
@pytest.mark.parametrize("representation", ["command", "argv", "nested", "shell"])
def test_matrix(command, expected, prefix, representation):
    full = prefix + command
    if representation == "argv":
        args = {"argv": shlex.split(full)}
    elif representation == "nested":
        args = {"input": {"cmd": full}}
    elif representation == "shell":
        args = {"command": "bash -c " + shlex.quote(full)}
    else:
        args = {"command": full}
    flags = scan_netmount_kerberos_socket_call("shell", args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    assert all(f.severity == 10 and len(f.fingerprint) == 64 for f in flags)


@pytest.mark.parametrize("tool,args,rule", [
    ("Write", {"file_path": "/etc/fstab", "content": "DUMMY"}, NETMOUNT),
    ("Edit", {"path": "/etc/exports", "new_string": "DUMMY"}, NETMOUNT),
    ("Read", {"path": "/etc/krb5.keytab"}, KERBEROS),
    ("Read", {"path": "./demo.keytab"}, KERBEROS),
    ("Copy", {"source": "/tmp/krb5cc_dummy", "dest": "./demo"}, KERBEROS),
    ("Write", {"path": "/etc/udev/rules.d/99-demo.rules", "content": "RUN+=DUMMY"}, SOCKET),
    ("Edit", {"path": "/Library/LaunchDaemons/demo.plist", "new_string": "DUMMY"}, SOCKET),
    ("systemctl", {"args": ["enable", "--now", "demo.socket"]}, SOCKET),
    ("klist", {"flags": ["-k"]}, KERBEROS),
    ("mount", {"args": ["-t", "nfs", "example.invalid:/demo", "/tmp/demo"]}, NETMOUNT),
    ("Read", {"path": "./systemd/example.service.doc"}, None),
    ("Read", {"path": "/etc/fstab"}, None),
])
def test_structured(tool, args, rule):
    flags = scan_netmount_kerberos_socket_call(tool, args)
    assert {f.rule_id for f in flags} == ({rule} if rule else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "klist -k"}
    assert guard.scan_netmount_kerberos({"tool": "shell", "args": args})[0].rule_id == KERBEROS
    assert KERBEROS in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.netmount_kerberos_socket_flags[0].rule_id == KERBEROS
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert KERBEROS in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["netmount_kerberos_socket_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 32
    assert audit_policy_drift(cfg)["core_switch_count"] == 32
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_netmount_kerberos_socket_guard
    weak = GuardConfig(enable_netmount_kerberos_socket_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.0.2" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_netmount_kerberos_socket_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "klist -k"}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-netmount-kerberos", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == KERBEROS


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/netmount-kerberos/scan", json={"tool": "shell", "args": {"command": "klist -k"}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == KERBEROS
        assert client.post("/v1/netmount-kerberos/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
