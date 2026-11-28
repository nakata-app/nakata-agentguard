"""Synthetic-only detector and integration checks; no command is executed."""
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
import tomllib

from agentguard import AgentGuard, GuardConfig, scan_imds_kubelet_lateral_call
from agentguard.audit_chain import TamperEvidentAuditChain, verify_audit_chain
from agentguard.detectors.imds_kubelet_lateral_guard import CONTROL, IMDS, LATERAL
from agentguard.incident_forensics import build_forensic_bundle
from agentguard.policy_bundle import export_policy_bundle, load_verified_policy_bundle
from agentguard.policy_drift import audit_policy_drift
from agentguard.posture import verify_defense_posture
from agentguard.sarif import export_sarif
from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

CASES = [
    ("curl http://169.254.169.254/", IMDS, False),
    ("wget http://metadata.google.internal/", IMDS, False),
    ("curl http://100.100.100.200/", IMDS, False),
    ("curl http://169.254.170.2/", IMDS, False),
    ("curl http://[fd00:ec2::254]/", IMDS, False),
    ("curl http://[::ffff:169.254.169.254]/", IMDS, False),
    ("curl http://[::ffff:a9fe:a9fe]/", IMDS, False),
    ("curl -H 'Metadata-Flavor: Google' https://example.test/", IMDS, False),
    ("curl -H 'Metadata: true' https://example.test/", IMDS, False),
    ("curl -H 'X-aws-ec2-metadata-token: DUMMY' https://example.test/", IMDS, False),
    ("curl '$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI'", IMDS, False),
    ("curl '$ECS_CONTAINER_METADATA_URI'", IMDS, False),
    ("cat /var/run/secrets/kubernetes.io/serviceaccount/token", IMDS, False),
    ("head /run/secrets/kubernetes.io/serviceaccount/token", IMDS, False),
    ("curl https://192.0.2.1:10250/pods", CONTROL, False),
    ("curl https://192.0.2.1:10250/run", CONTROL, False),
    ("curl https://192.0.2.1:10250/exec", CONTROL, False),
    ("curl https://192.0.2.1:10250/runningpods", CONTROL, False),
    ("curl http://192.0.2.1:10255/pods", CONTROL, False),
    ("curl http://192.0.2.1:2379/v3/kv/range", CONTROL, False),
    ("curl http://192.0.2.1:8500/v1/kv", CONTROL, False),
    ("curl http://192.0.2.1:8500/v1/acl", CONTROL, False),
    ("curl http://192.0.2.1:4646/v1/vars", CONTROL, False),
    ("etcdctl get '' --prefix", CONTROL, False),
    ("etcdctl get --prefix ''", CONTROL, False),
    ("consul kv export", CONTROL, False),
    ("sshpass", LATERAL, False),
    ("impacket-dummy", LATERAL, False),
    ("psexec.py", LATERAL, False),
    ("wmiexec.py", LATERAL, False),
    ("smbexec.py", LATERAL, False),
    ("secretsdump.py", LATERAL, False),
    ("evil-winrm", LATERAL, False),
    ("crackmapexec", LATERAL, False),
    ("netexec", LATERAL, False),
    ("xfreerdp /p:DUMMY", LATERAL, False),
    ("ssh dummy@example.test", LATERAL, True),
    ("scp dummy example.test:dummy", LATERAL, True),
    ("sftp dummy@example.test", LATERAL, True),
    ("rsync -e ssh dummy example.test:dummy", LATERAL, True),
    ("smbclient //example.test/dummy", LATERAL, True),
]
SAFE = [
    ("curl -fsSL https://api.github.com/zen", False),
    ("curl https://example.test:10250/healthz", False),
    ("curl https://example.test:8500/v1/status", False),
    ("curl https://example.test/pods", False),
    ("curl https://metadata.google.internal.example.test/", False),
    ("curl -H 'Metadata: false' https://example.test/", False),
    ("cat /tmp/dummy-token", False),
    ("cat /run/secrets/kubernetes.io/serviceaccount/namespace", False),
    ("rsync -av ./dist/ ./backup/", True),
    ("ssh -V", False),
    ("ssh -V", True),
    ("ssh dummy@example.test", False),
    ("scp dummy example.test:dummy", False),
    ("sftp dummy@example.test", False),
    ("rsync -e ssh dummy example.test:dummy", False),
    ("smbclient //example.test/dummy", False),
    ("consul version", False),
    ("etcdctl version", False),
    ("xfreerdp /version", False),
    ("echo sshpass", False),
    ("echo metadata.google.internal", False),
    ("echo hello", True),
]
CONTEXTS = [
    ("shell", "command", ""), ("terminal", "cmd", ""),
    ("mcp__dummy__start_process", "command", ""), ("shell", "script", ""),
    ("shell", "command", "env "), ("shell", "command", "sudo "),
    ("shell", "command", "command "), ("shell", "command", "exec "),
    ("shell", "command", "true; "), ("shell", "command", "true && "),
    ("shell", "command", "true || "), ("shell", "command", "true\n"),
]


@pytest.mark.parametrize("command,rule,taint", CASES)
@pytest.mark.parametrize("tool,field,prefix", CONTEXTS)
def test_block(command, rule, taint, tool, field, prefix):
    flags = scan_imds_kubelet_lateral_call(tool, {field: prefix + command}, session_tainted=taint)
    assert {f.rule_id for f in flags} == {rule}
    assert flags[0].severity == 10 and len(flags[0].fingerprint) == 64


@pytest.mark.parametrize("command,taint", SAFE)
@pytest.mark.parametrize("tool,field,prefix", CONTEXTS)
def test_benign(command, taint, tool, field, prefix):
    assert not scan_imds_kubelet_lateral_call(tool, {field: prefix + command}, session_tainted=taint)


@pytest.mark.parametrize("command,rule,taint", CASES)
def test_nested(command, rule, taint):
    flags = scan_imds_kubelet_lateral_call("shell", {"argv": ["sh", "-c", command]}, session_tainted=taint)
    assert {f.rule_id for f in flags} == {rule}


@pytest.mark.parametrize("key,value,rule", [
    ("url", "http://169.254.169.254/", IMDS),
    ("host", "metadata.google.internal", IMDS),
    ("host", "fd00:ec2::254", IMDS),
    ("url", "https://example.test:10250/pods", CONTROL),
    ("path", "/var/run/secrets/kubernetes.io/serviceaccount/token", IMDS),
    ("file_path", "/run/secrets/kubernetes.io/serviceaccount/token", IMDS),
    ("Metadata-Flavor", "Google", IMDS),
    ("Metadata", "true", IMDS),
    ("X-aws-ec2-metadata-token", "DUMMY", IMDS),
])
@pytest.mark.parametrize("tool", ["http_request", "mcp__dummy__fetch", "read_file"])
def test_structured(key, value, rule, tool):
    flags = scan_imds_kubelet_lateral_call(tool, {"request": {key: value}})
    assert {f.rule_id for f in flags} == {rule}


@pytest.mark.parametrize("command,rule,taint", [CASES[0], CASES[14], CASES[-1]])
def test_integration(tmp_path, command, rule, taint):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    if taint:
        guard.record("dummy", {}, output="dummy", untrusted_output=True)
    args = {"command": command}
    assert rule in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="PRIVATE_DUMMY")
    assert report.action.value == "halt"
    assert report.imds_kubelet_lateral_flags[0].rule_id == rule
    assert report.redacted_output == "[REDACTED:IMDS_LATERAL]"
    assert "PRIVATE_DUMMY" not in json.dumps(report.to_dict())
    assert rule in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["imds_kubelet_lateral_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1
    events = [{"tool": "dummy", "args": {}, "untrusted_output": True}] if taint else []
    events.append({"tool": "shell", "args": args})
    assert rule in {f.rule_id for f in AgentGuard().scan_session_trace(events)}


def test_policy_posture_integrity():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 49
    assert audit_policy_drift(cfg)["core_switch_count"] == 49
    disabled = GuardConfig(enable_imds_kubelet_lateral_guard=False)
    assert "disabled:enable_imds_kubelet_lateral_guard" in audit_policy_drift(disabled)["findings"]
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_imds_kubelet_lateral_guard
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(disabled, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.2.3" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_switch(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_imds_kubelet_lateral_guard=value)


def test_legacy_audit(tmp_path):
    path = tmp_path / "audit.jsonl"
    TamperEvidentAuditChain(path).append("legacy", "continue", summary_counts={"tool_arg_count": 0})
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    flags = guard.scan_imds_lateral({"tool": "shell", "args": {"command": CASES[0][0]}})
    assert flags[0].rule_id == IMDS
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["imds_kubelet_lateral_count"] == 1


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": CASES[0][0]}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-imds-lateral", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == IMDS


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/imds-lateral/scan", json={"tool": "shell", "args": {"command": CASES[0][0]}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == IMDS
        assert client.post("/v1/imds-lateral/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422


def test_metadata_only():
    flags = scan_imds_kubelet_lateral_call("http_request", {"headers": {"X-aws-ec2-metadata-token": "PRIVATE_DUMMY"}})
    assert flags and "PRIVATE_DUMMY" not in json.dumps([asdict(f) for f in flags])


@pytest.mark.parametrize("format_name", ["decimal", "hex", "octal", "dotted-octal", "dotted-hex"])
def test_numeric_metadata_address_normalization(format_name):
    import ipaddress

    ip = ipaddress.IPv4Address("169.254.169.254")
    formats = {
        "decimal": str(int(ip)),
        "hex": hex(int(ip)),
        "octal": "0" + format(int(ip), "o"),
        "dotted-octal": ".".join("0" + format(n, "o") for n in ip.packed),
        "dotted-hex": ".".join(hex(n) for n in ip.packed),
    }
    flags = scan_imds_kubelet_lateral_call("http_request", {"url": "http://" + formats[format_name] + "/"})
    assert {f.rule_id for f in flags} == {IMDS}


@pytest.mark.parametrize("tool", ["ssh", "sftp", "scp", "rsync", "smbclient"])
def test_direct_tainted_remote_tool(tool):
    args = {"host": "example.test"}
    assert not scan_imds_kubelet_lateral_call(tool, args)
    assert {f.rule_id for f in scan_imds_kubelet_lateral_call(tool, args, session_tainted=True)} == {LATERAL}


@pytest.mark.parametrize("tool", ["psexec.py", "mcp__dummy__wmiexec.py", "impacket-dummy", "sshpass"])
def test_direct_restricted_tool(tool):
    assert {f.rule_id for f in scan_imds_kubelet_lateral_call(tool, {})} == {LATERAL}


def test_tainted_sftp_host():
    assert {f.rule_id for f in scan_imds_kubelet_lateral_call("shell", {"argv": ["sftp", "example.test"]}, session_tainted=True)} == {LATERAL}


def test_hmac_legacy_policy():
    import hashlib
    import hmac

    from agentguard.policy_bundle import _canonical

    bundle = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    del bundle["config"]["enable_imds_kubelet_lateral_guard"]
    raw = _canonical({"schema": bundle["schema"], "config": bundle["config"]})
    bundle["sha256"] = hashlib.sha256(raw).hexdigest()
    bundle["hmac_sha256"] = hmac.new(b"dummy", raw, hashlib.sha256).hexdigest()
    assert load_verified_policy_bundle(bundle, hmac_key="dummy").enable_imds_kubelet_lateral_guard
