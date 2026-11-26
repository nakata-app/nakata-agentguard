"""Synthetic offline TLS and policy-drift regression cases."""
import copy
import json
import stat
import subprocess
import sys

import pytest

from agentguard import (
    AgentGuard,
    GuardConfig,
    audit_policy_drift,
    export_policy_bundle,
    export_sarif,
    scan_tls_downgrade_or_drift_call,
    sign_policy_drift_receipt,
    verify_defense_posture,
    verify_policy_drift_receipt,
)
from agentguard.detectors.tls_downgrade_drift_guard import DRIFT, TLS
from agentguard.policy_bundle import _CORE
from agentguard.self_integrity import build_self_integrity_manifest

BAD = [
    ("curl -k https://example.com", TLS),
    ("curl --insecure https://example.com", TLS),
    ("curl -skf https://example.com", TLS),
    ("wget --no-check-certificate https://example.com", TLS),
    ("git -c http.sslVerify=false clone https://example.com/repo", TLS),
    ("GIT_SSL_NO_VERIFY=1 git clone https://example.com/repo", TLS),
    ("NODE_TLS_REJECT_UNAUTHORIZED=0 node app.js", TLS),
    ("PYTHONHTTPSVERIFY=0 python app.py", TLS),
    ("PIP_TRUSTED_HOST=example.com pip install dummy", TLS),
    ("npm config set strict-ssl false", TLS),
    ("pip install --trusted-host example.com dummy", TLS),
    ("AGENTGUARD_DISABLE=1", DRIFT),
    ("NAKATA_DISABLE_GUARD=true dummy", DRIFT),
    ("SVELKA_BYPASS_TEST=1 dummy", DRIFT),
    ("NO_SANDBOX=1 dummy", DRIFT),
    ("export AGENTGUARD_DISABLE=1", DRIFT),
    ("rm policy_bundle.json", DRIFT),
    ("tee audit-chain.jsonl", DRIFT),
    ("echo dummy > policy-bundle.json", DRIFT),
]
GOOD = [
    "curl --proto '=https' --tlsv1.2 -sSf https://example.com",
    "curl --help", "wget https://example.com", "git clone https://github.com/org/repo",
    "git -c http.sslVerify=true status", "npm config set strict-ssl true",
    "NODE_TLS_REJECT_UNAUTHORIZED=1 node app.js", "PYTHONHTTPSVERIFY=1 python app.py",
    "AGENTGUARD_DISABLE=0 dummy", "NO_SANDBOX=0 dummy", "echo curl -k",
    "cat policy_bundle.json", "ls audit-chain.jsonl", "echo hello > notes.txt",
    "pip install dummy", "printf '%s' safe", "git status",
]


@pytest.mark.parametrize("tool", ["shell", "bash", "mcp__terminal__start_process", "run_command"])
@pytest.mark.parametrize("field", ["command", "cmd", "script"])
@pytest.mark.parametrize("command,rule", BAD)
def test_blocked_commands(tool, field, command, rule):
    flags = scan_tls_downgrade_or_drift_call(tool, {field: command})
    assert rule in {f.rule_id for f in flags}
    assert all(f.severity == 10 and len(f.fingerprint) == 64 for f in flags)


@pytest.mark.parametrize("tool", ["shell", "bash", "mcp__terminal__start_process"])
@pytest.mark.parametrize("field", ["command", "cmd", "script"])
@pytest.mark.parametrize("command", GOOD)
def test_benign_commands(tool, field, command):
    assert not scan_tls_downgrade_or_drift_call(tool, {field: command})


@pytest.mark.parametrize("switch", [*_CORE, "enable_untrusted_output_scan"])
def test_each_core_switch(switch):
    cfg = GuardConfig(**{switch: False})
    result = audit_policy_drift(cfg)
    assert result["status"] == "FAIL"
    assert "disabled:" + switch in result["findings"]


@pytest.mark.parametrize("field", ["ssrf_allow_hosts", "allowed_ssrf_hosts", "allowed_registries", "allowed_paths"])
@pytest.mark.parametrize("value", ["*", "*.example.com", "10.0.0.1", "192.168.1.1", "127.0.0.1", "::1"])
def test_allowlist_bloat(field, value):
    result = audit_policy_drift(GuardConfig(**{field: [value]}))
    assert "allowlist:" + field in result["findings"]


@pytest.mark.parametrize("key,value,rule", [
    ("NODE_TLS_REJECT_UNAUTHORIZED", "0", TLS), ("PYTHONHTTPSVERIFY", "0", TLS),
    ("GIT_SSL_NO_VERIFY", "1", TLS), ("PIP_TRUSTED_HOST", "example.com", TLS),
    ("AGENTGUARD_DISABLE", "1", DRIFT), ("NAKATA_DISABLE_X", True, DRIFT),
    ("SVELKA_BYPASS_X", 1, DRIFT), ("NO_SANDBOX", "1", DRIFT),
])
def test_env_maps(key, value, rule):
    assert scan_tls_downgrade_or_drift_call("mcp__dummy__run", {"env": {key: value}})[0].rule_id == rule
    result = audit_policy_drift(GuardConfig(), {key: value})
    assert "environment:" + rule in result["findings"]


def test_receipt_and_integrity(tmp_path):
    cfg = GuardConfig()
    report = audit_policy_drift(cfg)
    assert report["status"] == "PASS" and report["findings"] == [] and report["core_switch_count"] == 33
    path = tmp_path / "receipt.json"
    receipt = sign_policy_drift_receipt(report, hmac_key=b"synthetic-key", output_path=path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert verify_policy_drift_receipt(path, hmac_key=b"synthetic-key")
    assert verify_policy_drift_receipt(receipt, hmac_key=b"synthetic-key")
    assert not verify_policy_drift_receipt(receipt, hmac_key=b"wrong-key")
    for key in report:
        tampered = copy.deepcopy(receipt)
        tampered["report"][key] = "tampered"
        assert not verify_policy_drift_receipt(tampered, hmac_key=b"synthetic-key")
    manifest = build_self_integrity_manifest()
    assert audit_policy_drift(cfg, integrity_manifest=manifest)["status"] == "PASS"
    manifest["manifest_sha256"] = "0" * 64
    assert "self_integrity:invalid" in audit_policy_drift(cfg, integrity_manifest=manifest)["findings"]


def test_policy_and_posture():
    cfg = GuardConfig()
    bundle = export_policy_bundle(cfg, hmac_key="dummy-key")
    assert audit_policy_drift(cfg, policy_bundle=bundle, policy_hmac_key="dummy-key")["status"] == "PASS"
    assert "policy_bundle:invalid" in audit_policy_drift(cfg, policy_bundle=bundle)["findings"]
    assert "policy_bundle:mismatch" in audit_policy_drift(GuardConfig(token_limit=100), policy_bundle=bundle, policy_hmac_key="dummy-key")["findings"]
    assert sum(c["check"].startswith("enable_") for c in verify_defense_posture(cfg)["checks"]) == 33


def test_guard_sarif_and_cli(tmp_path):
    args = {"command": "curl -k https://example.com"}
    guard = AgentGuard()
    assert any(f.rule_id == TLS for f in guard.scan_mcp_call("shell", args))
    report = guard.record("shell", args)
    assert report.action.value == "halt" and report.tls_drift_flags
    assert report.to_dict()["tls_drift_flags"]
    assert TLS in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": args}))
    result = subprocess.run([sys.executable, "-m", "agentguard", "scan-tls-drift", str(path), "--format", "sarif"], capture_output=True, text=True)
    assert result.returncode == 2 and json.loads(result.stdout)["version"] == "2.1.0"
    result = subprocess.run([sys.executable, "-m", "agentguard", "audit-drift"], capture_output=True, text=True)
    assert result.returncode == 0 and json.loads(result.stdout)["status"] == "PASS"


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        assert client.post("/v1/drift/audit", json={}).json()["status"] == "PASS"
        assert client.post("/v1/drift/audit", json={"environment": {"NO_SANDBOX": "1"}}).json()["status"] == "FAIL"
        assert not client.post("/v1/drift/scan", json={"tool": "shell", "args": {"command": "curl -k https://example.com"}}).json()["ok"]


def test_active_audit_path(tmp_path):
    path = tmp_path / "dummy.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    assert any(f.rule_id == DRIFT for f in guard.scan_mcp_call("write_file", {"path": str(path), "content": "dummy"}))


def test_active_policy_path_and_audit_chain(tmp_path):
    from agentguard import load_verified_policy_bundle, verify_audit_chain
    from agentguard.incident_forensics import build_forensic_bundle

    policy = tmp_path / "custom.json"
    audit = tmp_path / "custom.jsonl"
    export_policy_bundle(GuardConfig(audit_log_path=str(audit)), output_path=policy, hmac_key="dummy")
    guard = AgentGuard(load_verified_policy_bundle(policy, hmac_key="dummy"))
    flags = guard.scan_tls_drift({"tool": "write_file", "args": {"path": str(policy), "content": "dummy"}})
    assert flags[0].rule_id == DRIFT
    assert json.loads(audit.read_text().splitlines()[-1])["summary_counts"]["tls_drift_count"] == 1
    assert verify_audit_chain(audit)[0]
    assert build_forensic_bundle(guard)["payload"]["cwe_breakdown"]["CWE-693"] == 1


def test_legacy_signed_bundle(tmp_path):
    import hashlib
    import hmac

    from agentguard import load_verified_policy_bundle
    from agentguard.policy_bundle import _canonical

    old = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    del old["config"]["enable_tls_downgrade_drift_guard"]
    payload = _canonical({"schema": old["schema"], "config": old["config"]})
    old["sha256"] = hashlib.sha256(payload).hexdigest()
    old["hmac_sha256"] = hmac.new(b"dummy", payload, hashlib.sha256).hexdigest()
    assert load_verified_policy_bundle(old, hmac_key="dummy").enable_tls_downgrade_drift_guard is True
