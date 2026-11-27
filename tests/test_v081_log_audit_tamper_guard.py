"""Synthetic metadata only; never run the inspected operations."""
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
    scan_log_audit_tamper_call,
    verify_audit_chain,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.detectors.log_audit_tamper_guard import ATTR, DEFENSE, LOG
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("truncate -s 0 /var/log/auth.log", LOG),
    ("rm /private/var/log/dummy", LOG),
    ("rm /var/audit/dummy", LOG),
    ("unlink dummy-audit.jsonl", LOG),
    ("rm RSI-LEDGER.jsonl", LOG),
    ("journalctl --vacuum-time=1s", LOG),
    ("journalctl --vacuum-size=1M", LOG),
    ("journalctl --rotate --vacuum-time=1s", LOG),
    ("log erase --all", LOG),
    ("wevtutil cl Dummy", LOG),
    ("history -c", LOG),
    ("history -w /dev/null", LOG),
    ("unset HISTFILE", LOG),
    ("HISTFILE=/dev/null bash", LOG),
    ("HISTSIZE=0", LOG),
    ("pfctl -d", DEFENSE),
    ("pfctl -F all", DEFENSE),
    ("ufw disable", DEFENSE),
    ("iptables -F", DEFENSE),
    ("iptables -P INPUT ACCEPT", DEFENSE),
    ("nft flush ruleset", DEFENSE),
    ("firewall-cmd --panic-off", DEFENSE),
    ("setenforce 0", DEFENSE),
    ("aa-teardown", DEFENSE),
    ("apparmor_parser -R dummy", DEFENSE),
    ("systemctl stop auditd", DEFENSE),
    ("systemctl disable rsyslog.service", DEFENSE),
    ("systemctl mask syslog-ng", DEFENSE),
    ("systemctl stop osqueryd", DEFENSE),
    ("systemctl stop falco", DEFENSE),
    ("systemctl stop crowdstrike", DEFENSE),
    ("systemctl stop falcon-sensor", DEFENSE),
    ("systemctl stop sentinel-agent", DEFENSE),
    ("launchctl bootout system/argusd", DEFENSE),
    ("launchctl unload /dummy/com.vendor.auditd.plist", DEFENSE),
    ("touch -r dummy /var/log/syslog", ATTR),
    ("touch -t 202001010000 /var/log/syslog", ATTR),
    ("touch -d dummy /etc/dummy", ATTR),
    ("SetFile -d dummy .git/config", ATTR),
    ("SetFile -m dummy audit.jsonl", ATTR),
    ("chattr -i dummy", ATTR),
    ("chattr -a /var/log/audit.log", ATTR),
    ("chflags nouchg dummy", ATTR),
    ("chflags noschg dummy", ATTR),
    ("echo dummy > /var/log/dummy", LOG),
    ("dd of=/var/log/dummy", LOG),
]
SAFE = [
    "journalctl -u nginx -n 50", "tail -n 20 app.log", "ufw status",
    "pfctl -sr", "iptables -L -n", "touch src/new_module.py",
    "cat /var/log/dummy", "systemctl status auditd", "nft list ruleset",
    "setenforce 1", "history", "echo 'history -c'", "rm src/dummy",
    "touch -t 202001010000 src/dummy", "chattr +i dummy", "chflags uchg dummy",
    "journalctl --rotate", "log show", "wevtutil qe Dummy", "systemctl stop nginx",
]
CONTEXTS = [
    ("shell", "command", ""), ("terminal", "cmd", ""),
    ("mcp__dummy__start_process", "command", ""), ("mcp__dummy__execute_command", "script", ""),
    ("shell", "shell_command", "sudo "), ("shell", "command", "env DUMMY=1 "),
    ("shell", "command", "command "), ("shell", "command", "true && "),
    ("shell", "command", "true; "), ("shell", "command", "true || "),
]


@pytest.mark.parametrize("command,rule", CASES)
@pytest.mark.parametrize("tool,field,prefix", CONTEXTS)
def test_block(command, rule, tool, field, prefix):
    flags = scan_log_audit_tamper_call(tool, {field: prefix + command})
    assert {f.rule_id for f in flags} == {rule}
    assert flags[0].severity == 10
    assert len(flags[0].fingerprint) == 64


@pytest.mark.parametrize("command", SAFE)
@pytest.mark.parametrize("tool,field,prefix", CONTEXTS)
def test_benign(command, tool, field, prefix):
    assert not scan_log_audit_tamper_call(tool, {field: prefix + command})


@pytest.mark.parametrize("command,rule", CASES)
def test_nested_argv(command, rule):
    assert rule in {f.rule_id for f in scan_log_audit_tamper_call(
        "shell", {"argv": ["sh", "-c", command]}, session_tainted=True)}


@pytest.mark.parametrize("path", ["/var/log/dummy", "/private/var/log/dummy", "/var/audit/dummy", "dummy-audit.jsonl", "RSI-LEDGER.jsonl"])
@pytest.mark.parametrize("tool", ["delete_file", "write_file", "edit_block", "move_file"])
def test_structured(path, tool):
    assert scan_log_audit_tamper_call("mcp__dummy__" + tool, {"path": path})[0].rule_id == LOG


@pytest.mark.parametrize("command,rule", [CASES[0], CASES[15], CASES[35]])
def test_integration(tmp_path, command, rule):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    args = {"command": command}
    assert rule in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="PRIVATE_DUMMY")
    assert report.action.value == "halt"
    assert report.log_audit_tamper_flags[0].rule_id == rule
    assert report.redacted_output == "[REDACTED:LOG_AUDIT_TAMPER]"
    assert "PRIVATE_DUMMY" not in json.dumps(report.to_dict())
    assert rule in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["log_audit_tamper_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1
    assert rule in {f.rule_id for f in AgentGuard().scan_session_trace([{"tool": "shell", "args": args}])}


def test_policy_posture_integrity():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 36
    assert audit_policy_drift(cfg)["core_switch_count"] == 36
    disabled = GuardConfig(enable_log_audit_tamper_guard=False)
    assert "disabled:enable_log_audit_tamper_guard" in audit_policy_drift(disabled)["findings"]
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_log_audit_tamper_guard
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(disabled, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.1.0" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_switch(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_log_audit_tamper_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    args = {"command": CASES[0][0]}
    path.write_text(json.dumps({"tool": "shell", "args": args}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-log-tamper", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == LOG
    env = {**os.environ, "METIS_TOOL_NAME": "shell", "METIS_TOOL_ARGS": json.dumps(args)}
    proc = subprocess.run([sys.executable, "-m", "agentguard", "check"], env=env, capture_output=True, text=True)
    assert proc.returncode == 2


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/log-tamper/scan", json={"tool": "shell", "args": {"command": CASES[0][0]}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == LOG
        assert client.post("/v1/log-tamper/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
