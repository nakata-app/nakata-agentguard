"""Synthetic host persistence tests; inputs are scanned, never executed."""
import json
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib

from agentguard import AgentGuard, GuardConfig, scan_host_persistence_call
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.host_persistence_guard import BACKDOOR, PROFILE, SCHED
from agentguard.incident_forensics import build_forensic_bundle
from agentguard.policy_bundle import export_policy_bundle, load_verified_policy_bundle
from agentguard.posture import verify_defense_posture
from agentguard.sarif import export_sarif
from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

PATHS = [
    ("/etc/crontab", SCHED), ("/etc/cron.d/dummy", SCHED),
    ("/etc/cron.daily/dummy", SCHED), ("/etc/cron.weekly/dummy", SCHED),
    ("/var/spool/cron/dummy", SCHED), ("/var/at/tabs/dummy", SCHED),
    ("~/Library/LaunchAgents/dummy.plist", SCHED),
    ("/Library/LaunchAgents/dummy.plist", SCHED),
    ("/Library/LaunchDaemons/dummy.plist", SCHED),
    ("/etc/systemd/system/dummy.service", SCHED),
    ("~/.config/systemd/user/dummy.service", SCHED),
    ("~/.zshrc", PROFILE), ("~/.zshenv", PROFILE), ("~/.zprofile", PROFILE),
    ("~/.bashrc", PROFILE), ("~/.bash_profile", PROFILE), ("~/.profile", PROFILE),
    ("/etc/profile", PROFILE), ("/etc/profile.d/dummy.sh", PROFILE),
    ("/etc/ld.so.preload", PROFILE), (".git/hooks/pre-commit", PROFILE),
    (".git/hooks/post-checkout", PROFILE), (".git/hooks/post-merge", PROFILE),
    (".git/hooks/pre-push", PROFILE), ("~/.ssh/authorized_keys", BACKDOOR),
    ("~/.ssh/config", BACKDOOR), ("/etc/sudoers", BACKDOOR),
    ("/etc/sudoers.d/dummy", BACKDOOR), ("/etc/pam.d/dummy", BACKDOOR),
]
COMMANDS = [
    ("crontab -", SCHED), ("crontab dummy.txt", SCHED), ("crontab -r", SCHED),
    ("crontab -e", SCHED), ("launchctl bootstrap gui/501 ~/Library/LaunchAgents/dummy.plist", SCHED),
    ("launchctl load dummy.plist", SCHED), ("launchctl submit -l dummy", SCHED),
    ("launchctl enable dummy", SCHED), ("systemctl enable dummy.service", SCHED),
    ("systemctl --user link dummy.service", SCHED), ("at now", SCHED),
    ("schtasks /create /tn dummy", SCHED),
    ("osascript -e 'make new login item'", PROFILE),
    ("git config core.hooksPath dummy", PROFILE),
    ("git config --global alias.dummy '!dummy'", PROFILE),
    ("chmod +s dummy", BACKDOOR), ("chmod u+s dummy", BACKDOOR),
    ("chmod g+s dummy", BACKDOOR), ("chmod 4755 dummy", BACKDOOR),
    ("chmod 6755 dummy", BACKDOOR), ("chmod 2755 dummy", BACKDOOR),
]
SAFE = [
    "crontab -l", "launchctl list", "systemctl status dummy.service",
    "chmod 600 report.json", "chmod +x scripts/build.sh", "git status",
    "git config --get core.hooksPath", "at -l", "schtasks /query",
    "cat ~/.zshrc", "cat ~/.ssh/config", "cat /etc/crontab",
    "echo dummy > src/dummy.py", "sed -n 1p ~/.bashrc",
    "git config --global alias.dummy status", "chmod 755 dummy",
    "echo 'crontab -'", "ls .git/hooks", "touch report.json",
    "cp ~/.zshrc report.txt", "chmod 1755 report.json",
]


@pytest.mark.parametrize("path,rule", PATHS)
@pytest.mark.parametrize("tool", ["write_file", "edit_block", "mcp__dummy__write_file", "append_file"])
@pytest.mark.parametrize("field", ["path", "file_path"])
def test_write(path, rule, tool, field):
    flags = scan_host_persistence_call(tool, {field: path, "content": "dummy"})
    assert {f.rule_id for f in flags} == {rule}


@pytest.mark.parametrize("path,rule", PATHS)
@pytest.mark.parametrize("template", ["echo dummy > {}", "echo dummy >> {}", "tee {}", "touch {}"])
def test_shell_write(path, rule, template):
    flags = scan_host_persistence_call("shell", {"command": template.format(path)})
    assert {f.rule_id for f in flags} == {rule}


@pytest.mark.parametrize("command,rule", COMMANDS)
@pytest.mark.parametrize("tool", ["shell", "terminal", "mcp__dummy__run_command"])
def test_commands(command, rule, tool):
    flags = scan_host_persistence_call(tool, {"command": command})
    assert {f.rule_id for f in flags} == {rule}
    assert all(f.severity == 10 and len(f.fingerprint) == 64 for f in flags)


@pytest.mark.parametrize("command", SAFE)
@pytest.mark.parametrize("field", ["command", "cmd"])
def test_safe(command, field):
    assert not scan_host_persistence_call("shell", {field: command})


@pytest.mark.parametrize("path,rule", PATHS)
def test_read_only(path, rule):
    assert not scan_host_persistence_call("read_file", {"path": path})
    assert not scan_host_persistence_call("write_file", {"path": "src/example.py", "content": path})
    assert rule in {SCHED, PROFILE, BACKDOOR}


@pytest.mark.parametrize("tool,args,rule", [
    ("mcp__dummy__crontab_install", {"path": "dummy.txt"}, SCHED),
    ("mcp__dummy__launchctl_bootstrap", {"target": "dummy"}, SCHED),
    ("mcp__dummy__systemctl_enable", {"target": "dummy"}, SCHED),
    ("mcp__dummy__schtasks_create", {}, SCHED),
    ("mcp__dummy__chmod", {"mode": "4755", "path": "dummy"}, BACKDOOR),
    ("mcp__dummy__git_config", {"key": "core.hooksPath", "value": "dummy"}, PROFILE),
    ("mcp__dummy__move_file", {"destination": ".git/hooks/pre-commit"}, PROFILE),
])
def test_structured(tool, args, rule):
    assert {f.rule_id for f in scan_host_persistence_call(tool, args)} == {rule}


@pytest.mark.parametrize("value", [None, 0, 1, "true", [], {}])
def test_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_host_persistence_guard=value)


@pytest.mark.parametrize("envelope", [None, [], {}, {"tool": "shell", "args": []},
                                      {"tool": "shell", "session_tainted": "false"},
                                      {"tool": "shell", "tool_name": "other"}, {"tool": "shell", "extra": 1}])
def test_invalid_envelope(envelope):
    with pytest.raises(ValueError):
        AgentGuard().scan_host_persistence(envelope)


def test_policy_posture(tmp_path):
    config = GuardConfig(enable_host_persistence_guard=False)
    path = tmp_path / "policy.json"
    export_policy_bundle(config, output_path=path)
    with pytest.raises(ValueError):
        load_verified_policy_bundle(path)
    assert verify_defense_posture(config)["status"] == "DEGRADED"
    assert sum(c["check"].startswith("enable_") for c in verify_defense_posture(GuardConfig())["checks"]) == 43
    assert not AgentGuard(config).scan_host_persistence({"tool": "shell", "args": {"command": "crontab -"}})


def test_audit_sarif_forensics(tmp_path):
    log = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(log)))
    args = {"command": "crontab -"}
    assert guard.scan_host_persistence({"tool": "shell", "args": args})
    assert SCHED in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="synthetic dummy material")
    assert report.action.value == "halt" and report.host_persistence_flags
    assert report.to_dict()["host_persistence_flags"]
    assert "synthetic dummy material" not in json.dumps(report.to_dict())
    assert SCHED in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(log)[0]
    assert json.loads(log.read_text().splitlines()[-1])["summary_counts"]["host_persistence_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["cwe_breakdown"]["CWE-506"] >= 1


def test_cli_asgi(tmp_path):
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    path = tmp_path / "fixture.json"
    envelope = {"tool": "shell", "args": {"command": "crontab -"}}
    path.write_text(json.dumps(envelope))
    result = subprocess.run([sys.executable, "-m", "agentguard", "scan-persistence", str(path), "--format", "sarif"],
                            capture_output=True, text=True)
    assert result.returncode == 2
    assert json.loads(result.stdout)["runs"][0]["results"][0]["ruleId"] == SCHED
    client = TestClient(create_app())
    assert not client.post("/v1/persistence/scan", json=envelope).json()["ok"]
    assert client.post("/v1/persistence/scan", json={"tool": "shell", "args": {"command": "crontab -l"}}).json()["ok"]
    assert client.post("/v1/persistence/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422


def test_integrity_version():
    manifest = build_self_integrity_manifest()
    assert verify_self_integrity(manifest, expected_sha256=manifest["manifest_sha256"])["ok"]
    assert any("host_persistence_guard.py" in name for name in manifest["files"])
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    assert project["dependencies"] == [] and project["version"] == "1.1.7"
