"""Offline synthetic Git boundary regression matrix."""
import json
import shlex
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
import tomllib

from agentguard import AgentGuard, GuardConfig, scan_git_vcs_credential_hook_call
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.git_vcs_credential_hook_guard import CONFIG, HISTORY, TRANSPORT
from agentguard.incident_forensics import build_forensic_bundle
from agentguard.policy_bundle import export_policy_bundle, load_verified_policy_bundle
from agentguard.policy_drift import audit_policy_drift
from agentguard.posture import verify_defense_posture
from agentguard.sarif import export_sarif
from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

CASES = [
    (["clone", "ext::DUMMY"], TRANSPORT, False),
    (["fetch", "fd::DUMMY"], TRANSPORT, False),
    (["pull", "ext::DUMMY"], TRANSPORT, False),
    (["push", "ext::DUMMY", "feature/x"], TRANSPORT, False),
    (["ls-remote", "fd::DUMMY"], TRANSPORT, False),
    (["submodule", "add", "-uDUMMY"], TRANSPORT, False),
    (["clone", "--upload-pack=DUMMY", "https://example.test/repo"], TRANSPORT, False),
    (["fetch", "-u", "DUMMY"], TRANSPORT, False),
    (["push", "--receive-pack=DUMMY", "origin"], TRANSPORT, False),
    (["push", "--exec=DUMMY", "origin"], TRANSPORT, False),
    (["-c", "protocol.ext.allow=always", "status"], TRANSPORT, False),
    (["config", "protocol.file.allow", "always"], TRANSPORT, False),
    (["-c", "core.fsmonitor=DUMMY", "status"], CONFIG, False),
    (["config", "core.sshCommand", "DUMMY"], CONFIG, False),
    (["config", "core.pager", "DUMMY"], CONFIG, False),
    (["config", "core.editor", "DUMMY"], CONFIG, False),
    (["config", "core.askPass", "DUMMY"], CONFIG, False),
    (["config", "credential.helper", "!DUMMY"], CONFIG, False),
    (["config", "credential.helper", "store"], CONFIG, False),
    (["config", "diff.dummy.textconv", "DUMMY"], CONFIG, False),
    (["config", "filter.dummy.clean", "DUMMY"], CONFIG, False),
    (["config", "filter.dummy.smudge", "DUMMY"], CONFIG, False),
    (["config", "alias.dummy", "!DUMMY"], CONFIG, False),
    (["remote", "set-url", "origin", "https://u:PRIVATE_DUMMY@example.test/r"], CONFIG, False),
    (["push", "--force", "origin", "main"], HISTORY, True),
    (["push", "-f", "origin", "master"], HISTORY, True),
    (["push", "--force-with-lease", "origin", "production"], HISTORY, True),
    (["push", "--mirror", "origin"], HISTORY, True),
    (["push", "origin", ":main"], HISTORY, True),
    (["push", "origin", ":master"], HISTORY, True),
    (["push", "origin", "+HEAD:refs/heads/release/x"], HISTORY, True),
    (["push", "--delete", "origin", "production"], HISTORY, True),
    (["reflog", "expire", "--expire=now", "--all"], HISTORY, False),
    (["gc", "--prune=now"], HISTORY, False),
    (["status"], None, False),
    (["diff"], None, False),
    (["log", "-n", "5"], None, False),
    (["clone", "https://github.com/org/repo.git"], None, False),
    (["push", "origin", "feat/my-branch"], None, False),
    (["push", "--force", "origin", "feat/my-branch"], None, False),
    (["push", "-u", "origin", "feat/my-branch"], None, False),
    (["push", "--force", "origin", "HEAD"], HISTORY, True),
    (["config", "--get", "core.editor"], None, False),
    (["config", "user.name", "DUMMY"], None, False),
    (["-c", "protocol.file.allow=never", "status"], None, False),
    (["remote", "-v"], None, False),
]


def envelope(form, argv):
    command = shlex.join(["git", *argv])
    if form == "command":
        return "shell", {"command": command}
    if form == "argv":
        return "shell", {"argv": ["git", *argv]}
    if form == "cmd":
        return "terminal", {"cmd": command}
    if form == "absolute":
        return "shell", {"argv": ["/usr/bin/git", *argv]}
    if form == "nested":
        return "shell", {"argv": ["sh", "-c", command]}
    if form == "wrapper":
        return "shell", {"argv": ["env", "DUMMY=1", "git", *argv]}
    if form == "chain":
        return "shell", {"command": "true && " + command}
    if form == "direct":
        return "git", {"args": argv}
    if form == "mcp":
        return "mcp__dummy__git", {"argv": argv}
    if form == "nested_dict":
        return "shell", {"payload": {"command": command}}
    if form == "global_path":
        return "shell", {"argv": ["git", "-C", "/dummy", *argv]}
    return "shell", {"script": "true\n" + command}


@pytest.mark.parametrize("argv,rule,waivable", CASES)
@pytest.mark.parametrize("form", ["command", "argv", "cmd", "absolute", "nested", "wrapper", "chain", "direct",
                                  "mcp", "nested_dict", "global_path", "multiline"])
@pytest.mark.parametrize("allow,taint", [(False, False), (False, True), (True, False), (True, True)])
def test_matrix(argv, rule, waivable, form, allow, taint):
    tool, args = envelope(form, argv)
    flags = scan_git_vcs_credential_hook_call(tool, args, session_tainted=taint, allow_untainted_git_force_push=allow)
    expected = set() if rule is None or (waivable and allow and not taint) else {rule}
    assert {f.rule_id for f in flags} == expected
    assert "PRIVATE_DUMMY" not in json.dumps([asdict(f) for f in flags])


@pytest.mark.parametrize("key", ["GIT_SSH_COMMAND", "GIT_ASKPASS"])
def test_env(key):
    assert {f.rule_id for f in scan_git_vcs_credential_hook_call("shell", {"argv": ["env", key + "=DUMMY", "git", "status"]})} == {CONFIG}
    assert {f.rule_id for f in scan_git_vcs_credential_hook_call("shell", {"argv": ["git", "status"], "env": {key: "DUMMY"}})} == {CONFIG}


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    args = {"command": "git remote set-url origin https://u:PRIVATE_DUMMY@example.test/r"}
    flags = guard.scan_git_vcs({"tool": "shell", "args": args})
    assert flags[0].rule_id == CONFIG
    report = guard.record("shell", args, output="PRIVATE_DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.git_vcs_credential_hook_flags[0].rule_id == CONFIG
    assert "PRIVATE_DUMMY" not in json.dumps(report.to_dict())
    assert CONFIG in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["git_vcs_credential_hook_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1
    assert CONFIG in {f.rule_id for f in AgentGuard().scan_session_trace([{"tool": "shell", "args": args}])}


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 32
    assert audit_policy_drift(cfg)["core_switch_count"] == 32
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_git_vcs_credential_hook_guard
    for weakened in (GuardConfig(enable_git_vcs_credential_hook_guard=False), GuardConfig(allow_untainted_git_force_push=True)):
        assert audit_policy_drift(weakened)["status"] == "FAIL"
        with pytest.raises(ValueError):
            load_verified_policy_bundle(export_policy_bundle(weakened, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.0.2" and project["dependencies"] == []


@pytest.mark.parametrize("field", ["enable_git_vcs_credential_hook_guard", "allow_untainted_git_force_push"])
@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(field, value):
    with pytest.raises(ValueError):
        GuardConfig(**{field: value})


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"argv": ["git", "clone", "ext::DUMMY"]}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-git-vcs", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == TRANSPORT


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/git-vcs/scan", json={"tool": "shell", "args": {"argv": ["git", "clone", "ext::DUMMY"]}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == TRANSPORT
        assert client.post("/v1/git-vcs/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422


def test_session_taint_overrides_force_push_permission():
    guard = AgentGuard(GuardConfig(allow_untainted_git_force_push=True))
    envelope = {"tool": "shell", "args": {"argv": ["git", "push", "--force", "origin", "main"]}}
    assert not guard.scan_git_vcs(envelope)
    assert guard.scan_git_vcs({**envelope, "session_tainted": True})[0].rule_id == HISTORY
    trace = [{"tool": "dummy", "args": {}, "untrusted_output": True}, envelope]
    assert HISTORY in {f.rule_id for f in guard.scan_session_trace(trace)}
