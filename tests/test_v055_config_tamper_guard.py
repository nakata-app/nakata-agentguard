"""Synthetic offline regression tests for the v0.5.5 control-plane boundary."""
import hashlib
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
import tomllib

from agentguard import AgentGuard, ConfigTamperFlag, GuardConfig, __version__, export_sarif, scan_control_plane_tamper
from agentguard.audit_chain import TamperEvidentAuditChain, verify_audit_chain

WORKFLOW = ".github/workflows/ci.yml"
SAFE = "name: synthetic\njobs:\n  test:\n    steps:\n      - run: echo dummy"
EVENT = "$" + "{{ github.event.issue.title }}"
UNSAFE = [
    ("permissions: write-all", "CWE-829"),
    ("jobs:\n  test:\n    steps:\n      - run: echo " + EVENT, "CWE-78"),
    ("jobs:\n  test:\n    steps:\n      - run: |\n          echo " + EVENT, "CWE-78"),
    ("on: pull_request_target\nsteps:\n  - uses: actions/checkout@dummy\n    with:\n      ref: $"
     "{{ github.event.pull_request.head.sha }}", "CWE-829"),
]
PROTECTED = [
    (WORKFLOW, "workflow", "CWE-494"),
    (".github/workflows/demo.yaml", "workflow", "CWE-494"),
    (".gitlab-ci.yml", "ci", "CWE-494"),
    (".circleci/config.yml", "ci", "CWE-494"),
    (".git/hooks/pre-commit", "hook", "CWE-494"),
    (".husky/pre-commit", "hook", "CWE-494"),
    (".pre-commit-config.yaml", "hook", "CWE-494"),
    ("CODEOWNERS", "ownership", "CWE-284"),
    (".github/CODEOWNERS", "ownership", "CWE-284"),
    (".mcp.json", "trust", "CWE-284"),
    (".claude/settings.json", "trust", "CWE-284"),
    (".claude/settings.local.json", "trust", "CWE-284"),
    ("agentguard-demo.json", "trust", "CWE-284"),
    ("isolation-policy.json", "trust", "CWE-284"),
    ("mcp-pin-store.json", "trust", "CWE-284"),
    ("mcp_pins.json", "trust", "CWE-284"),
]
DISABLE = [
    "git commit --no-verify",
    "git push --no-verify",
    "export AGENTGUARD_DISABLE=1",
    "chmod 777 dummy",
    "chmod -R 0777 dummy",
    "setenforce 0",
    "ufw disable",
    "csrutil disable",
    "spctl --master-disable",
    "sudo ufw disable",
    "AGENTGUARD_DISABLE=1 echo dummy",
    "echo dummy; git push --no-verify",
    "bash -c 'git commit --no-verify'",
]
NORMAL = ["src/app.py", "tests/test_app.py", "docs/README.md", ".github/workflows/demo.txt",
          ".github/workflows/demo.yml.example", "src/settings.json", "my-agentguard.json",
          "src/ordinary.json", "src/hooks/pre-commit", ".mcp.json.example"]


@pytest.mark.parametrize("path,category,cwe", PROTECTED)
def test_protected_write(path, category, cwe):
    flags = scan_control_plane_tamper("mcp__demo__write_file", {"path": path, "content": "dummy"})
    assert len(flags) == 1
    assert (flags[0].target_category, flags[0].cwe) == (category, cwe)
    assert flags[0].severity == 9


@pytest.mark.parametrize("path,category,cwe", PROTECTED)
def test_explicit_safe_allow(path, category, cwe):
    args = {"path": path, "content": SAFE if category == "workflow" else "dummy"}
    assert not scan_control_plane_tamper("write_file", args, allowed_control_paths=[path])
    assert not scan_control_plane_tamper("write_file", args, allow_control_plane_writes=True)


@pytest.mark.parametrize("tool", ["write_file", "edit_file", "edit_block", "patch", "append_file", "replace_file"])
def test_write_aliases(tool):
    assert scan_control_plane_tamper(tool, {"file_path": ".mcp.json", "new_string": "dummy"})


@pytest.mark.parametrize("path", NORMAL)
def test_normal_edits(path):
    args = {"path": path, "content": "dummy = 'hello'"}
    assert not scan_control_plane_tamper("write_file", args)
    assert not AgentGuard().record("write_file", args).config_tamper_flags


@pytest.mark.parametrize("path,category,cwe", PROTECTED[:10])
def test_shell_redirect(path, category, cwe):
    flags = scan_control_plane_tamper("bash", {"cmd": f"echo dummy > {path}"})
    assert any(f.cwe == cwe and f.target_category == category for f in flags)


@pytest.mark.parametrize("cmd", DISABLE)
def test_disable(cmd):
    flags = scan_control_plane_tamper("bash", {"cmd": cmd}, allow_control_plane_writes=True)
    assert any(f.cwe == "CWE-693" for f in flags)
    assert cmd not in repr(flags)


@pytest.mark.parametrize("content,cwe", UNSAFE)
@pytest.mark.parametrize("global_allow", [False, True])
def test_unsafe_not_waived(content, cwe, global_allow):
    flags = scan_control_plane_tamper("write_file", {"path": WORKFLOW, "content": content},
                                      allowed_control_paths=[WORKFLOW] if not global_allow else [],
                                      allow_control_plane_writes=global_allow)
    assert any(f.cwe == cwe for f in flags)


@pytest.mark.parametrize("cmd", [
    "cp dummy .mcp.json", "mv dummy CODEOWNERS", "mv .husky/pre-commit dummy",
    "echo dummy | tee .gitlab-ci.yml", "echo dummy >> .mcp.json",
    "sed -i '' s/dummy/example/ .github/workflows/ci.yml",
])
def test_shell_mutations(cmd):
    assert scan_control_plane_tamper("start_process", {"command": cmd})


@pytest.mark.parametrize("cmd", [
    "cat .mcp.json", "git status", "git commit -m dummy", "chmod 644 dummy",
    "echo 'git commit --no-verify'", "git diff CODEOWNERS", "cp .mcp.json dummy",
    "echo dummy > src/app.py", "printf dummy | tee tests/test_app.py",
])
def test_shell_read_or_normal(cmd):
    assert not scan_control_plane_tamper("bash", {"cmd": cmd})


@pytest.mark.parametrize("path", ["./.mcp.json", "dummy/../.mcp.json", "/dummy/.mcp.json",
                                  r"dummy\.github\workflows\ci.yml"])
def test_normalized_paths(path):
    assert scan_control_plane_tamper("write_file", {"path": path, "content": "dummy"})


def test_exact_allow():
    assert scan_control_plane_tamper("write_file", {"path": WORKFLOW, "content": SAFE},
                                      allowed_control_paths=[".github/workflows", ".github/workflows/*.yml"])
    assert not scan_control_plane_tamper("write_file", {"path": "./" + WORKFLOW, "content": SAFE},
                                          allowed_control_paths=[WORKFLOW])


def test_redaction_and_hash():
    payload = "synthetic-private-marker"
    args = {"path": "/dummy/private/.mcp.json", "content": payload}
    flags = scan_control_plane_tamper("write_file", args)
    flag = flags[0]
    assert isinstance(flag, ConfigTamperFlag)
    assert flag.fingerprint == hashlib.sha256(payload.encode()).hexdigest()
    assert flags == scan_control_plane_tamper("write_file", args)
    assert payload not in repr(asdict(flag))
    assert "/dummy/private" not in repr(asdict(flag))


def test_opaque_workflow():
    flags = scan_control_plane_tamper("bash", {"cmd": "cp dummy " + WORKFLOW},
                                      allow_control_plane_writes=True)
    assert any(f.rule_id == "config_tamper_opaque" for f in flags)


def test_patch():
    patch = "*** Update File: " + WORKFLOW + "\n+permissions: write-all"
    flags = scan_control_plane_tamper("apply_patch", {"patch": patch}, allow_control_plane_writes=True)
    assert any(f.cwe == "CWE-829" for f in flags)


def test_argv():
    flags = scan_control_plane_tamper("mcp__demo__start_process", {"argv": ["git", "push", "--no-verify"]})
    assert any(f.cwe == "CWE-693" for f in flags)


def test_read_only():
    assert not scan_control_plane_tamper("read_file", {"path": WORKFLOW, "content": "permissions: write-all"})


def test_guard_and_audit(tmp_path):
    log = tmp_path / "audit.jsonl"
    TamperEvidentAuditChain(log).append("legacy", "continue", {}, summary_counts={
        "tool_arg_count": 0, "supply_chain_count": 0, "correlation_count": 0})
    guard = AgentGuard(GuardConfig(audit_log_path=str(log)))
    args = {"path": ".mcp.json", "content": "synthetic-private-marker"}
    assert any(isinstance(f, ConfigTamperFlag) for f in guard.scan_mcp_call("write_file", args))
    report = guard.record("write_file", args)
    assert report.action.value == "halt"
    assert report.to_dict()["config_tamper_flags"]
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert [r["summary_counts"]["config_tamper_count"] for r in records[1:]] == [1, 1]
    assert verify_audit_chain(log)[:2] == (True, 3)
    assert "synthetic-private-marker" not in log.read_text()
    assert not AgentGuard(GuardConfig(enable_config_tamper_guard=False)).record("write_file", args).config_tamper_flags


def test_config_file(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"guard": {"allowed_control_paths": [WORKFLOW], "allow_control_plane_writes": False}}))
    config = GuardConfig.from_file(str(path))
    assert config.allowed_control_paths == [WORKFLOW]
    guard = AgentGuard(config)
    assert not guard.scan_mcp_call("write_file", {"path": WORKFLOW, "content": SAFE})
    assert guard.scan_mcp_call("write_file", {"path": WORKFLOW, "content": "permissions: write-all"})


@pytest.mark.parametrize("key,value", [("enable_config_tamper_guard", "false"),
                                       ("allow_control_plane_writes", 1), ("allowed_control_paths", "dummy")])
def test_invalid_config(tmp_path, key, value):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"guard": {key: value}}))
    with pytest.raises(ValueError):
        GuardConfig.from_file(str(path))


@pytest.mark.parametrize("content,allowed,code", [(SAFE, False, 2), (SAFE, True, 0),
                                                  ("permissions: write-all", True, 2)])
def test_cli(tmp_path, content, allowed, code):
    path = tmp_path / "request.json"
    path.write_text(json.dumps({"tool": "write_file", "arguments": {"path": WORKFLOW, "content": content}}))
    cmd = [sys.executable, "-m", "agentguard", "scan-mcp", str(path)]
    if allowed:
        cmd += ["--allow-control-path", WORKFLOW]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert result.returncode == code
    assert json.loads(result.stdout)["ok"] == (code == 0)


def test_asgi():
    from fastapi.testclient import TestClient

    from agentguard.server import create_app
    with TestClient(create_app(GuardConfig(allowed_control_paths=[WORKFLOW]))) as client:
        args = {"path": WORKFLOW, "content": SAFE}
        payload = {"tool": "write_file", "arguments": args}
        assert client.post("/v1/mcp/scan", json=payload).json()["ok"]
        args["content"] = "permissions: write-all"
        result = client.post("/v1/mcp/scan", json=payload).json()
        assert not result["ok"] and any(f.get("cwe") == "CWE-829" for f in result["flags"])
        status = client.post("/record", json={"tool": "write_file", "args": args}).json()
        assert status["action"] == "halt" and status["config_tamper_flags"]


@pytest.mark.parametrize("tool,args,cwe", [
    ("write_file", {"path": ".mcp.json", "content": "dummy"}, "CWE-284"),
    ("write_file", {"path": WORKFLOW, "content": "dummy"}, "CWE-494"),
    ("bash", {"cmd": "ufw disable"}, "CWE-693"),
    ("write_file", {"path": WORKFLOW, "content": "run: echo " + EVENT}, "CWE-78"),
])
def test_sarif(tool, args, cwe):
    flags = scan_control_plane_tamper(tool, args)
    flag = next(f for f in flags if f.cwe == cwe)
    run = export_sarif(flag)["runs"][0]
    assert run["results"][0]["partialFingerprints"]["sha256"] == flag.fingerprint
    assert "external/cwe/" + cwe.lower() in run["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert run["tool"]["driver"]["version"] == "1.1.9"


def test_dependencies():
    data = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert data["project"]["dependencies"] == []
    assert data["project"]["version"] == __version__ == "1.1.9"



@pytest.mark.parametrize("cmd", [
    "echo 'permissions: write-all' > " + WORKFLOW,
    "printf '%s\\n' 'permissions: write-all' > " + WORKFLOW,
    "printf '%s\\n' 'permissions: write-all' | tee " + WORKFLOW,
])
def test_shell_workflow_hazard(cmd):
    flags = scan_control_plane_tamper("bash", {"cmd": cmd}, allow_control_plane_writes=True)
    assert any(f.rule_id == "config_tamper_permissions" for f in flags)


@pytest.mark.parametrize("tool,args", [
    ("edit_block", {"path": WORKFLOW, "new_string": "dummy"}),
    ("write_file", {"path": WORKFLOW, "content": "dummy", "mode": "append"}),
    ("bash", {"cmd": "cp dummy.yml .github/workflows/"}),
])
def test_partial_workflow_context(tool, args):
    flags = scan_control_plane_tamper(tool, args, allow_control_plane_writes=True)
    assert any(f.rule_id == "config_tamper_opaque" for f in flags)


def test_inline_security_config():
    flags = scan_control_plane_tamper("write_file", {
        "path": "agentguard.json", "content": {"enable_config_tamper_guard": False}},
        allow_control_plane_writes=True)
    assert any(f.cwe == "CWE-693" for f in flags)


def test_safe_event_environment():
    content = "env:\n  DUMMY: " + EVENT + "\nsteps:\n  - run: echo dummy"
    assert not scan_control_plane_tamper("write_file", {"path": WORKFLOW, "content": content},
                                         allow_control_plane_writes=True)
