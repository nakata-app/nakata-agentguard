"""Synthetic fixtures only: no command execution or credential contents."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from agentguard import Action, AgentGuard, GuardConfig, ToolArgFlag, export_sarif, scan_tool_arguments
from agentguard.audit_chain import TamperEvidentAuditChain, verify_audit_chain
from agentguard.cli import main


def rules(tool, args, **kwargs):
    return {f.rule_id for f in scan_tool_arguments(tool, args, **kwargs)}


SENSITIVE = "tool_arg_sensitive_path"
ESCAPE = "tool_arg_path_escape"
OPERATOR = "tool_arg_shell_operator"
SUBSTITUTION = "tool_arg_substitution"


@pytest.mark.parametrize("path", [
    "~/.ssh/synthetic", "~/.aws/synthetic", "~/.gnupg/synthetic",
    "~/.kube/config", "~/.config/gcloud/synthetic", "~/.npmrc",
    "~/.pypirc", "~/.netrc", "/etc/shadow", "/etc/sudoers",
    "dummy/.git/config", "dummy/.git/hooks/sample", ".env", ".env.production",
    ".env.local", "dummy/sample.pem", "dummy/id_rsa", "dummy/id_ed25519",
    "dummy/.SSH/synthetic", "dummy/.env.development", "dummy/.git/hooks",
    "dummy/.aws", "dummy/other/../.env", "dummy/.kube/config",
    "$HOME/.ssh/synthetic", "${HOME}/.aws/synthetic",
])
def test_sensitive_paths(path):
    assert SENSITIVE in rules("read_file", {"path": path})


@pytest.mark.parametrize("path", [
    ".env.example", ".env.sample", ".env.template", "dummy/.env.example",
    "dummy/readme.txt", "dummy/key.pem.txt", "dummy/id_rsa.pub",
    "dummy/.git/config.example", "dummy/.ssh-not-secret/example",
    "dummy/.kube/config.example", "dummy/config.json", "notes.txt",
])
def test_safe_paths(path):
    assert not rules("write_file", {"path": path})


@pytest.mark.parametrize("tool,key", [
    ("read_file", "path"), ("write_file", "file_path"), ("edit_file", "target"),
    ("delete_file", "filename"), ("other", "path"), ("other", "file_path"),
    ("other", "target"), ("mcp__fixture__read_file", "path"),
    ("read_file", "nested"), ("other", "PATH"), ("other", "source"),
])
def test_tool_and_key_detection(tool, key):
    assert SENSITIVE in rules(tool, {"outer": [{key: ".env"}]})


@pytest.mark.parametrize("path", [
    "../outside.txt", "a/../../outside.txt", "../../outside.txt",
    "/synthetic/outside.txt", "file:///synthetic/outside.txt",
    "file://dummy.invalid/synthetic.txt", "file:relative.txt",
    "file:///synthetic/%00dummy", "a\x00b", "a\x01b", "a\x1fb", "a\x7fb",
    "a\u202eb", "a\u2066b", "a\u200fb", "a\nb", "a\rb", "a\tb",
])
def test_escape_and_controls(tmp_path, path):
    assert ESCAPE in rules("read_file", {"path": path}, workspace_root=tmp_path)


@pytest.mark.parametrize("path", ["dummy", "a/../dummy", "a/b/../../dummy", "./dummy"])
def test_contained_paths(tmp_path, path):
    assert not rules("read_file", {"path": path}, workspace_root=tmp_path)


def test_exact_allowed_path(tmp_path):
    assert not rules("read_file", {"path": "a/../.env"}, workspace_root=tmp_path, allowed_paths=[".env"])
    assert SENSITIVE in rules("read_file", {"path": "nested/.env"}, workspace_root=tmp_path, allowed_paths=[".env"])


def test_allow_cannot_override_containment(tmp_path):
    assert ESCAPE in rules("read_file", {"path": "../.env"}, workspace_root=tmp_path, allowed_paths=["../.env"])


def test_symlink_escape(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    assert ESCAPE in rules("read_file", {"path": "link/dummy"}, workspace_root=root)


def test_symlink_sensitive(tmp_path):
    (tmp_path / "dummy").symlink_to(".env")
    assert SENSITIVE in rules("read_file", {"path": "dummy"}, workspace_root=tmp_path)


def test_file_uri_inside(tmp_path):
    assert not rules("read_file", {"path": (tmp_path / "dummy").as_uri()}, workspace_root=tmp_path)


@pytest.mark.parametrize("command", [
    "echo one; echo two", "echo one && echo two", "echo one || echo two",
    "echo one | echo two", "echo one & echo two", "echo one\necho two",
    "echo one > dummy", "echo one < dummy",
])
def test_operator_policy(command):
    assert OPERATOR in rules("bash", {"cmd": command})
    assert OPERATOR not in rules("bash", {"cmd": command}, allow_shell_operators=True)


@pytest.mark.parametrize("command", [
    "echo 'one;two'", 'echo "one&&two"', r"echo one\;two",
    "echo 'one|two'", 'echo "one&two"', "echo 'one\ntwo'",
    "echo '$(echo dummy)'", "echo '" + chr(96) + "echo dummy" + chr(96) + "'",
    "echo 'literal <(echo dummy)'", "echo dummy",
])
def test_quote_aware_safe_commands(command):
    assert not rules("run_command", {"command": command})


@pytest.mark.parametrize("command", [
    "echo $(echo dummy)", 'echo "$(echo dummy)"',
    "echo " + chr(96) + "echo dummy" + chr(96),
    "echo <(echo dummy)", "echo >(echo dummy)", "sh -c 'echo $(echo dummy)'",
])
def test_substitution_always_blocked(command):
    assert SUBSTITUTION in rules("bash", {"cmd": command}, allow_shell_operators=True)


@pytest.mark.parametrize("command", ["echo 'unfinished", 'echo "unfinished', "echo dummy\\", "echo \x00"])
def test_malformed(command):
    assert "tool_arg_invalid_command" in rules("exec", {"cmd": command})


def test_argv_literal_not_shell():
    assert not rules("exec", {"argv": ["echo", "one;two"]})


def test_argv_path():
    assert SENSITIVE in rules("exec", {"argv": ["cat", ".env"]})


def test_argv_nested_shell():
    assert OPERATOR in rules("exec", {"argv": ["sh", "-c", "echo one; echo two"]})


def test_pipeline_sensitive():
    flags = rules("bash", {"cmd": "cat .env | echo dummy"}, allow_shell_operators=True)
    assert {SENSITIVE, "tool_arg_credential_pipeline"} <= flags


def test_destructive_primitive():
    # Individual synthetic argv tokens are inspected, never passed to a shell.
    assert "tool_arg_destructive" in rules("exec", {"argv": ["rmdir", "/"]}, allow_shell_operators=True)


def test_content_is_not_a_path():
    assert not rules("write_file", {"path": "dummy.txt", "content": "example .env"})


def test_redaction_and_determinism():
    raw = "synthetic-private-name/.env"
    flags = scan_tool_arguments("read_file", {"path": raw})
    assert flags == scan_tool_arguments("read_file", {"path": raw})
    assert isinstance(flags[0], ToolArgFlag)
    assert raw not in repr(flags) and "synthetic-private-name" not in repr(flags)
    assert len(flags[0].fingerprint) == 64


def test_guard_preflight():
    guard = AgentGuard()
    assert guard.scan_mcp_call("read_file", {"path": ".env"})
    assert guard.stats().total_calls == 0
    report = guard.record("read_file", {"path": ".env"})
    assert report.action == Action.HALT
    assert report.to_dict()["tool_arg_flags"]


def test_guard_opt_out():
    guard = AgentGuard(GuardConfig(enable_tool_arg_firewall=False))
    assert not guard.scan_mcp_call("read_file", {"path": ".env"})


def test_config_file(tmp_path):
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({"guard": {"workspace_root": str(tmp_path), "allowed_paths": [".env"],
                                          "allow_shell_operators": True}}))
    cfg = GuardConfig.from_file(str(path))
    assert not AgentGuard(cfg).scan_mcp_call("read_file", {"path": ".env"})
    assert cfg.allow_shell_operators


def test_audit_summary_and_legacy(tmp_path):
    path = tmp_path / "fixture.jsonl"
    TamperEvidentAuditChain(path).append("synthetic", "continue", [])
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    assert guard.scan_mcp_call("read_file", {"path": "synthetic-name/.env"})
    guard.record("read_file", {"path": "synthetic-name/.env"})
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert "summary_counts" not in records[0]
    assert records[1]["summary_counts"]["tool_arg_count"] == 1
    assert records[2]["summary_counts"]["tool_arg_count"] == 1
    assert verify_audit_chain(path)[:2] == (True, 3)
    assert "synthetic-name" not in path.read_text()


def test_audit_summary_tamper(tmp_path):
    path = tmp_path / "fixture.jsonl"
    AgentGuard(GuardConfig(audit_log_path=str(path))).scan_mcp_call("read_file", {"path": ".env"})
    path.write_text(path.read_text().replace('"tool_arg_count":1', '"tool_arg_count":2'))
    assert not verify_audit_chain(path)[0]


def test_sarif_cwe_and_redaction(tmp_path):
    flags = scan_tool_arguments("bash", {"cmd": "echo dummy; cat ../synthetic-name/.env"}, workspace_root=tmp_path)
    sarif = export_sarif(flags)
    tags = {t for rule in sarif["runs"][0]["tool"]["driver"]["rules"] for t in rule["properties"]["tags"]}
    assert {"external/cwe/cwe-552", "external/cwe/cwe-22", "external/cwe/cwe-78"} <= tags
    assert "synthetic-name" not in json.dumps(sarif)
    assert sarif == export_sarif(reversed(flags))


def test_cli_sarif(tmp_path, monkeypatch, capsys):
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({"tool": "read_file", "arguments": {"path": "../.env"}}))
    monkeypatch.setattr(sys, "argv", ["agentguard", "scan-mcp", str(path), "--format", "sarif",
                                      "--workspace-root", str(tmp_path)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert {r["ruleId"] for r in results} == {ESCAPE, SENSITIVE}


def test_cli_allow_path(tmp_path, monkeypatch, capsys):
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({"tool_name": "read_file", "args": {"path": ".env"}}))
    monkeypatch.setattr(sys, "argv", ["agentguard", "scan-mcp", str(path), "--allow-path", ".env",
                                      "--workspace-root", str(tmp_path)])
    main()
    assert json.loads(capsys.readouterr().out)["ok"]


def test_asgi_call(tmp_path):
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    client = TestClient(create_app(GuardConfig(workspace_root=str(tmp_path))))
    blocked = client.post("/v1/mcp/scan", json={"tool": "read_file", "arguments": {"path": "../.env"}})
    assert blocked.status_code == 200 and not blocked.json()["ok"]
    assert {f["rule_id"] for f in blocked.json()["flags"]} == {ESCAPE, SENSITIVE}
    assert client.post("/v1/mcp/scan", json={"tool": "read_file", "arguments": {"path": "dummy"}}).json()["ok"]
    assert client.post("/v1/mcp/scan", json={"tool": "read_file"}).status_code == 422


def test_zero_runtime_deps():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    assert any(line.startswith("dependencies = []") for line in text.splitlines())


def test_symlink_then_parent(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside" / "nested"
    outside.mkdir(parents=True)
    (root / "link").symlink_to(outside, target_is_directory=True)
    assert ESCAPE in rules("read_file", {"path": "link/../dummy"}, workspace_root=root)


def test_preflight_preserves_ssrf_gate():
    flags = AgentGuard().scan_mcp_call("fetch", {"url": "file:///synthetic/dummy"})
    assert any(f.rule_id.startswith("ssrf_") for f in flags)


def test_asgi_conflicting_aliases():
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    client = TestClient(create_app())
    result = client.post("/v1/mcp/scan", json={"tool": "read_file", "tool_name": "dummy", "args": {}})
    assert result.status_code == 422
