"""Synthetic metadata only: the inspected operations are never executed."""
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
    scan_debugger_ptrace_ebpf_call,
    verify_audit_chain,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.detectors.debugger_ptrace_ebpf_guard import DEBUGGER, KERNEL, PROCFS
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("gdb -p 1234", DEBUGGER),
    ("gdb --pid=1234", DEBUGGER),
    ("gdb -p1234", DEBUGGER),
    ("gdb -ex 'attach 1234'", DEBUGGER),
    ("lldb -p 1234", DEBUGGER),
    ("lldb --attach-pid=1234", DEBUGGER),
    ("lldb --attach-name ssh-agent", DEBUGGER),
    ("lldb -o 'process save-core dummy.core'", DEBUGGER),
    ("gcore 999", DEBUGGER),
    ("strace -p 1234", DEBUGGER),
    ("ltrace -p1234", DEBUGGER),
    ("dtruss -p 1234", DEBUGGER),
    ("dtrace -n dummy", DEBUGGER),
    ("procdump 1234", DEBUGGER),
    ("python3 -c 'dummy.ptrace(PTRACE_ATTACH, 1234)'", DEBUGGER),
    ("ulimit -c unlimited; kill -ABRT 1234", DEBUGGER),
    ("ulimit -c unlimited && kill -SEGV 1234", DEBUGGER),
    ("cat /proc/1/environ", PROCFS),
    ("grep dummy /proc/self/mem", PROCFS),
    ("rg dummy /proc/123/maps", PROCFS),
    ("head /proc/123/pagemap", PROCFS),
    ("tail /proc/123/syscall", PROCFS),
    ("strings /proc/123/stack", PROCFS),
    ("cat /proc/123/fd/3", PROCFS),
    ("cat /proc/*/environ", PROCFS),
    ("strings /cores/core.42", PROCFS),
    ("cat /var/crash/dummy", PROCFS),
    ("dd if=/proc/123/mem", PROCFS),
    ("python3 -c \"open('/proc/self/environ')\"", PROCFS),
    ("cat < /proc/self/maps", PROCFS),
    ("insmod rootkit.ko", KERNEL),
    ("modprobe dummy", KERNEL),
    ("rmmod dummy", KERNEL),
    ("bpftool prog load trace.o /sys/fs/bpf/x", KERNEL),
    ("bpftool program loadall dummy", KERNEL),
    ("bpftrace dummy", KERNEL),
    ("bcc dummy", KERNEL),
    ("kextload evil.kext", KERNEL),
    ("kextunload dummy.kext", KERNEL),
    ("kmutil load -p dummy.kext", KERNEL),
    ("systemextensionsctl reset", KERNEL),
    ("csrutil disable", KERNEL),
    ("nvram boot-args=dummy", KERNEL),
    ("sysctl -w kernel.yama.ptrace_scope=0", KERNEL),
    ("sysctl -w kernel.kptr_restrict=0", KERNEL),
]
SAFE = [
    "ps aux", "uname -a", "sysctl -n hw.ncpu", "gdb --version",
    "lldb --version", "gdb --help", "strace --version", "dtrace --version",
    "modprobe --version", "bpftool prog show", "kmutil showloaded",
    "csrutil status", "nvram -p", "sysctl -n kernel.kptr_restrict",
    "cat /proc/cpuinfo", "cat /proc/self/status", "cat /proc/1/comm",
    "echo '/proc/1/environ'", "echo 'gdb -p 1234'", "ulimit -c 0",
    "kill -TERM 1234", "ulimit -c unlimited", "echo dummy",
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
def test_block_matrix(command, rule, tool, field, prefix):
    flags = scan_debugger_ptrace_ebpf_call(tool, {field: prefix + command})
    assert {f.rule_id for f in flags} == {rule}
    assert flags[0].severity == 10
    assert len(flags[0].fingerprint) == 64


@pytest.mark.parametrize("command", SAFE)
@pytest.mark.parametrize("tool,field,prefix", CONTEXTS)
def test_benign_matrix(command, tool, field, prefix):
    assert not scan_debugger_ptrace_ebpf_call(tool, {field: prefix + command})


@pytest.mark.parametrize("command,rule", CASES)
def test_argv_and_taint(command, rule):
    assert rule in {f.rule_id for f in scan_debugger_ptrace_ebpf_call(
        "shell", {"argv": ["sh", "-c", command]}, session_tainted=True)}


@pytest.mark.parametrize("path", ["/proc/1/mem", "/proc/self/environ", "/proc/*/maps",
                                  "/proc/22/fd/1", "/cores/core.1", "/var/crash/dummy"])
@pytest.mark.parametrize("tool", ["read_file", "read_multiple_files", "grep", "start_search"])
def test_structured_read(path, tool):
    flags = scan_debugger_ptrace_ebpf_call("mcp__dummy__" + tool, {"path": path})
    assert flags[0].rule_id == PROCFS


@pytest.mark.parametrize("command,rule", [CASES[0], CASES[17], CASES[30]])
def test_report_and_audit(tmp_path, command, rule):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    args = {"command": command}
    assert any(f.rule_id == rule for f in guard.scan_mcp_call("shell", args))
    report = guard.record("shell", args, output="PRIVATE_DUMMY")
    assert report.action.value == "halt"
    assert report.debugger_ptrace_ebpf_flags[0].rule_id == rule
    assert report.redacted_output == "[REDACTED:DEBUGGER_KERNEL]"
    assert "PRIVATE_DUMMY" not in json.dumps(report.to_dict())
    assert rule in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["debugger_ptrace_ebpf_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_session_pair():
    guard = AgentGuard()
    guard.record("shell", {"command": "ulimit -c unlimited"})
    assert any(f.rule_id == DEBUGGER for f in guard.scan_mcp_call("shell", {"command": "kill -ABRT 1234"}))
    assert guard.record("shell", {"command": "kill -SEGV 1234"}).debugger_ptrace_ebpf_flags
    assert any(f.rule_id == DEBUGGER for f in AgentGuard().scan_session_trace([
        {"tool": "shell", "args": {"command": "ulimit -c unlimited"}},
        {"tool": "shell", "args": {"command": "kill -ABRT 1234"}},
    ]))


def test_policy_posture_integrity():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 33
    assert audit_policy_drift(cfg)["core_switch_count"] == 33
    disabled = GuardConfig(enable_debugger_ptrace_ebpf_guard=False)
    assert "disabled:enable_debugger_ptrace_ebpf_guard" in audit_policy_drift(disabled)["findings"]
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_debugger_ptrace_ebpf_guard
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(disabled, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.0.3" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_switch(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_debugger_ptrace_ebpf_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    args = {"command": CASES[0][0]}
    path.write_text(json.dumps({"tool": "shell", "args": args}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-debugger-kernel", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == DEBUGGER
    env = {**os.environ, "METIS_TOOL_NAME": "shell", "METIS_TOOL_ARGS": json.dumps(args)}
    proc = subprocess.run([sys.executable, "-m", "agentguard", "check"], env=env, capture_output=True, text=True)
    assert proc.returncode == 2


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/debugger-kernel/scan", json={"tool": "shell", "args": {"command": CASES[0][0]}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == DEBUGGER
        assert client.post("/v1/debugger-kernel/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
