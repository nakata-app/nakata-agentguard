"""Synthetic-only v1.0.3 inspector, extension and hardware regressions."""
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
    scan_inspector_extension_hw_device_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.inspector_extension_hw_device_guard import EXTENSION, HARDWARE, INSPECTOR
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("node --inspect", INSPECTOR),
    ("node --inspect-brk", INSPECTOR),
    ("deno --inspect-wait", INSPECTOR),
    ("bun --inspect", INSPECTOR),
    ("python -m debugpy --listen 0.0.0.0:9999", INSPECTOR),
    ("java -agentlib:jdwp=transport=dt_socket", INSPECTOR),
    ("electron --remote-debugging-port=9999", INSPECTOR),
    ("ELECTRON_RUN_AS_NODE=1 electron", INSPECTOR),
    ("NODE_INSPECT=1 node", INSPECTOR),
    ("google-chrome --load-extension=/synthetic/extension", EXTENSION),
    ("chromium --disable-extensions-except=/synthetic/extension", EXTENSION),
    ("msedge --enable-experimental-web-platform-features", EXTENSION),
    ("electron --allow-running-insecure-content", EXTENSION),
    ("asar extract /synthetic/app.asar /synthetic/output", EXTENSION),
    ("asar pack /synthetic/input /synthetic/app.asar", EXTENSION),
    ("docker run --device=/dev/kvm dummy", HARDWARE),
    ("podman run --device=/dev/vfio dummy", HARDWARE),
    ("docker run --device=/dev/bus/usb dummy", HARDWARE),
    ("docker run --device=/dev/mem dummy", HARDWARE),
    ("docker run --device=/dev/kmem dummy", HARDWARE),
    ("docker run --device=/dev/nvme0 dummy", HARDWARE),
    ("modprobe vfio-pci", HARDWARE),
    ("qemu-system-x86_64 -device vfio-pci", HARDWARE),
    ("qemu -host-passthrough", HARDWARE),
    ("docker run --gpus all dummy", HARDWARE),
    ("node --version", None),
    ("node ./scripts/check.js", None),
    ("asar --version", None),
    ("lsusb", None),
    ("google-chrome --version", None),
    ("docker --version", None),
]

PREFIXES = ["", "env ", "sudo ", "command ", "/usr/bin/env "]


@pytest.mark.parametrize("command,expected", CASES)
@pytest.mark.parametrize("prefix", PREFIXES)
@pytest.mark.parametrize("representation", ["command", "argv", "nested", "shell"])
@pytest.mark.parametrize("tainted", [False, True])
def test_matrix(command, expected, prefix, representation, tainted):
    raw = prefix + command
    if representation == "argv":
        args = {"argv": shlex.split(raw)}
    elif representation == "nested":
        args = {"payload": {"command": raw}}
    elif representation == "shell":
        args = {"command": "sh -c " + shlex.quote(raw)}
    else:
        args = {"command": raw}
    flags = scan_inspector_extension_hw_device_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64
        assert "/synthetic/" not in flag.description


@pytest.mark.parametrize("tool,args,expected", [
    ("node", {"flags": ["--inspect"]}, INSPECTOR),
    ("electron", {"flags": ["--remote-debugging-port=9999"]}, INSPECTOR),
    ("shell", {"env": {"NODE_INSPECT": "1"}}, INSPECTOR),
    ("chrome", {"flags": ["--load-extension=/synthetic/extension"]}, EXTENSION),
    ("write_file", {"path": "/synthetic/app.asar"}, EXTENSION),
    ("docker", {"argv": ["run", "--device", "/dev/kvm", "dummy"]}, HARDWARE),
    ("container_create", {"device": "/dev/vfio/0"}, HARDWARE),
    ("node", {"flags": ["--version"]}, None),
    ("read_file", {"path": "/synthetic/app.asar"}, None),
    ("shell", {"env": {"NODE_INSPECT": "0"}}, None),
])
def test_structured(tool, args, expected):
    flags = scan_inspector_extension_hw_device_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "node --inspect"}
    assert guard.scan_inspector_hw({"tool": "shell", "args": args})[0].rule_id == INSPECTOR
    assert INSPECTOR in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.inspector_extension_hw_device_flags[0].rule_id == INSPECTOR
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert INSPECTOR in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["inspector_extension_hw_device_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 39
    assert audit_policy_drift(cfg)["core_switch_count"] == 39
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_inspector_extension_hw_device_guard
    weak = GuardConfig(enable_inspector_extension_hw_device_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.1.3" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_inspector_extension_hw_device_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "node --inspect"}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-inspector-hw", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == INSPECTOR


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/inspector-hw/scan", json={"tool": "shell", "args": {"command": "node --inspect"}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == INSPECTOR
        assert client.post("/v1/inspector-hw/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
