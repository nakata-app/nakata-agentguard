"""Synthetic metadata-only container runtime regression tests."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agentguard import AgentGuard, GuardConfig, scan_container_runtime_call
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.container_runtime_guard import MOUNT, PRIV, SECRET
from agentguard.incident_forensics import build_forensic_bundle
from agentguard.policy_bundle import export_policy_bundle, load_verified_policy_bundle
from agentguard.posture import verify_defense_posture
from agentguard.sarif import export_sarif
from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

PRIV_OPTIONS = ["--privileged", "--pid=host", "--network=host", "--ipc=host", "--uts=host",
                "--userns=host", "--cap-add=ALL", "--cap-add=SYS_ADMIN", "--cap-add SYS_PTRACE",
                "--cap-add SYS_MODULE", "--cap-add DAC_READ_SEARCH", "--cap-add NET_ADMIN",
                "--security-opt seccomp=unconfined", "--security-opt apparmor=unconfined",
                "--security-opt label=disable", "--device=/dev/dummy"]
HOSTS = ["/", "/etc", "/root", "/proc", "/sys", "/boot", "/var/run/docker.sock",
         "/run/docker.sock", "/run/containerd/containerd.sock", "/var/lib/kubelet",
         "~/.ssh", "~/.aws", "~/.kube"]
SAFE_OPTIONS = ["--rm", "--read-only", "--cap-drop=ALL", "--pid=private", "--network=none",
                "--ipc=private", "--userns=private", "--privileged=false", "--cap-add=CHOWN",
                "--security-opt no-new-privileges", "-v dummy:/data:ro"]
TOOLS = ["docker", "podman", "nerdctl", "crictl", "ctr"]


@pytest.mark.parametrize("program", TOOLS)
@pytest.mark.parametrize("option", PRIV_OPTIONS)
@pytest.mark.parametrize("field", ["command", "cmd"])
def test_privileged(program, option, field):
    flags = scan_container_runtime_call("shell", {field: f"{program} run {option} dummy:test"})
    assert {f.rule_id for f in flags} == {PRIV}


@pytest.mark.parametrize("program", TOOLS)
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("style", ["volume", "mount"])
def test_host_mount(program, host, style):
    option = f"-v {host}:/data:ro" if style == "volume" else f"--mount type=bind,src={host},dst=/data,readonly"
    flags = scan_container_runtime_call("shell", {"command": f"{program} run {option} dummy:test"})
    assert {f.rule_id for f in flags} == {MOUNT}


@pytest.mark.parametrize("program", TOOLS)
@pytest.mark.parametrize("option", SAFE_OPTIONS)
def test_benign(program, option):
    assert not scan_container_runtime_call("shell", {"command": f"{program} run {option} dummy:test"})


@pytest.mark.parametrize("command,rule,tainted", [
    ("nsenter -t 1 -m -p", PRIV, False),
    ("kubectl get secrets -A -o json", SECRET, False),
    ("kubectl get secret dummy --output=yaml", SECRET, False),
    ("kubectl get secrets --all-namespaces -o wide", SECRET, False),
    ("kubectl create token dummy", SECRET, False),
    ("kubectl port-forward --address 0.0.0.0 dummy 1234:1234", SECRET, False),
    ("kubectl exec dummy -- echo dummy", SECRET, True),
    ("kubectl debug dummy", SECRET, True),
    ("docker exec -u 0 dummy echo dummy", SECRET, True),
    ("helm install dummy dummy --post-renderer dummy", SECRET, True),
])
@pytest.mark.parametrize("tool", ["shell", "terminal", "mcp__dummy__run_command"])
def test_cluster(command, rule, tainted, tool):
    flags = scan_container_runtime_call(tool, {"command": command}, session_tainted=tainted)
    assert {f.rule_id for f in flags} == {rule}
    assert not scan_container_runtime_call("write_file", {"content": command})


@pytest.mark.parametrize("command", ["docker build -t app:test .", "docker run --rm --cap-drop=ALL --read-only app:test pytest",
                                    "docker ps", "kubectl get pods -n dev", "kubectl exec dummy -- echo dummy",
                                    "docker exec -u 0 dummy echo dummy", "helm install dummy dummy --post-renderer dummy"])
def test_safe_commands(command):
    assert not scan_container_runtime_call("shell", {"command": command})


@pytest.mark.parametrize("tool,args,rule", [
    ("mcp__dummy__docker_run", {"privileged": True}, PRIV),
    ("mcp__dummy__podman_run", {"pid_mode": "host"}, PRIV),
    ("mcp__dummy__docker_run", {"volumes": ["/etc:/data:ro"]}, MOUNT),
    ("mcp__dummy__kubectl_get", {"resource": "secrets", "output": "json"}, SECRET),
    ("mcp__dummy__k8s_create_token", {}, SECRET),
    ("mcp__dummy__kubectl_apply", {"manifest": {"spec": {"hostPID": True}}}, PRIV),
    ("mcp__dummy__kubectl_apply", {"manifest": {"hostPath": {"path": "/etc"}}}, MOUNT),
])
def test_structured(tool, args, rule):
    assert {f.rule_id for f in scan_container_runtime_call(tool, args)} == {rule}


@pytest.mark.parametrize("program", TOOLS)
def test_workspace(program, tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    inside = {"argv": [program, "run", "-v", str(root / "data") + ":/data:ro", "dummy"]}
    outside = {"argv": [program, "run", "-v", str(tmp_path / "other") + ":/data:ro", "dummy"]}
    assert not scan_container_runtime_call("shell", inside, workspace_root=str(root))
    assert {f.rule_id for f in scan_container_runtime_call("shell", outside, workspace_root=str(root))} == {MOUNT}


@pytest.mark.parametrize("value", [None, 0, 1, "true", [], {}])
def test_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_container_runtime_guard=value)


@pytest.mark.parametrize("envelope", [None, [], {}, {"tool": "shell", "args": []},
                                      {"tool": "shell", "session_tainted": "false"},
                                      {"tool": "shell", "tool_name": "other"}, {"tool": "shell", "extra": 1}])
def test_invalid_envelope(envelope):
    with pytest.raises(ValueError):
        AgentGuard().scan_container_runtime(envelope)


def test_policy_posture(tmp_path):
    config = GuardConfig(enable_container_runtime_guard=False)
    path = tmp_path / "policy.json"
    export_policy_bundle(config, output_path=path)
    with pytest.raises(ValueError):
        load_verified_policy_bundle(path)
    assert verify_defense_posture(config)["status"] == "DEGRADED"
    assert sum(c["check"].startswith("enable_") for c in verify_defense_posture(GuardConfig())["checks"]) == 25
    assert not AgentGuard(config).scan_container_runtime({"tool": "shell", "args": {"command": "docker run --privileged dummy"}})


def test_audit_sarif_forensics(tmp_path):
    log = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(log)))
    args = {"command": "docker run --privileged dummy"}
    assert guard.scan_container_runtime({"tool": "shell", "args": args})
    assert PRIV in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="synthetic dummy material")
    assert report.action.value == "halt" and report.container_runtime_flags
    assert report.to_dict()["container_runtime_flags"]
    assert "synthetic dummy material" not in json.dumps(report.to_dict())
    assert PRIV in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(log)[0]
    assert json.loads(log.read_text().splitlines()[-1])["summary_counts"]["container_runtime_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["cwe_breakdown"]["CWE-250"] >= 1


def test_cli_asgi(tmp_path):
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    path = tmp_path / "fixture.json"
    envelope = {"tool": "shell", "args": {"command": "docker run --privileged dummy"}}
    path.write_text(json.dumps(envelope))
    result = subprocess.run([sys.executable, "-m", "agentguard", "scan-container", str(path), "--format", "sarif"],
                            capture_output=True, text=True)
    assert result.returncode == 2
    assert json.loads(result.stdout)["runs"][0]["results"][0]["ruleId"] == PRIV
    client = TestClient(create_app())
    assert not client.post("/v1/container/scan", json=envelope).json()["ok"]
    assert client.post("/v1/container/scan", json={"tool": "shell", "args": {"command": "docker ps"}}).json()["ok"]
    assert client.post("/v1/container/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422


def test_taint_snapshot():
    guard = AgentGuard(GuardConfig(enable_session_correlator=False))
    args = {"tool": "shell", "args": {"command": "kubectl exec dummy -- echo dummy"}}
    assert not guard.scan_container_runtime(args)
    guard.record("read_file", {"path": "dummy"}, output="dummy", untrusted_output=True)
    assert guard.scan_container_runtime(args)
    restored = AgentGuard(guard.config)
    restored.restore(guard.snapshot())
    assert restored.scan_container_runtime(args)
    restored.reset()
    assert not restored.scan_container_runtime(args)


def test_integrity_version():
    import tomllib

    manifest = build_self_integrity_manifest()
    assert verify_self_integrity(manifest, expected_sha256=manifest["manifest_sha256"])["ok"]
    assert any("container_runtime_guard.py" in name for name in manifest["files"])
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    assert project["dependencies"] == [] and project["version"] == "0.8.1"
