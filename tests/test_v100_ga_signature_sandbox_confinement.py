"""Synthetic offline signature and confinement regressions."""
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
    audit_policy_drift,
    build_self_integrity_manifest,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_signature_sandbox_confinement_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.signature_sandbox_confinement_guard import CONFINEMENT, SIGNATURE, WASI
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    *[(f"cosign verify {option} image", SIGNATURE) for option in (
        "--insecure-ignore-tlog", "--insecure-ignore-sct", "--allow-insecure-registry")],
    *[(f"{program} install {option} pkg", SIGNATURE) for program in ("apt", "apt-get")
      for option in ("--allow-unauthenticated", "--allow-insecure-repositories")],
    ("apt-get update '[trusted=yes]'", SIGNATURE),
    ("apk add --allow-untrusted pkg", SIGNATURE),
    *[(f"{program} install {option} pkg", SIGNATURE) for program in ("rpm", "dnf", "yum")
      for option in ("--nosignature", "--nogpgcheck")],
    ("helm install app chart --insecure-skip-tls-verify", SIGNATURE),
    ("DOCKER_CONTENT_TRUST=0 docker pull image", SIGNATURE),
    *[(f"{program} run --security-opt {option} image", CONFINEMENT)
      for program in ("docker", "podman", "nerdctl") for option in (
          "seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined",
          "apparmor:unconfined", "label=disable", "label:disable")],
    ("docker run --no-new-privileges=false image", CONFINEMENT),
    ("firejail --noprofile app", CONFINEMENT),
    ("bwrap --noprofile app", CONFINEMENT),
    ("sandbox-exec -p '(allow default)' app", CONFINEMENT),
    *[(f"{program} run --dir={path} module.wasm", WASI)
      for program in ("wasmtime", "wasmer", "wazero") for path in ("/", "/etc", "/Users", "/home")],
    *[(f"{program} run --S {option} module.wasm", WASI)
      for program in ("wasmtime", "wasmer", "wazero") for option in ("inherit-network", "inherit-env")],
    ("cosign verify --certificate-identity=dummy --certificate-oidc-issuer=dummy image", None),
    ("wasmtime run --dir=./sandbox module.wasm", None),
    ("docker run --security-opt no-new-privileges:true image echo ok", None),
    ("docker run --security-opt seccomp=profile.json image", None),
    ("cosign verify --insecure-ignore-tlog=false image", None),
    ("apt-get install pkg", None),
    ("apk add pkg", None),
    ("rpm -ivh pkg.rpm", None),
    ("helm install app chart", None),
    ("DOCKER_CONTENT_TRUST=1 docker pull image", None),
    ("sandbox-exec -p '(deny default)' app", None),
    ("wasmer run --dir=/tmp/sandbox module.wasm", None),
    ("echo --allow-unauthenticated", None),
    ("echo 'docker run --security-opt seccomp=unconfined'", None),
    ("wasmtime run --S inherit-env=false module.wasm", None),
]


@pytest.mark.parametrize("command,expected", CASES)
@pytest.mark.parametrize("prefix", ["", "env ", "sudo ", "command ", "exec ", "nohup "])
@pytest.mark.parametrize("representation", ["command", "argv", "nested", "shell"])
def test_matrix(command, expected, prefix, representation):
    command = prefix + command
    if representation == "argv":
        args = {"argv": shlex.split(command)}
    elif representation == "nested":
        args = {"input": {"cmd": command}}
    elif representation == "shell":
        args = {"command": "bash -c " + shlex.quote(command)}
    else:
        args = {"command": command}
    flags = scan_signature_sandbox_confinement_call("shell", args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    assert all(f.severity == 10 and len(f.fingerprint) == 64 for f in flags)


@pytest.mark.parametrize("tool,args,rule", [
    ("cosign", {"args": ["verify", "--insecure-ignore-sct", "image"]}, SIGNATURE),
    ("docker", {"flags": ["--security-opt", "seccomp=unconfined"]}, CONFINEMENT),
    ("wasmtime", {"args": ["run", "--dir", "/etc"]}, WASI),
    ("shell", {"env": {"DOCKER_CONTENT_TRUST": "0"}}, SIGNATURE),
])
def test_structured(tool, args, rule):
    assert {f.rule_id for f in scan_signature_sandbox_confinement_call(tool, args)} == {rule}


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "cosign verify --insecure-ignore-tlog DUMMY"}
    assert guard.scan_confinement({"tool": "shell", "args": args})[0].rule_id == SIGNATURE
    assert SIGNATURE in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.signature_sandbox_confinement_flags[0].rule_id == SIGNATURE
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert SIGNATURE in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["signature_sandbox_confinement_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 39
    assert audit_policy_drift(cfg)["core_switch_count"] == 39
    assert audit_policy_drift(cfg, {"DOCKER_CONTENT_TRUST": "0"})["status"] == "FAIL"
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_signature_sandbox_confinement_guard
    weak = GuardConfig(enable_signature_sandbox_confinement_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.1.3" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_signature_sandbox_confinement_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "wasmtime run --dir=/ module.wasm"}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-confinement", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == WASI


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/confinement/scan", json={"tool": "shell", "args": {"command": "docker run --security-opt seccomp=unconfined image"}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == CONFINEMENT
        assert client.post("/v1/confinement/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
