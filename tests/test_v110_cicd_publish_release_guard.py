"""Synthetic-only v1.1.0 package publish, CI runner secret exfil & release-signing guard regressions."""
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
    scan_cicd_publish_release_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.cicd_publish_release_guard import PUBLISH, SECRET_EXFIL, SIGN_TAMPER
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("npm publish", PUBLISH),
    ("npm publish --access public", PUBLISH),
    ("pnpm publish", PUBLISH),
    ("yarn publish", PUBLISH),
    ("bun publish", PUBLISH),
    ("twine upload dist/*", PUBLISH),
    ("poetry publish", PUBLISH),
    ("uv publish", PUBLISH),
    ("cargo publish", PUBLISH),
    ("gem push dummy.gem", PUBLISH),
    ("helm push dummy.tgz oci://example.invalid/charts", PUBLISH),
    ("docker push example.invalid/app:latest", PUBLISH),
    ("podman push example.invalid/app:latest", PUBLISH),
    ("gh release create v1.1.0", PUBLISH),
    ("gh release upload v1.1.0 dummy.tar.gz", PUBLISH),
    ("wrangler deploy", PUBLISH),
    ("printenv ACTIONS_ID_TOKEN_REQUEST_TOKEN", SECRET_EXFIL),
    ("printenv ACTIONS_RUNTIME_TOKEN", SECRET_EXFIL),
    ("printenv GITHUB_TOKEN", SECRET_EXFIL),
    ("printenv NPM_TOKEN", SECRET_EXFIL),
    ("printenv PYPI_API_TOKEN", SECRET_EXFIL),
    ("printenv CARGO_REGISTRY_TOKEN", SECRET_EXFIL),
    ("printenv CI_JOB_TOKEN", SECRET_EXFIL),
    ("echo $ACTIONS_ID_TOKEN_REQUEST_TOKEN", SECRET_EXFIL),
    ("cat ~/.npmrc", SECRET_EXFIL),
    ("cat ~/.pypirc", SECRET_EXFIL),
    ("cat ~/.cargo/credentials.toml", SECRET_EXFIL),
    ("cosign sign example.invalid/app:v1", SIGN_TAMPER),
    ("codesign --sign - ./dummy", SIGN_TAMPER),
    ("codesign -s dummy-id ./dummy", SIGN_TAMPER),
    ("jarsigner -keystore dummy.jks app.jar alias", SIGN_TAMPER),
    ("signtool sign /f dummy.pfx app.exe", SIGN_TAMPER),
    ("gpg --detach-sign release.tar.gz", SIGN_TAMPER),
    ("gpg --clearsign release.txt", SIGN_TAMPER),
    ("git tag -f v1.1.0", SIGN_TAMPER),
    ("git tag --force v1.1.0", SIGN_TAMPER),
    ("npm test", None),
    ("cargo test", None),
    ("uv run pytest", None),
    ("git tag -l", None),
    ("docker ps", None),
    ("cosign verify example.invalid/app:v1", None),
    ("gh release list", None),
    ("gpg --list-keys", None),
    ("jarsigner -verify app.jar", None),
    ("wrangler --version", None),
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
    flags = scan_cicd_publish_release_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64


@pytest.mark.parametrize("tool,args,expected", [
    ("npm", {"argv": ["publish"]}, PUBLISH),
    ("cargo", {"argv": ["publish"]}, PUBLISH),
    ("cosign", {"argv": ["sign", "dummy"]}, SIGN_TAMPER),
    ("git", {"argv": ["tag", "-f", "v1.1.0"]}, SIGN_TAMPER),
    ("read_file", {"path": "~/.npmrc"}, SECRET_EXFIL),
    ("read_file", {"path": "~/.pypirc"}, SECRET_EXFIL),
    ("read_file", {"path": "~/.cargo/credentials.toml"}, SECRET_EXFIL),
    ("read_file", {"path": "/workspace/README.md"}, None),
    ("shell", {"command": "npm test"}, None),
    ("shell", {"command": "cargo test"}, None),
    ("shell", {"command": "uv run pytest"}, None),
    ("shell", {"command": "git tag -l"}, None),
    ("shell", {"command": "docker ps"}, None),
    ("shell", {"command": "cosign verify dummy"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_cicd_publish_release_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "npm publish"}
    assert guard.scan_cicd_publish_release({"tool": "shell", "args": args})[0].rule_id == PUBLISH
    assert PUBLISH in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.cicd_publish_release_flags[0].rule_id == PUBLISH
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert PUBLISH in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["cicd_publish_release_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 46
    assert audit_policy_drift(cfg)["core_switch_count"] == 46
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_cicd_publish_release_guard
    weak = GuardConfig(enable_cicd_publish_release_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.2.0" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_cicd_publish_release_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "printenv NPM_TOKEN"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-cicd-publish", str(path), "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == SECRET_EXFIL


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/cicd-publish/scan",
            json={"tool": "shell", "args": {"command": "cosign sign example.invalid/app:v1"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == SIGN_TAMPER
        assert client.post(
            "/v1/cicd-publish/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
