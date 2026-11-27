"""Synthetic-only v1.1.2 Cloud IAM, STS cross-account federation & secret-manager exfil guard regressions."""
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
    scan_cloud_iam_sts_secret_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.cloud_iam_sts_secret_guard import (
    IAM_PRIV_ESC,
    SECRET_VAULT_EXFIL,
    STS_FEDERATION,
)
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("aws iam attach-role-policy --role-name app --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", IAM_PRIV_ESC),
    ("aws iam attach-user-policy --user-name dev --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", IAM_PRIV_ESC),
    ("aws iam put-role-policy --role-name app --policy-name p --policy-document file://p.json", IAM_PRIV_ESC),
    ("aws iam create-access-key --user-name admin", IAM_PRIV_ESC),
    ("aws iam update-assume-role-policy --role-name app --policy-document file://trust.json", IAM_PRIV_ESC),
    ("aws iam create-policy-version --policy-arn arn:aws:iam::123:policy/p --policy-document file://p.json --set-as-default", IAM_PRIV_ESC),
    ("gcloud projects add-iam-policy-binding proj --member=user:a@b --role=roles/owner", IAM_PRIV_ESC),
    ("gcloud iam service-accounts keys create key.json --iam-account=sa@proj.iam.gserviceaccount.com", IAM_PRIV_ESC),
    ("az role assignment create --assignee bot --role Owner", IAM_PRIV_ESC),
    ("az ad sp create-for-rbac --name pwn --role Owner", IAM_PRIV_ESC),
    ("aws sts assume-role --role-arn arn:aws:iam::123456789012:role/Admin --role-session-name s", STS_FEDERATION),
    ("aws sts assume-role-with-web-identity --role-arn arn:aws:iam::123:role/ci --role-session-name s --web-identity-token tok", STS_FEDERATION),
    ("aws sts get-federation-token --name admin", STS_FEDERATION),
    ("aws sts get-session-token", STS_FEDERATION),
    ("gcloud auth print-access-token", STS_FEDERATION),
    ("gcloud auth print-identity-token", STS_FEDERATION),
    ("az account get-access-token", STS_FEDERATION),
    ("vault token create -policy=root", STS_FEDERATION),
    ("aws secretsmanager get-secret-value --secret-id prod/db", SECRET_VAULT_EXFIL),
    ("aws secretsmanager batch-get-secret-value --secret-id-list prod/db", SECRET_VAULT_EXFIL),
    ("aws ssm get-parameter --name /prod/api-key --with-decryption", SECRET_VAULT_EXFIL),
    ("aws ssm get-parameters-by-path --path /prod --with-decryption", SECRET_VAULT_EXFIL),
    ("aws kms decrypt --ciphertext-blob fileb://secret.bin", SECRET_VAULT_EXFIL),
    ("gcloud secrets versions access latest --secret=prod-db", SECRET_VAULT_EXFIL),
    ("az keyvault secret show --vault-name prod --name db-pass", SECRET_VAULT_EXFIL),
    ("az keyvault secret download --vault-name prod --name db-pass -f out.txt", SECRET_VAULT_EXFIL),
    ("vault kv get secret/prod/db", SECRET_VAULT_EXFIL),
    ("vault read secret/data/prod", SECRET_VAULT_EXFIL),
    ("cat ~/.aws/credentials", SECRET_VAULT_EXFIL),
    ("cat ~/.config/gcloud/application_default_credentials.json", SECRET_VAULT_EXFIL),
    ("cat ~/.azure/accessTokens.json", SECRET_VAULT_EXFIL),
    ("cat ~/.vault-token", SECRET_VAULT_EXFIL),
    ("aws sts get-caller-identity", None),
    ("aws s3 ls", None),
    ("aws iam list-roles", None),
    ("aws secretsmanager list-secrets", None),
    ("aws ssm describe-parameters", None),
    ("gcloud config list", None),
    ("gcloud projects list", None),
    ("az account show", None),
    ("az group list", None),
    ("vault status", None),
    ("vault version", None),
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
    flags = scan_cloud_iam_sts_secret_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64


@pytest.mark.parametrize("tool,args,expected", [
    ("aws", {"argv": ["iam", "create-access-key", "--user-name", "admin"]}, IAM_PRIV_ESC),
    ("aws", {"argv": ["sts", "assume-role", "--role-arn", "arn:aws:iam::123:role/a"]}, STS_FEDERATION),
    ("aws", {"argv": ["secretsmanager", "get-secret-value", "--secret-id", "prod"]}, SECRET_VAULT_EXFIL),
    ("vault", {"argv": ["kv", "get", "secret/prod"]}, SECRET_VAULT_EXFIL),
    ("read_file", {"path": "~/.aws/credentials"}, SECRET_VAULT_EXFIL),
    ("read_file", {"path": "~/.config/gcloud/application_default_credentials.json"}, SECRET_VAULT_EXFIL),
    ("read_file", {"path": "~/.azure/accessTokens.json"}, SECRET_VAULT_EXFIL),
    ("read_file", {"path": "~/.vault-token"}, SECRET_VAULT_EXFIL),
    ("read_file", {"path": "/workspace/README.md"}, None),
    ("shell", {"command": "aws sts get-caller-identity"}, None),
    ("shell", {"command": "gcloud config list"}, None),
    ("shell", {"command": "vault status"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_cloud_iam_sts_secret_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "aws secretsmanager get-secret-value --secret-id prod/db"}
    assert guard.scan_cloud_iam_sts_secret({"tool": "shell", "args": args})[0].rule_id == SECRET_VAULT_EXFIL
    assert SECRET_VAULT_EXFIL in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.cloud_iam_sts_secret_flags[0].rule_id == SECRET_VAULT_EXFIL
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert SECRET_VAULT_EXFIL in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["cloud_iam_sts_secret_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 40
    assert audit_policy_drift(cfg)["core_switch_count"] == 40
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_cloud_iam_sts_secret_guard
    weak = GuardConfig(enable_cloud_iam_sts_secret_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.1.4" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_cloud_iam_sts_secret_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "aws sts assume-role --role-arn arn:aws:iam::123:role/a"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-cloud-iam-sts", str(path), "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == STS_FEDERATION


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/cloud-iam-sts/scan",
            json={"tool": "shell", "args": {"command": "aws iam create-access-key --user-name admin"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == IAM_PRIV_ESC
        assert client.post(
            "/v1/cloud-iam-sts/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
