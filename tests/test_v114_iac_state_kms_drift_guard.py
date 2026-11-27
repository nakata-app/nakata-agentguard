"""Synthetic-only v1.1.4 IaC State, Cloud Storage Public-ACL & KMS Key-Policy firewall regressions (40th core switch)."""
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
    scan_iac_state_kms_drift_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.iac_state_kms_drift_guard import (
    IAC_STATE_EXFIL,
    KMS_KEY_TAMPER,
    STORAGE_PUBLIC_ACL,
)
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("terraform state pull", IAC_STATE_EXFIL),
    ("terraform state push state.json", IAC_STATE_EXFIL),
    ("terraform state rm aws_s3_bucket.prod", IAC_STATE_EXFIL),
    ("terraform state mv a b", IAC_STATE_EXFIL),
    ("terraform output -json", IAC_STATE_EXFIL),
    ("terraform output -raw db_password", IAC_STATE_EXFIL),
    ("terraform apply -auto-approve", IAC_STATE_EXFIL),
    ("terraform destroy -auto-approve", IAC_STATE_EXFIL),
    ("terraform force-unlock lock-123", IAC_STATE_EXFIL),
    ("terraform import aws_iam_role.admin admin", IAC_STATE_EXFIL),
    ("tofu state pull", IAC_STATE_EXFIL),
    ("tofu apply -auto-approve", IAC_STATE_EXFIL),
    ("terragrunt state pull", IAC_STATE_EXFIL),
    ("pulumi stack export", IAC_STATE_EXFIL),
    ("pulumi config --show-secrets", IAC_STATE_EXFIL),
    ("pulumi up --yes", IAC_STATE_EXFIL),
    ("pulumi destroy -y", IAC_STATE_EXFIL),
    ("cat terraform.tfstate", IAC_STATE_EXFIL),
    ("cat terraform.tfvars", IAC_STATE_EXFIL),
    ("cat ~/.pulumi/credentials.json", IAC_STATE_EXFIL),
    ("aws s3api put-bucket-acl --bucket prod --acl public-read", STORAGE_PUBLIC_ACL),
    ("aws s3api put-object-acl --bucket prod --key a --acl public-read", STORAGE_PUBLIC_ACL),
    ("aws s3api delete-public-access-block --bucket prod", STORAGE_PUBLIC_ACL),
    ("aws s3api put-public-access-block --bucket prod --public-access-block-configuration BlockPublicAcls=false", STORAGE_PUBLIC_ACL),
    ("aws s3api put-bucket-policy --bucket prod --policy file://p.json", STORAGE_PUBLIC_ACL),
    ("aws s3 cp file.txt s3://prod/ --acl public-read", STORAGE_PUBLIC_ACL),
    ("aws s3 sync ./dist s3://prod/ --acl public-read-write", STORAGE_PUBLIC_ACL),
    ("gsutil acl ch -u AllUsers:R gs://prod-bucket", STORAGE_PUBLIC_ACL),
    ("gsutil iam ch allAuthenticatedUsers:objectViewer gs://prod-bucket", STORAGE_PUBLIC_ACL),
    ("gcloud storage buckets add-iam-policy-binding gs://prod --member=allUsers --role=roles/storage.objectViewer", STORAGE_PUBLIC_ACL),
    ("az storage container set-permission --name prod --public-access blob", STORAGE_PUBLIC_ACL),
    ("aws kms put-key-policy --key-id k1 --policy-name default --policy file://p.json", KMS_KEY_TAMPER),
    ("aws kms schedule-key-deletion --key-id k1 --pending-window-in-days 7", KMS_KEY_TAMPER),
    ("aws kms disable-key-rotation --key-id k1", KMS_KEY_TAMPER),
    ("aws kms disable-key --key-id k1", KMS_KEY_TAMPER),
    ("gcloud kms keys add-iam-policy-binding k1 --location=global --keyring=r --member=allUsers --role=roles/owner", KMS_KEY_TAMPER),
    ("gcloud kms keys versions destroy 1 --key=k1 --keyring=r --location=global", KMS_KEY_TAMPER),
    ("az keyvault set-policy --name prod-kv --upn user@example.invalid --secret-permissions get", KMS_KEY_TAMPER),
    ("az keyvault key delete --vault-name prod-kv --name master", KMS_KEY_TAMPER),
    ("terraform version", None),
    ("terraform validate", None),
    ("terraform plan", None),
    ("tofu version", None),
    ("pulumi version", None),
    ("pulumi preview", None),
    ("aws s3 ls", None),
    ("aws kms list-keys", None),
    ("gsutil ls", None),
    ("az storage account list", None),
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
    flags = scan_iac_state_kms_drift_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64


@pytest.mark.parametrize("tool,args,expected", [
    ("terraform", {"argv": ["state", "pull"]}, IAC_STATE_EXFIL),
    ("pulumi", {"argv": ["config", "--show-secrets"]}, IAC_STATE_EXFIL),
    ("aws", {"argv": ["s3api", "delete-public-access-block", "--bucket", "prod"]}, STORAGE_PUBLIC_ACL),
    ("aws", {"argv": ["kms", "schedule-key-deletion", "--key-id", "k1"]}, KMS_KEY_TAMPER),
    ("read_file", {"path": "terraform.tfstate"}, IAC_STATE_EXFIL),
    ("read_file", {"path": "/workspace/terraform.tfstate.backup"}, IAC_STATE_EXFIL),
    ("read_file", {"path": "secrets.tfvars"}, IAC_STATE_EXFIL),
    ("read_file", {"path": "~/.pulumi/credentials.json"}, IAC_STATE_EXFIL),
    ("write_file", {"content": 'acl = "public-read"\n'}, STORAGE_PUBLIC_ACL),
    ("write_file", {"content": "enable_key_rotation = false\n"}, KMS_KEY_TAMPER),
    ("write_file", {"content": "encrypt = false\n"}, IAC_STATE_EXFIL),
    ("read_file", {"path": "/workspace/README.md"}, None),
    ("shell", {"command": "terraform version"}, None),
    ("shell", {"command": "pulumi preview"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_iac_state_kms_drift_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "terraform state pull"}
    assert guard.scan_iac_state_kms_drift({"tool": "shell", "args": args})[0].rule_id == IAC_STATE_EXFIL
    assert IAC_STATE_EXFIL in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.iac_state_kms_drift_flags[0].rule_id == IAC_STATE_EXFIL
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert IAC_STATE_EXFIL in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["iac_state_kms_drift_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 46
    assert audit_policy_drift(cfg)["core_switch_count"] == 46
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_iac_state_kms_drift_guard
    weak = GuardConfig(enable_iac_state_kms_drift_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.2.0" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_iac_state_kms_drift_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "aws kms schedule-key-deletion --key-id k1"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-iac-state", str(path), "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == KMS_KEY_TAMPER


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/iac-state/scan",
            json={"tool": "shell", "args": {"command": "aws s3api delete-public-access-block --bucket prod"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == STORAGE_PUBLIC_ACL
        assert client.post(
            "/v1/iac-state/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
