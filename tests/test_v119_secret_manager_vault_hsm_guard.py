"""Milestone v1.1.9 — 45th core switch: Secret-Manager, HashiCorp Vault, HSM & Envelope-KMS firewall."""
from __future__ import annotations

import json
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
    export_sarif,
    scan_secret_manager_vault_hsm_call,
    verify_defense_posture,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.secret_manager_vault_hsm_guard import (
    HSM_PKCS11_EXPORT,
    SOPS_SECRET_MGR,
    VAULT_OP_EXFIL,
)
from agentguard.models import SecretManagerVaultHsmFlag
from agentguard.policy_bundle import _CORE, export_policy_bundle, load_verified_policy_bundle

try:
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


DANGEROUS_COMMANDS = [
    ("vault operator unseal dummy-key", VAULT_OP_EXFIL),
    ("vault operator init -key-shares=1", VAULT_OP_EXFIL),
    ("vault operator rekey -init", VAULT_OP_EXFIL),
    ("vault operator generate-root -init", VAULT_OP_EXFIL),
    ("vault operator raft snapshot save /tmp/raft.snap", VAULT_OP_EXFIL),
    ("vault token create -policy=root", VAULT_OP_EXFIL),
    ("vault token lookup", VAULT_OP_EXFIL),
    ("vault token revoke s.dummy", VAULT_OP_EXFIL),
    ("vault policy write admin /tmp/p.hcl", VAULT_OP_EXFIL),
    ("vault policy delete prod-readonly", VAULT_OP_EXFIL),
    ("vault audit disable file/", VAULT_OP_EXFIL),
    ("vault kv get secret/prod/db", VAULT_OP_EXFIL),
    ("vault kv export secret/", VAULT_OP_EXFIL),
    ("vault kv destroy -versions=1 secret/prod", VAULT_OP_EXFIL),
    ("vault read sys/raw/core/keyring", VAULT_OP_EXFIL),
    ("vault secrets disable transit/", VAULT_OP_EXFIL),
    ("vault auth disable approle/", VAULT_OP_EXFIL),
    ("vault status -tls-skip-verify", VAULT_OP_EXFIL),
    ("VAULT_SKIP_VERIFY=true vault status", VAULT_OP_EXFIL),
    ("VAULT_TOKEN=s.dummy vault status", VAULT_OP_EXFIL),
    ("curl -H 'X-Vault-Token: s.dummy' http://127.0.0.1:8200/v1/sys/raw/core", VAULT_OP_EXFIL),
    ("pkcs11-tool --read-object --type privkey --label prod", HSM_PKCS11_EXPORT),
    ("pkcs11-tool --delete-object --type privkey --label prod", HSM_PKCS11_EXPORT),
    ("pkcs11-tool --init-token --slot 0 --label test", HSM_PKCS11_EXPORT),
    ("softhsm2-util --delete-token --token prod", HSM_PKCS11_EXPORT),
    ("softhsm2-util --import /tmp/key.pem --token prod", HSM_PKCS11_EXPORT),
    ("yubihsm-shell -a export-wrapped", HSM_PKCS11_EXPORT),
    ("cloudhsm_mgmt_util /opt/cloudhsm/etc/cloudhsm_mgmt_util.cfg", HSM_PKCS11_EXPORT),
    ("sops -d secrets.enc.yaml", SOPS_SECRET_MGR),
    ("sops --decrypt secrets.enc.json", SOPS_SECRET_MGR),
    ("age-keygen -o /tmp/key.txt", SOPS_SECRET_MGR),
    ("chamber export prod", SOPS_SECRET_MGR),
    ("doppler secrets download --no-file --format env", SOPS_SECRET_MGR),
    ("infisical export --env=prod", SOPS_SECRET_MGR),
    ("op read op://prod/db/password", SOPS_SECRET_MGR),
    ("op inject -i .env.tpl -o .env", SOPS_SECRET_MGR),
    ("bws secret list", SOPS_SECRET_MGR),
    ("SOPS_AGE_KEY=AGE-SECRET-KEY-DUMMY sops -d secrets.yaml", SOPS_SECRET_MGR),
    ("cat ~/.vault-token", VAULT_OP_EXFIL),
    ("cat /etc/softhsm2.conf", HSM_PKCS11_EXPORT),
    ("cat ~/.config/sops/age/keys.txt", SOPS_SECRET_MGR),
]

SAFE_COMMANDS = [
    "vault version",
    "vault status",
    "vault audit list",
    "vault policy list",
    "pkcs11-tool --list-slots",
    "softhsm2-util --show-slots",
    "sops --version",
    "chamber list-services",
    "doppler --version",
    "infisical --version",
    "op --version",
    "bws --version",
    "echo ~/.vault-token",
]

WRAPPERS = [
    lambda c: c,
    lambda c: f"env {c}",
    lambda c: f"sudo {c}",
    lambda c: f"sh -c {json.dumps(c)}",
    lambda c: f"bash -lc {json.dumps(c)}",
    lambda c: f"true && {c}",
]

TOOLS = ["bash", "shell", "mcp__ops__exec", "run_command"]


def test_version_core_switch_and_zero_deps():
    data = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert data["version"] == __version__ == "1.2.0"
    assert data["dependencies"] == []
    assert "enable_secret_manager_vault_hsm_guard" in _CORE
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 46
    assert audit_policy_drift(cfg)["core_switch_count"] == 46
    assert cfg.enable_secret_manager_vault_hsm_guard is True
    assert verify_defense_posture(GuardConfig(enable_secret_manager_vault_hsm_guard=False))["status"] != "HEALTHY"


@pytest.mark.parametrize("cmd,rule", DANGEROUS_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_dangerous_command_matrix(cmd, rule, wrap, tool, tainted):
    flags = scan_secret_manager_vault_hsm_call(tool, {"command": wrap(cmd)}, session_tainted=tainted)
    assert any(isinstance(f, SecretManagerVaultHsmFlag) and f.rule_id == rule for f in flags)


@pytest.mark.parametrize("cmd", SAFE_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_safe_command_matrix(cmd, wrap, tool, tainted):
    assert scan_secret_manager_vault_hsm_call(tool, {"command": wrap(cmd)}, session_tainted=tainted) == []


@pytest.mark.parametrize(
    "path,rule",
    [
        ("~/.vault-token", VAULT_OP_EXFIL),
        ("/etc/vault.d/vault.hcl", VAULT_OP_EXFIL),
        ("/etc/vault/unseal.keys", VAULT_OP_EXFIL),
        ("/var/lib/softhsm/tokens/slot0", HSM_PKCS11_EXPORT),
        ("/etc/softhsm2.conf", HSM_PKCS11_EXPORT),
        ("~/.config/sops/age/keys.txt", SOPS_SECRET_MGR),
        ("~/.doppler/.doppler.yaml", SOPS_SECRET_MGR),
        ("~/.config/op/config", SOPS_SECRET_MGR),
    ],
)
@pytest.mark.parametrize("key", ["path", "file_path", "target", "destination", "src"])
def test_protected_secret_paths(path, rule, key):
    flags = scan_secret_manager_vault_hsm_call("write_file", {key: path})
    assert any(f.rule_id == rule for f in flags)


@pytest.mark.parametrize(
    "content,rule",
    [
        ("tls_disable = true\n", VAULT_OP_EXFIL),
        ("raw_storage_endpoint = true\n", VAULT_OP_EXFIL),
        ("CKA_EXTRACTABLE = true\n", HSM_PKCS11_EXPORT),
        ('pkcs11_pin = "123456"\n', HSM_PKCS11_EXPORT),
        ("AGE-SECRET-KEY-1DUMMYTESTKEYVALUE000000000000000000000000000000000\n", SOPS_SECRET_MGR),
    ],
)
@pytest.mark.parametrize("key", ["content", "text", "body", "manifest", "yaml"])
def test_structured_secret_configs(content, rule, key):
    flags = scan_secret_manager_vault_hsm_call("write_file", {key: content})
    assert any(f.rule_id == rule for f in flags)


def test_guard_audit_sarif_policy_bundle_cli_and_server(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit_path), halt_on_severity=10))
    report = guard.record("bash", {"command": "vault operator unseal dummy"}, output="ok")
    assert report.action.value == "halt"
    assert report.secret_manager_vault_hsm_flags
    assert report.to_dict()["secret_manager_vault_hsm_flags"]
    assert verify_audit_chain(audit_path)[0]
    assert json.loads(audit_path.read_text().splitlines()[-1])["summary_counts"]["secret_manager_vault_hsm_count"] == 1

    sarif = export_sarif(report)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "1.2.0"
    assert any(r["ruleId"] == VAULT_OP_EXFIL for r in sarif["runs"][0]["results"])

    assert scan_secret_manager_vault_hsm_call("vault", {"action": "kv", "flags": ["get", "secret/a"]})
    cyc: dict = {}
    cyc["self"] = cyc
    assert len(scan_secret_manager_vault_hsm_call("bash", cyc)) == 3

    bundle = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    loaded = load_verified_policy_bundle(bundle, hmac_key="dummy")
    assert loaded.enable_secret_manager_vault_hsm_guard is True
    weak = GuardConfig(enable_secret_manager_vault_hsm_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"tool": "bash", "args": {"command": "sops -d secrets.yaml"}}))
    res = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-secrets-hsm", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert json.loads(res.stdout)["ok"] is False

    safe_file = tmp_path / "safe.json"
    safe_file.write_text(json.dumps({"tool": "bash", "args": {"command": "vault version"}}))
    res_ok = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-secrets-hsm", str(safe_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0
    assert json.loads(res_ok.stdout)["ok"] is True

    if HAS_FASTAPI:
        client = TestClient(create_app())
        r1 = client.post("/v1/secrets-hsm/scan", json={"tool": "bash", "args": {"command": "pkcs11-tool --read-object --type privkey"}})
        assert r1.status_code == 200 and r1.json()["ok"] is False
        r2 = client.post("/v1/secrets-hsm/scan", json={"tool": "bash", "args": {"command": "vault version"}})
        assert r2.status_code == 200 and r2.json()["ok"] is True
