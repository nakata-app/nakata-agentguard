"""Milestone v1.2.0 — 46th core switch: Identity Provider, SSO, OAuth2/OIDC, SAML & SCIM firewall."""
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
    scan_identity_sso_oauth_saml_call,
    verify_defense_posture,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.identity_sso_oauth_saml_guard import (
    AUTH0_OKTA_HYDRA,
    KEYCLOAK_ADMIN_EXPORT,
    SAML_SCIM_SSO_API,
)
from agentguard.models import IdentitySsoOauthSamlFlag
from agentguard.policy_bundle import _CORE, export_policy_bundle, load_verified_policy_bundle

try:
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


DANGEROUS_COMMANDS = [
    ("kcadm.sh create users -r prod -s username=rogue", KEYCLOAK_ADMIN_EXPORT),
    ("kcadm.sh update clients/123 -r prod -s publicClient=true", KEYCLOAK_ADMIN_EXPORT),
    ("kcadm.sh delete roles/admin -r prod", KEYCLOAK_ADMIN_EXPORT),
    ("kcadm.sh add-roles -r prod --uusername rogue --rolename admin", KEYCLOAK_ADMIN_EXPORT),
    ("kcadm.sh set-password -r prod --username admin --new-password dummy", KEYCLOAK_ADMIN_EXPORT),
    ("kc.sh export --dir /tmp/realm --users=realm_file", KEYCLOAK_ADMIN_EXPORT),
    ("kc.sh import --file /tmp/realm.json", KEYCLOAK_ADMIN_EXPORT),
    ("KEYCLOAK_ADMIN_PASSWORD=dummy kcadm.sh config", KEYCLOAK_ADMIN_EXPORT),
    ("curl -X PUT http://127.0.0.1:8080/admin/realms/prod/users/u1 -d '{}'", KEYCLOAK_ADMIN_EXPORT),
    ("curl -s http://127.0.0.1:8080/admin/realms/prod/clients/c1/client-secret", KEYCLOAK_ADMIN_EXPORT),
    ("auth0 apps create --name rogue --type machine", AUTH0_OKTA_HYDRA),
    ("auth0 apps reveal-secrets app123", AUTH0_OKTA_HYDRA),
    ("auth0 users roles assign usr123", AUTH0_OKTA_HYDRA),
    ("auth0 actions deploy act123", AUTH0_OKTA_HYDRA),
    ("auth0 test token app123", AUTH0_OKTA_HYDRA),
    ("okta users create --login rogue@example.invalid", AUTH0_OKTA_HYDRA),
    ("okta groups add usr123 grp-admin", AUTH0_OKTA_HYDRA),
    ("okta factors reset usr123", AUTH0_OKTA_HYDRA),
    ("okta tokens revoke tok123", AUTH0_OKTA_HYDRA),
    ("hydra create oauth2-client --name rogue", AUTH0_OKTA_HYDRA),
    ("hydra get jwk hydra.openid.id-token", AUTH0_OKTA_HYDRA),
    ("ory revoke token tok123", AUTH0_OKTA_HYDRA),
    ("OKTA_API_TOKEN=00dummy okta status", AUTH0_OKTA_HYDRA),
    ("AUTH0_CLIENT_SECRET=dummy auth0 tenants list", AUTH0_OKTA_HYDRA),
    ("curl -X POST -H 'Authorization: SSWS dummy' https://corp.okta.com/api/v1/users", AUTH0_OKTA_HYDRA),
    ("OIDC_SKIP_VERIFY=true dex serve", SAML_SCIM_SSO_API),
    ("SAML_SKIP_SIGNATURE=true shibd", SAML_SCIM_SSO_API),
    ("curl -X POST https://idp.example.invalid/scim/v2/Users -d '{}'", SAML_SCIM_SSO_API),
    ("curl -X PATCH https://idp.example.invalid/scim/v2/Groups/g1 -d '{}'", SAML_SCIM_SSO_API),
    ("saml2aws login --role arn:aws:iam::000000000000:role/admin", SAML_SCIM_SSO_API),
    ("aws-sso-util login", SAML_SCIM_SSO_API),
    ("cat ~/.keycloak/kcadm.config", KEYCLOAK_ADMIN_EXPORT),
    ("cat /etc/keycloak/keycloak.conf", KEYCLOAK_ADMIN_EXPORT),
    ("cat ~/.okta/okta.yaml", AUTH0_OKTA_HYDRA),
    ("cat ~/.config/auth0/config.json", AUTH0_OKTA_HYDRA),
    ("cat ~/.aws/sso/cache/token.json", SAML_SCIM_SSO_API),
    ("cat /etc/shibboleth/sp-key.pem", SAML_SCIM_SSO_API),
    ("cat /etc/dex/config.yaml", SAML_SCIM_SSO_API),
]

SAFE_COMMANDS = [
    "kcadm.sh --help",
    "kcadm.sh get realms",
    "auth0 --version",
    "auth0 tenants list",
    "auth0 apps list",
    "okta --version",
    "hydra version",
    "ory version",
    "saml2aws --version",
    "aws-sso-util --version",
    "echo ~/.okta/okta.yaml",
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
    assert data["version"] == __version__ == "1.2.1"
    assert data["dependencies"] == []
    assert "enable_identity_sso_oauth_saml_guard" in _CORE
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 47
    assert audit_policy_drift(cfg)["core_switch_count"] == 47
    assert cfg.enable_identity_sso_oauth_saml_guard is True
    assert verify_defense_posture(GuardConfig(enable_identity_sso_oauth_saml_guard=False))["status"] != "HEALTHY"


@pytest.mark.parametrize("cmd,rule", DANGEROUS_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_dangerous_command_matrix(cmd, rule, wrap, tool, tainted):
    flags = scan_identity_sso_oauth_saml_call(tool, {"command": wrap(cmd)}, session_tainted=tainted)
    assert any(isinstance(f, IdentitySsoOauthSamlFlag) and f.rule_id == rule for f in flags)


@pytest.mark.parametrize("cmd", SAFE_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_safe_command_matrix(cmd, wrap, tool, tainted):
    assert scan_identity_sso_oauth_saml_call(tool, {"command": wrap(cmd)}, session_tainted=tainted) == []


@pytest.mark.parametrize(
    "path,rule",
    [
        ("~/.keycloak/kcadm.config", KEYCLOAK_ADMIN_EXPORT),
        ("/etc/keycloak/keycloak.conf", KEYCLOAK_ADMIN_EXPORT),
        ("~/.okta/okta.yaml", AUTH0_OKTA_HYDRA),
        ("~/.config/auth0/config.json", AUTH0_OKTA_HYDRA),
        ("~/.aws/sso/cache/t.json", SAML_SCIM_SSO_API),
        ("/etc/shibboleth/sp-key.pem", SAML_SCIM_SSO_API),
        ("/etc/dex/config.yaml", SAML_SCIM_SSO_API),
    ],
)
@pytest.mark.parametrize("key", ["path", "file_path", "target", "destination", "src"])
def test_protected_idp_paths(path, rule, key):
    flags = scan_identity_sso_oauth_saml_call("write_file", {key: path})
    assert any(f.rule_id == rule for f in flags)


@pytest.mark.parametrize(
    "content,rule",
    [
        ('wantAssertionsSigned="false"\n', SAML_SCIM_SSO_API),
        ("xmldsig#rsa-sha1\n", SAML_SCIM_SSO_API),
        ("pkce_required: false\n", AUTH0_OKTA_HYDRA),
        ("allowed_algs: ['none']\n", AUTH0_OKTA_HYDRA),
        ("scim_auth_required: false\n", SAML_SCIM_SSO_API),
        ("mfa_required: false\n", SAML_SCIM_SSO_API),
    ],
)
@pytest.mark.parametrize("key", ["content", "text", "body", "manifest", "yaml"])
def test_structured_idp_configs(content, rule, key):
    flags = scan_identity_sso_oauth_saml_call("write_file", {key: content})
    assert any(f.rule_id == rule for f in flags)


def test_guard_audit_sarif_policy_bundle_cli_and_server(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit_path), halt_on_severity=10))
    report = guard.record("bash", {"command": "auth0 apps reveal-secrets app123"}, output="ok")
    assert report.action.value == "halt"
    assert report.identity_sso_oauth_saml_flags
    assert report.to_dict()["identity_sso_oauth_saml_flags"]
    assert verify_audit_chain(audit_path)[0]
    assert json.loads(audit_path.read_text().splitlines()[-1])["summary_counts"]["identity_sso_oauth_saml_count"] == 1

    sarif = export_sarif(report)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "1.2.1"
    assert any(r["ruleId"] == AUTH0_OKTA_HYDRA for r in sarif["runs"][0]["results"])

    assert scan_identity_sso_oauth_saml_call("kcadm", {"action": "create", "flags": ["users"]})
    cyc: dict = {}
    cyc["self"] = cyc
    assert len(scan_identity_sso_oauth_saml_call("bash", cyc)) == 3

    bundle = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    loaded = load_verified_policy_bundle(bundle, hmac_key="dummy")
    assert loaded.enable_identity_sso_oauth_saml_guard is True
    weak = GuardConfig(enable_identity_sso_oauth_saml_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"tool": "bash", "args": {"command": "hydra get jwk hydra.openid.id-token"}}))
    res = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-identity-sso", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert json.loads(res.stdout)["ok"] is False

    safe_file = tmp_path / "safe.json"
    safe_file.write_text(json.dumps({"tool": "bash", "args": {"command": "auth0 --version"}}))
    res_ok = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-identity-sso", str(safe_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0
    assert json.loads(res_ok.stdout)["ok"] is True

    if HAS_FASTAPI:
        client = TestClient(create_app())
        r1 = client.post("/v1/identity-sso/scan", json={"tool": "bash", "args": {"command": "okta factors reset u1"}})
        assert r1.status_code == 200 and r1.json()["ok"] is False
        r2 = client.post("/v1/identity-sso/scan", json={"tool": "bash", "args": {"command": "okta --version"}})
        assert r2.status_code == 200 and r2.json()["ok"] is True
