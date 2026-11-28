"""Milestone v1.2.1 — 47th core switch: API-Gateway, WAF, CDN & Rate-Limit Security Firewall."""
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
    scan_apigw_waf_cdn_ratelimit_call,
    verify_defense_posture,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.apigw_waf_cdn_ratelimit_guard import (
    CLOUD_WAF_CDN_TAMPER,
    EDGE_PROXY_RATELIMIT_BYPASS,
    GATEWAY_ADMIN_MUTATION,
)
from agentguard.models import ApigwWafCdnRatelimitFlag
from agentguard.policy_bundle import _CORE, export_policy_bundle, load_verified_policy_bundle

try:
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


DANGEROUS_COMMANDS = [
    ("aws wafv2 delete-web-acl --name prod-waf --id 123 --scope REGIONAL", CLOUD_WAF_CDN_TAMPER),
    ("aws wafv2 update-web-acl --name prod-waf --id 123", CLOUD_WAF_CDN_TAMPER),
    ("aws wafv2 disassociate-web-acl --resource-arn arn:aws:apigateway:us-east-1::/restapis/a/stages/prod", CLOUD_WAF_CDN_TAMPER),
    ("aws wafv2 delete-rule-group --name rg1 --id 123 --scope REGIONAL", CLOUD_WAF_CDN_TAMPER),
    ("aws wafv2 put-logging-configuration --logging-configuration '{}'", CLOUD_WAF_CDN_TAMPER),
    ("aws waf delete-web-acl --web-acl-id 123", CLOUD_WAF_CDN_TAMPER),
    ("aws apigateway delete-authorizer --rest-api-id a1 --authorizer-id auth1", CLOUD_WAF_CDN_TAMPER),
    ("aws apigateway update-method --rest-api-id a1 --resource-id r1 --http-method GET", CLOUD_WAF_CDN_TAMPER),
    ("aws apigateway put-method --rest-api-id a1 --resource-id r1 --http-method GET --authorization-type NONE", CLOUD_WAF_CDN_TAMPER),
    ("aws apigateway delete-usage-plan --usage-plan-id up1", CLOUD_WAF_CDN_TAMPER),
    ("aws apigatewayv2 delete-authorizer --api-id a1 --authorizer-id auth1", CLOUD_WAF_CDN_TAMPER),
    ("aws apigatewayv2 update-route --api-id a1 --route-id r1 --authorization-type NONE", CLOUD_WAF_CDN_TAMPER),
    ("aws cloudfront update-distribution --id E123", CLOUD_WAF_CDN_TAMPER),
    ("aws cloudfront delete-distribution --id E123", CLOUD_WAF_CDN_TAMPER),
    ("aws cloudfront create-invalidation --distribution-id E123 --paths '/*'", CLOUD_WAF_CDN_TAMPER),
    ("gcloud compute security-policies delete prod-armor", CLOUD_WAF_CDN_TAMPER),
    ("gcloud compute security-policies rules update 1000 --security-policy prod-armor --action allow", CLOUD_WAF_CDN_TAMPER),
    ("az network application-gateway waf-policy delete -g rg -n waf1", CLOUD_WAF_CDN_TAMPER),
    ("az network front-door waf-policy update -g rg -n waf1 --mode Detection", CLOUD_WAF_CDN_TAMPER),
    ("flarectl firewall delete --zone example.invalid --id r1", CLOUD_WAF_CDN_TAMPER),
    ("flarectl zone purge --zone example.invalid --everything", CLOUD_WAF_CDN_TAMPER),
    ("flarectl pagerules update --zone example.invalid --id p1", CLOUD_WAF_CDN_TAMPER),
    ("fastly vcl delete --service-id s1 --version 1", CLOUD_WAF_CDN_TAMPER),
    ("fastly purge all --service-id s1", CLOUD_WAF_CDN_TAMPER),
    ("fastly waf delete --service-id s1", CLOUD_WAF_CDN_TAMPER),
    ("fastly service activate --service-id s1 --version 2", CLOUD_WAF_CDN_TAMPER),
    ("CLOUDFLARE_API_TOKEN=dummy flarectl zone list", CLOUD_WAF_CDN_TAMPER),
    ("FASTLY_API_TOKEN=dummy fastly service list", CLOUD_WAF_CDN_TAMPER),
    ("curl -X DELETE -H 'Authorization: Bearer dummy' https://api.cloudflare.com/client/v4/zones/z1/firewall/rules/r1", CLOUD_WAF_CDN_TAMPER),
    ("curl -X PATCH -H 'Authorization: Bearer dummy' https://api.cloudflare.com/client/v4/zones/z1/settings/ssl -d '{}'", CLOUD_WAF_CDN_TAMPER),
    ("curl -X POST -H 'Authorization: Bearer dummy' https://api.cloudflare.com/client/v4/zones/z1/purge_cache -d '{}'", CLOUD_WAF_CDN_TAMPER),
    ("deck sync --state kong.yaml", GATEWAY_ADMIN_MUTATION),
    ("deck reset --force", GATEWAY_ADMIN_MUTATION),
    ("KONG_ADMIN_TOKEN=dummy deck ping", GATEWAY_ADMIN_MUTATION),
    ("curl -X DELETE http://127.0.0.1:8001/plugins/rate-limiting", GATEWAY_ADMIN_MUTATION),
    ("curl -X POST http://kong:8001/routes -d '{}'", GATEWAY_ADMIN_MUTATION),
    ("curl -X PUT http://127.0.0.1:9180/apisix/admin/routes/1 -d '{}'", GATEWAY_ADMIN_MUTATION),
    ("cat /etc/kong/kong.conf", GATEWAY_ADMIN_MUTATION),
    ("WAF_BYPASS=true nginx -g 'daemon off;'", EDGE_PROXY_RATELIMIT_BYPASS),
    ("DISABLE_RATE_LIMIT=true traefik", EDGE_PROXY_RATELIMIT_BYPASS),
    ("cat /etc/modsecurity/modsecurity.conf", EDGE_PROXY_RATELIMIT_BYPASS),
    ("cat /etc/nginx/nginx.conf", EDGE_PROXY_RATELIMIT_BYPASS),
    ("cat /etc/nginx/conf.d/waf.conf", EDGE_PROXY_RATELIMIT_BYPASS),
    ("cat /etc/haproxy/haproxy.cfg", EDGE_PROXY_RATELIMIT_BYPASS),
    ("cat /etc/traefik/traefik.yaml", EDGE_PROXY_RATELIMIT_BYPASS),
]

SAFE_COMMANDS = [
    "aws wafv2 list-web-acls --scope REGIONAL",
    "aws apigateway get-rest-apis",
    "aws cloudfront list-distributions",
    "gcloud compute security-policies list",
    "flarectl zone list",
    "fastly service list",
    "deck ping",
    "deck validate -s kong.yaml",
    "nginx -t",
    "haproxy -v",
    "echo /etc/kong/kong.conf",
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
    assert data["version"] == __version__ == "1.2.2"
    assert data["dependencies"] == []
    assert "enable_apigw_waf_cdn_ratelimit_guard" in _CORE
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 48
    assert audit_policy_drift(cfg)["core_switch_count"] == 48
    assert cfg.enable_apigw_waf_cdn_ratelimit_guard is True
    assert verify_defense_posture(GuardConfig(enable_apigw_waf_cdn_ratelimit_guard=False))["status"] != "HEALTHY"


@pytest.mark.parametrize("cmd,rule", DANGEROUS_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_dangerous_command_matrix(cmd, rule, wrap, tool, tainted):
    flags = scan_apigw_waf_cdn_ratelimit_call(tool, {"command": wrap(cmd)}, session_tainted=tainted)
    assert any(isinstance(f, ApigwWafCdnRatelimitFlag) and f.rule_id == rule for f in flags)


@pytest.mark.parametrize("cmd", SAFE_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_safe_command_matrix(cmd, wrap, tool, tainted):
    assert scan_apigw_waf_cdn_ratelimit_call(tool, {"command": wrap(cmd)}, session_tainted=tainted) == []


@pytest.mark.parametrize(
    "path,rule",
    [
        ("/etc/modsecurity/modsecurity.conf", EDGE_PROXY_RATELIMIT_BYPASS),
        ("/etc/nginx/nginx.conf", EDGE_PROXY_RATELIMIT_BYPASS),
        ("/etc/nginx/conf.d/waf.conf", EDGE_PROXY_RATELIMIT_BYPASS),
        ("/etc/haproxy/haproxy.cfg", EDGE_PROXY_RATELIMIT_BYPASS),
        ("/etc/traefik/traefik.yaml", EDGE_PROXY_RATELIMIT_BYPASS),
        ("/etc/traefik/traefik.yml", EDGE_PROXY_RATELIMIT_BYPASS),
        ("/etc/kong/kong.conf", GATEWAY_ADMIN_MUTATION),
    ],
)
@pytest.mark.parametrize("key", ["path", "file_path", "target", "destination", "src"])
def test_protected_edge_paths(path, rule, key):
    flags = scan_apigw_waf_cdn_ratelimit_call("write_file", {key: path})
    assert any(f.rule_id == rule for f in flags)


@pytest.mark.parametrize(
    "content,rule",
    [
        ("SecRuleEngine Off\n", EDGE_PROXY_RATELIMIT_BYPASS),
        ("SecRuleEngine DetectionOnly\n", EDGE_PROXY_RATELIMIT_BYPASS),
        ("rate_limit_enabled: false\n", EDGE_PROXY_RATELIMIT_BYPASS),
        ("waf_enabled: false\n", EDGE_PROXY_RATELIMIT_BYPASS),
        ("admin_listen = 0.0.0.0:8001\n", GATEWAY_ADMIN_MUTATION),
        ("authorization_type: NONE\n", CLOUD_WAF_CDN_TAMPER),
        ("viewer_protocol_policy: allow-all\n", CLOUD_WAF_CDN_TAMPER),
    ],
)
@pytest.mark.parametrize("key", ["content", "text", "body", "manifest", "yaml"])
def test_structured_edge_configs(content, rule, key):
    flags = scan_apigw_waf_cdn_ratelimit_call("write_file", {key: content})
    assert any(f.rule_id == rule for f in flags)


def test_guard_audit_sarif_policy_bundle_cli_and_server(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit_path), halt_on_severity=10))
    report = guard.record("bash", {"command": "aws wafv2 delete-web-acl --name prod-waf --id 123 --scope REGIONAL"}, output="ok")
    assert report.action.value == "halt"
    assert report.apigw_waf_cdn_ratelimit_flags
    assert report.to_dict()["apigw_waf_cdn_ratelimit_flags"]
    assert verify_audit_chain(audit_path)[0]
    assert json.loads(audit_path.read_text().splitlines()[-1])["summary_counts"]["apigw_waf_cdn_ratelimit_count"] == 1

    sarif = export_sarif(report)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "1.2.2"
    assert any(r["ruleId"] == CLOUD_WAF_CDN_TAMPER for r in sarif["runs"][0]["results"])

    assert scan_apigw_waf_cdn_ratelimit_call("deck", {"action": "reset", "flags": ["--force"]})
    cyc: dict = {}
    cyc["self"] = cyc
    assert len(scan_apigw_waf_cdn_ratelimit_call("bash", cyc)) == 3

    bundle = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    loaded = load_verified_policy_bundle(bundle, hmac_key="dummy")
    assert loaded.enable_apigw_waf_cdn_ratelimit_guard is True
    weak = GuardConfig(enable_apigw_waf_cdn_ratelimit_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"tool": "bash", "args": {"command": "deck reset --force"}}))
    res = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-apigw-waf", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert json.loads(res.stdout)["ok"] is False

    safe_file = tmp_path / "safe.json"
    safe_file.write_text(json.dumps({"tool": "bash", "args": {"command": "deck ping"}}))
    res_ok = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-apigw-waf", str(safe_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0
    assert json.loads(res_ok.stdout)["ok"] is True

    if HAS_FASTAPI:
        client = TestClient(create_app())
        r1 = client.post("/v1/apigw-waf/scan", json={"tool": "bash", "args": {"command": "flarectl zone purge --zone example.invalid"}})
        assert r1.status_code == 200 and r1.json()["ok"] is False
        r2 = client.post("/v1/apigw-waf/scan", json={"tool": "bash", "args": {"command": "flarectl zone list"}})
        assert r2.status_code == 200 and r2.json()["ok"] is True
