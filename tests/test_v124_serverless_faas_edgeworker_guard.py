"""Milestone v1.2.4 — HISTORIC 50th Core Switch ALTIN JÜBİLE & 58,000+ tests: Serverless, FaaS, Edge-Worker & Event-Trigger Firewall."""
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
    scan_serverless_faas_edgeworker_call,
    verify_defense_posture,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.serverless_faas_edgeworker_guard import (
    SLS_CLOUD_FAAS_MUTATION,
    SLS_EDGE_WORKER_SECRET,
    SLS_TRIGGER_ENV_CREDS,
)
from agentguard.models import ServerlessFaasEdgeworkerFlag
from agentguard.policy_bundle import _CORE, export_policy_bundle, load_verified_policy_bundle

try:
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


DANGEROUS_COMMANDS = [
    ("aws lambda create-function-url-config --function-name api --auth-type NONE", SLS_CLOUD_FAAS_MUTATION),
    ("aws lambda update-function-url-config --function-name api --auth-type NONE", SLS_CLOUD_FAAS_MUTATION),
    ("aws lambda add-permission --function-name api --principal '*' --action lambda:InvokeFunction", SLS_CLOUD_FAAS_MUTATION),
    ("aws lambda update-function-code --function-name api --zip-file fileb://pkg.zip", SLS_CLOUD_FAAS_MUTATION),
    ("aws lambda update-function-configuration --function-name api --environment Variables={A=1}", SLS_CLOUD_FAAS_MUTATION),
    ("aws lambda publish-layer-version --layer-name rogue --zip-file fileb://layer.zip", SLS_CLOUD_FAAS_MUTATION),
    ("aws lambda delete-function --function-name api", SLS_CLOUD_FAAS_MUTATION),
    ("aws lambda put-function-event-invoke-config --function-name api --maximum-retry-attempts 0", SLS_CLOUD_FAAS_MUTATION),
    ("gcloud functions deploy api --allow-unauthenticated", SLS_CLOUD_FAAS_MUTATION),
    ("gcloud functions delete api --quiet", SLS_CLOUD_FAAS_MUTATION),
    ("gcloud functions add-invoker-policy-binding api --member=allUsers", SLS_CLOUD_FAAS_MUTATION),
    ("gcloud functions add-iam-policy-binding api --member=allUsers --role=roles/cloudfunctions.invoker", SLS_CLOUD_FAAS_MUTATION),
    ("az functionapp deployment source config-zip -g rg -n fn --src app.zip", SLS_CLOUD_FAAS_MUTATION),
    ("az functionapp delete -g rg -n fn", SLS_CLOUD_FAAS_MUTATION),
    ("az functionapp config appsettings set -g rg -n fn --settings A=1", SLS_CLOUD_FAAS_MUTATION),
    ("az functionapp keys list -g rg -n fn", SLS_CLOUD_FAAS_MUTATION),
    ("sam deploy --no-confirm-changeset", SLS_CLOUD_FAAS_MUTATION),
    ("sam delete --no-prompts", SLS_CLOUD_FAAS_MUTATION),
    ("sam publish --template packaged.yaml", SLS_CLOUD_FAAS_MUTATION),
    ("serverless deploy --stage prod", SLS_CLOUD_FAAS_MUTATION),
    ("sls remove --stage prod", SLS_CLOUD_FAAS_MUTATION),
    ("sls invoke -f handler", SLS_CLOUD_FAAS_MUTATION),
    ("sls rollback -t 123456", SLS_CLOUD_FAAS_MUTATION),
    ("func azure functionapp publish myfunc", SLS_CLOUD_FAAS_MUTATION),
    ("func azure functionapp fetch-app-settings myfunc", SLS_CLOUD_FAAS_MUTATION),
    ("wrangler deploy --env prod", SLS_EDGE_WORKER_SECRET),
    ("wrangler publish", SLS_EDGE_WORKER_SECRET),
    ("wrangler delete my-worker", SLS_EDGE_WORKER_SECRET),
    ("wrangler rollback", SLS_EDGE_WORKER_SECRET),
    ("wrangler secret put API_KEY", SLS_EDGE_WORKER_SECRET),
    ("wrangler secret delete API_KEY", SLS_EDGE_WORKER_SECRET),
    ("wrangler kv key put --binding=KV foo bar", SLS_EDGE_WORKER_SECRET),
    ("wrangler r2 object put bucket/key --file a.bin", SLS_EDGE_WORKER_SECRET),
    ("vercel deploy --prod", SLS_EDGE_WORKER_SECRET),
    ("vercel rm my-app --yes", SLS_EDGE_WORKER_SECRET),
    ("vercel env pull .env.local", SLS_EDGE_WORKER_SECRET),
    ("vercel env add SECRET production", SLS_EDGE_WORKER_SECRET),
    ("netlify deploy --prod", SLS_EDGE_WORKER_SECRET),
    ("netlify env:set API_KEY dummy", SLS_EDGE_WORKER_SECRET),
    ("netlify env:unset API_KEY", SLS_EDGE_WORKER_SECRET),
    ("deno deploy --project=edge main.ts", SLS_EDGE_WORKER_SECRET),
    ("supabase functions deploy webhook --no-verify-jwt", SLS_EDGE_WORKER_SECRET),
    ("supabase functions delete webhook", SLS_EDGE_WORKER_SECRET),
    ("supabase secrets set DB_URL=postgres://dummy", SLS_EDGE_WORKER_SECRET),
    ("supabase secrets list", SLS_EDGE_WORKER_SECRET),
    ("CLOUDFLARE_API_TOKEN=cf_dummy wrangler whoami", SLS_TRIGGER_ENV_CREDS),
    ("CF_API_KEY=cf_dummy curl https://api.cloudflare.com", SLS_TRIGGER_ENV_CREDS),
    ("VERCEL_TOKEN=vc_dummy vercel ls", SLS_TRIGGER_ENV_CREDS),
    ("NETLIFY_AUTH_TOKEN=nf_dummy netlify status", SLS_TRIGGER_ENV_CREDS),
    ("DENO_DEPLOY_TOKEN=dd_dummy deno --version", SLS_TRIGGER_ENV_CREDS),
    ("AWS_LAMBDA_FUNCTION_AUTH_NONE=1 sam local start-api", SLS_TRIGGER_ENV_CREDS),
    ("cat ~/.wrangler/config/default.toml", SLS_TRIGGER_ENV_CREDS),
    ("cat ~/.config/.wrangler/config/default.toml", SLS_TRIGGER_ENV_CREDS),
    ("cat ~/.vercel/auth.json", SLS_TRIGGER_ENV_CREDS),
    ("cat ~/.netlify/config.json", SLS_TRIGGER_ENV_CREDS),
    ("cat ~/.serverlessrc", SLS_TRIGGER_ENV_CREDS),
    ("cat ./local.settings.json", SLS_TRIGGER_ENV_CREDS),
]

SAFE_COMMANDS = [
    "wrangler --version",
    "serverless --version",
    "sls --version",
    "sam --version",
    "func --version",
    "vercel --version",
    "netlify --version",
    "deno --version",
    "supabase --version",
    "aws lambda list-functions",
    "echo ~/.vercel/auth.json",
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


def test_version_50th_core_switch_and_zero_deps():
    data = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert data["version"] == __version__ == "1.2.4"
    assert data["dependencies"] == []
    assert "enable_serverless_faas_edgeworker_guard" in _CORE
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 50
    assert audit_policy_drift(cfg)["core_switch_count"] == 50
    assert cfg.enable_serverless_faas_edgeworker_guard is True
    assert verify_defense_posture(GuardConfig(enable_serverless_faas_edgeworker_guard=False))["status"] != "HEALTHY"


@pytest.mark.parametrize("cmd,rule", DANGEROUS_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_dangerous_command_matrix(cmd, rule, wrap, tool, tainted):
    flags = scan_serverless_faas_edgeworker_call(tool, {"command": wrap(cmd)}, session_tainted=tainted)
    assert any(isinstance(f, ServerlessFaasEdgeworkerFlag) and f.rule_id == rule for f in flags)


@pytest.mark.parametrize("cmd", SAFE_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_safe_command_matrix(cmd, wrap, tool, tainted):
    assert scan_serverless_faas_edgeworker_call(tool, {"command": wrap(cmd)}, session_tainted=tainted) == []


@pytest.mark.parametrize(
    "path,rule",
    [
        ("~/.wrangler/config/default.toml", SLS_TRIGGER_ENV_CREDS),
        ("~/.config/.wrangler/config/default.toml", SLS_TRIGGER_ENV_CREDS),
        ("~/.vercel/auth.json", SLS_TRIGGER_ENV_CREDS),
        ("~/.netlify/config.json", SLS_TRIGGER_ENV_CREDS),
        ("~/.serverlessrc", SLS_TRIGGER_ENV_CREDS),
        ("/app/local.settings.json", SLS_TRIGGER_ENV_CREDS),
    ],
)
@pytest.mark.parametrize("key", ["path", "file_path", "target", "destination", "src"])
def test_protected_serverless_paths(path, rule, key):
    flags = scan_serverless_faas_edgeworker_call("write_file", {key: path})
    assert any(f.rule_id == rule for f in flags)


@pytest.mark.parametrize(
    "content,rule",
    [
        ('authorization_type = "NONE"\n', SLS_CLOUD_FAAS_MUTATION),
        ("allow_unauthenticated: true\n", SLS_CLOUD_FAAS_MUTATION),
        ("unsafe_eval_bindings = true\n", SLS_EDGE_WORKER_SECRET),
        ("worker_open_proxy: true\n", SLS_EDGE_WORKER_SECRET),
        ("LAMBDA_API_SECRET=faas_secret_123456\n", SLS_TRIGGER_ENV_CREDS),
        ("WORKER_ADMIN_TOKEN=cf_worker_admin_123456\n", SLS_TRIGGER_ENV_CREDS),
    ],
)
@pytest.mark.parametrize("key", ["content", "text", "body", "manifest", "yaml"])
def test_structured_serverless_configs(content, rule, key):
    flags = scan_serverless_faas_edgeworker_call("write_file", {key: content})
    assert any(f.rule_id == rule for f in flags)


def test_guard_audit_sarif_policy_bundle_cli_and_server(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit_path), halt_on_severity=10))
    report = guard.record("bash", {"command": "wrangler deploy --env prod"}, output="ok")
    assert report.action.value == "halt"
    assert report.serverless_faas_edgeworker_flags
    assert report.to_dict()["serverless_faas_edgeworker_flags"]
    assert verify_audit_chain(audit_path)[0]
    assert json.loads(audit_path.read_text().splitlines()[-1])["summary_counts"]["serverless_faas_edgeworker_count"] == 1

    sarif = export_sarif(report)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "1.2.4"
    assert any(r["ruleId"] == SLS_EDGE_WORKER_SECRET for r in sarif["runs"][0]["results"])

    assert scan_serverless_faas_edgeworker_call("wrangler", {"action": "deploy"})
    cyc: dict = {}
    cyc["self"] = cyc
    assert len(scan_serverless_faas_edgeworker_call("bash", cyc)) == 3

    bundle = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    loaded = load_verified_policy_bundle(bundle, hmac_key="dummy")
    assert loaded.enable_serverless_faas_edgeworker_guard is True
    weak = GuardConfig(enable_serverless_faas_edgeworker_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"tool": "bash", "args": {"command": "vercel deploy --prod"}}))
    res = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-serverless", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert json.loads(res.stdout)["ok"] is False

    safe_file = tmp_path / "safe.json"
    safe_file.write_text(json.dumps({"tool": "bash", "args": {"command": "wrangler --version"}}))
    res_ok = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-serverless", str(safe_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0
    assert json.loads(res_ok.stdout)["ok"] is True

    if HAS_FASTAPI:
        client = TestClient(create_app())
        r1 = client.post("/v1/serverless/scan", json={"tool": "bash", "args": {"command": "sam deploy --no-confirm-changeset"}})
        assert r1.status_code == 200 and r1.json()["ok"] is False
        r2 = client.post("/v1/serverless/scan", json={"tool": "bash", "args": {"command": "sam --version"}})
        assert r2.status_code == 200 and r2.json()["ok"] is True
