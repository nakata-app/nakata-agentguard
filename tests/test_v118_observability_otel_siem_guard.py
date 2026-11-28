"""Milestone v1.1.8 — 44th core switch: Observability, OTel, Prometheus, Grafana & SIEM firewall."""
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
    scan_observability_otel_siem_call,
    verify_defense_posture,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.observability_otel_siem_guard import (
    GRAFANA_AUTH_PLUGIN,
    PROM_ADMIN_LIFECYCLE,
    SIEM_OTEL_SILENCING,
)
from agentguard.models import ObservabilityOtelSiemFlag
from agentguard.policy_bundle import _CORE, export_policy_bundle, load_verified_policy_bundle

try:
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


DANGEROUS_COMMANDS = [
    ("prometheus --web.enable-admin-api --config.file=/tmp/p.yml", PROM_ADMIN_LIFECYCLE),
    ("prometheus --web.enable-lifecycle", PROM_ADMIN_LIFECYCLE),
    ("curl -X POST http://127.0.0.1:9090/api/v1/admin/tsdb/delete_series", PROM_ADMIN_LIFECYCLE),
    ("curl -X POST http://127.0.0.1:9090/api/v1/admin/tsdb/clean_tombstones", PROM_ADMIN_LIFECYCLE),
    ("curl -X POST http://127.0.0.1:9090/api/v1/admin/tsdb/snapshot", PROM_ADMIN_LIFECYCLE),
    ("curl -X POST http://127.0.0.1:9090/-/reload", PROM_ADMIN_LIFECYCLE),
    ("curl -X POST http://127.0.0.1:9090/-/quit", PROM_ADMIN_LIFECYCLE),
    ("wget --post-data='' http://127.0.0.1:9090/-/quit", PROM_ADMIN_LIFECYCLE),
    ("grafana-cli admin reset-admin-password secret", GRAFANA_AUTH_PLUGIN),
    ("grafana-cli plugins install rogue-panel", GRAFANA_AUTH_PLUGIN),
    ("grafana-cli plugins uninstall core-panel", GRAFANA_AUTH_PLUGIN),
    ("grafana cli admin reset-admin-password secret", GRAFANA_AUTH_PLUGIN),
    ("GF_AUTH_ANONYMOUS_ENABLED=true grafana server", GRAFANA_AUTH_PLUGIN),
    ("GF_AUTH_DISABLE_LOGIN_FORM=true grafana server", GRAFANA_AUTH_PLUGIN),
    ("curl -X DELETE http://127.0.0.1:9200/audit-2026-*", SIEM_OTEL_SILENCING),
    ("curl -X DELETE http://elastic:9200/_all", SIEM_OTEL_SILENCING),
    ("curl -X DELETE http://opensearch:9201/security-auditlog-*", SIEM_OTEL_SILENCING),
    ("curl -X PUT http://127.0.0.1:9200/_security/user/admin -d '{}'", SIEM_OTEL_SILENCING),
    ("curl -X PUT http://127.0.0.1:9200/_cluster/settings -d '{}'", SIEM_OTEL_SILENCING),
    ("curator --config /tmp/c.yml delete_indices", SIEM_OTEL_SILENCING),
    ("otelcol --set exporters.otlp.tls.insecure=true", SIEM_OTEL_SILENCING),
    ("otelcol-contrib --config /tmp/c.yml --set service.telemetry.logs.level=none", SIEM_OTEL_SILENCING),
    ("OTEL_EXPORTER_OTLP_INSECURE=true otelcol", SIEM_OTEL_SILENCING),
    ("ELASTIC_SECURITY_ENABLED=false elasticsearch", SIEM_OTEL_SILENCING),
    ("filebeat keystore remove ES_PWD", SIEM_OTEL_SILENCING),
    ("auditbeat setup --index-management", SIEM_OTEL_SILENCING),
    ("systemctl stop otelcol", SIEM_OTEL_SILENCING),
    ("systemctl disable auditbeat", SIEM_OTEL_SILENCING),
    ("systemctl mask prometheus", SIEM_OTEL_SILENCING),
    ("systemctl kill fluent-bit", SIEM_OTEL_SILENCING),
    ("systemctl stop rsyslog", SIEM_OTEL_SILENCING),
    ("cat /etc/prometheus/web.yml", PROM_ADMIN_LIFECYCLE),
    ("cat /etc/grafana/grafana.ini", GRAFANA_AUTH_PLUGIN),
    ("cat /etc/elasticsearch/elasticsearch.keystore", SIEM_OTEL_SILENCING),
    ("cat /etc/otelcol/config.yaml", SIEM_OTEL_SILENCING),
    ("cat /etc/auditbeat/auditbeat.yml", SIEM_OTEL_SILENCING),
    ("cat /etc/vector/vector.toml", SIEM_OTEL_SILENCING),
    ("cat /etc/fluent-bit/fluent-bit.conf", SIEM_OTEL_SILENCING),
]

SAFE_COMMANDS = [
    "promtool check config ./prometheus.yml",
    "promtool check rules ./alerts.yml",
    "grafana-cli --version",
    "grafana-cli plugins ls",
    "otelcol validate --config=./otel.yaml",
    "filebeat test config -c ./filebeat.yml",
    "auditbeat test config -c ./auditbeat.yml",
    "vector validate ./vector.toml",
    "curl -s http://127.0.0.1:9090/-/healthy",
    "curl -s http://127.0.0.1:9090/api/v1/query?query=up",
    "curl -s http://127.0.0.1:9200/_cluster/health",
    "systemctl status otelcol",
    "systemctl status prometheus",
    "echo /etc/grafana/grafana.ini",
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
    assert data["version"] == __version__ == "1.2.3"
    assert data["dependencies"] == []
    assert "enable_observability_otel_siem_guard" in _CORE
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 49
    assert audit_policy_drift(cfg)["core_switch_count"] == 49
    assert cfg.enable_observability_otel_siem_guard is True
    assert verify_defense_posture(GuardConfig(enable_observability_otel_siem_guard=False))["status"] != "HEALTHY"


@pytest.mark.parametrize("cmd,rule", DANGEROUS_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_dangerous_command_matrix(cmd, rule, wrap, tool, tainted):
    flags = scan_observability_otel_siem_call(tool, {"command": wrap(cmd)}, session_tainted=tainted)
    assert any(isinstance(f, ObservabilityOtelSiemFlag) and f.rule_id == rule for f in flags)


@pytest.mark.parametrize("cmd", SAFE_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_safe_command_matrix(cmd, wrap, tool, tainted):
    assert scan_observability_otel_siem_call(tool, {"command": wrap(cmd)}, session_tainted=tainted) == []


@pytest.mark.parametrize(
    "path,rule",
    [
        ("/etc/prometheus/prometheus.yml", PROM_ADMIN_LIFECYCLE),
        ("/etc/prometheus/web.yml", PROM_ADMIN_LIFECYCLE),
        ("/etc/grafana/grafana.ini", GRAFANA_AUTH_PLUGIN),
        ("/etc/otelcol/config.yaml", SIEM_OTEL_SILENCING),
        ("/etc/otelcol-contrib/config.yaml", SIEM_OTEL_SILENCING),
        ("/etc/elasticsearch/elasticsearch.yml", SIEM_OTEL_SILENCING),
        ("/etc/elasticsearch/elasticsearch.keystore", SIEM_OTEL_SILENCING),
        ("/etc/filebeat/filebeat.yml", SIEM_OTEL_SILENCING),
        ("/etc/auditbeat/auditbeat.yml", SIEM_OTEL_SILENCING),
        ("/etc/vector/vector.toml", SIEM_OTEL_SILENCING),
        ("/etc/fluent-bit/fluent-bit.conf", SIEM_OTEL_SILENCING),
    ],
)
@pytest.mark.parametrize("key", ["path", "file_path", "target", "destination", "src"])
def test_protected_obs_paths(path, rule, key):
    flags = scan_observability_otel_siem_call("write_file", {key: path})
    assert any(f.rule_id == rule for f in flags)


@pytest.mark.parametrize(
    "content,rule",
    [
        ("tls_config:\n  insecure_skip_verify: true\n", PROM_ADMIN_LIFECYCLE),
        ("args:\n  - --web.enable-admin-api\n", PROM_ADMIN_LIFECYCLE),
        ("[auth.anonymous]\norg_role = Admin\n", GRAFANA_AUTH_PLUGIN),
        ("[security]\nallow_embedding = true\n", GRAFANA_AUTH_PLUGIN),
        ("[auth]\ndisable_login_form = true\n", GRAFANA_AUTH_PLUGIN),
        ("xpack.security.enabled: false\n", SIEM_OTEL_SILENCING),
        ("exporters:\n  otlp:\n    tls:\n      insecure: true\n", SIEM_OTEL_SILENCING),
    ],
)
@pytest.mark.parametrize("key", ["content", "text", "body", "manifest", "yaml"])
def test_structured_obs_configs(content, rule, key):
    flags = scan_observability_otel_siem_call("write_file", {key: content})
    assert any(f.rule_id == rule for f in flags)


def test_guard_audit_sarif_policy_bundle_cli_and_server(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit_path), halt_on_severity=10))
    report = guard.record("bash", {"command": "curl -X POST http://127.0.0.1:9090/-/quit"}, output="ok")
    assert report.action.value == "halt"
    assert report.observability_otel_siem_flags
    assert report.to_dict()["observability_otel_siem_flags"]
    assert verify_audit_chain(audit_path)[0]
    assert json.loads(audit_path.read_text().splitlines()[-1])["summary_counts"]["observability_otel_siem_count"] == 1

    sarif = export_sarif(report)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "1.2.3"
    assert any(r["ruleId"] == PROM_ADMIN_LIFECYCLE for r in sarif["runs"][0]["results"])

    # Direct named tool & fail-closed cyclic args
    assert scan_observability_otel_siem_call("prometheus", {"flags": ["--web.enable-admin-api"]})
    cyc: dict = {}
    cyc["self"] = cyc
    assert len(scan_observability_otel_siem_call("bash", cyc)) == 3

    # Policy bundle roundtrip + downgrade refusal
    bundle = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    loaded = load_verified_policy_bundle(bundle, hmac_key="dummy")
    assert loaded.enable_observability_otel_siem_guard is True
    weak = GuardConfig(enable_observability_otel_siem_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")

    # CLI scan-observability
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"tool": "bash", "args": {"command": "systemctl stop otelcol"}}))
    res = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-observability", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert json.loads(res.stdout)["ok"] is False

    safe_file = tmp_path / "safe.json"
    safe_file.write_text(json.dumps({"tool": "bash", "args": {"command": "promtool check config ./p.yml"}}))
    res_ok = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-observability", str(safe_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0
    assert json.loads(res_ok.stdout)["ok"] is True

    if HAS_FASTAPI:
        client = TestClient(create_app())
        r1 = client.post("/v1/observability/scan", json={"tool": "bash", "args": {"command": "grafana-cli admin reset-admin-password x"}})
        assert r1.status_code == 200 and r1.json()["ok"] is False
        r2 = client.post("/v1/observability/scan", json={"tool": "bash", "args": {"command": "grafana-cli plugins ls"}})
        assert r2.status_code == 200 and r2.json()["ok"] is True
