"""Schema integrity and compilation tests for the shared declarative policy catalog."""
from __future__ import annotations

import json
import re
from pathlib import Path

from agentguard.detectors._catalog_guard import _compiled_domain

CATALOG_PATH = Path(__file__).parents[1] / "src" / "agentguard" / "detectors" / "policy_catalog.json"


def test_policy_catalog_schema_and_regexes():
    doc = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert doc["schema"] == "nakata.security_policy_catalog.v1"
    domains = doc["domains"]
    assert set(domains) == {
        "backup_dr_replication",
        "serverless_faas_edgeworker",
        "gpu_ml_cluster_featurestore",
        "datawarehouse_lakehouse_etl",
        "apigw_waf_cdn_ratelimit",
        "identity_sso_oauth_saml",
        "secret_manager_vault_hsm",
        "observability_otel_siem",
        "broker_queue_cache",
        "pki_cert_dnssec",
        "servicemesh_mtls_netpol",
        "iac_state_kms_drift",
        "cloud_iam_sts_secret",
        "k8s_rbac_workload",
        "cicd_publish_release",
    }
    seen_rule_ids: set[str] = set()
    for name, spec in domains.items():
        compiled = _compiled_domain(name)
        assert compiled["programs"]
        rules = spec["rules"]
        for rid, meta in rules.items():
            assert rid not in seen_rule_ids, f"duplicate rule id {rid}"
            seen_rule_ids.add(rid)
            assert meta["cwe"].startswith("CWE-")
        for section in ("paths", "env_vars", "content"):
            for entry in spec[section]:
                assert entry["rule_id"] in rules
                re.compile(entry["pattern"])
        for cmd in spec["commands"]:
            assert cmd["rule_id"] in rules
            assert cmd["tools"]
            assert cmd["reason"]
            if "joined_regex" in cmd:
                re.compile(cmd["joined_regex"])
            for p in cmd.get("joined_regex_all", []):
                re.compile(p)
