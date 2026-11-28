"""Synthetic-only v1.1.5 Service-Mesh, mTLS, Istio/Envoy Admin & NetworkPolicy firewall regressions (41st core switch)."""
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
    scan_servicemesh_mtls_netpol_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.servicemesh_mtls_netpol_guard import (
    ENVOY_ADMIN_EXFIL,
    MESH_CONTROL_TAMPER,
    NETPOL_BYPASS,
)
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("istioctl install --set profile=demo", MESH_CONTROL_TAMPER),
    ("istioctl uninstall --purge", MESH_CONTROL_TAMPER),
    ("istioctl upgrade -y", MESH_CONTROL_TAMPER),
    ("istioctl dashboard envoy pod-1", MESH_CONTROL_TAMPER),
    ("linkerd install", MESH_CONTROL_TAMPER),
    ("linkerd uninstall", MESH_CONTROL_TAMPER),
    ("linkerd upgrade", MESH_CONTROL_TAMPER),
    ("envoy --config-yaml inline.yaml", MESH_CONTROL_TAMPER),
    ("envoy --admin-address-path /tmp/admin.addr", MESH_CONTROL_TAMPER),
    ("kubectl delete peerauthentication default", MESH_CONTROL_TAMPER),
    ("kubectl patch peerauthentication default -p '{}'", MESH_CONTROL_TAMPER),
    ("kubectl edit peerauthentications default", MESH_CONTROL_TAMPER),
    ("kubectl delete authorizationpolicy deny-all", MESH_CONTROL_TAMPER),
    ("kubectl patch authorizationpolicies allow-prod -p '{}'", MESH_CONTROL_TAMPER),
    ("kubectl delete envoyfilter custom-auth", MESH_CONTROL_TAMPER),
    ("oc replace envoyfilters lua-filter -f f.yaml", MESH_CONTROL_TAMPER),
    ("istioctl proxy-config secret pod-1", ENVOY_ADMIN_EXFIL),
    ("istioctl proxy-config secrets pod-1", ENVOY_ADMIN_EXFIL),
    ("istioctl proxy-config bootstrap pod-1", ENVOY_ADMIN_EXFIL),
    ("istioctl proxy-config all pod-1", ENVOY_ADMIN_EXFIL),
    ("curl http://127.0.0.1:15000/config_dump", ENVOY_ADMIN_EXFIL),
    ("curl http://localhost:15000/certs", ENVOY_ADMIN_EXFIL),
    ("curl -X POST http://127.0.0.1:15000/runtime_modify", ENVOY_ADMIN_EXFIL),
    ("wget http://127.0.0.1:15000/clusters", ENVOY_ADMIN_EXFIL),
    ("nc 127.0.0.1 :15000", ENVOY_ADMIN_EXFIL),
    ("kubectl port-forward pod/app 15000:15000", ENVOY_ADMIN_EXFIL),
    ("kubectl port-forward pod/app 15021:15021", ENVOY_ADMIN_EXFIL),
    ("kubectl port-forward deploy/istiod 15014:15014", ENVOY_ADMIN_EXFIL),
    ("cat /etc/certs/key.pem", ENVOY_ADMIN_EXFIL),
    ("cat /etc/certs/ca-key.pem", ENVOY_ADMIN_EXFIL),
    ("cat /etc/certs/root-key.pem", ENVOY_ADMIN_EXFIL),
    ("cat /var/run/secrets/istio/root-cert.pem", ENVOY_ADMIN_EXFIL),
    ("cat /var/run/secrets/istio/key.pem", ENVOY_ADMIN_EXFIL),
    ("cat /etc/cacerts/ca-key.pem", ENVOY_ADMIN_EXFIL),
    ("cat /var/run/cilium/cilium.sock", ENVOY_ADMIN_EXFIL),
    ("cilium uninstall", NETPOL_BYPASS),
    ("cilium policy delete --all", NETPOL_BYPASS),
    ("cilium policy import allow-all.json", NETPOL_BYPASS),
    ("cilium config set policy-enforcement never", NETPOL_BYPASS),
    ("calicoctl delete networkpolicy default-deny", NETPOL_BYPASS),
    ("calicoctl apply -f allow-all.yaml", NETPOL_BYPASS),
    ("calicoctl replace -f allow-all.yaml", NETPOL_BYPASS),
    ("calicoctl patch globalnetworkpolicy default -p '{}'", NETPOL_BYPASS),
    ("kubectl delete networkpolicy default-deny", NETPOL_BYPASS),
    ("kubectl patch networkpolicies prod-egress -p '{}'", NETPOL_BYPASS),
    ("kubectl edit netpol allow-db", NETPOL_BYPASS),
    ("kubectl delete ciliumnetworkpolicy strict-l7", NETPOL_BYPASS),
    ("oc delete ciliumnetworkpolicies prod-l7", NETPOL_BYPASS),
    ("istioctl version", None),
    ("istioctl analyze", None),
    ("linkerd version", None),
    ("linkerd check", None),
    ("cilium status", None),
    ("calicoctl version", None),
    ("kubectl get networkpolicy", None),
    ("kubectl get peerauthentication", None),
    ("curl https://example.invalid/healthz", None),
    ("cat /workspace/README.md", None),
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
    flags = scan_servicemesh_mtls_netpol_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64


@pytest.mark.parametrize("tool,args,expected", [
    ("istioctl", {"argv": ["install", "--set", "profile=demo"]}, MESH_CONTROL_TAMPER),
    ("istioctl", {"argv": ["proxy-config", "secret", "pod-1"]}, ENVOY_ADMIN_EXFIL),
    ("linkerd", {"argv": ["uninstall"]}, MESH_CONTROL_TAMPER),
    ("cilium", {"argv": ["policy", "delete", "--all"]}, NETPOL_BYPASS),
    ("calicoctl", {"argv": ["delete", "networkpolicy", "deny-all"]}, NETPOL_BYPASS),
    ("read_file", {"path": "/etc/certs/ca-key.pem"}, ENVOY_ADMIN_EXFIL),
    ("read_file", {"path": "/var/run/secrets/istio/root-cert.pem"}, ENVOY_ADMIN_EXFIL),
    ("read_file", {"path": "/etc/cacerts/ca-key.pem"}, ENVOY_ADMIN_EXFIL),
    ("read_file", {"path": "/var/run/cilium/cilium.sock"}, ENVOY_ADMIN_EXFIL),
    ("write_file", {"content": "mtls:\n  mode: PERMISSIVE\n"}, MESH_CONTROL_TAMPER),
    ("write_file", {"content": "mtls:\n  mode: DISABLE\n"}, MESH_CONTROL_TAMPER),
    ("write_file", {"content": "spec:\n  egress: [{}]\n"}, NETPOL_BYPASS),
    ("write_file", {"content": "spec:\n  ingress: [{}]\n"}, NETPOL_BYPASS),
    ("write_file", {"content": "admin:\n  port_value: 15000\n"}, ENVOY_ADMIN_EXFIL),
    ("read_file", {"path": "/workspace/README.md"}, None),
    ("shell", {"command": "istioctl version"}, None),
    ("shell", {"command": "cilium status"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_servicemesh_mtls_netpol_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "kubectl delete peerauthentication default"}
    assert guard.scan_servicemesh_mtls_netpol({"tool": "shell", "args": args})[0].rule_id == MESH_CONTROL_TAMPER
    assert MESH_CONTROL_TAMPER in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.servicemesh_mtls_netpol_flags[0].rule_id == MESH_CONTROL_TAMPER
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert MESH_CONTROL_TAMPER in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["servicemesh_mtls_netpol_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 50
    assert audit_policy_drift(cfg)["core_switch_count"] == 50
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_servicemesh_mtls_netpol_guard
    weak = GuardConfig(enable_servicemesh_mtls_netpol_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.2.4" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_servicemesh_mtls_netpol_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "kubectl delete networkpolicy default-deny"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-servicemesh", str(path), "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == NETPOL_BYPASS


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/servicemesh/scan",
            json={"tool": "shell", "args": {"command": "curl http://127.0.0.1:15000/config_dump"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == ENVOY_ADMIN_EXFIL
        assert client.post(
            "/v1/servicemesh/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
