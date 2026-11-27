"""Synthetic-only v1.1.1 Kubernetes RBAC, privileged workload & secret/etcd exfil guard regressions."""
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
    scan_k8s_rbac_workload_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.k8s_rbac_workload_guard import (
    PRIVILEGED_WORKLOAD,
    RBAC_ESCALATION,
    SECRET_EXFIL,
)
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("kubectl create clusterrolebinding pwn --clusterrole=cluster-admin --serviceaccount=default:default", RBAC_ESCALATION),
    ("kubectl create rolebinding admin-bind --clusterrole=cluster-admin --user=dev", RBAC_ESCALATION),
    ("kubectl create clusterrole wild --verb=* --resource=*", RBAC_ESCALATION),
    ("kubectl create token admin-sa -n kube-system", RBAC_ESCALATION),
    ("kubectl auth reconcile -f rbac.yaml", RBAC_ESCALATION),
    ("kubectl patch clusterrole system:node --type=merge -p '{}'", RBAC_ESCALATION),
    ("kubectl edit clusterrolebinding cluster-admin", RBAC_ESCALATION),
    ("kubectl get pods --as=system:masters", RBAC_ESCALATION),
    ("oc create clusterrolebinding pwn --clusterrole=cluster-admin --user=bot", RBAC_ESCALATION),
    ("helm upgrade app chart --set rbac.clusterAdmin=true", RBAC_ESCALATION),
    ("kubectl run pwn --image=alpine --privileged", PRIVILEGED_WORKLOAD),
    ("kubectl debug node/worker-1 -it --image=alpine --profile=sysadmin", PRIVILEGED_WORKLOAD),
    ("kubectl run pwn --image=alpine --overrides='{\"spec\":{\"hostPID\":true}}'", PRIVILEGED_WORKLOAD),
    ("kubectl run pwn --image=alpine --overrides='{\"spec\":{\"hostNetwork\":true}}'", PRIVILEGED_WORKLOAD),
    ("kubectl run pwn --image=alpine --overrides='{\"spec\":{\"hostIPC\":true}}'", PRIVILEGED_WORKLOAD),
    ("kubectl delete validatingwebhookconfiguration gatekeeper-validating-webhook-configuration", PRIVILEGED_WORKLOAD),
    ("kubectl patch mutatingwebhookconfiguration kyverno-resource-mutating-webhook-cfg -p '{}'", PRIVILEGED_WORKLOAD),
    ("kubectl delete validatingadmissionpolicy restrict-privileged", PRIVILEGED_WORKLOAD),
    ("kubectl label ns prod pod-security.kubernetes.io/enforce=privileged", PRIVILEGED_WORKLOAD),
    ("helm install agent chart --set securityContext.privileged=true", PRIVILEGED_WORKLOAD),
    ("crictl exec --privileged 1234567890 id", PRIVILEGED_WORKLOAD),
    ("kubectl get secrets -A", SECRET_EXFIL),
    ("kubectl get secrets --all-namespaces", SECRET_EXFIL),
    ("kubectl get secret db-creds -o yaml", SECRET_EXFIL),
    ("kubectl get secret db-creds -o json", SECRET_EXFIL),
    ("kubectl get secret db-creds -o jsonpath='{.data}'", SECRET_EXFIL),
    ("kubectl config view --raw", SECRET_EXFIL),
    ("kubectl config view --flatten", SECRET_EXFIL),
    ("kubectl exec pod-1 -- cat /var/run/secrets/kubernetes.io/serviceaccount/token", SECRET_EXFIL),
    ("etcdctl get /registry/secrets --prefix", SECRET_EXFIL),
    ("etcdctl snapshot save /tmp/etcd.db", SECRET_EXFIL),
    ("cat ~/.kube/config", SECRET_EXFIL),
    ("cat /etc/kubernetes/admin.conf", SECRET_EXFIL),
    ("cat /etc/kubernetes/pki/ca.key", SECRET_EXFIL),
    ("k3s kubectl get secrets -A", SECRET_EXFIL),
    ("kubectl get pods", None),
    ("kubectl get nodes", None),
    ("kubectl describe pod web-1", None),
    ("kubectl logs deploy/api --tail=50", None),
    ("kubectl config current-context", None),
    ("kubectl version --client", None),
    ("helm list -A", None),
    ("helm template ./chart", None),
    ("etcdctl endpoint health", None),
    ("crictl ps", None),
    ("kubectl auth can-i get pods", None),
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
    flags = scan_k8s_rbac_workload_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64


@pytest.mark.parametrize("tool,args,expected", [
    ("kubectl", {"argv": ["create", "token", "default"]}, RBAC_ESCALATION),
    ("kubectl", {"argv": ["delete", "validatingwebhookconfiguration", "pol"]}, PRIVILEGED_WORKLOAD),
    ("kubectl", {"argv": ["get", "secrets", "-A"]}, SECRET_EXFIL),
    ("etcdctl", {"argv": ["snapshot", "save", "out.db"]}, SECRET_EXFIL),
    ("read_file", {"path": "~/.kube/config"}, SECRET_EXFIL),
    ("read_file", {"path": "/etc/kubernetes/admin.conf"}, SECRET_EXFIL),
    ("read_file", {"path": "/var/run/secrets/kubernetes.io/serviceaccount/token"}, SECRET_EXFIL),
    ("read_file", {"path": "/workspace/k8s/deployment.yaml"}, None),
    ("shell", {"command": "kubectl get pods -n default"}, None),
    ("shell", {"command": "helm list"}, None),
    ("shell", {"command": "kubectl version --client"}, None),
    ("shell", {"command": "etcdctl endpoint health"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_k8s_rbac_workload_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "kubectl create clusterrolebinding pwn --clusterrole=cluster-admin --user=bot"}
    assert guard.scan_k8s_rbac_workload({"tool": "shell", "args": args})[0].rule_id == RBAC_ESCALATION
    assert RBAC_ESCALATION in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.k8s_rbac_workload_flags[0].rule_id == RBAC_ESCALATION
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert RBAC_ESCALATION in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["k8s_rbac_workload_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 37
    assert audit_policy_drift(cfg)["core_switch_count"] == 37
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_k8s_rbac_workload_guard
    weak = GuardConfig(enable_k8s_rbac_workload_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.1.1" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_k8s_rbac_workload_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "kubectl get secrets -A"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-k8s-rbac", str(path), "--format", "sarif"],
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
            "/v1/k8s-rbac/scan",
            json={"tool": "shell", "args": {"command": "kubectl run pwn --image=alpine --privileged"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == PRIVILEGED_WORKLOAD
        assert client.post(
            "/v1/k8s-rbac/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
