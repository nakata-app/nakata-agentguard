"""Offline pre-execution Kubernetes RBAC escalation, privileged workload & secret/etcd exfil boundaries."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import K8sRbacWorkloadFlag

RBAC_ESCALATION = "k8s_rbac_cluster_admin_or_wildcard_escalation"
PRIVILEGED_WORKLOAD = "k8s_privileged_pod_hostpath_or_admission_bypass"
SECRET_EXFIL = "k8s_secret_etcd_kubeconfig_or_exec_exfiltration"


def scan_k8s_rbac_workload_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical k8s_rbac_workload policy catalog."""
    return scan_catalog_call(
        "k8s_rbac_workload", K8sRbacWorkloadFlag, tool_name, arguments, session_tainted=session_tainted
    )
