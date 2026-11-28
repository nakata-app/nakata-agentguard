"""Offline pre-execution Service-Mesh, mTLS, Istio/Envoy Admin & Zero-Trust NetworkPolicy Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import ServicemeshMtlsNetpolFlag

MESH_CONTROL_TAMPER = "servicemesh_control_plane_or_mtls_tamper"
ENVOY_ADMIN_EXFIL = "servicemesh_envoy_admin_or_cert_exfiltration"
NETPOL_BYPASS = "servicemesh_networkpolicy_or_cilium_bypass"


def scan_servicemesh_mtls_netpol_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical servicemesh_mtls_netpol policy catalog."""
    return scan_catalog_call(
        "servicemesh_mtls_netpol", ServicemeshMtlsNetpolFlag, tool_name, arguments, session_tainted=session_tainted
    )
