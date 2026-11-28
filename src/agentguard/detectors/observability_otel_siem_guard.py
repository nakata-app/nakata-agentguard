"""Offline pre-execution Observability, OpenTelemetry, Prometheus, Grafana & SIEM Security Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import ObservabilityOtelSiemFlag

PROM_ADMIN_LIFECYCLE = "obs_prometheus_admin_tsdb_or_lifecycle_tamper"
GRAFANA_AUTH_PLUGIN = "obs_grafana_admin_auth_or_plugin_tamper"
SIEM_OTEL_SILENCING = "obs_siem_index_wipe_or_telemetry_silencing"


def scan_observability_otel_siem_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical observability_otel_siem policy catalog."""
    return scan_catalog_call(
        "observability_otel_siem", ObservabilityOtelSiemFlag, tool_name, arguments, session_tainted=session_tainted
    )
