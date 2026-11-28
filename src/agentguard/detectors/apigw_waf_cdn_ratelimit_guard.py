"""Offline pre-execution API-Gateway, WAF, CDN & Rate-Limit Security Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import ApigwWafCdnRatelimitFlag

CLOUD_WAF_CDN_TAMPER = "apigw_cloud_waf_cdn_acl_or_authorizer_tamper"
GATEWAY_ADMIN_MUTATION = "apigw_kong_apisix_deck_admin_or_plugin_tamper"
EDGE_PROXY_RATELIMIT_BYPASS = "apigw_edge_waf_config_or_ratelimit_bypass"


def scan_apigw_waf_cdn_ratelimit_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    return scan_catalog_call(
        "apigw_waf_cdn_ratelimit",
        ApigwWafCdnRatelimitFlag,
        tool_name,
        arguments,
        session_tainted=session_tainted,
    )
