"""Offline pre-execution Serverless, FaaS, Edge-Worker & Event-Trigger Security Firewall (50th Core Switch)."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import ServerlessFaasEdgeworkerFlag

SLS_CLOUD_FAAS_MUTATION = "serverless_lambda_gcf_azure_unauth_or_deploy_tamper"
SLS_EDGE_WORKER_SECRET = "serverless_wrangler_vercel_netlify_deno_supabase_tamper"
SLS_TRIGGER_ENV_CREDS = "serverless_env_token_or_local_settings_credential_tamper"


def scan_serverless_faas_edgeworker_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    return scan_catalog_call(
        "serverless_faas_edgeworker",
        ServerlessFaasEdgeworkerFlag,
        tool_name,
        arguments,
        session_tainted=session_tainted,
    )
