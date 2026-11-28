"""Offline pre-execution Cloud IAM escalation, STS cross-account federation & secret-manager exfil boundaries."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import CloudIamStsSecretFlag

IAM_PRIV_ESC = "cloud_iam_policy_or_trust_privilege_escalation"
STS_FEDERATION = "cloud_sts_cross_account_or_oidc_token_minting"
SECRET_VAULT_EXFIL = "cloud_secret_manager_or_vault_credential_exfiltration"


def scan_cloud_iam_sts_secret_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical cloud_iam_sts_secret policy catalog."""
    return scan_catalog_call(
        "cloud_iam_sts_secret", CloudIamStsSecretFlag, tool_name, arguments, session_tainted=session_tainted
    )
