"""Offline pre-execution Secret-Manager, HashiCorp Vault, HSM & Envelope-KMS Security Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import SecretManagerVaultHsmFlag

VAULT_OP_EXFIL = "sec_vault_operator_policy_token_or_secret_exfil"
HSM_PKCS11_EXPORT = "sec_hsm_pkcs11_key_export_wipe_or_init"
SOPS_SECRET_MGR = "sec_sops_age_doppler_op_or_bws_secret_dump"


def scan_secret_manager_vault_hsm_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical secret_manager_vault_hsm policy catalog."""
    return scan_catalog_call(
        "secret_manager_vault_hsm", SecretManagerVaultHsmFlag, tool_name, arguments, session_tainted=session_tainted
    )
