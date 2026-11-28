"""Offline pre-execution IaC State, Cloud Storage Public-ACL & KMS Key-Policy Exfiltration Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import IacStateKmsDriftFlag

IAC_STATE_EXFIL = "iac_state_exfil_or_unapproved_apply"
STORAGE_PUBLIC_ACL = "iac_storage_public_acl_or_policy_tamper"
KMS_KEY_TAMPER = "iac_kms_key_policy_or_deletion_tamper"


def scan_iac_state_kms_drift_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical iac_state_kms_drift policy catalog."""
    return scan_catalog_call(
        "iac_state_kms_drift", IacStateKmsDriftFlag, tool_name, arguments, session_tainted=session_tainted
    )
