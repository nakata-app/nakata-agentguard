"""Offline pre-execution PKI, X.509, System CA Trust-Store & DNSSEC Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import PkiCertDnssecFlag

CA_TRUST_TAMPER = "pki_system_ca_trust_store_tamper"
CERT_KEY_ABUSE = "pki_weak_signing_or_private_key_export"
DNSSEC_TLS_BYPASS = "pki_dnssec_or_tls_verification_bypass"


def scan_pki_cert_dnssec_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical pki_cert_dnssec policy catalog."""
    return scan_catalog_call(
        "pki_cert_dnssec", PkiCertDnssecFlag, tool_name, arguments, session_tainted=session_tainted
    )
