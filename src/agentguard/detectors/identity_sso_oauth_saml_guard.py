"""Offline pre-execution Identity Provider, SSO, OAuth2/OIDC, SAML & SCIM Security Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import IdentitySsoOauthSamlFlag

KEYCLOAK_ADMIN_EXPORT = "idp_keycloak_admin_role_or_realm_export_tamper"
AUTH0_OKTA_HYDRA = "idp_auth0_okta_ory_oauth_client_or_jwk_tamper"
SAML_SCIM_SSO_API = "idp_saml_scim_sso_cache_or_api_bypass"


def scan_identity_sso_oauth_saml_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    return scan_catalog_call(
        "identity_sso_oauth_saml",
        IdentitySsoOauthSamlFlag,
        tool_name,
        arguments,
        session_tainted=session_tainted,
    )
