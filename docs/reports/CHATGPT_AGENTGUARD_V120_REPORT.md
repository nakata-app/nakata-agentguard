# AgentGuard v1.2.0 Report — 46,421 Tests & 46th Core Switch: Identity Provider, SSO, OAuth2/OIDC, SAML & SCIM Firewall

- **Milestone:** `v1.2.0` (`nakata-agentguard`, `main`) — **`46,421 passed` & `46th` Core Posture Switch** (Golden Jubilee Wave 50)
- **Capabilities:**
  - Added offline pre-execution detector `src/agentguard/detectors/identity_sso_oauth_saml_guard.py` (`IdentitySsoOauthSamlFlag`, `scan_identity_sso_oauth_saml_call`) wired across all 10 runtime modules (`pyproject.toml`, `__init__.py`, `models.py`, `guard.py` `enable_identity_sso_oauth_saml_guard` with `redacted_output is None` guard, `policy_bundle.py`, `audit_chain.py`, `incident_forensics.py`, `sarif.py`, `cli.py` `scan-identity-sso`, `server.py` `/v1/identity-sso/scan`).
  - Zero runtime dependencies preserved (`dependencies = []`).
- **Verification Gates:**
  - `ruff check --no-cache`: `All checks passed!` (`0` errors)
  - Focused `tests/test_v120_identity_sso_oauth_saml_guard.py`: **`2,419` passed in `1.75s`**
  - Full `tests/` suite: **`46,421` passed in `35.05s`** (`0` failures)
  - `git diff --check`: clean
