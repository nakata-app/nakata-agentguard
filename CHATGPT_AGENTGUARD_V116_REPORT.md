# AgentGuard Milestone v1.1.6 Report — 42nd Core Switch PKI, X.509, CA Trust-Store & DNSSEC Firewall (36,364 Tests)

- **Version:** `1.1.6` (`autonomous_wave46`)
- **Core Posture Switches:** **`42`** (`enable_pki_cert_dnssec_guard: bool = True`)
- **Runtime Dependencies:** `dependencies = []` (zero external runtime dependencies)

## Deliverables
- Added `src/agentguard/detectors/pki_cert_dnssec_guard.py` (`PkiCertDnssecFlag`, `scan_pki_cert_dnssec_call`) with 3 deterministic rules (`pki_system_ca_trust_store_tamper`, `pki_weak_signing_or_private_key_export`, `pki_dnssec_or_tls_verification_bypass`).
- Wired `v1.1.6` across `pyproject.toml`, `__init__.py`, `models.py`, `guard.py` (`scan_pki_cert_dnssec`), `policy_bundle.py`, `audit_chain.py`, `incident_forensics.py`, `sarif.py`, `cli.py` (`scan-pki-dnssec`), and `server.py` (`POST /v1/pki-dnssec/scan`).
- Added comprehensive matrix test suite `tests/test_v116_pki_cert_dnssec_guard.py` (`+2,384` tests) and updated switch/version assertions across prior milestone tests.

## Independent Verification
- `ruff check --no-cache src tests`: **0 errors**.
- Focused `v1.1.6` suite: **`2,384 passed`**.
- Full `nakata-agentguard` suite: **`36,364 passed / 0 failed`** (`31.70s`).
- `argus_audit_repo`: **`PASS` (`0` findings across `65` files)**.
- `git diff --check`: clean.
