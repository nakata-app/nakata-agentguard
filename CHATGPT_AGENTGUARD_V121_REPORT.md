# AgentGuard Milestone v1.2.1 — 47th Core Switch & 49,183 Tests: API-Gateway, WAF, CDN & Rate-Limit Security Firewall

- **Version:** `1.2.1` (zero runtime dependencies: `dependencies = []`)
- **47th Core Switch:** `enable_apigw_waf_cdn_ratelimit_guard: bool = True`
- **New Detector & Model:** `src/agentguard/detectors/apigw_waf_cdn_ratelimit_guard.py` (`ApigwWafCdnRatelimitFlag`, `scan_apigw_waf_cdn_ratelimit_call`) covering:
  - `apigw_cloud_waf_cdn_acl_or_authorizer_tamper` (`CWE-693`): AWS WAFv2/WAF ACL deletion/update/disassociation/rule-group/logging mutations, AWS API-Gateway v1/v2 authorizer/method/route/usage-plan mutations, CloudFront distribution/invalidation mutations, GCP Cloud Armor & Azure AppGW/FrontDoor WAF policy tampering, Cloudflare `flarectl`/REST firewall/SSL/purge mutations, Fastly VCL/WAF/service/purge mutations, `CLOUDFLARE_API_TOKEN`/`FASTLY_API_TOKEN` injections, and `authorization_type: NONE` / `viewer_protocol_policy: allow-all` manifests.
  - `apigw_kong_apisix_deck_admin_or_plugin_tamper` (`CWE-284`): Kong `deck sync`/`reset`, direct Kong (`:8001`)/APISIX (`:9180`) admin API mutations, `KONG_ADMIN_TOKEN`, `/etc/kong/kong.conf`, and `admin_listen = 0.0.0.0`.
  - `apigw_edge_waf_config_or_ratelimit_bypass` (`CWE-770`): `WAF_BYPASS`/`DISABLE_RATE_LIMIT` env vars, protected `/etc/modsecurity/modsecurity.conf`, `/etc/nginx/{nginx.conf,conf.d/waf.conf}`, `/etc/haproxy/haproxy.cfg`, `/etc/traefik/traefik.ya?ml`, and `SecRuleEngine Off|DetectionOnly` / `rate_limit_enabled: false` / `waf_enabled: false` manifests.
- **Full Pipeline Wiring:** `pyproject.toml`, `__init__.py`, `models.py`, `guard.py` (`redacted_output is None` guard + audit count), `policy_bundle.py`, `audit_chain.py`, `incident_forensics.py`, `sarif.py`, `cli.py` (`scan-apigw-waf`), `server.py` (`/v1/apigw-waf/scan`).
- **Verification:** `ruff check`: `0` issues; `PYTHONPATH=src pytest -q`: **`49,183 passed`** (`+2,762` tests in `40.60s`).
