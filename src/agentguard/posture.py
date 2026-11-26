"""Read-only, deterministic defense-in-depth posture verification."""
from __future__ import annotations

from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.mcp_firewall import McpFirewall
from agentguard.policy_bundle import _CORE, load_verified_policy_bundle


def verify_defense_posture(config, policy_bundle_path=None, mcp_pin_store_path=None, audit_log_path=None,
                          *, policy_hmac_key=None, policy_sha256=None, audit_hmac_key=None):
    """Check all current core switches and supplied or configured custody artifacts."""
    checks = []
    for name in (*_CORE, "enable_untrusted_output_scan"):
        checks.append({"check": name, "status": "PASS" if getattr(config, name, None) is True else "FAIL"})
    checks.append({"check": "allow_destructive_db_ops", "status": "PASS" if config.allow_destructive_db_ops is False else "FAIL"})
    checks.append({"check": "allow_loopback_browser_targets", "status": "PASS" if config.allow_loopback_browser_targets is False else "FAIL"})
    checks.append({"check": "allow_public_listener_binds", "status": "PASS" if config.allow_public_listener_binds is False else "FAIL"})
    checks.append({"check": "allow_untainted_screen_capture", "status": "PASS" if config.allow_untainted_screen_capture is False else "FAIL"})
    checks.append({"check": "allow_untainted_git_force_push", "status": "PASS" if config.allow_untainted_git_force_push is False else "FAIL"})
    for name, path in (("policy_bundle", policy_bundle_path),
                       ("mcp_pin_store", mcp_pin_store_path if mcp_pin_store_path is not None else config.mcp_pins_path),
                       ("audit_chain", audit_log_path if audit_log_path is not None else config.audit_log_path)):
        if path is None:
            checks.append({"check": name, "status": "NOT_SUPPLIED"})
            continue
        try:
            if name == "policy_bundle":
                load_verified_policy_bundle(path, hmac_key=policy_hmac_key, expected_sha256=policy_sha256)
            elif name == "mcp_pin_store":
                McpFirewall().load_pins(path)
            else:
                ok, _, _, _ = verify_audit_chain(path, audit_hmac_key if audit_hmac_key is not None else config.audit_hmac_key)
                if not ok:
                    raise ValueError("audit verification failed")
            checks.append({"check": name, "status": "PASS"})
        except (OSError, ValueError, TypeError, RecursionError, UnicodeError):
            checks.append({"check": name, "status": "FAIL"})
    status = "HEALTHY"
    if any(c["status"] == "FAIL" for c in checks[-3:]):
        status = "FAILED"
    elif any(c["status"] == "FAIL" for c in checks):
        status = "DEGRADED"
    return {"status": status, "checks": checks}
