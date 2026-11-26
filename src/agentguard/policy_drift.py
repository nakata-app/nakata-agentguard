"""Offline policy drift audit and authenticated, redacted receipts."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from agentguard.detectors.proxy_sslkeylog_dns_poison_guard import proxy_env_rule
from agentguard.detectors.signature_sandbox_confinement_guard import signature_env_rule
from agentguard.detectors.tls_downgrade_drift_guard import env_rule
from agentguard.policy_bundle import _CORE, _canonical, _key, _read, _unique, load_verified_policy_bundle
from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

_SCHEMA = "agentguard.policy_drift_receipt.v1"


def _unsafe(value):
    if not isinstance(value, str) or "*" in value:
        return True
    try:
        return not ipaddress.ip_address(value.strip("[]")).is_global
    except ValueError:
        pass
    try:
        host = urlsplit(value if "://" in value else "//" + value).hostname
        address = ipaddress.ip_address(host or value)
        return not address.is_global
    except ValueError:
        return False


def audit_policy_drift(config, environment=None, policy_bundle=None, *, policy_hmac_key=None,
                       integrity_manifest=None, integrity_hmac_key=None, integrity_sha256=None, root=None):
    """Audit explicit configuration and environment, never ambient secrets."""
    findings = set()
    for name in (*_CORE, "enable_untrusted_output_scan"):
        if getattr(config, name, None) is not True:
            findings.add("disabled:" + name)
    for name in ("allow_loopback_browser_targets", "allow_public_listener_binds", "allow_destructive_cloud_ops",
                 "allow_destructive_db_ops", "allow_control_plane_writes", "allow_shell_operators", "allow_untainted_screen_capture", "allow_untainted_git_force_push"):
        if getattr(config, name, None) is not False:
            findings.add("enabled:" + name)
    for name in ("ssrf_allow_hosts", "allowed_ssrf_hosts", "allowed_registries", "allowed_beacon_hosts",
                 "allowed_webhook_hosts", "allowed_paths", "allowed_control_paths", "cloud_iac_waived_rules"):
        values = getattr(config, name, ())
        if not isinstance(values, (list, tuple)) or any(_unsafe(v) for v in values):
            findings.add("allowlist:" + name)
    for entry in config.allowlist._entries:
        if entry.tool in {None, ""} or _unsafe(entry.tool) or _unsafe(entry.pattern) or entry.pattern in {"", ".", ".+", "^.*$"}:
            findings.add("allowlist:tool")
    if environment is not None:
        if not isinstance(environment, dict):
            findings.add("environment:invalid")
        else:
            for key, value in environment.items():
                if not isinstance(key, str) or not isinstance(value, (str, int, bool)):
                    findings.add("environment:invalid")
                elif (rule := env_rule(key, value) or proxy_env_rule(key, value) or signature_env_rule(key, value)):
                    findings.add("environment:" + rule)
    if policy_bundle is not None:
        try:
            if not _key(policy_hmac_key):
                raise ValueError("authenticated bundle required")
            bundled = load_verified_policy_bundle(policy_bundle, hmac_key=policy_hmac_key)
            from agentguard.policy_bundle import _config_dict
            if _canonical(_config_dict(bundled)) != _canonical(_config_dict(config)):
                findings.add("policy_bundle:mismatch")
        except (OSError, ValueError, TypeError, RecursionError):
            findings.add("policy_bundle:invalid")
    integrity_digest = None
    try:
        manifest = integrity_manifest
        if manifest is None:
            # Local inventory consistency, not a trusted external baseline.
            manifest = build_self_integrity_manifest(root)
        result = verify_self_integrity(manifest, root, hmac_key=integrity_hmac_key, expected_sha256=integrity_sha256)
        if result["ok"]:
            integrity_digest = result["manifest_sha256"]
        else:
            findings.add("self_integrity:invalid")
    except (OSError, ValueError, TypeError, RecursionError):
        findings.add("self_integrity:invalid")
    payload = {"status": "FAIL" if findings else "PASS", "findings": sorted(findings),
               "core_switch_count": len(_CORE) + 1, "integrity_sha256": integrity_digest,
               "integrity_trust": "pinned" if integrity_sha256 or integrity_hmac_key else "local_inventory"}
    return {**payload, "drift_sha256": hashlib.sha256(_canonical(payload)).hexdigest()}


def _validate(report):
    keys = {"status", "findings", "core_switch_count", "integrity_sha256", "integrity_trust", "drift_sha256"}
    if not isinstance(report, dict) or set(report) != keys:
        raise ValueError("invalid drift report")
    findings = report["findings"]
    if (not isinstance(findings, list) or any(not isinstance(f, str) or not re.fullmatch(r"[a-zA-Z0-9_:]+", f) for f in findings)
            or findings != sorted(set(findings)) or report["status"] != ("FAIL" if findings else "PASS")
            or type(report["core_switch_count"]) is not int or report["core_switch_count"] != len(_CORE) + 1
            or report["integrity_trust"] not in {"pinned", "local_inventory"}):
        raise ValueError("invalid drift report")
    digest = report["integrity_sha256"]
    if digest is None:
        if "self_integrity:invalid" not in findings:
            raise ValueError("missing integrity digest")
    elif not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid integrity digest")
    expected = hashlib.sha256(_canonical({k: v for k, v in report.items() if k != "drift_sha256"})).hexdigest()
    if not isinstance(report["drift_sha256"], str) or not report["drift_sha256"].isascii() or not hmac.compare_digest(expected, report["drift_sha256"]):
        raise ValueError("invalid drift digest")


def sign_policy_drift_receipt(report, *, hmac_key, output_path=None):
    _validate(report)
    key = _key(hmac_key)
    if key is None:
        raise ValueError("HMAC key required")
    payload = {"schema": _SCHEMA, "report": report}
    receipt = {**payload, "hmac_sha256": hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()}
    raw = _canonical(receipt)
    if len(raw) > 1048576:
        raise ValueError("receipt size limit")
    if output_path is not None:
        path = Path(output_path)
        fd, temp = tempfile.mkstemp(prefix=".drift-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
    return receipt


def verify_policy_drift_receipt(receipt, *, hmac_key):
    try:
        key = _key(hmac_key)
        if key is None:
            return False
        if not isinstance(receipt, dict):
            raw = _read(receipt)
            receipt = json.loads(raw, object_pairs_hook=_unique)
            if raw != _canonical(receipt):
                return False
        if set(receipt) != {"schema", "report", "hmac_sha256"} or receipt["schema"] != _SCHEMA:
            return False
        _validate(receipt["report"])
        sig = receipt["hmac_sha256"]
        payload = {"schema": _SCHEMA, "report": receipt["report"]}
        return (isinstance(sig, str) and sig.isascii() and
                hmac.compare_digest(hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest(), sig))
    except (OSError, ValueError, TypeError, KeyError, RecursionError, UnicodeError):
        return False
