"""Strictly projected incident metadata, canonical integrity and private export."""
from __future__ import annotations

import hmac
import json
import os
import re
from collections import Counter

from agentguard.audit_chain import _canonical, _digest, _key, _mac, _open, _unique, verify_audit_chain
from agentguard.detectors.dlp import SecretDlpScanner
from agentguard.posture import verify_defense_posture

_HEX = re.compile(r"[0-9a-f]{64}")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,4}")
_SCHEMA = "agentguard-forensics-v1"


def redact_secrets(value):
    """Redact every projected string, including dictionary keys."""
    if isinstance(value, str):
        return SecretDlpScanner().redact(value)[0]
    if isinstance(value, dict):
        return {redact_secrets(k): redact_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_secrets(v) for v in value]
    return value


def incident_counts(flags):
    from agentguard.sarif import _rule

    counts = Counter()
    for flag in flags:
        try:
            _, cwe, _ = _rule(flag)
        except TypeError:
            continue
        if _CWE.fullmatch(cwe):
            counts[cwe] += 1
    return counts


def build_forensic_bundle(guard, *, hmac_key=None):
    """No raw calls, outputs, paths, user labels, or reasons enter the bundle."""
    posture = verify_defense_posture(guard.config)
    audit = {"status": "NOT_SUPPLIED", "entries": 0, "head": None}
    if guard.config.audit_log_path is not None:
        ok, count, head, _ = verify_audit_chain(guard.config.audit_log_path, guard.config.audit_hmac_key)
        if not ok:
            raise ValueError("audit chain verification failed")
        audit = {"status": "PASS", "entries": count, "head": head}
    payload = redact_secrets({"schema": _SCHEMA, "blocked_events": guard._incident_blocked,
                              "cwe_breakdown": dict(guard._incident_cwes), "posture": posture, "audit_chain": audit})
    _validate_payload(payload)
    digest = _digest(payload)
    result = {"payload": payload, "sha256": digest}
    key = _key(hmac_key)
    if key is not None:
        result["hmac_sha256"] = _mac(key, digest)
    return result


def validate_incident_counts(blocked, counts):
    if type(blocked) is not int or blocked < 0:
        raise ValueError("invalid incident count")
    if not isinstance(counts, dict) or any(not isinstance(k, str) or not _CWE.fullmatch(k) or type(v) is not int or v <= 0 for k, v in counts.items()):
        raise ValueError("invalid CWE counts")
    if not blocked and counts:
        raise ValueError("inconsistent incident count")


def _validate_payload(payload):
    if not isinstance(payload, dict) or set(payload) != {"schema", "blocked_events", "cwe_breakdown", "posture", "audit_chain"}:
        raise ValueError("invalid forensic payload")
    if payload["schema"] != _SCHEMA:
        raise ValueError("invalid schema")
    validate_incident_counts(payload["blocked_events"], payload["cwe_breakdown"])
    from agentguard.policy_bundle import _CORE

    posture = payload["posture"]
    if not isinstance(posture, dict) or set(posture) != {"status", "checks"}:
        raise ValueError("invalid posture")
    names = [*_CORE, "enable_untrusted_output_scan", "allow_destructive_db_ops", "allow_loopback_browser_targets", "allow_public_listener_binds", "allow_untainted_screen_capture", "allow_untainted_git_force_push", "policy_bundle", "mcp_pin_store", "audit_chain"]
    checks = posture["checks"]
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_backup_dr_replication_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_serverless_faas_edgeworker_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_gpu_ml_cluster_featurestore_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_datawarehouse_lakehouse_etl_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_apigw_waf_cdn_ratelimit_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_identity_sso_oauth_saml_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_secret_manager_vault_hsm_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_observability_otel_siem_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_broker_queue_cache_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_pki_cert_dnssec_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_servicemesh_mtls_netpol_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_iac_state_kms_drift_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_container_oci_supplychain_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_cloud_iam_sts_secret_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_k8s_rbac_workload_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_cicd_publish_release_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_firmware_boot_keychain_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_spooler_mail_radio_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_inspector_extension_hw_device_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_netmount_kerberos_socket_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_pam_linker_capability_privilege_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_signature_sandbox_confinement_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_proxy_sslkeylog_dns_poison_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_ml_dropper_alias_shadow_guard")
    if isinstance(checks, list) and len(checks) <= len(names) - 2:
        names.remove("enable_git_vcs_credential_hook_guard")
        names.remove("allow_untainted_git_force_push")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_imds_kubelet_lateral_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_log_audit_tamper_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_debugger_ptrace_ebpf_guard")
    if isinstance(checks, list) and len(checks) < len(names):
        names.remove("enable_archive_symlink_ipc_guard")
    if isinstance(checks, list) and len(checks) <= len(names) - 2:
        names.remove("enable_desktop_privacy_gui_guard")
        names.remove("allow_untainted_screen_capture")
        if len(checks) < len(names):
            names.remove("enable_tls_downgrade_drift_guard")
    if isinstance(checks, list) and len(checks) in {len(names) - 2, len(names) - 3, len(names) - 4, len(names) - 5, len(names) - 7, len(names) - 9}:
        omitted = {"enable_tunnel_listener_guard", "allow_public_listener_binds"}
        if len(checks) <= len(names) - 3:
            omitted.add("enable_host_persistence_guard")
        if len(checks) <= len(names) - 4:
            omitted.add("enable_container_runtime_guard")
        if len(checks) <= len(names) - 5:
            omitted.add("enable_crypto_signing_iam_guard")
        if len(checks) <= len(names) - 7:
            omitted.update({"enable_browser_cdp_guard", "allow_loopback_browser_targets"})
        if len(checks) == len(names) - 9:
            omitted.update({"enable_sql_db_guard", "allow_destructive_db_ops"})
        names = [n for n in names if n not in omitted]
    if not isinstance(checks, list) or len(checks) != len(names):
        raise ValueError("invalid posture checks")
    for check, name in zip(checks, names):
        if not isinstance(check, dict) or set(check) != {"check", "status"} or check["check"] != name or check["status"] not in ("PASS", "FAIL", "NOT_SUPPLIED"):
            raise ValueError("invalid posture check")
        if (name.startswith("enable_") or name in {"allow_destructive_db_ops", "allow_loopback_browser_targets", "allow_public_listener_binds", "allow_untainted_screen_capture", "allow_untainted_git_force_push"}) and check["status"] == "NOT_SUPPLIED":
            raise ValueError("missing switch")
    status = "FAILED" if any(c["status"] == "FAIL" for c in checks[-3:]) else (
        "DEGRADED" if any(c["status"] == "FAIL" for c in checks) else "HEALTHY")
    if posture["status"] != status:
        raise ValueError("inconsistent posture")
    audit = payload["audit_chain"]
    if not isinstance(audit, dict) or set(audit) != {"status", "entries", "head"} or type(audit["entries"]) is not int or audit["entries"] < 0:
        raise ValueError("invalid audit summary")
    if audit["status"] == "PASS":
        if not isinstance(audit["head"], str) or not _HEX.fullmatch(audit["head"]) or checks[-1]["status"] != "PASS":
            raise ValueError("invalid audit head")
    elif audit != {"status": "NOT_SUPPLIED", "entries": 0, "head": None} or checks[-1]["status"] != "NOT_SUPPLIED":
        raise ValueError("invalid audit state")


def export_forensic_bundle(guard, output_path, *, hmac_key=None):
    bundle = build_forensic_bundle(guard, hmac_key=hmac_key)
    fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(_canonical(bundle) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    return bundle


def verify_forensic_bundle(path, *, hmac_key=None, expected_sha256=None):
    """Return False for malformed, unauthenticated, or tampered reports."""
    try:
        with _open(path) as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            return False
        data = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(data, dict) or set(data) not in ({"payload", "sha256"}, {"payload", "sha256", "hmac_sha256"}) or raw != _canonical(data) + b"\n":
            return False
        _validate_payload(data["payload"])
        digest = _digest(data["payload"])
        if not hmac.compare_digest(data["sha256"], digest):
            return False
        if expected_sha256 is not None and not hmac.compare_digest(expected_sha256, digest):
            return False
        key = _key(hmac_key)
        if key is None:
            return "hmac_sha256" not in data
        return "hmac_sha256" in data and hmac.compare_digest(data["hmac_sha256"], _mac(key, digest))
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return False
