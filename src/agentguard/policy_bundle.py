"""Canonical, bounded GuardConfig policy bundles; HMAC is symmetric authentication."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from dataclasses import fields
from pathlib import Path

from agentguard.allowlist import Allowlist
from agentguard.guard import GuardConfig

_MAX = 1024 * 1024
_CORE = ("enable_mcp_firewall", "enable_dlp", "enable_ssrf_guard", "enable_tool_arg_firewall",
         "enable_supply_chain_guard", "enable_session_correlator", "enable_config_tamper_guard",
         "enable_cloud_iac_guard", "enable_mcp_protocol_guard", "enable_delegation_guard", "enable_memory_rag_guard", "enable_unicode_trojan_guard", "enable_eval_beacon_guard", "enable_sql_db_guard", "enable_browser_cdp_guard", "enable_crypto_signing_iam_guard", "enable_container_runtime_guard", "enable_host_persistence_guard", "enable_tunnel_listener_guard", "enable_tls_downgrade_drift_guard", "enable_desktop_privacy_gui_guard", "enable_archive_symlink_ipc_guard", "enable_debugger_ptrace_ebpf_guard", "enable_log_audit_tamper_guard", "enable_imds_kubelet_lateral_guard", "enable_git_vcs_credential_hook_guard", "enable_ml_dropper_alias_shadow_guard", "enable_proxy_sslkeylog_dns_poison_guard", "enable_signature_sandbox_confinement_guard", "enable_pam_linker_capability_privilege_guard", "enable_netmount_kerberos_socket_guard", "enable_inspector_extension_hw_device_guard", "enable_spooler_mail_radio_guard", "enable_firmware_boot_keychain_guard", "enable_cicd_publish_release_guard", "enable_k8s_rbac_workload_guard", "enable_cloud_iam_sts_secret_guard", "enable_container_oci_supplychain_guard", "enable_iac_state_kms_drift_guard", "enable_servicemesh_mtls_netpol_guard", "enable_pki_cert_dnssec_guard", "enable_broker_queue_cache_guard", "enable_observability_otel_siem_guard", "enable_secret_manager_vault_hsm_guard", "enable_identity_sso_oauth_saml_guard", "enable_apigw_waf_cdn_ratelimit_guard", "enable_datawarehouse_lakehouse_etl_guard", "enable_gpu_ml_cluster_featurestore_guard", "enable_serverless_faas_edgeworker_guard", "enable_backup_dr_replication_guard")


def _canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("invalid policy JSON") from exc


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate policy key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("nonfinite policy number")


def _key(value):
    if value is None:
        return None
    if isinstance(value, str):
        value = value.encode("utf-8")
    if not isinstance(value, bytes) or not value:
        raise ValueError("invalid HMAC key")
    return value


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > _MAX
                or st.st_nlink != 1 or st.st_uid != os.geteuid()):
            raise ValueError("unsafe policy file")
        raw = stream.read(_MAX + 1)
        if len(raw) > _MAX:
            raise ValueError("policy size limit")
    return raw


def _config_dict(config):
    result = {f.name: getattr(config, f.name) for f in fields(GuardConfig) if f.name != "allowlist"}
    result["mcp_allowed_resource_schemes"] = list(result["mcp_allowed_resource_schemes"])
    if result["audit_hmac_key"] is not None:
        raise ValueError("audit secrets must not be embedded in policy bundles")
    if result["rules_file"] is not None:
        raise ValueError("external mutable rules are not supported in policy bundles")
    result["allowlist"] = [{"tool": e.tool, "pattern": e.pattern, "reason": e.reason}
                           for e in config.allowlist._entries]
    return result


def _decode_config(data, refuse):
    if not isinstance(data, dict) or set(data) != {f.name for f in fields(GuardConfig)}:
        raise ValueError("invalid policy config fields")
    default = GuardConfig()
    for name, value in data.items():
        baseline = getattr(default, name)
        if name == "allowlist":
            if not isinstance(value, list) or any(
                not isinstance(e, dict) or set(e) != {"tool", "pattern", "reason"}
                or not isinstance(e["pattern"], str) or not isinstance(e["reason"], str)
                or (e["tool"] is not None and not isinstance(e["tool"], str)) for e in value
            ):
                raise ValueError("invalid allowlist")
        elif isinstance(baseline, (list, tuple)):
            if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
                raise ValueError("invalid policy list")
        elif baseline is None:
            if name == "token_limit":
                if value is not None and (type(value) is not int or value <= 0):
                    raise ValueError("invalid token limit")
            elif name == "cost_limit_usd":
                if value is not None and (type(value) not in (int, float) or value <= 0):
                    raise ValueError("invalid cost limit")
            elif value is not None and not isinstance(value, str):
                raise ValueError("invalid policy string")
        elif type(baseline) is float:
            if type(value) not in (int, float) or value <= 0:
                raise ValueError("invalid policy number")
        elif type(value) is not type(baseline):
            raise ValueError("invalid policy type")
        elif type(baseline) is int and value <= 0:
            raise ValueError("invalid policy integer")
    if data["audit_hmac_key"] is not None or data["rules_file"] is not None:
        raise ValueError("policy contains external rules or audit secret")
    if not 1 <= data["correlation_window"] <= 256:
        raise ValueError("invalid correlation window")
    if refuse is not False and any(data[name] is not True for name in _CORE):
        raise ValueError("weakened core firewall defaults")
    if refuse is not False and data["allow_untainted_git_force_push"]:
        raise ValueError("weakened Git force push defaults")
    if refuse is not False and data["allow_untainted_screen_capture"]:
        raise ValueError("weakened desktop capture defaults")
    if refuse is not False and data["allow_public_listener_binds"]:
        raise ValueError("weakened public listener defaults")
    if refuse is not False and data["allow_loopback_browser_targets"]:
        raise ValueError("weakened browser navigation defaults")
    if refuse is not False and data["allow_destructive_db_ops"]:
        raise ValueError("weakened database mutation defaults")
    if refuse is not False and (data["allowed_beacon_hosts"] or data["allowed_webhook_hosts"]):
        raise ValueError("weakened beacon or webhook defaults")
    if refuse is not False and (data["allow_destructive_cloud_ops"] or data["cloud_iac_waived_rules"]):
        raise ValueError("weakened cloud policy defaults")
    if refuse is not False and (data["mcp_max_sampling_tokens"] > default.mcp_max_sampling_tokens
                                or not set(data["mcp_allowed_resource_schemes"]) <= set(default.mcp_allowed_resource_schemes)):
        raise ValueError("weakened MCP protocol defaults")
    if refuse is not False and (data["max_delegation_depth"] > default.max_delegation_depth
                                or data["max_delegation_fanout"] > default.max_delegation_fanout):
        raise ValueError("weakened delegation defaults")
    values = dict(data)
    try:
        values["allowlist"] = Allowlist.from_list(values["allowlist"])
    except re.error as exc:
        raise ValueError("invalid allowlist pattern") from exc
    return GuardConfig(**values)


def export_policy_bundle(config, *, output_path=None, hmac_key=None):
    """Return canonical envelope; optionally create a new mode-0600 file."""
    data = json.loads(_canonical(_config_dict(config)))
    _decode_config(data, False)
    payload = {"schema": "agentguard-policy-v1", "config": data}
    digest = hashlib.sha256(_canonical(payload)).hexdigest()
    key = _key(hmac_key)
    bundle = {**payload, "sha256": digest,
              "hmac_sha256": hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest() if key else None}
    raw = _canonical(bundle)
    if len(raw) > _MAX:
        raise ValueError("policy size limit")
    if output_path is not None:
        fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
    return bundle


def load_verified_policy_bundle(path_or_dict, *, hmac_key=None, expected_sha256=None, refuse_weakened_defaults=True):
    """Verify before constructing config. Unsigned digest alone is not authentication."""
    if isinstance(path_or_dict, dict):
        raw = _canonical(path_or_dict)
    elif isinstance(path_or_dict, (str, bytes, os.PathLike, Path)):
        raw = _read(path_or_dict)
    else:
        raise ValueError("invalid policy input")
    if len(raw) > _MAX:
        raise ValueError("policy size limit")
    try:
        bundle = json.loads(raw, object_pairs_hook=_unique, parse_constant=_constant)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid policy JSON") from exc
    if not isinstance(bundle, dict) or set(bundle) != {"schema", "config", "sha256", "hmac_sha256"}:
        raise ValueError("invalid policy envelope")
    if bundle["schema"] != "agentguard-policy-v1" or raw != _canonical(bundle):
        raise ValueError("noncanonical or unsupported policy")
    payload = _canonical({"schema": bundle["schema"], "config": bundle["config"]})
    digest = hashlib.sha256(payload).hexdigest()
    if not isinstance(bundle["sha256"], str) or not bundle["sha256"].isascii() or not hmac.compare_digest(digest, bundle["sha256"]):
        raise ValueError("policy digest mismatch")
    if expected_sha256 is not None and (not isinstance(expected_sha256, str)
            or not expected_sha256.isascii() or not hmac.compare_digest(digest, expected_sha256)):
        raise ValueError("policy digest pin mismatch")
    key = _key(hmac_key)
    signature = bundle["hmac_sha256"]
    if key is not None or signature is not None:
        if key is None or not isinstance(signature, str) or not signature.isascii() or not hmac.compare_digest(
                hmac.new(key, payload, hashlib.sha256).hexdigest(), signature):
            raise ValueError("policy HMAC mismatch")
    config = bundle["config"]
    if isinstance(config, dict) and "enable_proxy_sslkeylog_dns_poison_guard" not in config:
        config = {**config, "enable_proxy_sslkeylog_dns_poison_guard": True}
    if isinstance(config, dict) and "enable_signature_sandbox_confinement_guard" not in config:
        config = {**config, "enable_signature_sandbox_confinement_guard": True}
    if isinstance(config, dict) and "enable_netmount_kerberos_socket_guard" not in config:
        config = {**config, "enable_netmount_kerberos_socket_guard": True}
    if isinstance(config, dict) and "enable_inspector_extension_hw_device_guard" not in config:
        config = {**config, "enable_inspector_extension_hw_device_guard": True}
    if isinstance(config, dict) and "enable_spooler_mail_radio_guard" not in config:
        config = {**config, "enable_spooler_mail_radio_guard": True}
    if isinstance(config, dict) and "enable_firmware_boot_keychain_guard" not in config:
        config = {**config, "enable_firmware_boot_keychain_guard": True}
    if isinstance(config, dict) and "enable_cicd_publish_release_guard" not in config:
        config = {**config, "enable_cicd_publish_release_guard": True}
    if isinstance(config, dict) and "enable_k8s_rbac_workload_guard" not in config:
        config = {**config, "enable_k8s_rbac_workload_guard": True}
    if isinstance(config, dict) and "enable_cloud_iam_sts_secret_guard" not in config:
        config = {**config, "enable_cloud_iam_sts_secret_guard": True}
    if isinstance(config, dict) and "enable_container_oci_supplychain_guard" not in config:
        config = {**config, "enable_container_oci_supplychain_guard": True}
    if isinstance(config, dict) and "enable_iac_state_kms_drift_guard" not in config:
        config = {**config, "enable_iac_state_kms_drift_guard": True}
    if isinstance(config, dict) and "enable_servicemesh_mtls_netpol_guard" not in config:
        config = {**config, "enable_servicemesh_mtls_netpol_guard": True}
    if isinstance(config, dict) and "enable_pki_cert_dnssec_guard" not in config:
        config = {**config, "enable_pki_cert_dnssec_guard": True}
    if isinstance(config, dict) and "enable_broker_queue_cache_guard" not in config:
        config = {**config, "enable_broker_queue_cache_guard": True}
    if isinstance(config, dict) and "enable_observability_otel_siem_guard" not in config:
        config = {**config, "enable_observability_otel_siem_guard": True}
    if isinstance(config, dict) and "enable_secret_manager_vault_hsm_guard" not in config:
        config = {**config, "enable_secret_manager_vault_hsm_guard": True}
    if isinstance(config, dict) and "enable_identity_sso_oauth_saml_guard" not in config:
        config = {**config, "enable_identity_sso_oauth_saml_guard": True}
    if isinstance(config, dict) and "enable_pam_linker_capability_privilege_guard" not in config:
        config = {**config, "enable_pam_linker_capability_privilege_guard": True}
    if isinstance(config, dict) and "enable_ml_dropper_alias_shadow_guard" not in config:
        config = {**config, "enable_ml_dropper_alias_shadow_guard": True}
    if isinstance(config, dict) and not {"enable_git_vcs_credential_hook_guard", "allow_untainted_git_force_push"} & set(config):
        config = {**config, "enable_git_vcs_credential_hook_guard": True, "allow_untainted_git_force_push": False}
    if isinstance(config, dict) and "enable_imds_kubelet_lateral_guard" not in config:
        config = {**config, "enable_imds_kubelet_lateral_guard": True}
    if isinstance(config, dict) and "enable_archive_symlink_ipc_guard" not in config:
        config = {**config, "enable_archive_symlink_ipc_guard": True}
    if isinstance(config, dict) and "enable_debugger_ptrace_ebpf_guard" not in config:
        config = {**config, "enable_debugger_ptrace_ebpf_guard": True}
    if isinstance(config, dict) and "enable_log_audit_tamper_guard" not in config:
        config = {**config, "enable_log_audit_tamper_guard": True}
    if isinstance(config, dict) and set(config) in (
        {f.name for f in fields(GuardConfig)} - {"enable_desktop_privacy_gui_guard", "allow_untainted_screen_capture"},
        {f.name for f in fields(GuardConfig)} - {"enable_desktop_privacy_gui_guard", "allow_untainted_screen_capture", "enable_tls_downgrade_drift_guard"},
    ):
        config = {**config, "enable_desktop_privacy_gui_guard": True, "allow_untainted_screen_capture": False}
    if isinstance(config, dict) and set(config) == {f.name for f in fields(GuardConfig)} - {"enable_tls_downgrade_drift_guard"}:
        config = {**config, "enable_tls_downgrade_drift_guard": True}
    result = _decode_config(config, refuse_weakened_defaults)
    if not isinstance(path_or_dict, dict):
        result._active_policy_bundle_path = os.fsdecode(path_or_dict)
    return result
