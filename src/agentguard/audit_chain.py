"""Private JSONL audit chain; retain an external head to detect truncation."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import stat
import time
from typing import Any

GENESIS = "0" * 64


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _key(key: str | bytes | None) -> bytes | None:
    if key is None:
        return None
    value = key.encode() if isinstance(key, str) else key
    if not value:
        raise ValueError("empty audit HMAC key")
    return value


def _mac(key: bytes, digest: str) -> str:
    return hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()


def _open(path, write=False):
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_RDWR | os.O_APPEND | os.O_CREAT if write else os.O_RDONLY)
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise ValueError("audit path must be a private regular file")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("audit file must have 0600 permissions")
        return os.fdopen(fd, "r+b" if write else "rb")
    except BaseException:
        os.close(fd)
        raise


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def _reject_constant(_):
    raise ValueError("non-finite JSON")


def _verify(stream, key):
    head = GENESIS
    count = 0
    try:
        for line in stream:
            if not line.endswith(b"\n"):
                raise ValueError("incomplete record")
            record = json.loads(line, object_pairs_hook=_unique, parse_constant=_reject_constant)
            if not isinstance(record, dict) or line != _canonical(record) + b"\n":
                raise ValueError("noncanonical record")
            digest = record.pop("entry_hash")
            signature = record.pop("hmac_sha256", None)
            required = {"seq", "timestamp", "prev_hash", "call_key", "action", "findings_digest"}
            if set(record) not in (required, required | {"summary_counts"}):
                raise ValueError("invalid fields")
            if "summary_counts" in record:
                _validate_counts(record["summary_counts"])
            if type(record["seq"]) is not int or record["seq"] != count + 1 or record["prev_hash"] != head:
                raise ValueError("sequence or previous hash mismatch")
            if (type(record["timestamp"]) not in (int, float) or not math.isfinite(record["timestamp"])
                    or not isinstance(record["call_key"], str) or not isinstance(record["action"], str)
                    or not isinstance(record["findings_digest"], str)
                    or len(record["findings_digest"]) != 64
                    or any(c not in "0123456789abcdef" for c in record["findings_digest"])):
                raise ValueError("invalid record values")
            if not isinstance(digest, str) or not hmac.compare_digest(digest, _digest(record)):
                raise ValueError("entry hash mismatch")
            if key is not None:
                if not isinstance(signature, str) or not hmac.compare_digest(signature, _mac(key, digest)):
                    raise ValueError("HMAC mismatch")
            elif signature is not None:
                raise ValueError("HMAC key required")
            count += 1
            head = digest
        return True, count, head, None
    except (ValueError, TypeError, KeyError, UnicodeError, OSError):
        return False, count, head, f"invalid audit record at sequence {count + 1}"


def verify_audit_chain(path, hmac_key=None) -> tuple[bool, int, str, str | None]:
    import fcntl

    try:
        with _open(path) as stream:
            fcntl.flock(stream, fcntl.LOCK_SH)
            return _verify(stream, _key(hmac_key))
    except (OSError, ValueError, TypeError):
        return False, 0, GENESIS, "cannot safely open or verify audit file"


def _validate_counts(counts):
    if (not isinstance(counts, dict) or set(counts) not in ({"tool_arg_count"}, {"tool_arg_count", "supply_chain_count"}, {"tool_arg_count", "supply_chain_count", "correlation_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count"},

                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count", "secret_manager_vault_hsm_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count", "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count", "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count", "apigw_waf_cdn_ratelimit_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count", "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count", "apigw_waf_cdn_ratelimit_count", "datawarehouse_lakehouse_etl_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count", "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count", "apigw_waf_cdn_ratelimit_count", "datawarehouse_lakehouse_etl_count", "gpu_ml_cluster_featurestore_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count", "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count", "apigw_waf_cdn_ratelimit_count", "datawarehouse_lakehouse_etl_count", "gpu_ml_cluster_featurestore_count", "serverless_faas_edgeworker_count"},
                                                                  {"tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count", "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count", "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count", "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count", "imds_kubelet_lateral_count", "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count", "inspector_extension_hw_device_count", "spooler_mail_radio_count", "firmware_boot_keychain_count", "cicd_publish_release_count", "k8s_rbac_workload_count", "cloud_iam_sts_secret_count", "container_oci_supplychain_count", "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count", "broker_queue_cache_count", "observability_otel_siem_count", "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count", "apigw_waf_cdn_ratelimit_count", "datawarehouse_lakehouse_etl_count", "gpu_ml_cluster_featurestore_count", "serverless_faas_edgeworker_count", "backup_dr_replication_count"})
            or any(type(v) is not int or v < 0 for v in counts.values())):
        raise ValueError("invalid audit summary counts")


class TamperEvidentAuditChain:
    def __init__(self, path, audit_hmac_key=None, *, hmac_key=None):
        if audit_hmac_key is not None and hmac_key is not None:
            raise ValueError("provide one HMAC key")
        self.path = path
        self._key = _key(audit_hmac_key if hmac_key is None else hmac_key)

    def append(self, call_key: str, action: str, findings: Any = None, *, timestamp=None, summary_counts=None) -> str:
        import fcntl

        if not isinstance(call_key, str) or not isinstance(action, str):
            raise ValueError("invalid audit call key or action")
        if timestamp is not None and (type(timestamp) not in (int, float) or not math.isfinite(timestamp)):
            raise ValueError("invalid audit timestamp")
        with _open(self.path, write=True) as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            stream.seek(0)
            ok, count, head, error = _verify(stream, self._key)
            if not ok:
                raise ValueError(error)
            record = {"seq": count + 1, "timestamp": time.time() if timestamp is None else timestamp,
                      "prev_hash": head, "call_key": call_key, "action": action,
                      "findings_digest": _digest(findings)}
            if summary_counts is not None:
                _validate_counts(summary_counts)
                record["summary_counts"] = dict(summary_counts)
            digest = _digest(record)
            record["entry_hash"] = digest
            if self._key is not None:
                record["hmac_sha256"] = _mac(self._key, digest)
            stream.write(_canonical(record) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
            return digest
