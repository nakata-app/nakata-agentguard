"""
nakata-agentguard: lightweight agentic loop detector and safety monitor.

Quick start::

    from agentguard import AgentGuard, Action

    guard = AgentGuard()
    report = guard.record("bash", {"cmd": "ls -la"})
    if report.action == Action.HALT:
        raise RuntimeError(report.reason)
"""

from agentguard.allowlist import Allowlist
from agentguard.audit_chain import TamperEvidentAuditChain, verify_audit_chain
from agentguard.detectors.apigw_waf_cdn_ratelimit_guard import scan_apigw_waf_cdn_ratelimit_call
from agentguard.detectors.archive_symlink_ipc_guard import scan_archive_symlink_ipc_call
from agentguard.detectors.backup_dr_replication_guard import scan_backup_dr_replication_call
from agentguard.detectors.broker_queue_cache_guard import scan_broker_queue_cache_call
from agentguard.detectors.browser_cdp_guard import scan_browser_cdp_call
from agentguard.detectors.cicd_publish_release_guard import scan_cicd_publish_release_call
from agentguard.detectors.cloud_iac_guard import scan_cloud_iac_call
from agentguard.detectors.cloud_iam_sts_secret_guard import scan_cloud_iam_sts_secret_call
from agentguard.detectors.config_tamper_guard import scan_control_plane_tamper
from agentguard.detectors.container_oci_supplychain_guard import scan_container_oci_supplychain_call
from agentguard.detectors.container_runtime_guard import scan_container_runtime_call
from agentguard.detectors.crypto_signing_iam_guard import scan_crypto_signing_iam_call
from agentguard.detectors.datawarehouse_lakehouse_etl_guard import scan_datawarehouse_lakehouse_etl_call
from agentguard.detectors.debugger_ptrace_ebpf_guard import scan_debugger_ptrace_ebpf_call
from agentguard.detectors.desktop_privacy_gui_guard import scan_desktop_privacy_gui_call
from agentguard.detectors.dlp import DlpFinding, SecretDlpScanner
from agentguard.detectors.eval_beacon_guard import scan_eval_and_beacon
from agentguard.detectors.firmware_boot_keychain_guard import scan_firmware_boot_keychain_call
from agentguard.detectors.git_vcs_credential_hook_guard import scan_git_vcs_credential_hook_call
from agentguard.detectors.gpu_ml_cluster_featurestore_guard import scan_gpu_ml_cluster_featurestore_call
from agentguard.detectors.host_persistence_guard import scan_host_persistence_call
from agentguard.detectors.iac_state_kms_drift_guard import scan_iac_state_kms_drift_call
from agentguard.detectors.identity_sso_oauth_saml_guard import scan_identity_sso_oauth_saml_call
from agentguard.detectors.imds_kubelet_lateral_guard import scan_imds_kubelet_lateral_call
from agentguard.detectors.inspector_extension_hw_device_guard import scan_inspector_extension_hw_device_call
from agentguard.detectors.k8s_rbac_workload_guard import scan_k8s_rbac_workload_call
from agentguard.detectors.log_audit_tamper_guard import scan_log_audit_tamper_call
from agentguard.detectors.mcp_firewall import McpFirewall, McpFlag
from agentguard.detectors.mcp_protocol_guard import scan_mcp_protocol_message
from agentguard.detectors.memory_rag_guard import scan_memory_rag_call
from agentguard.detectors.ml_dropper_alias_shadow_guard import scan_ml_dropper_alias_shadow_call
from agentguard.detectors.netmount_kerberos_socket_guard import scan_netmount_kerberos_socket_call
from agentguard.detectors.observability_otel_siem_guard import scan_observability_otel_siem_call
from agentguard.detectors.pam_linker_capability_privilege_guard import scan_pam_linker_capability_privilege_call
from agentguard.detectors.pki_cert_dnssec_guard import scan_pki_cert_dnssec_call
from agentguard.detectors.proxy_sslkeylog_dns_poison_guard import scan_proxy_sslkeylog_dns_poison_call
from agentguard.detectors.secret_manager_vault_hsm_guard import scan_secret_manager_vault_hsm_call
from agentguard.detectors.serverless_faas_edgeworker_guard import scan_serverless_faas_edgeworker_call
from agentguard.detectors.servicemesh_mtls_netpol_guard import scan_servicemesh_mtls_netpol_call
from agentguard.detectors.session_correlator import SessionExfilCorrelator
from agentguard.detectors.signature_sandbox_confinement_guard import scan_signature_sandbox_confinement_call
from agentguard.detectors.spooler_mail_radio_guard import scan_spooler_mail_radio_call
from agentguard.detectors.sql_db_guard import scan_sql_db_call
from agentguard.detectors.ssrf import SsrfEgressDetector, SsrfFlag
from agentguard.detectors.subagent_delegation_guard import scan_delegation_call
from agentguard.detectors.supply_chain_guard import scan_supply_chain_and_exfil
from agentguard.detectors.tls_downgrade_drift_guard import scan_tls_downgrade_or_drift_call
from agentguard.detectors.tool_arg_firewall import scan_tool_arguments
from agentguard.detectors.tunnel_listener_guard import scan_tunnel_listener_call
from agentguard.detectors.unicode_trojan_guard import scan_unicode_and_terminal, strip_dangerous_terminal_escapes
from agentguard.detectors.untrusted_output import UntrustedOutputFlag, UntrustedOutputScanner, wrap_untrusted_data
from agentguard.guard import AgentGuard, GuardConfig
from agentguard.incident_forensics import export_forensic_bundle, verify_forensic_bundle
from agentguard.models import (
    Action,
    AgentReport,
    ArchiveSymlinkIpcFlag,
    BudgetStatus,
    CloudIacFlag,
    ConfigTamperFlag,
    CorrelationFlag,
    DangerCategory,
    DangerFlag,
    DebuggerPtraceEbpfFlag,
    DelegationFlag,
    DesktopPrivacyGuiFlag,
    GitVcsCredentialHookFlag,
    ImdsKubeletLateralFlag,
    InspectorExtensionHwDeviceFlag,
    LogAuditTamperFlag,
    LoopInfo,
    LoopType,
    McpProtocolFlag,
    MemoryRagFlag,
    MlDropperAliasShadowFlag,
    NetmountKerberosSocketFlag,
    PamLinkerCapabilityPrivilegeFlag,
    ProxySslkeylogDnsPoisonFlag,
    SessionStats,
    SignatureSandboxConfinementFlag,
    SupplyChainFlag,
    ToolArgFlag,
    ToolCall,
    UnicodeTrojanFlag,
)
from agentguard.policy_bundle import export_policy_bundle, load_verified_policy_bundle
from agentguard.policy_drift import audit_policy_drift, sign_policy_drift_receipt, verify_policy_drift_receipt
from agentguard.posture import verify_defense_posture
from agentguard.sarif import export_sarif
from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

__version__ = "1.2.5"
__all__ = [
    "AgentGuard",
    "GuardConfig",
    "Allowlist",
    "Action",
    "AgentReport",
    "BudgetStatus",
    "DangerCategory",
    "DangerFlag",
    "LoopInfo",
    "LoopType",
    "SessionStats",
    "ToolCall",
    "ToolArgFlag",
    "SupplyChainFlag",
    "CorrelationFlag",
    "ConfigTamperFlag",
    "CloudIacFlag",
    "McpProtocolFlag",
    "DelegationFlag",
    "MemoryRagFlag",
    "MlDropperAliasShadowFlag",
    "PamLinkerCapabilityPrivilegeFlag",
    "NetmountKerberosSocketFlag",
    "InspectorExtensionHwDeviceFlag",
    "ProxySslkeylogDnsPoisonFlag",
    "SignatureSandboxConfinementFlag",
    "scan_memory_rag_call",
    "UnicodeTrojanFlag",
    "scan_unicode_and_terminal",
    "scan_eval_and_beacon",
    "scan_sql_db_call",
    "scan_browser_cdp_call",
    "scan_crypto_signing_iam_call",
    "scan_container_runtime_call",
    "scan_host_persistence_call",
    "scan_tunnel_listener_call",
    "scan_tls_downgrade_or_drift_call",
    "scan_desktop_privacy_gui_call",
    "DesktopPrivacyGuiFlag",
    "ArchiveSymlinkIpcFlag",
    "DebuggerPtraceEbpfFlag",
    "LogAuditTamperFlag",
    "ImdsKubeletLateralFlag",
    "GitVcsCredentialHookFlag",
    "scan_archive_symlink_ipc_call",
    "scan_debugger_ptrace_ebpf_call",
    "scan_log_audit_tamper_call",
    "scan_imds_kubelet_lateral_call",
    "scan_git_vcs_credential_hook_call",
    "scan_ml_dropper_alias_shadow_call",
    "scan_proxy_sslkeylog_dns_poison_call",
    "scan_signature_sandbox_confinement_call",
    "scan_pam_linker_capability_privilege_call",
    "scan_netmount_kerberos_socket_call",
    "scan_inspector_extension_hw_device_call",
    "scan_spooler_mail_radio_call",
    "scan_firmware_boot_keychain_call",
    "scan_cicd_publish_release_call",
    "scan_k8s_rbac_workload_call",
    "scan_cloud_iam_sts_secret_call",
    "scan_container_oci_supplychain_call",
    "scan_iac_state_kms_drift_call",
    "scan_servicemesh_mtls_netpol_call",
    "scan_pki_cert_dnssec_call",
    "scan_broker_queue_cache_call",
    "scan_observability_otel_siem_call",
    "scan_secret_manager_vault_hsm_call",
    "scan_identity_sso_oauth_saml_call",
    "scan_apigw_waf_cdn_ratelimit_call",
    "scan_datawarehouse_lakehouse_etl_call",
    "scan_gpu_ml_cluster_featurestore_call",
    "scan_serverless_faas_edgeworker_call",
    "scan_backup_dr_replication_call",
    "audit_policy_drift",
    "sign_policy_drift_receipt",
    "verify_policy_drift_receipt",
    "build_self_integrity_manifest",
    "verify_self_integrity",
    "strip_dangerous_terminal_escapes",
    "export_forensic_bundle",
    "verify_forensic_bundle",
    "verify_defense_posture",
    "scan_delegation_call",
    "scan_mcp_protocol_message",
    "scan_cloud_iac_call",
    "export_policy_bundle",
    "load_verified_policy_bundle",
    "scan_control_plane_tamper",
    "SessionExfilCorrelator",
    "scan_supply_chain_and_exfil",
    "scan_tool_arguments",
    "DlpFinding",
    "SecretDlpScanner",
    "McpFirewall",
    "McpFlag",
    "SsrfEgressDetector",
    "SsrfFlag",
    "export_sarif",
    "UntrustedOutputFlag",
    "UntrustedOutputScanner",
    "wrap_untrusted_data",
    "TamperEvidentAuditChain",
    "verify_audit_chain",
]
