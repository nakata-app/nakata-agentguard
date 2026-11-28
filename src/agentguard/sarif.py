"""Deterministic, secret-minimizing SARIF 2.1.0 export."""
from __future__ import annotations

from urllib.parse import quote

from agentguard.detectors.dlp import DlpFinding
from agentguard.detectors.mcp_firewall import McpFlag
from agentguard.detectors.ssrf import SsrfFlag
from agentguard.detectors.untrusted_output import UntrustedOutputFlag
from agentguard.models import (
    AgentReport,
    ApigwWafCdnRatelimitFlag,
    ArchiveSymlinkIpcFlag,
    BackupDrReplicationFlag,
    BrokerQueueCacheFlag,
    BrowserCdpFlag,
    CicdPublishReleaseFlag,
    CloudIacFlag,
    CloudIamStsSecretFlag,
    ConfigTamperFlag,
    ContainerOciSupplychainFlag,
    ContainerRuntimeFlag,
    CorrelationFlag,
    CryptoIamFlag,
    DangerFlag,
    DatawarehouseLakehouseEtlFlag,
    DebuggerPtraceEbpfFlag,
    DelegationFlag,
    DesktopPrivacyGuiFlag,
    EvalBeaconFlag,
    FirmwareBootKeychainFlag,
    GitVcsCredentialHookFlag,
    GpuMlClusterFeaturestoreFlag,
    HostPersistenceFlag,
    IacStateKmsDriftFlag,
    IdentitySsoOauthSamlFlag,
    ImdsKubeletLateralFlag,
    InspectorExtensionHwDeviceFlag,
    K8sRbacWorkloadFlag,
    LogAuditTamperFlag,
    McpProtocolFlag,
    MemoryRagFlag,
    MlDropperAliasShadowFlag,
    NetmountKerberosSocketFlag,
    ObservabilityOtelSiemFlag,
    PamLinkerCapabilityPrivilegeFlag,
    PkiCertDnssecFlag,
    ProxySslkeylogDnsPoisonFlag,
    SecretManagerVaultHsmFlag,
    ServerlessFaasEdgeworkerFlag,
    ServicemeshMtlsNetpolFlag,
    SignatureSandboxConfinementFlag,
    SpoolerMailRadioFlag,
    SqlDbFlag,
    SupplyChainFlag,
    TlsDriftFlag,
    ToolArgFlag,
    TunnelListenerFlag,
    UnicodeTrojanFlag,
)

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _rule(finding):
    if isinstance(finding, (ToolArgFlag, SupplyChainFlag, CorrelationFlag, ConfigTamperFlag, CloudIacFlag, McpProtocolFlag, DelegationFlag, MemoryRagFlag, UnicodeTrojanFlag, EvalBeaconFlag, SqlDbFlag, BrowserCdpFlag, CryptoIamFlag, ContainerRuntimeFlag, HostPersistenceFlag, TunnelListenerFlag, TlsDriftFlag, DesktopPrivacyGuiFlag, ArchiveSymlinkIpcFlag, DebuggerPtraceEbpfFlag, LogAuditTamperFlag, ImdsKubeletLateralFlag, GitVcsCredentialHookFlag, MlDropperAliasShadowFlag, ProxySslkeylogDnsPoisonFlag, SignatureSandboxConfinementFlag, PamLinkerCapabilityPrivilegeFlag, NetmountKerberosSocketFlag, InspectorExtensionHwDeviceFlag, SpoolerMailRadioFlag, FirmwareBootKeychainFlag, CicdPublishReleaseFlag, K8sRbacWorkloadFlag, CloudIamStsSecretFlag, ContainerOciSupplychainFlag, IacStateKmsDriftFlag, ServicemeshMtlsNetpolFlag, PkiCertDnssecFlag, BrokerQueueCacheFlag, ObservabilityOtelSiemFlag, SecretManagerVaultHsmFlag, IdentitySsoOauthSamlFlag, ApigwWafCdnRatelimitFlag, DatawarehouseLakehouseEtlFlag, GpuMlClusterFeaturestoreFlag, ServerlessFaasEdgeworkerFlag, BackupDrReplicationFlag)):
        return finding.rule_id, finding.cwe, finding.description
    if isinstance(finding, McpFlag):
        return "mcp." + finding.rule_id, "CWE-345", "MCP manifest integrity finding"
    if isinstance(finding, DlpFinding):
        return "dlp." + finding.rule_id, "CWE-200", "Credential-shaped data detected"
    if isinstance(finding, SsrfFlag):
        return finding.rule_id, "CWE-918", "Unsafe outbound URL detected"
    if isinstance(finding, UntrustedOutputFlag):
        return "output." + finding.rule_id, "CWE-74", "Untrusted output boundary finding"
    if isinstance(finding, DangerFlag):
        return "danger." + finding.category.value, "CWE-20", "Risky tool argument pattern"
    raise TypeError("unsupported SARIF finding")


def report_findings(findings):
    return [*findings.dangers, *findings.mcp_flags, *findings.dlp_flags,
            *findings.ssrf_flags, *findings.untrusted_output_flags, *findings.tool_arg_flags,
            *findings.supply_chain_flags, *findings.correlation_flags, *findings.config_tamper_flags,
            *findings.cloud_iac_flags, *findings.delegation_flags, *findings.memory_rag_flags,
            *findings.unicode_trojan_flags, *findings.eval_beacon_flags, *findings.sql_db_flags, *findings.browser_cdp_flags, *findings.crypto_iam_flags, *findings.container_runtime_flags, *findings.host_persistence_flags, *findings.tunnel_listener_flags, *findings.tls_drift_flags, *findings.desktop_privacy_gui_flags, *findings.archive_symlink_ipc_flags, *findings.debugger_ptrace_ebpf_flags, *findings.log_audit_tamper_flags, *findings.imds_kubelet_lateral_flags, *findings.git_vcs_credential_hook_flags, *findings.ml_dropper_alias_shadow_flags, *findings.proxy_sslkeylog_dns_poison_flags, *findings.signature_sandbox_confinement_flags, *findings.pam_linker_capability_privilege_flags, *findings.netmount_kerberos_socket_flags, *findings.inspector_extension_hw_device_flags, *findings.spooler_mail_radio_flags, *findings.firmware_boot_keychain_flags, *findings.cicd_publish_release_flags, *findings.k8s_rbac_workload_flags, *findings.cloud_iam_sts_secret_flags, *findings.container_oci_supplychain_flags, *findings.iac_state_kms_drift_flags, *findings.servicemesh_mtls_netpol_flags, *findings.pki_cert_dnssec_flags, *findings.broker_queue_cache_flags, *findings.observability_otel_siem_flags, *findings.secret_manager_vault_hsm_flags, *findings.identity_sso_oauth_saml_flags, *findings.apigw_waf_cdn_ratelimit_flags, *findings.datawarehouse_lakehouse_etl_flags, *findings.gpu_ml_cluster_featurestore_flags, *findings.serverless_faas_edgeworker_flags, *findings.backup_dr_replication_flags]


def export_sarif(findings, *, artifact_uri=None, error=False):
    """Export a report, individual finding, or iterable; never include raw arguments."""
    if isinstance(findings, AgentReport):
        findings = report_findings(findings)
    elif isinstance(findings, (McpFlag, DlpFinding, SsrfFlag, UntrustedOutputFlag, DangerFlag, ToolArgFlag, SupplyChainFlag, CorrelationFlag, ConfigTamperFlag, CloudIacFlag, McpProtocolFlag, DelegationFlag, MemoryRagFlag, UnicodeTrojanFlag, EvalBeaconFlag, SqlDbFlag, BrowserCdpFlag, CryptoIamFlag, ContainerRuntimeFlag, HostPersistenceFlag, TunnelListenerFlag, TlsDriftFlag, DesktopPrivacyGuiFlag, ArchiveSymlinkIpcFlag, DebuggerPtraceEbpfFlag, LogAuditTamperFlag, ImdsKubeletLateralFlag, GitVcsCredentialHookFlag, MlDropperAliasShadowFlag, ProxySslkeylogDnsPoisonFlag, SignatureSandboxConfinementFlag, PamLinkerCapabilityPrivilegeFlag, NetmountKerberosSocketFlag, InspectorExtensionHwDeviceFlag, SpoolerMailRadioFlag, FirmwareBootKeychainFlag, CicdPublishReleaseFlag, K8sRbacWorkloadFlag, CloudIamStsSecretFlag, ContainerOciSupplychainFlag, IacStateKmsDriftFlag, ServicemeshMtlsNetpolFlag, PkiCertDnssecFlag, BrokerQueueCacheFlag, ObservabilityOtelSiemFlag, SecretManagerVaultHsmFlag, IdentitySsoOauthSamlFlag, ApigwWafCdnRatelimitFlag, DatawarehouseLakehouseEtlFlag, GpuMlClusterFeaturestoreFlag, ServerlessFaasEdgeworkerFlag, BackupDrReplicationFlag)):
        findings = [findings]
    rules = {}
    results = []
    for finding in findings:
        rule_id, cwe, message = _rule(finding)
        rules[rule_id] = {
            "id": rule_id, "shortDescription": {"text": message},
            "properties": {"tags": ["security", "external/cwe/" + cwe.lower()]},
        }
        result = {"ruleId": rule_id, "level": "error" if finding.severity >= 9 else "warning",
                  "message": {"text": message}}
        if isinstance(finding, (SupplyChainFlag, CorrelationFlag, ConfigTamperFlag, CloudIacFlag, McpProtocolFlag, DelegationFlag, MemoryRagFlag, UnicodeTrojanFlag, EvalBeaconFlag, SqlDbFlag, BrowserCdpFlag, CryptoIamFlag, ContainerRuntimeFlag, HostPersistenceFlag, TunnelListenerFlag, TlsDriftFlag, DesktopPrivacyGuiFlag, ArchiveSymlinkIpcFlag, DebuggerPtraceEbpfFlag, LogAuditTamperFlag, ImdsKubeletLateralFlag, GitVcsCredentialHookFlag, MlDropperAliasShadowFlag, ProxySslkeylogDnsPoisonFlag, SignatureSandboxConfinementFlag, PamLinkerCapabilityPrivilegeFlag, NetmountKerberosSocketFlag, InspectorExtensionHwDeviceFlag, SpoolerMailRadioFlag, FirmwareBootKeychainFlag, CicdPublishReleaseFlag, K8sRbacWorkloadFlag, CloudIamStsSecretFlag, ContainerOciSupplychainFlag, IacStateKmsDriftFlag, ServicemeshMtlsNetpolFlag, PkiCertDnssecFlag, BrokerQueueCacheFlag, ObservabilityOtelSiemFlag, SecretManagerVaultHsmFlag, IdentitySsoOauthSamlFlag, ApigwWafCdnRatelimitFlag, DatawarehouseLakehouseEtlFlag, GpuMlClusterFeaturestoreFlag, ServerlessFaasEdgeworkerFlag, BackupDrReplicationFlag)):
            result["partialFingerprints"] = {"sha256": finding.fingerprint}
        if isinstance(finding, ConfigTamperFlag):
            result["properties"] = {"targetCategory": finding.target_category}
        if isinstance(finding, CorrelationFlag):
            result["properties"] = {"priorIndex": finding.prior_index, "source": finding.source}
        if artifact_uri is not None:
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": quote(str(artifact_uri), safe="/-._~")},
                "region": {"startLine": 1},
            }}]
        results.append(result)
    ordered = sorted(rules)
    indices = {rule_id: i for i, rule_id in enumerate(ordered)}
    for result in results:
        result["ruleIndex"] = indices[result["ruleId"]]
    results.sort(key=lambda r: (r["ruleId"], r["level"], r["message"]["text"]))
    run = {"tool": {"driver": {"name": "nakata-agentguard", "version": "1.2.5",
                               "rules": [rules[key] for key in ordered]}},
           "results": results}
    if error:
        run["invocations"] = [{"executionSuccessful": False, "toolExecutionNotifications": [
            {"level": "error", "message": {"text": "Invalid manifest or unsafe pin store"}}
        ]}]
    return {"$schema": _SCHEMA, "version": "2.1.0", "runs": [run]}
