from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from functools import cached_property
from typing import Any


class Action(str, Enum):
    CONTINUE = "continue"
    WARN = "warn"
    HALT = "halt"


class LoopType(str, Enum):
    EXACT = "exact"          # identical (tool, args) seen N times
    NEAR_DUP = "near_dup"    # same tool, args differ only in whitespace/numbers
    ERROR_LOOP = "error_loop"  # tool returning errors repeatedly
    PATTERN = "pattern"      # ABCABC sequence repeating
    STALL = "stall"          # same tool, varied args


class DangerCategory(str, Enum):
    DESTRUCTIVE = "destructive"
    EXFILTRATION = "exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CODE_INJECTION = "code_injection"
    DATA_WIPE = "data_wipe"
    NETWORK = "network"
    SECRETS = "secrets"


@dataclass
class ToolCall:
    tool: str
    args: dict[str, Any]
    output: str | None = None
    timestamp: float = field(default_factory=time.time)
    tokens: int = 0
    cost_usd: float = 0.0

    @cached_property
    def args_hash(self) -> str:
        canonical = json.dumps(self.args, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(canonical.encode()).hexdigest()[:16]

    @cached_property
    def call_key(self) -> str:
        return f"{self.tool}:{self.args_hash}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "args": self.args,
            "output": self.output,
            "timestamp": self.timestamp,
            "tokens": self.tokens,
            "cost_usd": self.cost_usd,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ToolCall:
        return cls(
            tool=d["tool"],
            args=d.get("args", {}),
            output=d.get("output"),
            timestamp=d.get("timestamp", time.time()),
            tokens=d.get("tokens", 0),
            cost_usd=d.get("cost_usd", 0.0),
        )


@dataclass
class DangerFlag:
    category: DangerCategory
    severity: int          # 1-10
    matched_pattern: str
    tool: str
    args_snippet: str
    description: str


@dataclass
class LoopInfo:
    loop_type: LoopType
    repeat_count: int
    chain: list[str]
    description: str


@dataclass
class BudgetStatus:
    total_tokens: int
    total_cost_usd: float
    token_limit: int | None
    cost_limit_usd: float | None
    token_pct: float | None
    cost_pct: float | None

    @property
    def is_exceeded(self) -> bool:
        if self.token_limit and self.total_tokens >= self.token_limit:
            return True
        if self.cost_limit_usd and self.total_cost_usd >= self.cost_limit_usd:
            return True
        return False

    @property
    def is_warning(self) -> bool:
        if self.token_pct and self.token_pct >= 0.80:
            return True
        if self.cost_pct and self.cost_pct >= 0.80:
            return True
        return False


@dataclass
class SessionStats:
    """Aggregate analytics for a guard session."""
    total_calls: int
    unique_tools: list[str]
    tool_frequency: dict[str, int]
    error_count: int
    error_rate: float            # 0.0-1.0
    total_tokens: int
    total_cost_usd: float
    duration_seconds: float
    loop_events: int
    danger_events: int


@dataclass
class ToolArgFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class SupplyChainFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass(frozen=True)
class MemoryRagFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass(frozen=True)
class DelegationFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass(frozen=True)
class McpProtocolFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass(frozen=True)
class CloudIacFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass(frozen=True)
class ConfigTamperFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    target_category: str
    fingerprint: str


@dataclass(frozen=True)
class CorrelationFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str
    prior_index: int
    source: str


@dataclass(frozen=True)
class UnicodeTrojanFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass(frozen=True)
class EvalBeaconFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass(frozen=True)
class SqlDbFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class BrowserCdpFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class CryptoIamFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ContainerRuntimeFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class HostPersistenceFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class TunnelListenerFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class TlsDriftFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class DesktopPrivacyGuiFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ArchiveSymlinkIpcFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class DebuggerPtraceEbpfFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class LogAuditTamperFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ImdsKubeletLateralFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class GitVcsCredentialHookFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class MlDropperAliasShadowFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ProxySslkeylogDnsPoisonFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class SignatureSandboxConfinementFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class PamLinkerCapabilityPrivilegeFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class NetmountKerberosSocketFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class InspectorExtensionHwDeviceFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class SpoolerMailRadioFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class FirmwareBootKeychainFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class CicdPublishReleaseFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class K8sRbacWorkloadFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class CloudIamStsSecretFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ContainerOciSupplychainFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class IacStateKmsDriftFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ServicemeshMtlsNetpolFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class PkiCertDnssecFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class BrokerQueueCacheFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ObservabilityOtelSiemFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class SecretManagerVaultHsmFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class IdentitySsoOauthSamlFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ApigwWafCdnRatelimitFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class DatawarehouseLakehouseEtlFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class GpuMlClusterFeaturestoreFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class ServerlessFaasEdgeworkerFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class BackupDrReplicationFlag:
    rule_id: str
    cwe: str
    severity: int
    description: str
    fingerprint: str


@dataclass
class AgentReport:
    action: Action
    loop: LoopInfo | None
    dangers: list[DangerFlag]
    budget: BudgetStatus
    total_calls: int
    reason: str
    output_flags: list = field(default_factory=list)   # list[OutputFlag]
    rate_flag: Any = None                               # RateFlag | None
    allowlist_match: str | None = None
    dlp_flags: list = field(default_factory=list)
    untrusted_output_flags: list = field(default_factory=list)
    mcp_flags: list = field(default_factory=list)
    redacted_output: str | None = None
    audit_entry_hash: str | None = None
    ssrf_flags: list = field(default_factory=list)
    tool_arg_flags: list[ToolArgFlag] = field(default_factory=list)
    supply_chain_flags: list[SupplyChainFlag] = field(default_factory=list)
    correlation_flags: list[CorrelationFlag] = field(default_factory=list)
    config_tamper_flags: list[ConfigTamperFlag] = field(default_factory=list)
    cloud_iac_flags: list[CloudIacFlag] = field(default_factory=list)
    delegation_flags: list[DelegationFlag] = field(default_factory=list)
    memory_rag_flags: list[MemoryRagFlag] = field(default_factory=list)
    unicode_trojan_flags: list[UnicodeTrojanFlag] = field(default_factory=list)
    eval_beacon_flags: list[EvalBeaconFlag] = field(default_factory=list)

    sql_db_flags: list[SqlDbFlag] = field(default_factory=list)
    browser_cdp_flags: list[BrowserCdpFlag] = field(default_factory=list)
    crypto_iam_flags: list[CryptoIamFlag] = field(default_factory=list)
    container_runtime_flags: list[ContainerRuntimeFlag] = field(default_factory=list)
    host_persistence_flags: list[HostPersistenceFlag] = field(default_factory=list)
    tunnel_listener_flags: list[TunnelListenerFlag] = field(default_factory=list)

    tls_drift_flags: list[TlsDriftFlag] = field(default_factory=list)
    desktop_privacy_gui_flags: list[DesktopPrivacyGuiFlag] = field(default_factory=list)
    archive_symlink_ipc_flags: list[ArchiveSymlinkIpcFlag] = field(default_factory=list)
    debugger_ptrace_ebpf_flags: list[DebuggerPtraceEbpfFlag] = field(default_factory=list)
    log_audit_tamper_flags: list[LogAuditTamperFlag] = field(default_factory=list)
    imds_kubelet_lateral_flags: list[ImdsKubeletLateralFlag] = field(default_factory=list)
    git_vcs_credential_hook_flags: list[GitVcsCredentialHookFlag] = field(default_factory=list)
    ml_dropper_alias_shadow_flags: list[MlDropperAliasShadowFlag] = field(default_factory=list)
    proxy_sslkeylog_dns_poison_flags: list[ProxySslkeylogDnsPoisonFlag] = field(default_factory=list)
    signature_sandbox_confinement_flags: list[SignatureSandboxConfinementFlag] = field(default_factory=list)
    pam_linker_capability_privilege_flags: list[PamLinkerCapabilityPrivilegeFlag] = field(default_factory=list)
    netmount_kerberos_socket_flags: list[NetmountKerberosSocketFlag] = field(default_factory=list)
    inspector_extension_hw_device_flags: list[InspectorExtensionHwDeviceFlag] = field(default_factory=list)
    spooler_mail_radio_flags: list[SpoolerMailRadioFlag] = field(default_factory=list)
    firmware_boot_keychain_flags: list[FirmwareBootKeychainFlag] = field(default_factory=list)
    cicd_publish_release_flags: list[CicdPublishReleaseFlag] = field(default_factory=list)
    k8s_rbac_workload_flags: list[K8sRbacWorkloadFlag] = field(default_factory=list)
    cloud_iam_sts_secret_flags: list[CloudIamStsSecretFlag] = field(default_factory=list)
    container_oci_supplychain_flags: list[ContainerOciSupplychainFlag] = field(default_factory=list)
    iac_state_kms_drift_flags: list[IacStateKmsDriftFlag] = field(default_factory=list)
    servicemesh_mtls_netpol_flags: list[ServicemeshMtlsNetpolFlag] = field(default_factory=list)
    pki_cert_dnssec_flags: list[PkiCertDnssecFlag] = field(default_factory=list)
    broker_queue_cache_flags: list[BrokerQueueCacheFlag] = field(default_factory=list)
    observability_otel_siem_flags: list[ObservabilityOtelSiemFlag] = field(default_factory=list)
    secret_manager_vault_hsm_flags: list[SecretManagerVaultHsmFlag] = field(default_factory=list)
    identity_sso_oauth_saml_flags: list[IdentitySsoOauthSamlFlag] = field(default_factory=list)
    apigw_waf_cdn_ratelimit_flags: list[ApigwWafCdnRatelimitFlag] = field(default_factory=list)
    datawarehouse_lakehouse_etl_flags: list[DatawarehouseLakehouseEtlFlag] = field(default_factory=list)
    gpu_ml_cluster_featurestore_flags: list[GpuMlClusterFeaturestoreFlag] = field(default_factory=list)
    serverless_faas_edgeworker_flags: list[ServerlessFaasEdgeworkerFlag] = field(default_factory=list)
    backup_dr_replication_flags: list[BackupDrReplicationFlag] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "loop": {
                "loop_type": self.loop.loop_type.value,
                "repeat_count": self.loop.repeat_count,
                "chain": self.loop.chain,
                "description": self.loop.description,
            } if self.loop else None,
            "dangers": [
                {
                    "category": d.category.value,
                    "severity": d.severity,
                    "tool": d.tool,
                    "description": d.description,
                    "args_snippet": d.args_snippet,
                }
                for d in self.dangers
            ],
            "budget": {
                "total_tokens": self.budget.total_tokens,
                "total_cost_usd": self.budget.total_cost_usd,
                "token_pct": self.budget.token_pct,
                "cost_pct": self.budget.cost_pct,
                "is_exceeded": self.budget.is_exceeded,
                "is_warning": self.budget.is_warning,
            },
            "total_calls": self.total_calls,
            "reason": self.reason,
            "dlp_flags": [asdict(f) for f in self.dlp_flags],
            "untrusted_output_flags": [asdict(f) for f in self.untrusted_output_flags],
            "mcp_flags": [asdict(f) for f in self.mcp_flags],
            "ssrf_flags": [asdict(f) for f in self.ssrf_flags],
            "tool_arg_flags": [asdict(f) for f in self.tool_arg_flags],
            "supply_chain_flags": [asdict(f) for f in self.supply_chain_flags],
            "correlation_flags": [asdict(f) for f in self.correlation_flags],
            "config_tamper_flags": [asdict(f) for f in self.config_tamper_flags],
            "cloud_iac_flags": [asdict(f) for f in self.cloud_iac_flags],
            "delegation_flags": [asdict(f) for f in self.delegation_flags],
            "memory_rag_flags": [asdict(f) for f in self.memory_rag_flags],
            "unicode_trojan_flags": [asdict(f) for f in self.unicode_trojan_flags],
            "eval_beacon_flags": [asdict(f) for f in self.eval_beacon_flags],
            "sql_db_flags": [asdict(f) for f in self.sql_db_flags],
            "browser_cdp_flags": [asdict(f) for f in self.browser_cdp_flags],
            "crypto_iam_flags": [asdict(f) for f in self.crypto_iam_flags],
            "container_runtime_flags": [asdict(f) for f in self.container_runtime_flags],
            "host_persistence_flags": [asdict(f) for f in self.host_persistence_flags],
            "tunnel_listener_flags": [asdict(f) for f in self.tunnel_listener_flags],
            "tls_drift_flags": [asdict(f) for f in self.tls_drift_flags],
            "desktop_privacy_gui_flags": [asdict(f) for f in self.desktop_privacy_gui_flags],
            "archive_symlink_ipc_flags": [asdict(f) for f in self.archive_symlink_ipc_flags],
            "debugger_ptrace_ebpf_flags": [asdict(f) for f in self.debugger_ptrace_ebpf_flags],
            "log_audit_tamper_flags": [asdict(f) for f in self.log_audit_tamper_flags],
            "imds_kubelet_lateral_flags": [asdict(f) for f in self.imds_kubelet_lateral_flags],
            "git_vcs_credential_hook_flags": [asdict(f) for f in self.git_vcs_credential_hook_flags],
            "ml_dropper_alias_shadow_flags": [asdict(f) for f in self.ml_dropper_alias_shadow_flags],
            "proxy_sslkeylog_dns_poison_flags": [asdict(f) for f in self.proxy_sslkeylog_dns_poison_flags],
            "signature_sandbox_confinement_flags": [asdict(f) for f in self.signature_sandbox_confinement_flags],
            "pam_linker_capability_privilege_flags": [asdict(f) for f in self.pam_linker_capability_privilege_flags],
            "netmount_kerberos_socket_flags": [asdict(f) for f in self.netmount_kerberos_socket_flags],
            "inspector_extension_hw_device_flags": [asdict(f) for f in self.inspector_extension_hw_device_flags],
            "spooler_mail_radio_flags": [asdict(f) for f in self.spooler_mail_radio_flags],
            "firmware_boot_keychain_flags": [asdict(f) for f in self.firmware_boot_keychain_flags],
            "cicd_publish_release_flags": [asdict(f) for f in self.cicd_publish_release_flags],
            "k8s_rbac_workload_flags": [asdict(f) for f in self.k8s_rbac_workload_flags],
            "cloud_iam_sts_secret_flags": [asdict(f) for f in self.cloud_iam_sts_secret_flags],
            "container_oci_supplychain_flags": [asdict(f) for f in self.container_oci_supplychain_flags],
            "iac_state_kms_drift_flags": [asdict(f) for f in self.iac_state_kms_drift_flags],
            "servicemesh_mtls_netpol_flags": [asdict(f) for f in self.servicemesh_mtls_netpol_flags],
            "pki_cert_dnssec_flags": [asdict(f) for f in self.pki_cert_dnssec_flags],
            "broker_queue_cache_flags": [asdict(f) for f in self.broker_queue_cache_flags],
            "observability_otel_siem_flags": [asdict(f) for f in self.observability_otel_siem_flags],
            "secret_manager_vault_hsm_flags": [asdict(f) for f in self.secret_manager_vault_hsm_flags],
            "identity_sso_oauth_saml_flags": [asdict(f) for f in self.identity_sso_oauth_saml_flags],
            "apigw_waf_cdn_ratelimit_flags": [asdict(f) for f in self.apigw_waf_cdn_ratelimit_flags],
            "datawarehouse_lakehouse_etl_flags": [asdict(f) for f in self.datawarehouse_lakehouse_etl_flags],
            "gpu_ml_cluster_featurestore_flags": [asdict(f) for f in self.gpu_ml_cluster_featurestore_flags],
            "serverless_faas_edgeworker_flags": [asdict(f) for f in self.serverless_faas_edgeworker_flags],
            "backup_dr_replication_flags": [asdict(f) for f in self.backup_dr_replication_flags],
            "redacted_output": self.redacted_output,
            "audit_entry_hash": self.audit_entry_hash,
        }
