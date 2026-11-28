from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from agentguard.allowlist import Allowlist
from agentguard.audit_chain import TamperEvidentAuditChain
from agentguard.detectors import BudgetMonitor, DangerDetector, LoopDetector
from agentguard.detectors.apigw_waf_cdn_ratelimit_guard import scan_apigw_waf_cdn_ratelimit_call
from agentguard.detectors.archive_symlink_ipc_guard import scan_archive_symlink_ipc_call
from agentguard.detectors.backup_dr_replication_guard import scan_backup_dr_replication_call
from agentguard.detectors.broker_queue_cache_guard import scan_broker_queue_cache_call
from agentguard.detectors.browser_cdp_guard import is_browser_navigation_tool, scan_browser_cdp_call
from agentguard.detectors.cicd_publish_release_guard import scan_cicd_publish_release_call
from agentguard.detectors.cloud_iac_guard import scan_cloud_iac_call
from agentguard.detectors.cloud_iam_sts_secret_guard import scan_cloud_iam_sts_secret_call
from agentguard.detectors.config_tamper_guard import scan_control_plane_tamper
from agentguard.detectors.container_oci_supplychain_guard import scan_container_oci_supplychain_call
from agentguard.detectors.container_runtime_guard import scan_container_runtime_call
from agentguard.detectors.crypto_signing_iam_guard import scan_crypto_signing_iam_call
from agentguard.detectors.datawarehouse_lakehouse_etl_guard import scan_datawarehouse_lakehouse_etl_call
from agentguard.detectors.debugger_ptrace_ebpf_guard import enables_core_dump, scan_debugger_ptrace_ebpf_call
from agentguard.detectors.desktop_privacy_gui_guard import scan_desktop_privacy_gui_call
from agentguard.detectors.dlp import SecretDlpScanner
from agentguard.detectors.eval_beacon_guard import normalize_hosts, scan_eval_and_beacon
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
from agentguard.detectors.mcp_firewall import McpFirewall
from agentguard.detectors.mcp_protocol_guard import DEFAULT_SCHEMES, scan_mcp_protocol_message, validate_protocol_config
from agentguard.detectors.memory_rag_guard import is_memory_write_tool, scan_memory_rag_call
from agentguard.detectors.ml_dropper_alias_shadow_guard import scan_ml_dropper_alias_shadow_call
from agentguard.detectors.netmount_kerberos_socket_guard import scan_netmount_kerberos_socket_call
from agentguard.detectors.observability_otel_siem_guard import scan_observability_otel_siem_call
from agentguard.detectors.output import OutputMonitor
from agentguard.detectors.pam_linker_capability_privilege_guard import scan_pam_linker_capability_privilege_call
from agentguard.detectors.pki_cert_dnssec_guard import scan_pki_cert_dnssec_call
from agentguard.detectors.proxy_sslkeylog_dns_poison_guard import scan_proxy_sslkeylog_dns_poison_call
from agentguard.detectors.rate import RateMonitor
from agentguard.detectors.secret_manager_vault_hsm_guard import scan_secret_manager_vault_hsm_call
from agentguard.detectors.serverless_faas_edgeworker_guard import scan_serverless_faas_edgeworker_call
from agentguard.detectors.servicemesh_mtls_netpol_guard import scan_servicemesh_mtls_netpol_call
from agentguard.detectors.session_correlator import SessionExfilCorrelator
from agentguard.detectors.signature_sandbox_confinement_guard import scan_signature_sandbox_confinement_call
from agentguard.detectors.spooler_mail_radio_guard import scan_spooler_mail_radio_call
from agentguard.detectors.sql_db_guard import scan_sql_db_call
from agentguard.detectors.ssrf import SsrfEgressDetector
from agentguard.detectors.subagent_delegation_guard import (
    is_delegation_tool,
    scan_delegation_call,
    validate_delegation_config,
)
from agentguard.detectors.supply_chain_guard import scan_supply_chain_and_exfil
from agentguard.detectors.tls_downgrade_drift_guard import scan_tls_downgrade_or_drift_call
from agentguard.detectors.tool_arg_firewall import scan_tool_arguments
from agentguard.detectors.tunnel_listener_guard import scan_tunnel_listener_call
from agentguard.detectors.unicode_trojan_guard import scan_unicode_and_terminal, strip_dangerous_terminal_escapes
from agentguard.detectors.untrusted_output import UntrustedOutputScanner
from agentguard.models import Action, AgentReport, SessionStats, ToolCall


@dataclass
class GuardConfig:
    # ── Loop detector ──────────────────────────────────────────────────────
    exact_window: int = 10
    exact_threshold: int = 3
    near_dup_window: int = 8
    near_dup_threshold: int = 4
    error_loop_window: int = 6
    error_loop_threshold: int = 3
    pattern_min_period: int = 2
    pattern_min_repeats: int = 3
    stall_window: int = 8
    stall_threshold: int = 5
    # ── Danger detector ────────────────────────────────────────────────────
    danger_min_severity: int = 1
    halt_on_severity: int = 9
    warn_on_severity: int = 6
    # ── Budget ─────────────────────────────────────────────────────────────
    token_limit: int | None = None
    cost_limit_usd: float | None = None
    # ── Output monitor ─────────────────────────────────────────────────────
    output_max_bytes: int = 512_000      # 512 KB → halt
    output_warn_bytes: int = 100_000     # 100 KB → warn
    output_check_binary: bool = True
    output_check_repeated: bool = True
    output_check_truncated: bool = True
    # ── Behaviour ──────────────────────────────────────────────────────────
    halt_on_loop: bool = True
    warn_on_danger: bool = True
    halt_on_output_size: bool = True
    # ── Allowlist ──────────────────────────────────────────────────────────
    allowlist: Allowlist = field(default_factory=Allowlist)
    # ── Rate monitor ───────────────────────────────────────────────────────
    rate_window_seconds: float = 5.0
    rate_warn_cps: float = 10.0
    rate_halt_cps: float = 25.0
    halt_on_rate: bool = True
    # ── Custom rules ───────────────────────────────────────────────────────
    rules_file: str | None = None   # path to .toml or .json rules file

    enable_dlp: bool = True
    halt_on_secret_egress: bool = False
    redact_outputs: bool = False
    enable_untrusted_output_scan: bool = True
    audit_log_path: str | None = None
    audit_hmac_key: str | None = field(default=None, repr=False)
    mcp_pins_path: str | None = None
    ssrf_allow_hosts: list[str] = field(default_factory=list)
    enable_tool_arg_firewall: bool = True
    workspace_root: str | None = None
    allowed_paths: list[str] = field(default_factory=list)
    allow_shell_operators: bool = False
    enable_supply_chain_guard: bool = True
    allowed_registries: list[str] = field(default_factory=list)
    enable_session_correlator: bool = True
    enable_config_tamper_guard: bool = True
    enable_cloud_iac_guard: bool = True
    enable_mcp_firewall: bool = True
    enable_ssrf_guard: bool = True
    allow_destructive_cloud_ops: bool = False
    cloud_iac_waived_rules: list[str] = field(default_factory=list)
    allow_control_plane_writes: bool = False
    allowed_control_paths: list[str] = field(default_factory=list)
    correlation_window: int = 64
    allowed_ssrf_hosts: list[str] = field(default_factory=list)

    enable_mcp_protocol_guard: bool = True
    mcp_max_sampling_tokens: int = 4096
    mcp_allowed_resource_schemes: tuple[str, ...] = DEFAULT_SCHEMES

    enable_memory_rag_guard: bool = True
    enable_unicode_trojan_guard: bool = True
    enable_browser_cdp_guard: bool = True
    enable_crypto_signing_iam_guard: bool = True
    enable_container_runtime_guard: bool = True
    enable_host_persistence_guard: bool = True
    enable_tunnel_listener_guard: bool = True
    enable_tls_downgrade_drift_guard: bool = True
    enable_desktop_privacy_gui_guard: bool = True
    enable_archive_symlink_ipc_guard: bool = True
    enable_debugger_ptrace_ebpf_guard: bool = True
    enable_log_audit_tamper_guard: bool = True
    enable_imds_kubelet_lateral_guard: bool = True
    enable_git_vcs_credential_hook_guard: bool = True
    enable_ml_dropper_alias_shadow_guard: bool = True
    enable_proxy_sslkeylog_dns_poison_guard: bool = True
    enable_signature_sandbox_confinement_guard: bool = True
    enable_pam_linker_capability_privilege_guard: bool = True
    enable_netmount_kerberos_socket_guard: bool = True
    enable_inspector_extension_hw_device_guard: bool = True
    enable_spooler_mail_radio_guard: bool = True
    enable_firmware_boot_keychain_guard: bool = True
    enable_cicd_publish_release_guard: bool = True
    enable_k8s_rbac_workload_guard: bool = True
    enable_cloud_iam_sts_secret_guard: bool = True
    enable_container_oci_supplychain_guard: bool = True
    enable_iac_state_kms_drift_guard: bool = True
    enable_servicemesh_mtls_netpol_guard: bool = True
    enable_pki_cert_dnssec_guard: bool = True
    enable_broker_queue_cache_guard: bool = True
    enable_observability_otel_siem_guard: bool = True
    enable_secret_manager_vault_hsm_guard: bool = True
    enable_identity_sso_oauth_saml_guard: bool = True
    enable_apigw_waf_cdn_ratelimit_guard: bool = True
    enable_datawarehouse_lakehouse_etl_guard: bool = True
    enable_gpu_ml_cluster_featurestore_guard: bool = True
    enable_serverless_faas_edgeworker_guard: bool = True
    enable_backup_dr_replication_guard: bool = True
    allow_untainted_git_force_push: bool = False
    allow_untainted_screen_capture: bool = False
    allow_public_listener_binds: bool = False
    allow_loopback_browser_targets: bool = False
    enable_sql_db_guard: bool = True
    allow_destructive_db_ops: bool = False
    enable_eval_beacon_guard: bool = True
    allowed_beacon_hosts: tuple[str, ...] = ()
    allowed_webhook_hosts: tuple[str, ...] = ()
    enable_delegation_guard: bool = True
    max_delegation_depth: int = 4
    max_delegation_fanout: int = 8

    def __post_init__(self):
        if type(self.enable_proxy_sslkeylog_dns_poison_guard) is not bool:
            raise ValueError("invalid proxy DNS configuration")
        if type(self.enable_signature_sandbox_confinement_guard) is not bool:
            raise ValueError("invalid confinement configuration")
        if type(self.enable_netmount_kerberos_socket_guard) is not bool:
            raise ValueError("invalid network filesystem Kerberos socket configuration")
        if type(self.enable_inspector_extension_hw_device_guard) is not bool:
            raise ValueError("invalid inspector extension hardware device configuration")
        if type(self.enable_spooler_mail_radio_guard) is not bool:
            raise ValueError("invalid spooler mail radio configuration")
        if type(self.enable_firmware_boot_keychain_guard) is not bool:
            raise ValueError("invalid firmware boot keychain configuration")
        if type(self.enable_cicd_publish_release_guard) is not bool:
            raise ValueError("invalid CI/CD publish release configuration")
        if type(self.enable_k8s_rbac_workload_guard) is not bool:
            raise ValueError("invalid Kubernetes RBAC workload configuration")
        if type(self.enable_cloud_iam_sts_secret_guard) is not bool:
            raise ValueError("invalid Cloud IAM STS secret configuration")
        if type(self.enable_container_oci_supplychain_guard) is not bool:
            raise ValueError("invalid Container OCI supply-chain configuration")
        if type(self.enable_iac_state_kms_drift_guard) is not bool:
            raise ValueError("invalid IaC State KMS drift configuration")
        if type(self.enable_servicemesh_mtls_netpol_guard) is not bool:
            raise ValueError("invalid Service-Mesh mTLS NetPol configuration")
        if type(self.enable_pki_cert_dnssec_guard) is not bool:
            raise ValueError("invalid PKI Cert DNSSEC configuration")
        if type(self.enable_broker_queue_cache_guard) is not bool:
            raise ValueError("invalid Broker Queue Cache configuration")
        if type(self.enable_observability_otel_siem_guard) is not bool:
            raise ValueError("invalid Observability OTel SIEM configuration")
        if type(self.enable_secret_manager_vault_hsm_guard) is not bool:
            raise ValueError("invalid Secret Manager Vault HSM configuration")
        if type(self.enable_identity_sso_oauth_saml_guard) is not bool:
            raise ValueError("invalid Identity SSO OAuth SAML configuration")
        if type(self.enable_apigw_waf_cdn_ratelimit_guard) is not bool:
            raise ValueError("invalid API-Gateway WAF CDN Rate-Limit configuration")
        if type(self.enable_datawarehouse_lakehouse_etl_guard) is not bool:
            raise ValueError("invalid Data-Warehouse Lakehouse ETL configuration")
        if type(self.enable_gpu_ml_cluster_featurestore_guard) is not bool:
            raise ValueError("invalid GPU ML-Cluster Feature-Store configuration")
        if type(self.enable_serverless_faas_edgeworker_guard) is not bool:
            raise ValueError("invalid Serverless FaaS Edge-Worker configuration")
        if type(self.enable_backup_dr_replication_guard) is not bool:
            raise ValueError("invalid Backup DR Replication configuration")
        if type(self.enable_pam_linker_capability_privilege_guard) is not bool:
            raise ValueError("invalid PAM linker capability privilege configuration")
        if type(self.enable_ml_dropper_alias_shadow_guard) is not bool or type(self.enable_git_vcs_credential_hook_guard) is not bool or type(self.allow_untainted_git_force_push) is not bool:
            raise ValueError("invalid Git VCS configuration")
        if type(self.enable_archive_symlink_ipc_guard) is not bool:
            raise ValueError("invalid archive IPC configuration")
        if type(self.enable_imds_kubelet_lateral_guard) is not bool:
            raise ValueError("invalid IMDS lateral configuration")
        if type(self.enable_log_audit_tamper_guard) is not bool:
            raise ValueError("invalid log audit tamper configuration")
        if type(self.enable_debugger_ptrace_ebpf_guard) is not bool:
            raise ValueError("invalid debugger kernel configuration")
        if type(self.enable_desktop_privacy_gui_guard) is not bool or type(self.allow_untainted_screen_capture) is not bool:
            raise ValueError("invalid desktop privacy configuration")
        if type(self.enable_tls_downgrade_drift_guard) is not bool:
            raise ValueError("invalid TLS drift guard configuration")
        if type(self.enable_crypto_signing_iam_guard) is not bool:
            raise ValueError("invalid crypto IAM firewall configuration")
        if type(self.enable_tunnel_listener_guard) is not bool or type(self.allow_public_listener_binds) is not bool:
            raise ValueError("invalid tunnel listener firewall configuration")
        if type(self.enable_host_persistence_guard) is not bool:
            raise ValueError("invalid host persistence firewall configuration")
        if type(self.enable_container_runtime_guard) is not bool:
            raise ValueError("invalid container runtime firewall configuration")
        if type(self.enable_browser_cdp_guard) is not bool or type(self.allow_loopback_browser_targets) is not bool:
            raise ValueError("invalid browser firewall configuration")
        if type(self.enable_sql_db_guard) is not bool or type(self.allow_destructive_db_ops) is not bool:
            raise ValueError("invalid database firewall configuration")
        if type(self.enable_eval_beacon_guard) is not bool:
            raise ValueError("invalid eval beacon enable flag")
        self.allowed_beacon_hosts = normalize_hosts(self.allowed_beacon_hosts)
        self.allowed_webhook_hosts = normalize_hosts(self.allowed_webhook_hosts)
        if type(self.enable_unicode_trojan_guard) is not bool:
            raise ValueError("invalid Unicode firewall enable flag")
        if type(self.enable_memory_rag_guard) is not bool:
            raise ValueError("invalid memory firewall enable flag")
        validate_delegation_config(self.enable_delegation_guard, self.max_delegation_depth, self.max_delegation_fanout)
        if type(self.enable_mcp_protocol_guard) is not bool:
            raise ValueError("invalid MCP protocol enable flag")
        validate_protocol_config(self.mcp_max_sampling_tokens, self.mcp_allowed_resource_schemes)
        self.mcp_allowed_resource_schemes = tuple(self.mcp_allowed_resource_schemes)

    @classmethod
    def from_file(cls, path: str) -> GuardConfig:
        """Load a GuardConfig from an agentguard.toml / .json rules file.

        The [guard] and [rate] sections map directly to GuardConfig fields.
        [[patterns]] and [[allowlist]] are also loaded.
        """
        from agentguard.rules import load_rules_file
        loaded = load_rules_file(path)
        raw = loaded.get("raw", {})

        guard_section = raw.get("guard", {})
        rate_section = raw.get("rate", {})

        kwargs: dict[str, Any] = {"rules_file": path}
        field_map = {
            "halt_on_severity": int, "warn_on_severity": int,
            "halt_on_loop": bool, "exact_threshold": int, "stall_threshold": int,
            "exact_window": int, "near_dup_window": int, "near_dup_threshold": int,
            "error_loop_window": int, "error_loop_threshold": int,
            "pattern_min_period": int, "pattern_min_repeats": int,
            "token_limit": int, "cost_limit_usd": float,
            "output_max_bytes": int, "output_warn_bytes": int,
            "halt_on_output_size": bool, "halt_on_rate": bool,
            "enable_dlp": bool, "halt_on_secret_egress": bool, "redact_outputs": bool,
            "enable_untrusted_output_scan": bool, "audit_log_path": str, "audit_hmac_key": str, "mcp_pins_path": str,
        }
        for key, cast in field_map.items():
            section = rate_section if key in ("rate_window_seconds", "rate_warn_cps", "rate_halt_cps") else guard_section
            if key in section:
                kwargs[key] = cast(section[key])
        for key in ("rate_window_seconds", "rate_warn_cps", "rate_halt_cps"):
            if key.removeprefix("rate_") in rate_section:
                kwargs[key] = float(rate_section[key.removeprefix("rate_")])

        if "ssrf_allow_hosts" in guard_section:
            hosts = guard_section["ssrf_allow_hosts"]
            if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                raise ValueError("ssrf_allow_hosts must be a list of strings")
            kwargs["ssrf_allow_hosts"] = hosts
        for key in ("enable_tool_arg_firewall", "allow_shell_operators", "enable_supply_chain_guard", "enable_session_correlator",
                    "enable_config_tamper_guard", "allow_control_plane_writes", "enable_cloud_iac_guard",
                    "enable_mcp_firewall", "enable_ssrf_guard", "allow_destructive_cloud_ops", "enable_memory_rag_guard", "enable_unicode_trojan_guard", "enable_eval_beacon_guard", "enable_sql_db_guard", "allow_destructive_db_ops", "enable_browser_cdp_guard", "allow_loopback_browser_targets", "enable_crypto_signing_iam_guard", "enable_container_runtime_guard", "enable_host_persistence_guard", "enable_tunnel_listener_guard", "enable_tls_downgrade_drift_guard", "allow_public_listener_binds", "enable_desktop_privacy_gui_guard", "enable_archive_symlink_ipc_guard", "enable_debugger_ptrace_ebpf_guard", "enable_log_audit_tamper_guard", "enable_imds_kubelet_lateral_guard", "enable_git_vcs_credential_hook_guard", "enable_ml_dropper_alias_shadow_guard", "enable_proxy_sslkeylog_dns_poison_guard", "enable_signature_sandbox_confinement_guard", "enable_pam_linker_capability_privilege_guard", "enable_netmount_kerberos_socket_guard", "enable_inspector_extension_hw_device_guard", "enable_spooler_mail_radio_guard", "enable_firmware_boot_keychain_guard", "enable_cicd_publish_release_guard", "enable_k8s_rbac_workload_guard", "enable_cloud_iam_sts_secret_guard", "enable_container_oci_supplychain_guard", "enable_iac_state_kms_drift_guard", "enable_servicemesh_mtls_netpol_guard", "enable_pki_cert_dnssec_guard", "enable_broker_queue_cache_guard", "enable_observability_otel_siem_guard", "enable_secret_manager_vault_hsm_guard", "enable_identity_sso_oauth_saml_guard", "enable_apigw_waf_cdn_ratelimit_guard", "enable_datawarehouse_lakehouse_etl_guard", "enable_gpu_ml_cluster_featurestore_guard", "enable_serverless_faas_edgeworker_guard", "enable_backup_dr_replication_guard", "allow_untainted_git_force_push", "allow_untainted_screen_capture"):
            if key in guard_section:
                if type(guard_section[key]) is not bool:
                    raise ValueError(f"{key} must be a boolean")
                kwargs[key] = guard_section[key]
        for key in ("enable_mcp_protocol_guard", "mcp_max_sampling_tokens", "mcp_allowed_resource_schemes",
                    "enable_delegation_guard", "max_delegation_depth", "max_delegation_fanout"):
            if key in guard_section:
                kwargs[key] = guard_section[key]
        for key in ("allowed_beacon_hosts", "allowed_webhook_hosts"):
            if key in guard_section:
                kwargs[key] = guard_section[key]
        if "cloud_iac_waived_rules" in guard_section:
            rules = guard_section["cloud_iac_waived_rules"]
            if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
                raise ValueError("cloud_iac_waived_rules must be a list of strings")
            kwargs["cloud_iac_waived_rules"] = rules
        if "workspace_root" in guard_section:
            if not isinstance(guard_section["workspace_root"], str):
                raise ValueError("workspace_root must be a string")
            kwargs["workspace_root"] = guard_section["workspace_root"]
        if "allowed_paths" in guard_section:
            paths = guard_section["allowed_paths"]
            if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
                raise ValueError("allowed_paths must be a list of strings")
            kwargs["allowed_paths"] = paths
        if "allowed_registries" in guard_section:
            registries = guard_section["allowed_registries"]
            if not isinstance(registries, list) or not all(isinstance(h, str) for h in registries):
                raise ValueError("allowed_registries must be a list of strings")
            kwargs["allowed_registries"] = registries
        if "allowed_control_paths" in guard_section:
            paths = guard_section["allowed_control_paths"]
            if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
                raise ValueError("allowed_control_paths must be a list of strings")
            kwargs["allowed_control_paths"] = paths
        if "correlation_window" in guard_section:
            window = guard_section["correlation_window"]
            if type(window) is not int or not 1 <= window <= 256:
                raise ValueError("invalid correlation window")
            kwargs["correlation_window"] = window
        if "allowed_ssrf_hosts" in guard_section:
            hosts = guard_section["allowed_ssrf_hosts"]
            if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                raise ValueError("allowed_ssrf_hosts must be a list of strings")
            kwargs["allowed_ssrf_hosts"] = hosts
        cfg = cls(**kwargs)
        cfg.allowlist = loaded["allowlist"]
        return cfg


class AgentGuard:
    """
    Drop-in agent safety monitor.

    Usage::

        guard = AgentGuard()
        report = guard.record("bash", {"cmd": "ls -la"}, output="file1.txt")
        if report.action == Action.HALT:
            raise RuntimeError(report.reason)
    """

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self._calls: list[ToolCall] = []
        self._ml_preflight_stages: dict[str, int] = {}
        self._sql_session_tainted = False
        self._incident_blocked = 0
        self._incident_cwes: Counter[str] = Counter()
        self._dlp = SecretDlpScanner()
        self._untrusted = UntrustedOutputScanner()
        self._mcp = self._new_mcp()
        hosts = [*self.config.ssrf_allow_hosts, *self.config.allowed_ssrf_hosts]
        self._ssrf = SsrfEgressDetector(hosts)
        self._correlator = SessionExfilCorrelator(correlation_window=self.config.correlation_window,
                                                allowed_ssrf_hosts=hosts)
        self._audit = (TamperEvidentAuditChain(self.config.audit_log_path, self.config.audit_hmac_key)
                       if self.config.audit_log_path is not None else None)
        self._last_report: AgentReport | None = None
        self._last_correlation_index = 0
        self._loop_events: int = 0
        self._danger_events: int = 0
        self._output_events: int = 0
        self._session_start: float = time.time()
        self._danger_cache: dict[str, list] = {}   # call_key → flags
        # Load custom rules file if specified
        _extra_patterns = None
        if self.config.rules_file:
            from agentguard.rules import load_rules_file
            loaded = load_rules_file(self.config.rules_file)
            _extra_patterns = loaded["patterns"] or None
            # Merge allowlist from rules file
            for entry in loaded["allowlist"]._entries:
                self.config.allowlist._entries.append(entry)
        self._loop = LoopDetector(
            exact_window=self.config.exact_window,
            exact_threshold=self.config.exact_threshold,
            near_dup_window=self.config.near_dup_window,
            near_dup_threshold=self.config.near_dup_threshold,
            error_loop_window=self.config.error_loop_window,
            error_loop_threshold=self.config.error_loop_threshold,
            pattern_min_period=self.config.pattern_min_period,
            pattern_min_repeats=self.config.pattern_min_repeats,
            stall_window=self.config.stall_window,
            stall_threshold=self.config.stall_threshold,
        )
        self._danger = DangerDetector(
            min_severity=self.config.danger_min_severity,
            extra_patterns=_extra_patterns,
        )
        self._budget = BudgetMonitor(
            token_limit=self.config.token_limit,
            cost_limit_usd=self.config.cost_limit_usd,
        )
        self._rate = RateMonitor(
            window_seconds=self.config.rate_window_seconds,
            warn_cps=self.config.rate_warn_cps,
            halt_cps=self.config.rate_halt_cps,
        )
        self._output_monitor = OutputMonitor(
            max_bytes=self.config.output_max_bytes,
            warn_bytes=self.config.output_warn_bytes,
            check_binary=self.config.output_check_binary,
            check_repeated_lines=self.config.output_check_repeated,
            check_truncated=self.config.output_check_truncated,
        )

    # ── Public API ─────────────────────────────────────────────────────────

    def _new_mcp(self):
        firewall = McpFirewall()
        if self.config.enable_mcp_firewall and self.config.mcp_pins_path is not None:
            try:
                firewall.load_pins(self.config.mcp_pins_path)
            except FileNotFoundError:
                pass
        return firewall

    def register_mcp_tools(self, tools, server="default", *, reapprove=False):
        if not self.config.enable_mcp_firewall:
            return []
        if self.config.mcp_pins_path is not None:
            return self._mcp.register_persistent(self.config.mcp_pins_path, tools, server, reapprove=reapprove)
        return self._mcp.register(tools, server, reapprove=reapprove)

    def _scan_tool_args(self, tool_name, arguments):
        if not self.config.enable_tool_arg_firewall:
            return []
        return scan_tool_arguments(tool_name, arguments, workspace_root=self.config.workspace_root,
                                   allowed_paths=self.config.allowed_paths,
                                   allow_shell_operators=self.config.allow_shell_operators)

    def _scan_supply_chain(self, tool_name, arguments):
        if not self.config.enable_supply_chain_guard:
            return []
        return scan_supply_chain_and_exfil(tool_name, arguments, allowed_registries=self.config.allowed_registries)

    def _scan_config_tamper(self, tool, args):
        if not self.config.enable_config_tamper_guard:
            return []
        return scan_control_plane_tamper(tool, args, allow_control_plane_writes=self.config.allow_control_plane_writes,
                                         allowed_control_paths=self.config.allowed_control_paths)

    def _scan_cloud_iac(self, tool, args):
        if not self.config.enable_cloud_iac_guard:
            return []
        return scan_cloud_iac_call(tool, args, allow_destructive_cloud_ops=self.config.allow_destructive_cloud_ops,
                                   waived_rules=self.config.cloud_iac_waived_rules)

    def _correlate(self, tool, args, *, index=None):
        if not self.config.enable_session_correlator:
            return []
        return self._correlator.check(tool, args, index=index)

    def _scan_unicode(self, tool, args=None, output=None):
        if not self.config.enable_unicode_trojan_guard:
            return []
        return scan_unicode_and_terminal(tool, args, output)

    def _scan_beacon(self, tool, args=None, output=None, *, session_tainted=False):
        if not self.config.enable_eval_beacon_guard:
            return []
        return scan_eval_and_beacon(tool, args, output, session_tainted=session_tainted,
                                    allowed_beacon_hosts=self.config.allowed_beacon_hosts,
                                    allowed_webhook_hosts=self.config.allowed_webhook_hosts,
                                    correlator=self._correlator if self.config.enable_session_correlator else None)

    def scan_beacon(self, envelope):
        """Offline preflight; no dispatch or fetch."""
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "output", "session_tainted"}:
            raise ValueError("invalid beacon envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        output = envelope.get("output")
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict)
                or type(tainted) is not bool or (output is not None and not isinstance(output, str))
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid beacon envelope")
        flags = self._scan_beacon(tool, args, output, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count",
                                    "config_tamper_count", "cloud_iac_count", "mcp_protocol_count",
                                    "delegation_count", "memory_rag_count", "unicode_trojan_count"), 0)
            counts["eval_beacon_count"] = len(flags)
            self._audit.append("beacon-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _track_incident(self, blocked, flags):
        if blocked:
            from agentguard.incident_forensics import incident_counts

            self._incident_blocked += 1
            self._incident_cwes.update(incident_counts(flags))

    def scan_untrusted_output(self, output, *, tool="external"):
        flags = self._untrusted.scan(output) if self.config.enable_untrusted_output_scan else []
        unicode_flags = self._scan_unicode(tool, output=output)
        beacon_flags = self._scan_beacon(tool, output=output)
        flags.extend(unicode_flags)
        flags.extend(beacon_flags)
        self._track_incident(bool(unicode_flags or beacon_flags), flags)
        if self._audit is not None and (unicode_flags or beacon_flags):
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count",
                                    "config_tamper_count", "cloud_iac_count", "mcp_protocol_count",
                                    "delegation_count", "memory_rag_count"), 0)
            counts["unicode_trojan_count"] = len(unicode_flags)
            counts["eval_beacon_count"] = len(beacon_flags)
            self._audit.append("untrusted-output-preflight", "halt", [asdict(f) for f in [*unicode_flags, *beacon_flags]],
                               summary_counts=counts)
        if self.config.enable_session_correlator:
            self._correlator.ingest(tool, {}, output, untrusted=True,
                                    sensitive=bool(self.config.enable_dlp and output and self._dlp.scan(output)))
        return flags

    def scan_mcp_protocol(self, method, payload=None):
        """Inspect a non-tool protocol message before forwarding it."""
        if not (self.config.enable_mcp_protocol_guard or self.config.enable_unicode_trojan_guard or self.config.enable_eval_beacon_guard):
            return []
        flags = scan_mcp_protocol_message(
            method, payload, max_sampling_tokens=self.config.mcp_max_sampling_tokens,
            allowed_resource_schemes=self.config.mcp_allowed_resource_schemes,
            workspace_root=self.config.workspace_root, allowed_paths=self.config.allowed_paths,
        ) if self.config.enable_mcp_protocol_guard else []
        unicode_flags = self._scan_unicode("mcp", {"method": method, "payload": payload})
        beacon_flags = self._scan_beacon("mcp", {"method": method, "payload": payload}, output=payload)
        flags.extend(unicode_flags)
        flags.extend(beacon_flags)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count",
                                    "config_tamper_count", "cloud_iac_count"), 0)
            counts["mcp_protocol_count"] = len(flags) - len(unicode_flags) - len(beacon_flags)
            counts["eval_beacon_count"] = len(beacon_flags)
            for name in ("mcp_protocol_count", "delegation_count", "memory_rag_count"):
                counts.setdefault(name, 0)
            counts["unicode_trojan_count"] = len(unicode_flags)
            self._audit.append("mcp-protocol-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_delegation(self, tool_name, arguments, *, parent_tainted=False):
        if not self.config.enable_delegation_guard:
            return []
        return scan_delegation_call(tool_name, arguments, parent_config=self.config, parent_tainted=parent_tainted,
                                    correlator=self._correlator if self.config.enable_session_correlator else None)

    def scan_delegation(self, tool_name, arguments=None, *, parent_tainted=False):
        """Preflight a delegation envelope; trusted callers supply parent provenance."""
        if isinstance(tool_name, dict) and arguments is None:
            envelope = tool_name
            if ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"]
                    or "args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"]):
                raise ValueError("conflicting delegation envelope")
            tool_name = envelope.get("tool", envelope.get("tool_name"))
            arguments = envelope.get("arguments", envelope.get("args"))
            parent_tainted = parent_tainted or envelope.get("parent_tainted", False)
        if not is_delegation_tool(tool_name) or not isinstance(arguments, dict):
            raise ValueError("invalid delegation envelope")
        flags = self._scan_delegation(tool_name, arguments, parent_tainted=parent_tainted)
        unicode_flags = self._scan_unicode(tool_name, arguments)
        flags.extend(unicode_flags)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count",
                                    "config_tamper_count", "cloud_iac_count", "mcp_protocol_count"), 0)
            counts["delegation_count"] = len(flags) - len(unicode_flags)
            for name in ("mcp_protocol_count", "delegation_count", "memory_rag_count"):
                counts.setdefault(name, 0)
            counts["unicode_trojan_count"] = len(unicode_flags)
            self._audit.append("delegation-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_memory(self, tool_name, arguments, *, session_tainted=False):
        if not self.config.enable_memory_rag_guard:
            return []
        return scan_memory_rag_call(tool_name, arguments, session_tainted=session_tainted,
                                    correlator=self._correlator if self.config.enable_session_correlator else None)

    def scan_memory_write(self, tool_name, arguments=None, *, session_tainted=False):
        """Preflight durable memory; no persistence or dispatch is performed."""
        if isinstance(tool_name, dict) and arguments is None:
            envelope = tool_name
            if ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"]
                    or "args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"]):
                raise ValueError("conflicting memory envelope")
            taint = envelope.get("session_tainted", False)
            if type(taint) is not bool:
                raise ValueError("invalid taint")
            session_tainted = session_tainted or taint
            tool_name = envelope.get("tool", envelope.get("tool_name"))
            arguments = envelope.get("arguments", envelope.get("args"))
        if not is_memory_write_tool(tool_name) or not isinstance(arguments, dict) or type(session_tainted) is not bool:
            raise ValueError("invalid memory envelope")
        flags = self._scan_memory(tool_name, arguments, session_tainted=session_tainted)
        unicode_flags = self._scan_unicode(tool_name, arguments)
        flags.extend(unicode_flags)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count",
                                    "config_tamper_count", "cloud_iac_count", "mcp_protocol_count", "delegation_count"), 0)
            counts["memory_rag_count"] = len(flags) - len(unicode_flags)
            for name in ("mcp_protocol_count", "delegation_count", "memory_rag_count"):
                counts.setdefault(name, 0)
            counts["unicode_trojan_count"] = len(unicode_flags)
            self._audit.append("memory-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_sql(self, tool, args, *, session_tainted=False):
        if not self.config.enable_sql_db_guard:
            return []
        return scan_sql_db_call(tool, args, allow_destructive_db_ops=self.config.allow_destructive_db_ops,
                                session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_sql(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid SQL envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid SQL envelope")
        flags = self._scan_sql(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count"), 0)
            counts["sql_db_count"] = len(flags)
            self._audit.append("sql-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_browser(self, tool, args, *, session_tainted=False):
        if not self.config.enable_browser_cdp_guard:
            return []
        return scan_browser_cdp_call(tool, args, workspace_root=self.config.workspace_root,
                                     allow_loopback_browser_targets=self.config.allow_loopback_browser_targets,
                                     session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_browser(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid browser envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid browser envelope")
        flags = self._scan_browser(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count"), 0)
            counts["browser_cdp_count"] = len(flags)
            self._audit.append("browser-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_crypto_iam(self, tool, args, *, session_tainted=False):
        if not self.config.enable_crypto_signing_iam_guard:
            return []
        return scan_crypto_signing_iam_call(tool, args, workspace_root=self.config.workspace_root,
                                     session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_crypto_iam(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid crypto IAM envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid crypto IAM envelope")
        flags = self._scan_crypto_iam(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = len(flags)
            self._audit.append("crypto-iam-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_container_runtime(self, tool, args, *, session_tainted=False):
        if not self.config.enable_container_runtime_guard:
            return []
        return scan_container_runtime_call(tool, args, workspace_root=self.config.workspace_root,
                                     session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_container_runtime(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid container runtime envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid container runtime envelope")
        flags = self._scan_container_runtime(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = len(flags)
            self._audit.append("container-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_host_persistence(self, tool, args, *, session_tainted=False):
        if not self.config.enable_host_persistence_guard:
            return []
        return scan_host_persistence_call(tool, args, workspace_root=self.config.workspace_root,
                                     session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_host_persistence(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid host persistence envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid host persistence envelope")
        flags = self._scan_host_persistence(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = len(flags)
            self._audit.append("persistence-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_tunnel_listener(self, tool, args, *, session_tainted=False):
        if not self.config.enable_tunnel_listener_guard:
            return []
        return scan_tunnel_listener_call(tool, args, allow_public_listener_binds=self.config.allow_public_listener_binds,
                                     session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_tunnel_listener(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid tunnel listener envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid tunnel listener envelope")
        flags = self._scan_tunnel_listener(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = len(flags)
            self._audit.append("tunnel-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_desktop_privacy(self, tool, args, *, session_tainted=False):
        if not self.config.enable_desktop_privacy_gui_guard:
            return []
        return scan_desktop_privacy_gui_call(tool, args, allow_untainted_screen_capture=self.config.allow_untainted_screen_capture,
                                     session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_desktop_privacy(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid desktop privacy envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid desktop privacy envelope")
        flags = self._scan_desktop_privacy(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = len(flags)
            self._audit.append("desktop-privacy-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_archive_ipc(self, tool, args, *, session_tainted=False):
        if not self.config.enable_archive_symlink_ipc_guard:
            return []
        return scan_archive_symlink_ipc_call(tool, args,
                                     session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_archive_ipc(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid archive IPC envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid archive IPC envelope")
        flags = self._scan_archive_ipc(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = len(flags)
            self._audit.append("archive-ipc-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_debugger_kernel(self, tool, args, *, session_tainted=False, prior_calls=None):
        if not self.config.enable_debugger_ptrace_ebpf_guard:
            return []
        history = self._calls if prior_calls is None else prior_calls
        core_enabled = self.config.enable_session_correlator and any(
            enables_core_dump(call.tool, call.args) for call in history[-32:])
        return scan_debugger_ptrace_ebpf_call(tool, args,
                                              session_tainted=session_tainted, core_dump_enabled=core_enabled)

    def scan_debugger_kernel(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid debugger kernel envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid debugger kernel envelope")
        flags = self._scan_debugger_kernel(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = 0
            counts["debugger_ptrace_ebpf_count"] = len(flags)
            self._audit.append("debugger-kernel-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_log_tamper(self, tool, args, *, session_tainted=False):
        if not self.config.enable_log_audit_tamper_guard:
            return []
        return scan_log_audit_tamper_call(tool, args, session_tainted=session_tainted)

    def scan_log_tamper(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid log audit tamper envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid log audit tamper envelope")
        flags = self._scan_log_tamper(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = 0
            counts["debugger_ptrace_ebpf_count"] = 0
            counts["log_audit_tamper_count"] = len(flags)
            self._audit.append("log-tamper-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_imds_lateral(self, tool, args, *, session_tainted=False):
        if not self.config.enable_imds_kubelet_lateral_guard:
            return []
        return scan_imds_kubelet_lateral_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_imds_lateral(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid IMDS lateral movement envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid IMDS lateral movement envelope")
        flags = self._scan_imds_lateral(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = 0
            counts["debugger_ptrace_ebpf_count"] = 0
            counts["log_audit_tamper_count"] = 0
            counts["imds_kubelet_lateral_count"] = len(flags)
            self._audit.append("imds-lateral-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_git_vcs(self, tool, args, *, session_tainted=False):
        if not self.config.enable_git_vcs_credential_hook_guard:
            return []
        return scan_git_vcs_credential_hook_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(), allow_untainted_git_force_push=self.config.allow_untainted_git_force_push)

    def scan_git_vcs(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Git VCS envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Git VCS envelope")
        flags = self._scan_git_vcs(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = 0
            counts["debugger_ptrace_ebpf_count"] = 0
            counts["log_audit_tamper_count"] = 0
            counts["imds_kubelet_lateral_count"] = 0
            counts["git_vcs_credential_hook_count"] = len(flags)
            counts["ml_dropper_alias_shadow_count"] = 0
            self._audit.append("git-vcs-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_ml_dropper(self, tool, args, *, session_tainted=False, prior_calls=None):
        if not self.config.enable_ml_dropper_alias_shadow_guard:
            return []
        history = self._calls if prior_calls is None else prior_calls
        return scan_ml_dropper_alias_shadow_call(tool, args, prior_calls=[(c.tool, c.args) for c in history[-32:]],
                                                 stages=self._ml_preflight_stages if prior_calls is None else None)

    def scan_ml_dropper(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid ML dropper envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid ML dropper envelope")
        flags = self._scan_ml_dropper(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = 0
            counts["debugger_ptrace_ebpf_count"] = 0
            counts["log_audit_tamper_count"] = 0
            counts["imds_kubelet_lateral_count"] = 0
            counts["git_vcs_credential_hook_count"] = 0
            counts["ml_dropper_alias_shadow_count"] = len(flags)
            self._audit.append("ml-dropper-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_proxy_dns(self, tool, args, *, session_tainted=False):
        if not self.config.enable_proxy_sslkeylog_dns_poison_guard:
            return []
        return scan_proxy_sslkeylog_dns_poison_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_proxy_dns(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid proxy DNS envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid proxy DNS envelope")
        flags = self._scan_proxy_dns(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = 0
            counts["debugger_ptrace_ebpf_count"] = 0
            counts["log_audit_tamper_count"] = 0
            counts["imds_kubelet_lateral_count"] = 0
            counts["git_vcs_credential_hook_count"] = 0
            counts["ml_dropper_alias_shadow_count"] = 0
            counts["proxy_sslkeylog_dns_poison_count"] = len(flags)
            self._audit.append("proxy-dns-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_confinement(self, tool, args, *, session_tainted=False):
        if not self.config.enable_signature_sandbox_confinement_guard:
            return []
        return scan_signature_sandbox_confinement_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_confinement(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid confinement envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid confinement envelope")
        flags = self._scan_confinement(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count"), 0)
            counts["crypto_iam_count"] = 0
            counts["container_runtime_count"] = 0
            counts["host_persistence_count"] = 0
            counts["tunnel_listener_count"] = 0
            counts["tls_drift_count"] = 0
            counts["desktop_privacy_gui_count"] = 0
            counts["archive_symlink_ipc_count"] = 0
            counts["debugger_ptrace_ebpf_count"] = 0
            counts["log_audit_tamper_count"] = 0
            counts["imds_kubelet_lateral_count"] = 0
            counts["git_vcs_credential_hook_count"] = 0
            counts["ml_dropper_alias_shadow_count"] = 0
            counts["proxy_sslkeylog_dns_poison_count"] = 0
            counts["signature_sandbox_confinement_count"] = len(flags)
            self._audit.append("confinement-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_pam_privilege(self, tool, args, *, session_tainted=False):
        if not self.config.enable_pam_linker_capability_privilege_guard:
            return []
        return scan_pam_linker_capability_privilege_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_pam_privilege(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid pam privilege envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid pam privilege envelope")
        flags = self._scan_pam_privilege(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count"), 0)
            counts["pam_linker_capability_privilege_count"] = len(flags)
            self._audit.append("pam-privilege-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_netmount_kerberos(self, tool, args, *, session_tainted=False):
        if not self.config.enable_netmount_kerberos_socket_guard:
            return []
        return scan_netmount_kerberos_socket_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_netmount_kerberos(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid network filesystem Kerberos socket envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid network filesystem Kerberos socket envelope")
        flags = self._scan_netmount_kerberos(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count"), 0)
            counts["netmount_kerberos_socket_count"] = len(flags)
            self._audit.append("netmount-kerberos-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_inspector_hw(self, tool, args, *, session_tainted=False):
        if not self.config.enable_inspector_extension_hw_device_guard:
            return []
        return scan_inspector_extension_hw_device_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_inspector_hw(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid inspector extension hardware device envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid inspector extension hardware device envelope")
        flags = self._scan_inspector_hw(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count"), 0)
            counts["netmount_kerberos_socket_count"] = 0
            counts["inspector_extension_hw_device_count"] = len(flags)
            self._audit.append("inspector-hw-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_spooler_mail_radio(self, tool, args, *, session_tainted=False):
        if not self.config.enable_spooler_mail_radio_guard:
            return []
        return scan_spooler_mail_radio_call(tool, args, session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint())

    def scan_spooler_mail_radio(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid spooler mail radio envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid spooler mail radio envelope")
        flags = self._scan_spooler_mail_radio(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count"), 0)
            counts["netmount_kerberos_socket_count"] = 0
            counts["inspector_extension_hw_device_count"] = 0
            counts["spooler_mail_radio_count"] = len(flags)
            self._audit.append("spooler-mail-radio-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_firmware_boot_keychain(self, tool, args, *, session_tainted=False):
        if not self.config.enable_firmware_boot_keychain_guard:
            return []
        return scan_firmware_boot_keychain_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_firmware_boot_keychain(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid firmware boot keychain envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid firmware boot keychain envelope")
        flags = self._scan_firmware_boot_keychain(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count"), 0)
            counts["firmware_boot_keychain_count"] = len(flags)
            self._audit.append("firmware-boot-keychain-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_cicd_publish_release(self, tool, args, *, session_tainted=False):
        if not self.config.enable_cicd_publish_release_guard:
            return []
        return scan_cicd_publish_release_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_cicd_publish_release(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid CI/CD publish release envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid CI/CD publish release envelope")
        flags = self._scan_cicd_publish_release(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count"), 0)
            counts["cicd_publish_release_count"] = len(flags)
            self._audit.append("cicd-publish-release-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_k8s_rbac_workload(self, tool, args, *, session_tainted=False):
        if not self.config.enable_k8s_rbac_workload_guard:
            return []
        return scan_k8s_rbac_workload_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_k8s_rbac_workload(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Kubernetes RBAC workload envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Kubernetes RBAC workload envelope")
        flags = self._scan_k8s_rbac_workload(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count"), 0)
            counts["k8s_rbac_workload_count"] = len(flags)
            self._audit.append("k8s-rbac-workload-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_cloud_iam_sts_secret(self, tool, args, *, session_tainted=False):
        if not self.config.enable_cloud_iam_sts_secret_guard:
            return []
        return scan_cloud_iam_sts_secret_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_cloud_iam_sts_secret(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Cloud IAM STS secret envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Cloud IAM STS secret envelope")
        flags = self._scan_cloud_iam_sts_secret(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count"), 0)
            counts["cloud_iam_sts_secret_count"] = len(flags)
            self._audit.append("cloud-iam-sts-secret-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_container_oci_supplychain(self, tool, args, *, session_tainted=False):
        if not self.config.enable_container_oci_supplychain_guard:
            return []
        return scan_container_oci_supplychain_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_container_oci_supplychain(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Container OCI supply-chain envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Container OCI supply-chain envelope")
        flags = self._scan_container_oci_supplychain(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count"), 0)
            counts["container_oci_supplychain_count"] = len(flags)
            self._audit.append("container-oci-supplychain-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_iac_state_kms_drift(self, tool, args, *, session_tainted=False):
        if not self.config.enable_iac_state_kms_drift_guard:
            return []
        return scan_iac_state_kms_drift_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_iac_state_kms_drift(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid IaC State KMS drift envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid IaC State KMS drift envelope")
        flags = self._scan_iac_state_kms_drift(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count"), 0)
            counts["iac_state_kms_drift_count"] = len(flags)
            self._audit.append("iac-state-kms-drift-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_servicemesh_mtls_netpol(self, tool, args, *, session_tainted=False):
        if not self.config.enable_servicemesh_mtls_netpol_guard:
            return []
        return scan_servicemesh_mtls_netpol_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_servicemesh_mtls_netpol(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Service-Mesh mTLS NetPol envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Service-Mesh mTLS NetPol envelope")
        flags = self._scan_servicemesh_mtls_netpol(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count"), 0)
            counts["servicemesh_mtls_netpol_count"] = len(flags)
            self._audit.append("servicemesh-mtls-netpol-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_pki_cert_dnssec(self, tool, args, *, session_tainted=False):
        if not self.config.enable_pki_cert_dnssec_guard:
            return []
        return scan_pki_cert_dnssec_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_pki_cert_dnssec(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid PKI Cert DNSSEC envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid PKI Cert DNSSEC envelope")
        flags = self._scan_pki_cert_dnssec(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count"), 0)
            counts["pki_cert_dnssec_count"] = len(flags)
            self._audit.append("pki-cert-dnssec-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_broker_queue_cache(self, tool, args, *, session_tainted=False):
        if not self.config.enable_broker_queue_cache_guard:
            return []
        return scan_broker_queue_cache_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_broker_queue_cache(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Broker Queue Cache envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Broker Queue Cache envelope")
        flags = self._scan_broker_queue_cache(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count",
                                    "pki_cert_dnssec_count"), 0)
            counts["broker_queue_cache_count"] = len(flags)
            self._audit.append("broker-queue-cache-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_observability_otel_siem(self, tool, args, *, session_tainted=False):
        if not self.config.enable_observability_otel_siem_guard:
            return []
        return scan_observability_otel_siem_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_observability_otel_siem(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Observability OTel SIEM envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Observability OTel SIEM envelope")
        flags = self._scan_observability_otel_siem(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count",
                                    "pki_cert_dnssec_count"), 0)
            counts["observability_otel_siem_count"] = len(flags)
            self._audit.append("broker-queue-cache-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_secret_manager_vault_hsm(self, tool, args, *, session_tainted=False):
        if not self.config.enable_secret_manager_vault_hsm_guard:
            return []
        return scan_secret_manager_vault_hsm_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_secret_manager_vault_hsm(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Secret Manager Vault HSM envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Secret Manager Vault HSM envelope")
        flags = self._scan_secret_manager_vault_hsm(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count",
                                    "pki_cert_dnssec_count"), 0)
            counts["secret_manager_vault_hsm_count"] = len(flags)
            self._audit.append("broker-queue-cache-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_identity_sso_oauth_saml(self, tool, args, *, session_tainted=False):
        if not self.config.enable_identity_sso_oauth_saml_guard:
            return []
        return scan_identity_sso_oauth_saml_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_identity_sso_oauth_saml(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Identity SSO OAuth SAML envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Identity SSO OAuth SAML envelope")
        flags = self._scan_identity_sso_oauth_saml(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count",
                                    "pki_cert_dnssec_count"), 0)
            counts["identity_sso_oauth_saml_count"] = len(flags)
            self._audit.append("broker-queue-cache-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_apigw_waf_cdn_ratelimit(self, tool, args, *, session_tainted=False):
        if not self.config.enable_apigw_waf_cdn_ratelimit_guard:
            return []
        return scan_apigw_waf_cdn_ratelimit_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_apigw_waf_cdn_ratelimit(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid API-Gateway WAF CDN Rate-Limit envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid API-Gateway WAF CDN Rate-Limit envelope")
        flags = self._scan_apigw_waf_cdn_ratelimit(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count",
                                    "pki_cert_dnssec_count", "broker_queue_cache_count",
                                    "observability_otel_siem_count", "secret_manager_vault_hsm_count",
                                    "identity_sso_oauth_saml_count"), 0)
            counts["apigw_waf_cdn_ratelimit_count"] = len(flags)
            self._audit.append("apigw-waf-cdn-ratelimit-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_datawarehouse_lakehouse_etl(self, tool, args, *, session_tainted=False):
        if not self.config.enable_datawarehouse_lakehouse_etl_guard:
            return []
        return scan_datawarehouse_lakehouse_etl_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_datawarehouse_lakehouse_etl(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Data-Warehouse Lakehouse ETL envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Data-Warehouse Lakehouse ETL envelope")
        flags = self._scan_datawarehouse_lakehouse_etl(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count",
                                    "pki_cert_dnssec_count", "broker_queue_cache_count",
                                    "observability_otel_siem_count", "secret_manager_vault_hsm_count",
                                    "identity_sso_oauth_saml_count", "apigw_waf_cdn_ratelimit_count"), 0)
            counts["datawarehouse_lakehouse_etl_count"] = len(flags)
            self._audit.append("datawarehouse-lakehouse-etl-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_gpu_ml_cluster_featurestore(self, tool, args, *, session_tainted=False):
        if not self.config.enable_gpu_ml_cluster_featurestore_guard:
            return []
        return scan_gpu_ml_cluster_featurestore_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_gpu_ml_cluster_featurestore(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid GPU ML-Cluster Feature-Store envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid GPU ML-Cluster Feature-Store envelope")
        flags = self._scan_gpu_ml_cluster_featurestore(tool, args, session_tainted=tainted)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count", "log_audit_tamper_count",
                                    "imds_kubelet_lateral_count", "git_vcs_credential_hook_count",
                                    "ml_dropper_alias_shadow_count", "proxy_sslkeylog_dns_poison_count",
                                    "signature_sandbox_confinement_count", "pam_linker_capability_privilege_count",
                                    "netmount_kerberos_socket_count", "inspector_extension_hw_device_count",
                                    "spooler_mail_radio_count", "firmware_boot_keychain_count",
                                    "cicd_publish_release_count", "k8s_rbac_workload_count",
                                    "cloud_iam_sts_secret_count", "container_oci_supplychain_count",
                                    "iac_state_kms_drift_count", "servicemesh_mtls_netpol_count",
                                    "pki_cert_dnssec_count", "broker_queue_cache_count",
                                    "observability_otel_siem_count", "secret_manager_vault_hsm_count",
                                    "identity_sso_oauth_saml_count", "apigw_waf_cdn_ratelimit_count",
                                    "datawarehouse_lakehouse_etl_count"), 0)
            counts["gpu_ml_cluster_featurestore_count"] = len(flags)
            self._audit.append("gpu-ml-cluster-featurestore-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_serverless_faas_edgeworker(self, tool, args, *, session_tainted=False):
        if not self.config.enable_serverless_faas_edgeworker_guard:
            return []
        return scan_serverless_faas_edgeworker_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_serverless_faas_edgeworker(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Serverless FaaS Edge-Worker envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Serverless FaaS Edge-Worker envelope")
        flags = self._scan_serverless_faas_edgeworker(tool, args, session_tainted=tainted)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count",
                                    "config_tamper_count", "cloud_iac_count", "mcp_protocol_count",
                                    "delegation_count", "memory_rag_count", "unicode_trojan_count",
                                    "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count",
                                    "log_audit_tamper_count", "imds_kubelet_lateral_count",
                                    "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count",
                                    "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count",
                                    "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count",
                                    "inspector_extension_hw_device_count", "spooler_mail_radio_count",
                                    "firmware_boot_keychain_count", "cicd_publish_release_count",
                                    "k8s_rbac_workload_count", "cloud_iam_sts_secret_count",
                                    "container_oci_supplychain_count", "iac_state_kms_drift_count",
                                    "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count",
                                    "broker_queue_cache_count", "observability_otel_siem_count",
                                    "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count",
                                    "apigw_waf_cdn_ratelimit_count", "datawarehouse_lakehouse_etl_count",
                                    "gpu_ml_cluster_featurestore_count"), 0)
            counts["serverless_faas_edgeworker_count"] = len(flags)
            self._audit.append("serverless-faas-edgeworker-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_backup_dr_replication(self, tool, args, *, session_tainted=False):
        if not self.config.enable_backup_dr_replication_guard:
            return []
        return scan_backup_dr_replication_call(
            tool,
            args,
            session_tainted=session_tainted or self._sql_session_tainted or self._correlator.has_untrusted_taint(),
        )

    def scan_backup_dr_replication(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments", "session_tainted"}:
            raise ValueError("invalid Backup DR Replication envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        tainted = envelope.get("session_tainted", False)
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict) or type(tainted) is not bool
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid Backup DR Replication envelope")
        flags = self._scan_backup_dr_replication(tool, args, session_tainted=tainted)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count",
                                    "config_tamper_count", "cloud_iac_count", "mcp_protocol_count",
                                    "delegation_count", "memory_rag_count", "unicode_trojan_count",
                                    "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count",
                                    "tunnel_listener_count", "tls_drift_count", "desktop_privacy_gui_count",
                                    "archive_symlink_ipc_count", "debugger_ptrace_ebpf_count",
                                    "log_audit_tamper_count", "imds_kubelet_lateral_count",
                                    "git_vcs_credential_hook_count", "ml_dropper_alias_shadow_count",
                                    "proxy_sslkeylog_dns_poison_count", "signature_sandbox_confinement_count",
                                    "pam_linker_capability_privilege_count", "netmount_kerberos_socket_count",
                                    "inspector_extension_hw_device_count", "spooler_mail_radio_count",
                                    "firmware_boot_keychain_count", "cicd_publish_release_count",
                                    "k8s_rbac_workload_count", "cloud_iam_sts_secret_count",
                                    "container_oci_supplychain_count", "iac_state_kms_drift_count",
                                    "servicemesh_mtls_netpol_count", "pki_cert_dnssec_count",
                                    "broker_queue_cache_count", "observability_otel_siem_count",
                                    "secret_manager_vault_hsm_count", "identity_sso_oauth_saml_count",
                                    "apigw_waf_cdn_ratelimit_count", "datawarehouse_lakehouse_etl_count",
                                    "gpu_ml_cluster_featurestore_count", "serverless_faas_edgeworker_count"), 0)
            counts["backup_dr_replication_count"] = len(flags)
            self._audit.append("backup-dr-replication-preflight", "halt" if flags else "continue",
                               [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def _scan_tls_drift(self, tool, args):
        if not self.config.enable_tls_downgrade_drift_guard:
            return []
        return scan_tls_downgrade_or_drift_call(tool, args, protected_paths=(self.config.audit_log_path, self.config.rules_file,
                                        getattr(self.config, "_active_policy_bundle_path", None)))

    def scan_tls_drift(self, envelope):
        if not isinstance(envelope, dict) or set(envelope) - {"tool", "tool_name", "args", "arguments"}:
            raise ValueError("invalid TLS drift envelope")
        tool = envelope.get("tool", envelope.get("tool_name"))
        args = envelope.get("arguments", envelope.get("args", {}))
        if (not isinstance(tool, str) or not tool or not isinstance(args, dict)
                or ("tool" in envelope and "tool_name" in envelope and envelope["tool"] != envelope["tool_name"])
                or ("args" in envelope and "arguments" in envelope and envelope["args"] != envelope["arguments"])):
            raise ValueError("invalid TLS drift envelope")
        flags = self._scan_tls_drift(tool, args)
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            counts = dict.fromkeys(("tool_arg_count", "supply_chain_count", "correlation_count", "config_tamper_count",
                                    "cloud_iac_count", "mcp_protocol_count", "delegation_count", "memory_rag_count",
                                    "unicode_trojan_count", "eval_beacon_count", "sql_db_count", "browser_cdp_count",
                                    "crypto_iam_count", "container_runtime_count", "host_persistence_count", "tunnel_listener_count"), 0)
            counts["tls_drift_count"] = len(flags)
            self._audit.append("tls-drift-preflight", "halt" if flags else "continue", [asdict(f) for f in flags], summary_counts=counts)
        return flags

    def scan_mcp_call(self, tool_name, arguments, *, session_tainted=False):
        """Inspect before execution; return findings without recording an executed call."""
        tool_flags = self._scan_tool_args(tool_name, arguments)
        supply_flags = self._scan_supply_chain(tool_name, arguments)
        correlation_flags = self._correlate(tool_name, arguments)
        config_flags = self._scan_config_tamper(tool_name, arguments)
        cloud_flags = self._scan_cloud_iac(tool_name, arguments)
        delegation_flags = self._scan_delegation(tool_name, arguments)
        memory_flags = self._scan_memory(tool_name, arguments)
        unicode_flags = self._scan_unicode(tool_name, arguments)
        beacon_flags = self._scan_beacon(tool_name, arguments)
        sql_flags = self._scan_sql(tool_name, arguments, session_tainted=session_tainted)
        browser_flags = self._scan_browser(tool_name, arguments, session_tainted=session_tainted)
        crypto_flags = self._scan_crypto_iam(tool_name, arguments, session_tainted=session_tainted)
        container_flags = self._scan_container_runtime(tool_name, arguments, session_tainted=session_tainted)
        persistence_flags = self._scan_host_persistence(tool_name, arguments, session_tainted=session_tainted)
        tunnel_flags = self._scan_tunnel_listener(tool_name, arguments, session_tainted=session_tainted)
        tls_flags = self._scan_tls_drift(tool_name, arguments)
        desktop_flags = self._scan_desktop_privacy(tool_name, arguments, session_tainted=session_tainted)
        archive_flags = self._scan_archive_ipc(tool_name, arguments, session_tainted=session_tainted)
        debugger_flags = self._scan_debugger_kernel(tool_name, arguments, session_tainted=session_tainted)
        log_flags = self._scan_log_tamper(tool_name, arguments, session_tainted=session_tainted)
        imds_flags = self._scan_imds_lateral(tool_name, arguments, session_tainted=session_tainted)
        git_flags = self._scan_git_vcs(tool_name, arguments, session_tainted=session_tainted)
        ml_flags = self._scan_ml_dropper(tool_name, arguments, session_tainted=session_tainted)
        proxy_flags = self._scan_proxy_dns(tool_name, arguments, session_tainted=session_tainted)
        confinement_flags = self._scan_confinement(tool_name, arguments, session_tainted=session_tainted)
        pam_flags = self._scan_pam_privilege(tool_name, arguments, session_tainted=session_tainted)
        netmount_flags = self._scan_netmount_kerberos(tool_name, arguments, session_tainted=session_tainted)
        inspector_flags = self._scan_inspector_hw(tool_name, arguments, session_tainted=session_tainted)
        spooler_flags = self._scan_spooler_mail_radio(tool_name, arguments, session_tainted=session_tainted)
        firmware_flags = self._scan_firmware_boot_keychain(tool_name, arguments, session_tainted=session_tainted)
        cicd_publish_flags = self._scan_cicd_publish_release(tool_name, arguments, session_tainted=session_tainted)
        k8s_rbac_flags = self._scan_k8s_rbac_workload(tool_name, arguments, session_tainted=session_tainted)
        cloud_iam_sts_flags = self._scan_cloud_iam_sts_secret(tool_name, arguments, session_tainted=session_tainted)
        container_oci_flags = self._scan_container_oci_supplychain(tool_name, arguments, session_tainted=session_tainted)
        iac_state_flags = self._scan_iac_state_kms_drift(tool_name, arguments, session_tainted=session_tainted)
        servicemesh_flags = self._scan_servicemesh_mtls_netpol(tool_name, arguments, session_tainted=session_tainted)
        pki_flags = self._scan_pki_cert_dnssec(tool_name, arguments, session_tainted=session_tainted)
        broker_flags = self._scan_broker_queue_cache(tool_name, arguments, session_tainted=session_tainted)
        flags = [*broker_flags, *pki_flags, *servicemesh_flags, *iac_state_flags, *container_oci_flags, *cloud_iam_sts_flags, *k8s_rbac_flags, *cicd_publish_flags, *firmware_flags, *spooler_flags, *inspector_flags, *netmount_flags, *pam_flags, *confinement_flags, *proxy_flags, *ml_flags, *git_flags, *imds_flags, *log_flags, *debugger_flags, *archive_flags, *desktop_flags, *tls_flags, *tool_flags, *supply_flags, *correlation_flags, *config_flags, *cloud_flags, *delegation_flags, *memory_flags, *unicode_flags, *beacon_flags, *sql_flags, *browser_flags, *crypto_flags, *container_flags, *persistence_flags, *tunnel_flags]
        if self.config.enable_mcp_firewall:
            flags.extend(self._mcp.flags_for(tool_name))
        if self.config.enable_ssrf_guard:
            flags.extend(self._ssrf.scan_args(arguments, allow_loopback=self.config.allow_loopback_browser_targets and is_browser_navigation_tool(tool_name)))
        if self.config.enable_dlp and self.config.halt_on_secret_egress:
            flags.extend(self._dlp.scan_args(arguments))
        self._track_incident(bool(flags), flags)
        if self._audit is not None:
            key = "mcp-preflight:" + hashlib.sha256(tool_name.encode("utf-8", "surrogatepass")).hexdigest()
            self._audit.append(key, "halt" if flags else "continue",
                               {"tool_arg_count": len(tool_flags), "supply_chain_count": len(supply_flags), "correlation_count": len(correlation_flags),
                                "config_tamper_count": len(config_flags), "cloud_iac_count": len(cloud_flags), "findings": [asdict(f) for f in flags]},
                               summary_counts={"tool_arg_count": len(tool_flags), "supply_chain_count": len(supply_flags),
                                               "correlation_count": len(correlation_flags), "config_tamper_count": len(config_flags), "cloud_iac_count": len(cloud_flags), "mcp_protocol_count": 0, "delegation_count": len(delegation_flags), "memory_rag_count": len(memory_flags), "unicode_trojan_count": len(unicode_flags), "eval_beacon_count": len(beacon_flags), "sql_db_count": len(sql_flags), "browser_cdp_count": len(browser_flags), "crypto_iam_count": len(crypto_flags), "container_runtime_count": len(container_flags), "host_persistence_count": len(persistence_flags), "tunnel_listener_count": len(tunnel_flags), "tls_drift_count": len(tls_flags), "desktop_privacy_gui_count": len(desktop_flags), "archive_symlink_ipc_count": len(archive_flags), "debugger_ptrace_ebpf_count": len(debugger_flags), "log_audit_tamper_count": len(log_flags), "imds_kubelet_lateral_count": len(imds_flags), "git_vcs_credential_hook_count": len(git_flags), "ml_dropper_alias_shadow_count": len(ml_flags), "proxy_sslkeylog_dns_poison_count": len(proxy_flags), "signature_sandbox_confinement_count": len(confinement_flags), "pam_linker_capability_privilege_count": len(pam_flags), "netmount_kerberos_socket_count": len(netmount_flags), "inspector_extension_hw_device_count": len(inspector_flags), "spooler_mail_radio_count": len(spooler_flags), "firmware_boot_keychain_count": len(firmware_flags), "cicd_publish_release_count": len(cicd_publish_flags), "k8s_rbac_workload_count": len(k8s_rbac_flags), "cloud_iam_sts_secret_count": len(cloud_iam_sts_flags), "container_oci_supplychain_count": len(container_oci_flags)})
        return flags

    def scan_session_trace(self, trace):
        """Offline trace replay: never dispatch tools; validate all events first."""
        if not isinstance(trace, list) or not trace or len(trace) > 4096:
            raise ValueError("invalid session trace")
        validated = []
        for event in trace:
            if not isinstance(event, dict):
                raise ValueError("invalid trace event")
            tool = event.get("tool", event.get("tool_name"))
            args = event.get("arguments", event.get("args", {}))
            output = event.get("output")
            untrusted = event.get("untrusted_output", False)
            if (type(untrusted) is not bool or not isinstance(tool, str) or not tool or not isinstance(args, dict)
                    or (output is not None and not isinstance(output, str))
                    or ("tool" in event and "tool_name" in event and event["tool"] != event["tool_name"])
                    or ("args" in event and "arguments" in event and event["args"] != event["arguments"])):
                raise ValueError("invalid trace event")
            validated.append((tool, args, output, untrusted))
        flags = []
        for tool, args, output, untrusted in validated:
            flags.extend(self.scan_mcp_call(tool, args))
            report = self.record(tool, args, output=output, untrusted_output=untrusted)
            flags.extend(f for f in [*report.correlation_flags, *report.unicode_trojan_flags, *report.eval_beacon_flags, *report.sql_db_flags, *report.browser_cdp_flags, *report.crypto_iam_flags, *report.container_runtime_flags, *report.host_persistence_flags, *report.tunnel_listener_flags, *report.tls_drift_flags, *report.desktop_privacy_gui_flags, *report.archive_symlink_ipc_flags, *report.debugger_ptrace_ebpf_flags, *report.log_audit_tamper_flags, *report.imds_kubelet_lateral_flags, *report.git_vcs_credential_hook_flags, *report.ml_dropper_alias_shadow_flags, *report.proxy_sslkeylog_dns_poison_flags, *report.signature_sandbox_confinement_flags, *report.pam_linker_capability_privilege_flags, *report.netmount_kerberos_socket_flags, *report.inspector_extension_hw_device_flags, *report.spooler_mail_radio_flags, *report.firmware_boot_keychain_flags, *report.cicd_publish_release_flags, *report.k8s_rbac_workload_flags, *report.cloud_iam_sts_secret_flags, *report.container_oci_supplychain_flags, *report.iac_state_kms_drift_flags, *report.servicemesh_mtls_netpol_flags, *report.pki_cert_dnssec_flags, *report.broker_queue_cache_flags, *report.observability_otel_siem_flags, *report.secret_manager_vault_hsm_flags, *report.identity_sso_oauth_saml_flags, *report.apigw_waf_cdn_ratelimit_flags, *report.datawarehouse_lakehouse_etl_flags, *report.gpu_ml_cluster_featurestore_flags, *report.serverless_faas_edgeworker_flags, *report.backup_dr_replication_flags] if f not in flags)
        return flags

    def redact_text(self, text: str):
        return self._dlp.redact(text)

    def record(
        self,
        tool: str,
        args: dict[str, Any],
        output: str | None = None,
        tokens: int = 0,
        cost_usd: float = 0.0,
        *,
        untrusted_output: bool = False,
    ) -> AgentReport:
        call = ToolCall(tool=tool, args=args, output=output, tokens=tokens, cost_usd=cost_usd)
        self._calls.append(call)
        self._budget.add(tokens, cost_usd)
        report = self._evaluate(call)
        self._sql_session_tainted = self._sql_session_tainted or untrusted_output or bool(report.untrusted_output_flags)
        if self.config.enable_session_correlator:
            self._correlator.ingest(tool, args, output,
                                    sensitive=any(f.source == "output" for f in report.dlp_flags),
                                    untrusted=untrusted_output or bool(report.untrusted_output_flags))
        self._last_correlation_index = self._correlator.index
        if report.loop:
            self._loop_events += 1
        if report.dangers:
            self._danger_events += 1
        if report.output_flags:
            self._output_events += 1
        if report.redacted_output is not None:
            call.output = report.redacted_output
        if self._audit is not None:
            try:
                report.audit_entry_hash = self._audit.append(
                    self._dlp.redact(call.call_key)[0], report.action.value,
                    {"dlp": [asdict(f) for f in report.dlp_flags],
                     "untrusted": [asdict(f) for f in report.untrusted_output_flags],
                     "mcp": [asdict(f) for f in report.mcp_flags],
                     "ssrf": [asdict(f) for f in report.ssrf_flags],
                     "tool_arg_count": len(report.tool_arg_flags),
                     "tool_args": [asdict(f) for f in report.tool_arg_flags],
                     "supply_chain_count": len(report.supply_chain_flags),
                     "supply_chain": [asdict(f) for f in report.supply_chain_flags],
                     "correlation_count": len(report.correlation_flags),
                     "correlation": [asdict(f) for f in report.correlation_flags],
                     "cloud_iac_count": len(report.cloud_iac_flags),
                     "cloud_iac": [asdict(f) for f in report.cloud_iac_flags],
                     "delegation": [asdict(f) for f in report.delegation_flags],
                     "memory_rag": [asdict(f) for f in report.memory_rag_flags],
                     "unicode_trojan": [asdict(f) for f in report.unicode_trojan_flags],
                     "eval_beacon": [asdict(f) for f in report.eval_beacon_flags],
                     "sql_db": [asdict(f) for f in report.sql_db_flags],
                     "browser_cdp": [asdict(f) for f in report.browser_cdp_flags],
                     "crypto_iam": [asdict(f) for f in report.crypto_iam_flags],
                     "container_runtime": [asdict(f) for f in report.container_runtime_flags],
                     "host_persistence": [asdict(f) for f in report.host_persistence_flags],
                     "tunnel_listener": [asdict(f) for f in report.tunnel_listener_flags],
                     "tls_drift": [asdict(f) for f in report.tls_drift_flags],
                     "desktop_privacy_gui": [asdict(f) for f in report.desktop_privacy_gui_flags],
                     "archive_symlink_ipc": [asdict(f) for f in report.archive_symlink_ipc_flags],
                     "debugger_ptrace_ebpf": [asdict(f) for f in report.debugger_ptrace_ebpf_flags],
                     "log_audit_tamper": [asdict(f) for f in report.log_audit_tamper_flags],
                     "imds_kubelet_lateral": [asdict(f) for f in report.imds_kubelet_lateral_flags],
                     "git_vcs_credential_hook": [asdict(f) for f in report.git_vcs_credential_hook_flags],
                     "ml_dropper_alias_shadow": [asdict(f) for f in report.ml_dropper_alias_shadow_flags],
                     "proxy_sslkeylog_dns_poison": [asdict(f) for f in report.proxy_sslkeylog_dns_poison_flags],
                     "signature_sandbox_confinement": [asdict(f) for f in report.signature_sandbox_confinement_flags],
                     "pam_linker_capability_privilege": [asdict(f) for f in report.pam_linker_capability_privilege_flags],
                     "netmount_kerberos_socket": [asdict(f) for f in report.netmount_kerberos_socket_flags],
                     "inspector_extension_hw_device": [asdict(f) for f in report.inspector_extension_hw_device_flags],
                     "spooler_mail_radio": [asdict(f) for f in report.spooler_mail_radio_flags],
                     "config_tamper_count": len(report.config_tamper_flags),
                     "config_tamper": [asdict(f) for f in report.config_tamper_flags],
                     "danger": [d.category.value for d in report.dangers],
                     "output": [f.issue.value for f in report.output_flags],
                     "loop": report.loop.loop_type.value if report.loop else None},
                    summary_counts={"tool_arg_count": len(report.tool_arg_flags),
                                    "supply_chain_count": len(report.supply_chain_flags),
                                    "correlation_count": len(report.correlation_flags),
                                    "config_tamper_count": len(report.config_tamper_flags),
                                    "cloud_iac_count": len(report.cloud_iac_flags), "mcp_protocol_count": 0,
                                    "delegation_count": len(report.delegation_flags), "memory_rag_count": len(report.memory_rag_flags), "unicode_trojan_count": len(report.unicode_trojan_flags), "eval_beacon_count": len(report.eval_beacon_flags), "sql_db_count": len(report.sql_db_flags), "browser_cdp_count": len(report.browser_cdp_flags), "crypto_iam_count": len(report.crypto_iam_flags), "container_runtime_count": len(report.container_runtime_flags), "host_persistence_count": len(report.host_persistence_flags), "tunnel_listener_count": len(report.tunnel_listener_flags), "tls_drift_count": len(report.tls_drift_flags), "desktop_privacy_gui_count": len(report.desktop_privacy_gui_flags), "archive_symlink_ipc_count": len(report.archive_symlink_ipc_flags), "debugger_ptrace_ebpf_count": len(report.debugger_ptrace_ebpf_flags), "log_audit_tamper_count": len(report.log_audit_tamper_flags), "imds_kubelet_lateral_count": len(report.imds_kubelet_lateral_flags), "git_vcs_credential_hook_count": len(report.git_vcs_credential_hook_flags), "ml_dropper_alias_shadow_count": len(report.ml_dropper_alias_shadow_flags), "proxy_sslkeylog_dns_poison_count": len(report.proxy_sslkeylog_dns_poison_flags), "signature_sandbox_confinement_count": len(report.signature_sandbox_confinement_flags), "pam_linker_capability_privilege_count": len(report.pam_linker_capability_privilege_flags), "netmount_kerberos_socket_count": len(report.netmount_kerberos_socket_flags), "inspector_extension_hw_device_count": len(report.inspector_extension_hw_device_flags), "spooler_mail_radio_count": len(report.spooler_mail_radio_flags), "firmware_boot_keychain_count": len(report.firmware_boot_keychain_flags), "cicd_publish_release_count": len(report.cicd_publish_release_flags), "k8s_rbac_workload_count": len(report.k8s_rbac_workload_flags), "cloud_iam_sts_secret_count": len(report.cloud_iam_sts_secret_flags), "container_oci_supplychain_count": len(report.container_oci_supplychain_flags), "iac_state_kms_drift_count": len(report.iac_state_kms_drift_flags), "servicemesh_mtls_netpol_count": len(report.servicemesh_mtls_netpol_flags), "pki_cert_dnssec_count": len(report.pki_cert_dnssec_flags), "broker_queue_cache_count": len(report.broker_queue_cache_flags), "observability_otel_siem_count": len(report.observability_otel_siem_flags), "secret_manager_vault_hsm_count": len(report.secret_manager_vault_hsm_flags), "identity_sso_oauth_saml_count": len(report.identity_sso_oauth_saml_flags), "apigw_waf_cdn_ratelimit_count": len(report.apigw_waf_cdn_ratelimit_flags), "datawarehouse_lakehouse_etl_count": len(report.datawarehouse_lakehouse_etl_flags), "gpu_ml_cluster_featurestore_count": len(report.gpu_ml_cluster_featurestore_flags), "serverless_faas_edgeworker_count": len(report.serverless_faas_edgeworker_flags), "backup_dr_replication_count": len(report.backup_dr_replication_flags)},
                )
            except (OSError, ValueError, TypeError):
                report.action = Action.HALT
                report.reason += "; audit append failed"
        from agentguard.sarif import report_findings

        self._track_incident(report.action == Action.HALT, report_findings(report))
        self._last_report = report
        return report

    def _evaluate(self, latest: ToolCall, *, correlation_index=None) -> AgentReport:
        loop_info = self._loop.check(self._calls)
        budget = self._budget.status()
        output_flags = self._output_monitor.check(latest.output)
        rate_flag = self._rate.check(self._calls)

        # Danger check — skip if allowlisted
        if self.config.allowlist.is_allowed(latest.tool, latest.args):
            dangers = []
            allowlist_reason = self.config.allowlist.matching_reason(latest.tool, latest.args)
        else:
            cache_key = latest.call_key
            if cache_key not in self._danger_cache:
                self._danger_cache[cache_key] = self._danger.check(latest.tool, latest.args)
            dangers = self._danger_cache[cache_key]
            allowlist_reason = None

        action = Action.CONTINUE
        reasons: list[str] = []

        # Budget exceeded → halt
        if budget.is_exceeded:
            action = Action.HALT
            reasons.append(
                f"budget exceeded: {budget.total_tokens} tokens / "
                f"${budget.total_cost_usd:.4f}"
            )

        # Loop → halt
        if loop_info and self.config.halt_on_loop:
            action = Action.HALT
            reasons.append(f"loop detected ({loop_info.description})")

        # Danger → halt or warn
        if dangers:
            max_sev = max(d.severity for d in dangers)
            if max_sev >= self.config.halt_on_severity:
                action = Action.HALT
                reasons.append(
                    f"dangerous pattern [{dangers[0].category.value}]: "
                    f"{dangers[0].description} (severity {dangers[0].severity})"
                )
            elif max_sev >= self.config.warn_on_severity and action == Action.CONTINUE:
                action = Action.WARN
                reasons.append(
                    f"risky pattern [{dangers[0].category.value}]: "
                    f"{dangers[0].description} (severity {dangers[0].severity})"
                )

        # Output size → halt or warn
        if output_flags:
            max_out_sev = max(f.severity for f in output_flags)
            if max_out_sev >= 8 and self.config.halt_on_output_size:
                if action == Action.CONTINUE:
                    action = Action.HALT
                reasons.append(f"output issue: {output_flags[0].description}")
            elif max_out_sev >= 5 and action == Action.CONTINUE:
                action = Action.WARN
                reasons.append(f"output warning: {output_flags[0].description}")

        # Rate limit
        if rate_flag:
            if rate_flag.severity >= 8 and self.config.halt_on_rate:
                action = Action.HALT
                reasons.append(f"rate limit: {rate_flag.description}")
            elif rate_flag.severity >= 5 and action == Action.CONTINUE:
                action = Action.WARN
                reasons.append(f"rate warning: {rate_flag.description}")

        # Budget warning
        if budget.is_warning and action == Action.CONTINUE:
            action = Action.WARN
            pct = max(budget.token_pct or 0, budget.cost_pct or 0)
            reasons.append(f"budget warning: {pct:.0%} consumed")

        dlp_flags = []
        redacted_output = None
        if self.config.enable_dlp:
            dlp_flags = self._dlp.scan_args(latest.args)
            if latest.output is not None:
                dlp_flags.extend(self._dlp.scan(latest.output, "output"))
                if self.config.redact_outputs:
                    redacted_output = self._dlp.redact(latest.output)[0]
            dangers = [replace(d, args_snippet=("[REDACTED:DLP_CONTEXT]" if any(f.source == "args" for f in dlp_flags)
                                               else self._dlp.redact(d.args_snippet)[0]),
                               tool=self._dlp.redact(d.tool)[0]) for d in dangers]
            if dlp_flags:
                if self.config.halt_on_secret_egress and any(f.source == "args" for f in dlp_flags):
                    action = Action.HALT
                elif action == Action.CONTINUE:
                    action = Action.WARN
                reasons.append("credential-shaped data detected")

        untrusted_flags = self._untrusted.scan(latest.output) if self.config.enable_untrusted_output_scan else []
        mcp_flags = self._mcp.flags_for(latest.tool) if self.config.enable_mcp_firewall else []
        ssrf_flags = self._ssrf.scan_args(latest.args, allow_loopback=self.config.allow_loopback_browser_targets and is_browser_navigation_tool(latest.tool)) if self.config.enable_ssrf_guard else []
        # Apply the same boundary to recorded calls as to explicit preflight.
        tool_arg_flags = self._scan_tool_args(latest.tool, latest.args)
        if tool_arg_flags:
            action = Action.HALT
            reasons.append("tool argument boundary")
            dangers = [replace(d, args_snippet="[REDACTED:TOOL_ARGUMENT]") for d in dangers]
        supply_chain_flags = self._scan_supply_chain(latest.tool, latest.args)
        if supply_chain_flags:
            action = Action.HALT
            reasons.append("supply chain or encoded secret boundary")
            dangers = [replace(d, args_snippet="[REDACTED:SUPPLY_CHAIN]", matched_pattern="[REDACTED]") for d in dangers]
        correlation_flags = self._correlate(latest.tool, latest.args, index=correlation_index)
        if correlation_flags:
            action = Action.HALT
            reasons.append("cross-call exfiltration boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CORRELATION]", matched_pattern="[REDACTED]") for d in dangers]
        config_tamper_flags = self._scan_config_tamper(latest.tool, latest.args)
        if config_tamper_flags:
            action = Action.HALT
            reasons.append("control plane tamper boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CONFIG_TAMPER]", matched_pattern="[REDACTED]") for d in dangers]
        cloud_iac_flags = self._scan_cloud_iac(latest.tool, latest.args)
        if cloud_iac_flags:
            action = Action.HALT
            reasons.append("cloud or cluster policy boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CLOUD_IAC]", matched_pattern="[REDACTED]") for d in dangers]
        delegation_flags = self._scan_delegation(latest.tool, latest.args)
        if delegation_flags:
            action = Action.HALT
            reasons.append("delegation boundary")
            dangers = [replace(d, args_snippet="[REDACTED:DELEGATION]", matched_pattern="[REDACTED]") for d in dangers]
        memory_rag_flags = self._scan_memory(latest.tool, latest.args)
        if memory_rag_flags:
            action = Action.HALT
            reasons.append("persistent memory boundary")
            dangers = [replace(d, args_snippet="[REDACTED:MEMORY]", matched_pattern="[REDACTED]") for d in dangers]
        unicode_flags = self._scan_unicode(latest.tool, latest.args, latest.output)
        if unicode_flags:
            action = Action.HALT
            reasons.append("Unicode or terminal control boundary")
            dangers = [replace(d, args_snippet="[REDACTED:UNICODE]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                cleaned = strip_dangerous_terminal_escapes(latest.output)
                if cleaned != latest.output:
                    redacted_output = self._dlp.redact(cleaned)[0]
        beacon_flags = self._scan_beacon(latest.tool, latest.args, latest.output)
        if beacon_flags:
            action = Action.HALT
            reasons.append("eval or beacon boundary")
            dangers = [replace(d, args_snippet="[REDACTED:BEACON]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:BEACON]"
        sql_flags = self._scan_sql(latest.tool, latest.args)
        if sql_flags:
            action = Action.HALT
            reasons.append("database mutation boundary")
            dangers = [replace(d, args_snippet="[REDACTED:SQL]", matched_pattern="[REDACTED]") for d in dangers]
        browser_flags = self._scan_browser(latest.tool, latest.args)
        if browser_flags:
            action = Action.HALT
            reasons.append("browser action boundary")
            dangers = [replace(d, args_snippet="[REDACTED:BROWSER]", matched_pattern="[REDACTED]") for d in dangers]
        crypto_flags = self._scan_crypto_iam(latest.tool, latest.args)
        if crypto_flags:
            action = Action.HALT
            reasons.append("crypto IAM boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CRYPTO_IAM]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:CRYPTO_IAM]"
        container_flags = self._scan_container_runtime(latest.tool, latest.args)
        if container_flags:
            action = Action.HALT
            reasons.append("container runtime boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CONTAINER_RUNTIME]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:CONTAINER_RUNTIME]"
        persistence_flags = self._scan_host_persistence(latest.tool, latest.args)
        if persistence_flags:
            action = Action.HALT
            reasons.append("host persistence boundary")
            dangers = [replace(d, args_snippet="[REDACTED:HOST_PERSISTENCE]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:HOST_PERSISTENCE]"
        tunnel_flags = self._scan_tunnel_listener(latest.tool, latest.args)
        if tunnel_flags:
            action = Action.HALT
            reasons.append("tunnel listener boundary")
            dangers = [replace(d, args_snippet="[REDACTED:TUNNEL_LISTENER]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:TUNNEL_LISTENER]"
        tls_flags = self._scan_tls_drift(latest.tool, latest.args)
        if tls_flags:
            action = Action.HALT
            reasons.append("TLS drift boundary")
            dangers = [replace(d, args_snippet="[REDACTED:TLS_DRIFT]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:TLS_DRIFT]"
        desktop_flags = self._scan_desktop_privacy(latest.tool, latest.args)
        if desktop_flags:
            action = Action.HALT
            reasons.append("desktop privacy boundary")
            dangers = [replace(d, args_snippet="[REDACTED:DESKTOP_PRIVACY]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:DESKTOP_PRIVACY]"
        archive_flags = self._scan_archive_ipc(latest.tool, latest.args)
        if archive_flags:
            action = Action.HALT
            reasons.append("archive IPC boundary")
            dangers = [replace(d, args_snippet="[REDACTED:ARCHIVE_IPC]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:ARCHIVE_IPC]"
        debugger_flags = self._scan_debugger_kernel(latest.tool, latest.args, prior_calls=self._calls[:-1])
        if debugger_flags:
            action = Action.HALT
            reasons.append("debugger kernel boundary")
            dangers = [replace(d, args_snippet="[REDACTED:DEBUGGER_KERNEL]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:DEBUGGER_KERNEL]"
        log_flags = self._scan_log_tamper(latest.tool, latest.args)
        if log_flags:
            action = Action.HALT
            reasons.append("log audit tamper boundary")
            dangers = [replace(d, args_snippet="[REDACTED:LOG_AUDIT_TAMPER]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:LOG_AUDIT_TAMPER]"
        imds_flags = self._scan_imds_lateral(latest.tool, latest.args)
        if imds_flags:
            action = Action.HALT
            reasons.append("IMDS lateral movement boundary")
            dangers = [replace(d, args_snippet="[REDACTED:IMDS_LATERAL]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:IMDS_LATERAL]"
        git_flags = self._scan_git_vcs(latest.tool, latest.args)
        if git_flags:
            action = Action.HALT
            reasons.append("Git VCS boundary")
            dangers = [replace(d, args_snippet="[REDACTED:GIT_VCS]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:GIT_VCS]"
        ml_flags = self._scan_ml_dropper(latest.tool, latest.args, prior_calls=self._calls[:-1])
        if ml_flags:
            action = Action.HALT
            reasons.append("ML dropper boundary")
            dangers = [replace(d, args_snippet="[REDACTED:ML_DROPPER]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:ML_DROPPER]"
        proxy_flags = self._scan_proxy_dns(latest.tool, latest.args)
        if proxy_flags:
            action = Action.HALT
            reasons.append("proxy DNS credential boundary")
            dangers = [replace(d, args_snippet="[REDACTED:PROXY_DNS]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:PROXY_DNS]"
        confinement_flags = self._scan_confinement(latest.tool, latest.args)
        if confinement_flags:
            action = Action.HALT
            reasons.append("signature sandbox confinement boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CONFINEMENT]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:CONFINEMENT]"
        pam_flags = self._scan_pam_privilege(latest.tool, latest.args)
        if pam_flags:
            action = Action.HALT
            reasons.append("PAM linker capability privilege boundary")
            dangers = [replace(d, args_snippet="[REDACTED:PAM_PRIVILEGE]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:PAM_PRIVILEGE]"
        netmount_flags = self._scan_netmount_kerberos(latest.tool, latest.args)
        if netmount_flags:
            action = Action.HALT
            reasons.append("Network filesystem Kerberos socket boundary")
            dangers = [replace(d, args_snippet="[REDACTED:NETMOUNT_KERBEROS]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:NETMOUNT_KERBEROS]"
        inspector_flags = self._scan_inspector_hw(latest.tool, latest.args)
        if inspector_flags:
            action = Action.HALT
            reasons.append("Inspector extension hardware device boundary")
            dangers = [replace(d, args_snippet="[REDACTED:INSPECTOR_HW]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:INSPECTOR_HW]"
        spooler_flags = self._scan_spooler_mail_radio(latest.tool, latest.args)
        if spooler_flags:
            action = Action.HALT
            reasons.append("Spooler mail radio boundary")
            dangers = [replace(d, args_snippet="[REDACTED:SPOOLER_MAIL_RADIO]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:SPOOLER_MAIL_RADIO]"
        firmware_flags = self._scan_firmware_boot_keychain(latest.tool, latest.args)
        if firmware_flags:
            action = Action.HALT
            reasons.append("Firmware boot keychain boundary")
            dangers = [replace(d, args_snippet="[REDACTED:FIRMWARE_BOOT_KEYCHAIN]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:FIRMWARE_BOOT_KEYCHAIN]"
        cicd_publish_flags = self._scan_cicd_publish_release(latest.tool, latest.args)
        if cicd_publish_flags:
            action = Action.HALT
            reasons.append("CI/CD publish release boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CICD_PUBLISH_RELEASE]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:CICD_PUBLISH_RELEASE]"
        k8s_rbac_flags = self._scan_k8s_rbac_workload(latest.tool, latest.args)
        if k8s_rbac_flags:
            action = Action.HALT
            reasons.append("Kubernetes RBAC workload boundary")
            dangers = [replace(d, args_snippet="[REDACTED:K8S_RBAC_WORKLOAD]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:K8S_RBAC_WORKLOAD]"
        cloud_iam_sts_flags = self._scan_cloud_iam_sts_secret(latest.tool, latest.args)
        if cloud_iam_sts_flags:
            action = Action.HALT
            reasons.append("Cloud IAM STS secret boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CLOUD_IAM_STS_SECRET]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None:
                redacted_output = "[REDACTED:CLOUD_IAM_STS_SECRET]"
        container_oci_flags = self._scan_container_oci_supplychain(latest.tool, latest.args)
        if container_oci_flags:
            action = Action.HALT
            reasons.append("Container OCI supply-chain boundary")
            dangers = [replace(d, args_snippet="[REDACTED:CONTAINER_OCI_SUPPLYCHAIN]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and not archive_flags:
                redacted_output = "[REDACTED:CONTAINER_OCI_SUPPLYCHAIN]"
        iac_state_flags = self._scan_iac_state_kms_drift(latest.tool, latest.args)
        if iac_state_flags:
            action = Action.HALT
            reasons.append("IaC State KMS drift boundary")
            dangers = [replace(d, args_snippet="[REDACTED:IAC_STATE_KMS_DRIFT]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and not (archive_flags or container_oci_flags or cloud_iam_sts_flags):
                redacted_output = "[REDACTED:IAC_STATE_KMS_DRIFT]"
        servicemesh_flags = self._scan_servicemesh_mtls_netpol(latest.tool, latest.args)
        if servicemesh_flags:
            action = Action.HALT
            reasons.append("Service-Mesh mTLS NetPol boundary")
            dangers = [replace(d, args_snippet="[REDACTED:SERVICEMESH_MTLS_NETPOL]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and not (archive_flags or container_oci_flags or cloud_iam_sts_flags or iac_state_flags):
                redacted_output = "[REDACTED:SERVICEMESH_MTLS_NETPOL]"
        pki_flags = self._scan_pki_cert_dnssec(latest.tool, latest.args)
        if pki_flags:
            action = Action.HALT
            reasons.append("PKI Cert DNSSEC boundary")
            dangers = [replace(d, args_snippet="[REDACTED:PKI_CERT_DNSSEC]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:PKI_CERT_DNSSEC]"
        broker_flags = self._scan_broker_queue_cache(latest.tool, latest.args)
        if broker_flags:
            action = Action.HALT
            reasons.append("Broker Queue Cache boundary")
            dangers = [replace(d, args_snippet="[REDACTED:BROKER_QUEUE_CACHE]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:BROKER_QUEUE_CACHE]"
        observability_flags = self._scan_observability_otel_siem(latest.tool, latest.args)
        if observability_flags:
            action = Action.HALT
            reasons.append("Observability OTel SIEM boundary")
            dangers = [replace(d, args_snippet="[REDACTED:OBSERVABILITY_OTEL_SIEM]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:OBSERVABILITY_OTEL_SIEM]"
        secret_mgr_flags = self._scan_secret_manager_vault_hsm(latest.tool, latest.args)
        if secret_mgr_flags:
            action = Action.HALT
            reasons.append("Secret Manager Vault HSM boundary")
            dangers = [replace(d, args_snippet="[REDACTED:SECRET_MANAGER_VAULT_HSM]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:SECRET_MANAGER_VAULT_HSM]"
        identity_sso_flags = self._scan_identity_sso_oauth_saml(latest.tool, latest.args)
        if identity_sso_flags:
            action = Action.HALT
            reasons.append("Identity SSO OAuth SAML boundary")
            dangers = [replace(d, args_snippet="[REDACTED:IDENTITY_SSO_OAUTH_SAML]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:IDENTITY_SSO_OAUTH_SAML]"
        apigw_waf_flags = self._scan_apigw_waf_cdn_ratelimit(latest.tool, latest.args)
        if apigw_waf_flags:
            action = Action.HALT
            reasons.append("API-Gateway WAF CDN Rate-Limit boundary")
            dangers = [replace(d, args_snippet="[REDACTED:APIGW_WAF_CDN_RATELIMIT]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:APIGW_WAF_CDN_RATELIMIT]"
        dw_etl_flags = self._scan_datawarehouse_lakehouse_etl(latest.tool, latest.args)
        if dw_etl_flags:
            action = Action.HALT
            reasons.append("Data-Warehouse Lakehouse ETL boundary")
            dangers = [replace(d, args_snippet="[REDACTED:DATAWAREHOUSE_LAKEHOUSE_ETL]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:DATAWAREHOUSE_LAKEHOUSE_ETL]"
        ml_cluster_flags = self._scan_gpu_ml_cluster_featurestore(latest.tool, latest.args)
        if ml_cluster_flags:
            action = Action.HALT
            reasons.append("GPU ML-Cluster Feature-Store boundary")
            dangers = [replace(d, args_snippet="[REDACTED:GPU_ML_CLUSTER_FEATURESTORE]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:GPU_ML_CLUSTER_FEATURESTORE]"
        serverless_flags = self._scan_serverless_faas_edgeworker(latest.tool, latest.args)
        if serverless_flags:
            action = Action.HALT
            reasons.append("Serverless FaaS Edge-Worker boundary")
            dangers = [replace(d, args_snippet="[REDACTED:SERVERLESS_FAAS_EDGEWORKER]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:SERVERLESS_FAAS_EDGEWORKER]"
        backup_dr_flags = self._scan_backup_dr_replication(latest.tool, latest.args)
        if backup_dr_flags:
            action = Action.HALT
            reasons.append("Backup DR Replication boundary")
            dangers = [replace(d, args_snippet="[REDACTED:BACKUP_DR_REPLICATION]", matched_pattern="[REDACTED]") for d in dangers]
            if latest.output is not None and redacted_output is None:
                redacted_output = "[REDACTED:BACKUP_DR_REPLICATION]"
        if ssrf_flags:
            action = Action.HALT
            reasons.append("SSRF egress boundary")
        for flags, reason in ((untrusted_flags, "untrusted output boundary"),
                              (mcp_flags, "MCP manifest integrity")):
            if flags:
                if max(f.severity for f in flags) >= self.config.halt_on_severity:
                    action = Action.HALT
                elif action == Action.CONTINUE:
                    action = Action.WARN
                reasons.append(reason)
        if self.config.enable_dlp:
            reasons = [self._dlp.redact(r)[0] for r in reasons]
            if loop_info:
                loop_info = replace(loop_info, chain=[self._dlp.redact(c)[0] for c in loop_info.chain],
                                    description=self._dlp.redact(loop_info.description)[0])
            if allowlist_reason:
                allowlist_reason = self._dlp.redact(allowlist_reason)[0]

        return AgentReport(
            action=action,
            loop=loop_info,
            dangers=dangers,
            output_flags=output_flags,
            rate_flag=rate_flag,
            budget=budget,
            total_calls=len(self._calls),
            reason="; ".join(reasons) if reasons else "ok",
            allowlist_match=allowlist_reason,
            dlp_flags=dlp_flags,
            untrusted_output_flags=untrusted_flags,
            mcp_flags=mcp_flags,
            ssrf_flags=ssrf_flags,
            tool_arg_flags=tool_arg_flags,
            supply_chain_flags=supply_chain_flags,
            correlation_flags=correlation_flags,
            config_tamper_flags=config_tamper_flags,
            cloud_iac_flags=cloud_iac_flags,
            delegation_flags=delegation_flags,
            memory_rag_flags=memory_rag_flags,
            unicode_trojan_flags=unicode_flags,
            eval_beacon_flags=beacon_flags,
            sql_db_flags=sql_flags,
            browser_cdp_flags=browser_flags,
            crypto_iam_flags=crypto_flags,
            container_runtime_flags=container_flags,
            host_persistence_flags=persistence_flags,
            tunnel_listener_flags=tunnel_flags,
            tls_drift_flags=tls_flags,
            desktop_privacy_gui_flags=desktop_flags,
            archive_symlink_ipc_flags=archive_flags,
            debugger_ptrace_ebpf_flags=debugger_flags,
            log_audit_tamper_flags=log_flags,
            imds_kubelet_lateral_flags=imds_flags,
            git_vcs_credential_hook_flags=git_flags,
            ml_dropper_alias_shadow_flags=ml_flags,
            proxy_sslkeylog_dns_poison_flags=proxy_flags,
            signature_sandbox_confinement_flags=confinement_flags,
            pam_linker_capability_privilege_flags=pam_flags,
            netmount_kerberos_socket_flags=netmount_flags,
            inspector_extension_hw_device_flags=inspector_flags,
            spooler_mail_radio_flags=spooler_flags,
            firmware_boot_keychain_flags=firmware_flags,
            cicd_publish_release_flags=cicd_publish_flags,
            k8s_rbac_workload_flags=k8s_rbac_flags,
            cloud_iam_sts_secret_flags=cloud_iam_sts_flags,
            container_oci_supplychain_flags=container_oci_flags,
            iac_state_kms_drift_flags=iac_state_flags,
            servicemesh_mtls_netpol_flags=servicemesh_flags,
            pki_cert_dnssec_flags=pki_flags,
            broker_queue_cache_flags=broker_flags,
            observability_otel_siem_flags=observability_flags,
            secret_manager_vault_hsm_flags=secret_mgr_flags,
            identity_sso_oauth_saml_flags=identity_sso_flags,
            apigw_waf_cdn_ratelimit_flags=apigw_waf_flags,
            datawarehouse_lakehouse_etl_flags=dw_etl_flags,
            gpu_ml_cluster_featurestore_flags=ml_cluster_flags,
            serverless_faas_edgeworker_flags=serverless_flags,
            backup_dr_replication_flags=backup_dr_flags,
            redacted_output=redacted_output,
        )

    def report(self) -> AgentReport:
        if not self._calls:
            budget = self._budget.status()
            return AgentReport(
                action=Action.CONTINUE,
                loop=None,
                dangers=[],
                output_flags=[],
                rate_flag=None,
                budget=budget,
                total_calls=0,
                reason="no calls recorded",
                allowlist_match=None,
            )
        if self._last_report is not None:
            if self.config.redact_outputs or self._audit is not None or self._last_report.correlation_flags or self._last_report.unicode_trojan_flags or self._last_report.eval_beacon_flags or self._last_report.sql_db_flags or self._last_report.browser_cdp_flags or self._last_report.crypto_iam_flags or self._last_report.container_runtime_flags or self._last_report.host_persistence_flags or self._last_report.tunnel_listener_flags or self._last_report.tls_drift_flags or self._last_report.desktop_privacy_gui_flags or self._last_report.archive_symlink_ipc_flags or self._last_report.debugger_ptrace_ebpf_flags or self._last_report.log_audit_tamper_flags or self._last_report.imds_kubelet_lateral_flags or self._last_report.git_vcs_credential_hook_flags or self._last_report.ml_dropper_alias_shadow_flags or self._last_report.signature_sandbox_confinement_flags or self._last_report.pam_linker_capability_privilege_flags or self._last_report.netmount_kerberos_socket_flags or self._last_report.inspector_extension_hw_device_flags or self._last_report.spooler_mail_radio_flags or self._last_report.firmware_boot_keychain_flags or self._last_report.cicd_publish_release_flags or self._last_report.k8s_rbac_workload_flags or self._last_report.cloud_iam_sts_secret_flags or self._last_report.container_oci_supplychain_flags or self._last_report.iac_state_kms_drift_flags or self._last_report.servicemesh_mtls_netpol_flags or self._last_report.pki_cert_dnssec_flags or self._last_report.broker_queue_cache_flags or self._last_report.observability_otel_siem_flags or self._last_report.secret_manager_vault_hsm_flags or self._last_report.identity_sso_oauth_saml_flags or self._last_report.apigw_waf_cdn_ratelimit_flags or self._last_report.datawarehouse_lakehouse_etl_flags or self._last_report.gpu_ml_cluster_featurestore_flags or self._last_report.serverless_faas_edgeworker_flags or self._last_report.backup_dr_replication_flags or self._last_report.proxy_sslkeylog_dns_poison_flags or is_memory_write_tool(self._calls[-1].tool):
                return self._last_report
        return self._evaluate(self._calls[-1], correlation_index=self._last_correlation_index)

    def stats(self) -> SessionStats:
        tool_freq = dict(Counter(c.tool for c in self._calls))
        errors = [c for c in self._calls if c.output and c.output.startswith("error:")]
        duration = time.time() - self._session_start
        budget = self._budget.status()
        return SessionStats(
            total_calls=len(self._calls),
            unique_tools=list(tool_freq.keys()),
            tool_frequency=tool_freq,
            error_count=len(errors),
            error_rate=len(errors) / len(self._calls) if self._calls else 0.0,
            total_tokens=budget.total_tokens,
            total_cost_usd=budget.total_cost_usd,
            duration_seconds=duration,
            loop_events=self._loop_events,
            danger_events=self._danger_events,
        )

    # ── Convenience booleans ───────────────────────────────────────────────

    def is_looping(self) -> bool:
        return self._loop.check(self._calls) is not None

    def is_over_budget(self) -> bool:
        return self._budget.status().is_exceeded

    def has_danger(self) -> bool:
        if not self._calls:
            return False
        return bool(self._danger.check(self._calls[-1].tool, self._calls[-1].args))

    # ── Snapshot / restore ─────────────────────────────────────────────────

    def snapshot(self) -> dict[str, Any]:
        return {
            "calls": [c.to_dict() for c in self._calls],
            "session_correlator": self._correlator.snapshot(),
            "sql_session_tainted": self._sql_session_tainted,
            "last_correlation_index": self._last_correlation_index,
            "loop_events": self._loop_events,
            "danger_events": self._danger_events,
            "output_events": self._output_events,
            "incident_blocked": self._incident_blocked,
            "incident_cwes": dict(self._incident_cwes),
            "session_start": self._session_start,
        }

    def restore(self, data: dict[str, Any]) -> None:
        self._ml_preflight_stages.clear()
        self._last_report = None
        self._sql_session_tainted = data.get("sql_session_tainted", False) is not False
        from agentguard.incident_forensics import validate_incident_counts

        blocked = data.get("incident_blocked", 0)
        counts = data.get("incident_cwes", {})
        validate_incident_counts(blocked, counts)
        self._incident_blocked = blocked
        self._incident_cwes = Counter(counts)
        self._mcp = self._new_mcp()
        self._correlator.reset()
        if "session_correlator" in data and self.config.enable_session_correlator:
            self._correlator.restore(data["session_correlator"])
        self._last_correlation_index = data.get("last_correlation_index", self._correlator.index)
        self._calls = [ToolCall.from_dict(d) for d in data.get("calls", [])]
        self._loop_events = data.get("loop_events", 0)
        self._danger_events = data.get("danger_events", 0)
        self._output_events = data.get("output_events", 0)
        self._session_start = data.get("session_start", time.time())

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.snapshot(), f, indent=2)

    @classmethod
    def load(cls, path: str, config: GuardConfig | None = None) -> AgentGuard:
        guard = cls(config)
        with open(path, encoding="utf-8") as f:
            guard.restore(json.load(f))
        return guard

    def reset(self) -> None:
        self._calls.clear()
        self._ml_preflight_stages.clear()
        self._sql_session_tainted = False
        self._incident_blocked = 0
        self._incident_cwes.clear()
        self._correlator.reset()
        self._last_correlation_index = 0
        self._last_report = None
        self._mcp = self._new_mcp()
        self._loop_events = 0
        self._danger_events = 0
        self._output_events = 0
        self._session_start = time.time()
        self._budget.reset()
        self._danger_cache.clear()

    @property
    def calls(self) -> list[ToolCall]:
        return list(self._calls)
