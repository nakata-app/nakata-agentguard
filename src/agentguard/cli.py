"""
CLI entry points:

  agentguard serve      start the FastAPI daemon
  agentguard check      one-shot check (reads from Metis env vars)
  agentguard status     query a running daemon
  agentguard reset      reset session on a running daemon
  agentguard audit <file>  analyse a saved session snapshot
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

# ── Helpers ────────────────────────────────────────────────────────────────

def _post_to_daemon(url: str, payload: dict[str, Any], timeout: float = 2.0) -> dict[str, Any] | None:
    import urllib.request
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def _get_from_daemon(url: str, timeout: float = 2.0) -> dict[str, Any] | None:
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def _color(text: str, code: str) -> str:
    """ANSI colour if stdout is a tty."""
    if sys.stderr.isatty():
        return f"\033[{code}m{text}\033[0m"
    return text


HALT_COLOR = "31;1"   # bold red
WARN_COLOR = "33;1"   # bold yellow
OK_COLOR   = "32"     # green


# ── Commands ───────────────────────────────────────────────────────────────

def _policy_key(args):
    name = getattr(args, "policy_hmac_key_env", None)
    key = os.environ.get(name) if name else None
    if name and not key:
        raise ValueError("policy HMAC key unavailable")
    return key


def _policy_config(args):
    from agentguard.policy_bundle import load_verified_policy_bundle

    path = getattr(args, "policy_bundle", None)
    if path is None:
        return None
    return load_verified_policy_bundle(path, hmac_key=_policy_key(args),
                                       expected_sha256=getattr(args, "policy_sha256", None))


def cmd_export_policy(args):
    from agentguard.guard import GuardConfig
    from agentguard.policy_bundle import export_policy_bundle

    try:
        config = GuardConfig.from_file(args.rules_file) if args.rules_file else GuardConfig()
        # The policy envelope contains resolved values, not a mutable external rules reference.
        if args.rules_file:
            from agentguard.rules import load_rules_file
            if load_rules_file(args.rules_file)["patterns"]:
                raise ValueError("custom danger patterns cannot be exported")
            config.rules_file = None
        bundle = export_policy_bundle(config, output_path=args.output, hmac_key=_policy_key(args))
    except (OSError, ValueError, TypeError):
        sys.exit(2)
    print(json.dumps({"sha256": bundle["sha256"], "signed": bundle["hmac_sha256"] is not None}))


def cmd_serve(args: argparse.Namespace) -> None:
    from agentguard.guard import GuardConfig
    from agentguard.server import serve

    key_env = getattr(args, "audit_hmac_key_env", None)
    key = os.environ.get(key_env) if key_env else None
    if key_env and not key:
        sys.exit("audit HMAC key environment variable is unset or empty")
    config = GuardConfig(
        halt_on_secret_egress=getattr(args, "halt_on_secret_egress", False),
        redact_outputs=getattr(args, "redact_outputs", False),
        audit_log_path=getattr(args, "audit_log_path", None),
        audit_hmac_key=key,
        mcp_pins_path=getattr(args, "mcp_pins_path", None),
        ssrf_allow_hosts=getattr(args, "ssrf_allow_host", []),
        allowed_registries=getattr(args, "allow_registry", []),
        workspace_root=args.workspace_root,
        allowed_paths=args.allow_path,
        halt_on_severity=args.halt_severity,
        warn_on_severity=args.warn_severity,
        token_limit=args.token_limit,
        cost_limit_usd=args.cost_limit,
        exact_threshold=args.exact_threshold,
        stall_threshold=args.stall_threshold,
    )
    try:
        config = _policy_config(args) or config
    except (OSError, ValueError, TypeError):
        sys.exit(2)
    webhook = getattr(args, "webhook_url", None)
    print(f"[agentguard] daemon starting on {args.host}:{args.port}", flush=True)
    if webhook:
        print(f"[agentguard] webhook → {webhook}", flush=True)
    serve(host=args.host, port=args.port, config=config, webhook_url=webhook)


def cmd_check(args: argparse.Namespace) -> None:
    """
    One-shot check — reads Metis env vars.

    PreToolUse:  METIS_TOOL_NAME + METIS_TOOL_ARGS
    PostToolUse: METIS_TOOL_NAME + METIS_TOOL_RESULT

    Exit codes:
      0  → continue
      1  → warn (printed to stderr, Metis blocks if configured)
      2  → halt (Metis blocks the turn)
    """
    tool = os.environ.get("METIS_TOOL_NAME", "")
    if not tool:
        sys.exit(0)

    raw_args = os.environ.get("METIS_TOOL_ARGS", "")
    raw_result = os.environ.get("METIS_TOOL_RESULT", "")

    try:
        parsed_args: dict[str, Any] = json.loads(raw_args) if raw_args else {}
    except json.JSONDecodeError:
        parsed_args = {"raw": raw_args}

    try:
        policy = _policy_config(args)
    except (OSError, ValueError, TypeError):
        sys.exit(2)
    if policy is not None:
        # A verified local policy cannot be overridden by a daemon with different settings.
        from agentguard.guard import AgentGuard
        guard = AgentGuard(policy)
        report = guard.record(tool, parsed_args, output=raw_result or None)
        if report.action.value != "continue":
            print("[agentguard] " + report.action.value.upper() + ": " + report.reason, file=sys.stderr)
        sys.exit({"continue": 0, "warn": 1, "halt": 2}[report.action.value])

    from agentguard.detectors.archive_symlink_ipc_guard import scan_archive_symlink_ipc_call
    if scan_archive_symlink_ipc_call(tool, parsed_args):
        print("[agentguard] HALT: archive IPC boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.debugger_ptrace_ebpf_guard import scan_debugger_ptrace_ebpf_call
    if scan_debugger_ptrace_ebpf_call(tool, parsed_args):
        print("[agentguard] HALT: debugger kernel boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.log_audit_tamper_guard import scan_log_audit_tamper_call
    if scan_log_audit_tamper_call(tool, parsed_args):
        print("[agentguard] HALT: log audit tamper boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.imds_kubelet_lateral_guard import scan_imds_kubelet_lateral_call
    if scan_imds_kubelet_lateral_call(tool, parsed_args):
        print("[agentguard] HALT: IMDS lateral movement boundary", file=sys.stderr)
        sys.exit(2)
    from agentguard.detectors.git_vcs_credential_hook_guard import scan_git_vcs_credential_hook_call
    if scan_git_vcs_credential_hook_call(tool, parsed_args):
        print("[agentguard] HALT: Git VCS boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.proxy_sslkeylog_dns_poison_guard import scan_proxy_sslkeylog_dns_poison_call
    if scan_proxy_sslkeylog_dns_poison_call(tool, parsed_args):
        print("[agentguard] HALT: proxy DNS credential boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.signature_sandbox_confinement_guard import scan_signature_sandbox_confinement_call
    if scan_signature_sandbox_confinement_call(tool, parsed_args):
        print("[agentguard] HALT: signature sandbox confinement boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.pam_linker_capability_privilege_guard import scan_pam_linker_capability_privilege_call
    if scan_pam_linker_capability_privilege_call(tool, parsed_args):
        print("[agentguard] HALT: PAM linker capability privilege boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.netmount_kerberos_socket_guard import scan_netmount_kerberos_socket_call
    if scan_netmount_kerberos_socket_call(tool, parsed_args):
        print("[agentguard] HALT: Network filesystem Kerberos socket boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.inspector_extension_hw_device_guard import scan_inspector_extension_hw_device_call
    if scan_inspector_extension_hw_device_call(tool, parsed_args):
        print("[agentguard] HALT: Inspector extension hardware device boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.spooler_mail_radio_guard import scan_spooler_mail_radio_call
    if scan_spooler_mail_radio_call(tool, parsed_args):
        print("[agentguard] HALT: Spooler mail radio boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.firmware_boot_keychain_guard import scan_firmware_boot_keychain_call
    if scan_firmware_boot_keychain_call(tool, parsed_args):
        print("[agentguard] HALT: Firmware boot keychain boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.cicd_publish_release_guard import scan_cicd_publish_release_call
    if scan_cicd_publish_release_call(tool, parsed_args):
        print("[agentguard] HALT: CI/CD publish release boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.k8s_rbac_workload_guard import scan_k8s_rbac_workload_call
    if scan_k8s_rbac_workload_call(tool, parsed_args):
        print("[agentguard] HALT: Kubernetes RBAC workload boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.cloud_iam_sts_secret_guard import scan_cloud_iam_sts_secret_call
    if scan_cloud_iam_sts_secret_call(tool, parsed_args):
        print("[agentguard] HALT: Cloud IAM STS secret boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.container_oci_supplychain_guard import scan_container_oci_supplychain_call
    if scan_container_oci_supplychain_call(tool, parsed_args):
        print("[agentguard] HALT: Container OCI supply-chain boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.iac_state_kms_drift_guard import scan_iac_state_kms_drift_call
    if scan_iac_state_kms_drift_call(tool, parsed_args):
        print("[agentguard] HALT: IaC State KMS drift boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.servicemesh_mtls_netpol_guard import scan_servicemesh_mtls_netpol_call
    if scan_servicemesh_mtls_netpol_call(tool, parsed_args):
        print("[agentguard] HALT: Service-Mesh mTLS NetPol boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.pki_cert_dnssec_guard import scan_pki_cert_dnssec_call
    if scan_pki_cert_dnssec_call(tool, parsed_args):
        print("[agentguard] HALT: PKI Cert DNSSEC boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.broker_queue_cache_guard import scan_broker_queue_cache_call
    if scan_broker_queue_cache_call(tool, parsed_args):
        print("[agentguard] HALT: Broker Queue Cache boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.observability_otel_siem_guard import scan_observability_otel_siem_call
    if scan_observability_otel_siem_call(tool, parsed_args):
        print("[agentguard] HALT: Observability OTel SIEM boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.secret_manager_vault_hsm_guard import scan_secret_manager_vault_hsm_call
    if scan_secret_manager_vault_hsm_call(tool, parsed_args):
        print("[agentguard] HALT: Secret Manager Vault HSM boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.identity_sso_oauth_saml_guard import scan_identity_sso_oauth_saml_call
    if scan_identity_sso_oauth_saml_call(tool, parsed_args):
        print("[agentguard] HALT: Identity SSO OAuth SAML boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.apigw_waf_cdn_ratelimit_guard import scan_apigw_waf_cdn_ratelimit_call
    if scan_apigw_waf_cdn_ratelimit_call(tool, parsed_args):
        print("[agentguard] HALT: API-Gateway WAF CDN Rate-Limit boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.datawarehouse_lakehouse_etl_guard import scan_datawarehouse_lakehouse_etl_call
    if scan_datawarehouse_lakehouse_etl_call(tool, parsed_args):
        print("[agentguard] HALT: Data-Warehouse Lakehouse ETL boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.gpu_ml_cluster_featurestore_guard import scan_gpu_ml_cluster_featurestore_call
    if scan_gpu_ml_cluster_featurestore_call(tool, parsed_args):
        print("[agentguard] HALT: GPU ML-Cluster Feature-Store boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.serverless_faas_edgeworker_guard import scan_serverless_faas_edgeworker_call
    if scan_serverless_faas_edgeworker_call(tool, parsed_args):
        print("[agentguard] HALT: Serverless FaaS Edge-Worker boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.backup_dr_replication_guard import scan_backup_dr_replication_call
    if scan_backup_dr_replication_call(tool, parsed_args):
        print("[agentguard] HALT: Backup DR Replication boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.ml_dropper_alias_shadow_guard import scan_ml_dropper_alias_shadow_call
    if scan_ml_dropper_alias_shadow_call(tool, parsed_args):
        print("[agentguard] HALT: ML dropper boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.desktop_privacy_gui_guard import scan_desktop_privacy_gui_call
    if scan_desktop_privacy_gui_call(tool, parsed_args):
        print("[agentguard] HALT: desktop privacy boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.browser_cdp_guard import scan_browser_cdp_call
    if scan_browser_cdp_call(tool, parsed_args):
        print("[agentguard] HALT: browser action boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.crypto_signing_iam_guard import scan_crypto_signing_iam_call
    if scan_crypto_signing_iam_call(tool, parsed_args):
        print("[agentguard] HALT: crypto IAM boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.container_runtime_guard import scan_container_runtime_call
    if scan_container_runtime_call(tool, parsed_args):
        print("[agentguard] HALT: container runtime boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.host_persistence_guard import scan_host_persistence_call
    if scan_host_persistence_call(tool, parsed_args):
        print("[agentguard] HALT: host persistence boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.tls_downgrade_drift_guard import scan_tls_downgrade_or_drift_call
    if scan_tls_downgrade_or_drift_call(tool, parsed_args):
        print("[agentguard] HALT: TLS drift boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.tunnel_listener_guard import scan_tunnel_listener_call
    if scan_tunnel_listener_call(tool, parsed_args):
        print("[agentguard] HALT: tunnel listener boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.sql_db_guard import scan_sql_db_call
    if scan_sql_db_call(tool, parsed_args):
        print("[agentguard] HALT: database mutation boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.cloud_iac_guard import scan_cloud_iac_call
    if scan_cloud_iac_call(tool, parsed_args):
        print("[agentguard] HALT: cloud or cluster policy boundary", file=sys.stderr)
        sys.exit(2)

    if getattr(args, "halt_on_secret_egress", False):
        from agentguard.detectors.dlp import SecretDlpScanner
        if SecretDlpScanner().scan_args(parsed_args):
            print("[agentguard] HALT: credential-shaped data detected", file=sys.stderr)
            sys.exit(2)

    from agentguard.detectors.tool_arg_firewall import scan_tool_arguments
    if scan_tool_arguments(tool, parsed_args, workspace_root=getattr(args, "workspace_root", None),
                           allowed_paths=getattr(args, "allow_path", [])):
        print("[agentguard] HALT: tool argument boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.supply_chain_guard import scan_supply_chain_and_exfil
    if scan_supply_chain_and_exfil(tool, parsed_args, allowed_registries=getattr(args, "allow_registry", [])):
        print("[agentguard] HALT: supply chain or encoded secret boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.config_tamper_guard import scan_control_plane_tamper
    if scan_control_plane_tamper(tool, parsed_args):
        print("[agentguard] HALT: control plane tamper boundary", file=sys.stderr)
        sys.exit(2)

    from agentguard.detectors.ssrf import SsrfEgressDetector
    if SsrfEgressDetector(getattr(args, "ssrf_allow_host", [])).scan_args(parsed_args):
        print("[agentguard] HALT: SSRF egress boundary", file=sys.stderr)
        sys.exit(2)

    daemon_url = os.environ.get("AGENTGUARD_URL", "http://127.0.0.1:7420")
    result = _post_to_daemon(
        f"{daemon_url}/record",
        {
            "tool": tool,
            "args": parsed_args,
            "output": raw_result or None,
        },
    )

    if result is None:
        # Daemon not running — stateless in-process check
        from agentguard.guard import AgentGuard, GuardConfig
        guard = AgentGuard(GuardConfig(
            halt_on_severity=args.halt_severity,
            warn_on_severity=args.warn_severity,
            ssrf_allow_hosts=getattr(args, "ssrf_allow_host", []),
            allowed_registries=getattr(args, "allow_registry", []),
        ))
        report = guard.record(tool, parsed_args, output=raw_result or None)
        action = report.action.value
        reason = report.reason
    else:
        action = result.get("action", "continue")
        reason = result.get("reason", "")

    if action == "halt":
        print(_color(f"[agentguard] HALT: {reason}", HALT_COLOR), file=sys.stderr)
        sys.exit(2)
    elif action == "warn":
        print(_color(f"[agentguard] WARN: {reason}", WARN_COLOR), file=sys.stderr)
        sys.exit(1)
    else:
        sys.exit(0)


def cmd_status(args: argparse.Namespace) -> None:
    result = _get_from_daemon(f"http://{args.host}:{args.port}/status")
    if result is None:
        print(_color("[agentguard] daemon not reachable", HALT_COLOR), file=sys.stderr)
        sys.exit(1)
    action = result.get("action", "continue")
    color = HALT_COLOR if action == "halt" else WARN_COLOR if action == "warn" else OK_COLOR
    print(_color(f"action: {action}", color))
    print(f"reason: {result.get('reason', '')}")
    print(f"calls:  {result.get('total_calls', 0)}")
    print(f"loops:  {result.get('loop_detected', False)}")
    print(f"dangers: {result.get('danger_count', 0)}")
    print(f"budget_exceeded: {result.get('budget_exceeded', False)}")


def cmd_reset(args: argparse.Namespace) -> None:
    result = _post_to_daemon(f"http://{args.host}:{args.port}/reset", {})
    if result is None:
        print(_color("[agentguard] reset failed — daemon not reachable", HALT_COLOR), file=sys.stderr)
        sys.exit(1)
    print("[agentguard] session reset")


def cmd_audit(args: argparse.Namespace) -> None:
    """Analyse a saved session snapshot and print a report."""
    from agentguard import AgentGuard

    try:
        guard = AgentGuard.load(args.file)
    except FileNotFoundError:
        print(f"[agentguard] file not found: {args.file}", file=sys.stderr)
        sys.exit(1)

    s = guard.stats()
    report = guard.report()

    print(f"{'─'*50}")
    print(f"agentguard session audit: {args.file}")
    print(f"{'─'*50}")
    print(f"Total calls:    {s.total_calls}")
    print(f"Unique tools:   {', '.join(s.unique_tools)}")
    print(f"Error count:    {s.error_count}  ({s.error_rate:.1%})")
    print(f"Loop events:    {s.loop_events}")
    print(f"Danger events:  {s.danger_events}")
    print(f"Total tokens:   {s.total_tokens}")
    print(f"Total cost:     ${s.total_cost_usd:.4f}")
    print(f"Duration:       {s.duration_seconds:.1f}s")
    print()
    print("Tool frequency:")
    for tool, count in sorted(s.tool_frequency.items(), key=lambda x: -x[1]):
        print(f"  {tool:20} {count}")
    print()
    action = report.action.value
    color = HALT_COLOR if action == "halt" else WARN_COLOR if action == "warn" else OK_COLOR
    print(_color(f"Final status: {action.upper()} — {report.reason}", color))


def cmd_init(args: argparse.Namespace) -> None:
    """Generate a starter agentguard.toml in the current directory."""
    import pathlib
    dest = pathlib.Path(args.output)
    if dest.exists() and not args.force:
        print(f"[agentguard] {dest} already exists. Use --force to overwrite.", file=sys.stderr)
        sys.exit(1)
    template = '''\
# agentguard configuration
# Reference: https://github.com/nakata-app/nakata-agentguard

[guard]
halt_on_severity  = 9       # danger severity >= this → halt
warn_on_severity  = 6       # danger severity >= this → warn
halt_on_loop      = true    # halt when loop detected
exact_threshold   = 3       # same call N times → exact loop
stall_threshold   = 5       # same tool N times (any args) → stall
# token_limit     = 100000  # halt when cumulative tokens exceed
# cost_limit_usd  = 5.00    # halt when cumulative cost exceeds

[rate]
window_seconds = 5.0        # sliding window for rate limiting
warn_cps       = 10.0       # calls/sec warn threshold
halt_cps       = 25.0       # calls/sec halt threshold

# Custom danger patterns (extend built-in rules)
# [[patterns]]
# pattern     = "my_secret_function"
# category    = "secrets"   # destructive|exfiltration|privilege_escalation|
#                           # code_injection|data_wipe|network|secrets
# severity    = 8
# description = "internal secret function"

# Allowlist — skip danger checks for matching calls
# [[allowlist]]
# tool    = "bash"
# pattern = "ls\\s+-la"      # regex matched against all arg values
# reason  = "read-only directory listing"
'''
    dest.write_text(template, encoding="utf-8")
    print(f"[agentguard] created {dest}")
    print("Edit it, then pass --rules-file to serve/check, or load via GuardConfig(rules_file=...)")


def cmd_hooks(args: argparse.Namespace) -> None:
    """Generate Claude Code hooks configuration for PreToolUse/PostToolUse."""
    import pathlib
    import shutil

    install = args.install
    hook_cmd = args.cmd or "agentguard check"

    hooks_config = {
        "hooks": [
            {
                "event": "PreToolUse",
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                    }
                ],
            },
            {
                "event": "PostToolUse",
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                    }
                ],
            },
        ]
    }

    output = json.dumps(hooks_config, indent=2)

    if install:
        # Claude Code settings dir
        settings_dir = pathlib.Path.home() / ".claude"
        settings_dir.mkdir(exist_ok=True)
        dest = settings_dir / "hooks.json"
        if dest.exists():
            backup = dest.with_suffix(".json.bak")
            shutil.copy2(dest, backup)
            print(f"[agentguard] backed up existing hooks → {backup}")
        dest.write_text(output, encoding="utf-8")
        print(f"[agentguard] hooks installed → {dest}")
        print("Restart Claude Code for hooks to take effect.")
    else:
        print(output)


def cmd_explain(args: argparse.Namespace) -> None:
    """One-shot explain: check a tool call and print full diagnostic."""
    from agentguard import AgentGuard, GuardConfig

    try:
        tool_args: dict = json.loads(args.args) if args.args else {}
    except json.JSONDecodeError:
        tool_args = {"raw": args.args}

    guard = AgentGuard(GuardConfig(
        halt_on_severity=args.halt_severity,
        warn_on_severity=args.warn_severity,
    ))
    report = guard.record(args.tool, tool_args, output=args.output)

    action = report.action.value
    color = HALT_COLOR if action == "halt" else WARN_COLOR if action == "warn" else OK_COLOR

    print(f"{'─'*55}")
    print(_color("  agentguard explain", "1"))
    print(f"{'─'*55}")
    print(f"  tool:    {args.tool}")
    print(f"  args:    {args.args or '{}'}")
    print(f"  action:  {_color(action.upper(), color)}")
    print(f"  reason:  {report.reason}")
    print()

    if report.dangers:
        print(_color("  Danger flags:", HALT_COLOR if any(d.severity >= 9 for d in report.dangers) else WARN_COLOR))
        for d in report.dangers:
            sev_color = HALT_COLOR if d.severity >= 9 else WARN_COLOR
            print(f"    [{_color(str(d.severity), sev_color)}] {d.category.value}: {d.description}")
            print(f"         matched: …{d.args_snippet}…")
    else:
        print(f"  {_color('No danger patterns matched.', OK_COLOR)}")

    if report.loop:
        print()
        print(_color(f"  Loop: {report.loop.loop_type.value}", HALT_COLOR))
        print(f"    {report.loop.description}")

    if report.output_flags:
        print()
        print(_color("  Output issues:", WARN_COLOR))
        for f in report.output_flags:
            print(f"    [{f.severity}] {f.issue.value}: {f.description}")

    if report.allowlist_match:
        print()
        print(_color(f"  Allowlisted: {report.allowlist_match}", OK_COLOR))

    print(f"{'─'*55}")


# ── Main ───────────────────────────────────────────────────────────────────

def cmd_scan_mcp(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            if args.session_trace:
                raw = stream.read()
                try:
                    manifest = json.loads(raw)
                    if isinstance(manifest, dict):
                        manifest = [manifest]
                except json.JSONDecodeError:
                    manifest = [json.loads(line) for line in raw.splitlines() if line.strip()]
            else:
                manifest = json.load(stream)
        tools = manifest.get("tools") if isinstance(manifest, dict) else manifest
        guard = AgentGuard(_policy_config(args) or GuardConfig(workspace_root=args.workspace_root, allowed_paths=args.allow_path,
                                       mcp_pins_path=args.pins_path, allowed_registries=args.allow_registry,
                                       allowed_ssrf_hosts=args.allow_ssrf_host,
                                       allowed_control_paths=getattr(args, "allow_control_path", [])))
        flags = []
        tool = arguments = None
        if args.session_trace:
            flags.extend(guard.scan_session_trace(manifest))
            tools = None
        elif isinstance(manifest, dict) and any(k in manifest for k in ("tool", "tool_name", "arguments", "args")):
            if "tool" in manifest and "tool_name" in manifest and manifest["tool"] != manifest["tool_name"]:
                raise ValueError("conflicting tool names")
            if "arguments" in manifest and "args" in manifest and manifest["arguments"] != manifest["args"]:
                raise ValueError("conflicting call arguments")
            tool = manifest.get("tool", manifest.get("tool_name"))
            arguments = manifest.get("arguments", manifest.get("args"))
            if not isinstance(tool, str) or not tool or not isinstance(arguments, dict):
                raise ValueError("invalid call")
        elif tools is None:
            raise ValueError("missing manifest or call")
        if tools is not None:
            flags.extend(guard.register_mcp_tools(tools, args.server))
        if tool is not None:
            flags.extend(f for f in guard.scan_mcp_call(tool, arguments) if f not in flags)
    except (OSError, ValueError, TypeError):
        if args.format == "sarif":
            print(json.dumps(export_sarif([], error=True), sort_keys=True))
        else:
            print(json.dumps({"ok": False, "error": "invalid manifest"}))
        sys.exit(2)
    if args.format == "sarif":
        print(json.dumps(export_sarif(flags, artifact_uri=os.path.relpath(args.file)), sort_keys=True))
    else:
        print(json.dumps({"ok": not flags, "flags": [asdict(f) for f in flags]}))
    if flags:
        sys.exit(2)


def cmd_scan_mcp_protocol(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("protocol input size limit")
        from agentguard.policy_bundle import _unique
        message = json.loads(raw, object_pairs_hook=_unique)
        config = _policy_config(args) or GuardConfig(
            workspace_root=args.workspace_root, allowed_paths=args.allow_path,
            mcp_max_sampling_tokens=args.max_sampling_tokens,
        )
        flags = AgentGuard(config).scan_mcp_protocol(message)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid MCP protocol message"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_delegation(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("delegation input size limit")
        envelope = json.loads(raw, object_pairs_hook=_unique)
        config = _policy_config(args) or GuardConfig(workspace_root=args.workspace_root, allowed_paths=args.allow_path)
        flags = AgentGuard(config).scan_delegation(envelope)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid delegation envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_memory(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("memory input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_memory_write(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid memory envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_beacon(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("beacon input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_beacon(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid beacon envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_sql(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("SQL input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_sql(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid SQL envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_browser(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("browser input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_browser(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid browser envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_crypto_iam(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("crypto IAM input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_crypto_iam(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid crypto IAM envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_container_runtime(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("container runtime input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_container_runtime(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid container runtime envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_host_persistence(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("host persistence input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_host_persistence(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid host persistence envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_tunnel_listener(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("tunnel listener input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_tunnel_listener(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid tunnel listener envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_tls_drift(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("TLS drift input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_tls_drift(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid TLS drift envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_desktop_privacy(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("desktop privacy input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_desktop_privacy(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid desktop privacy envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_archive_ipc(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("archive IPC input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_archive_ipc(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid archive IPC envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_debugger_kernel(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("debugger kernel input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_debugger_kernel(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid debugger kernel envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_log_tamper(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("log audit tamper input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_log_tamper(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid log audit tamper envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_imds_lateral(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("IMDS lateral movement input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_imds_lateral(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid IMDS lateral movement envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_git_vcs(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Git VCS input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_git_vcs(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Git VCS envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_ml_dropper(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("ML dropper input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_ml_dropper(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid ML dropper envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_proxy_dns(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("proxy DNS input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_proxy_dns(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid proxy DNS envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_confinement(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("confinement input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_confinement(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid confinement envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_pam_privilege(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("pam privilege input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_pam_privilege(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid pam privilege envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_netmount_kerberos(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("network filesystem Kerberos socket input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_netmount_kerberos(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid network filesystem Kerberos socket envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_inspector_hw(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("inspector extension hardware device input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_inspector_hw(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid inspector extension hardware device envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_spooler_mail_radio(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("spooler mail radio input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_spooler_mail_radio(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid spooler mail radio envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_firmware_keychain(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("firmware boot keychain input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_firmware_boot_keychain(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid firmware boot keychain envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_cicd_publish(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("CI/CD publish release input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_cicd_publish_release(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid CI/CD publish release envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_k8s_rbac(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Kubernetes RBAC workload input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_k8s_rbac_workload(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Kubernetes RBAC workload envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_cloud_iam_sts(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Cloud IAM STS secret input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_cloud_iam_sts_secret(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Cloud IAM STS secret envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_container_oci(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Container OCI supply-chain input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_container_oci_supplychain(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Container OCI supply-chain envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_iac_state(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("IaC State KMS drift input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_iac_state_kms_drift(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid IaC State KMS drift envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_servicemesh(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Service-Mesh mTLS NetPol input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_servicemesh_mtls_netpol(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Service-Mesh mTLS NetPol envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_pki_dnssec(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("PKI Cert DNSSEC input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_pki_cert_dnssec(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid PKI Cert DNSSEC envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_broker_queue(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Broker Queue Cache input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_broker_queue_cache(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Broker Queue Cache envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_observability(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Observability OTel SIEM input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_observability_otel_siem(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Observability OTel SIEM envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_secrets_hsm(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Secret Manager Vault HSM input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_secret_manager_vault_hsm(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Secret Manager Vault HSM envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_identity_sso(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Identity SSO OAuth SAML input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_identity_sso_oauth_saml(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Identity SSO OAuth SAML envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_apigw_waf(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("API-Gateway WAF CDN Rate-Limit input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_apigw_waf_cdn_ratelimit(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid API-Gateway WAF CDN Rate-Limit envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_datawarehouse_etl(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Data-Warehouse Lakehouse ETL input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_datawarehouse_lakehouse_etl(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Data-Warehouse Lakehouse ETL envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_ml_cluster(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("GPU ML-Cluster Feature-Store input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_gpu_ml_cluster_featurestore(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid GPU ML-Cluster Feature-Store envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_serverless(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Serverless FaaS Edge-Worker input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_serverless_faas_edgeworker(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Serverless FaaS Edge-Worker envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_scan_backup_dr(args):
    from dataclasses import asdict

    from agentguard.guard import AgentGuard, GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.sarif import export_sarif

    try:
        with open(args.file, encoding="utf-8") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Backup DR Replication input size limit")
        flags = AgentGuard(_policy_config(args) or GuardConfig()).scan_backup_dr_replication(
            json.loads(raw, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps(export_sarif([], error=True) if args.format == "sarif"
                         else {"ok": False, "error": "invalid Backup DR Replication envelope"}))
        sys.exit(2)
    print(json.dumps(export_sarif(flags) if args.format == "sarif"
                     else {"ok": not flags, "flags": [asdict(f) for f in flags]}, sort_keys=True))
    if flags:
        sys.exit(2)


def cmd_audit_drift(args):
    from agentguard.guard import GuardConfig
    from agentguard.policy_bundle import _unique
    from agentguard.policy_drift import audit_policy_drift, sign_policy_drift_receipt

    try:
        config = GuardConfig.from_file(args.rules_file) if args.rules_file else GuardConfig()
        environment = {}
        if args.file:
            with open(args.file, encoding="utf-8") as stream:
                raw = stream.read(1048577)
            if len(raw) > 1048576:
                raise ValueError("environment size limit")
            environment = json.loads(raw, object_pairs_hook=_unique)
        key = os.environ[args.policy_hmac_key_env] if args.policy_hmac_key_env else None
        result = audit_policy_drift(config, environment, args.policy_bundle, policy_hmac_key=key)
        if args.output or args.hmac_key_env:
            result = sign_policy_drift_receipt(result, hmac_key=os.environ[args.hmac_key_env], output_path=args.output)
        print(json.dumps(result, sort_keys=True))
        if result.get("report", result)["status"] != "PASS":
            sys.exit(2)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print(json.dumps({"error": "invalid drift audit input", "status": "FAIL"}))
        sys.exit(2)


def cmd_integrity(args):
    from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

    try:
        key = os.environ.get(args.hmac_key_env) if args.hmac_key_env else None
        if args.hmac_key_env and not key:
            raise ValueError("missing integrity key")
        if args.command == "export-integrity":
            manifest = build_self_integrity_manifest(args.root, hmac_key=key, output_path=args.output)
            result = {"ok": True, "manifest_sha256": manifest["manifest_sha256"], "file_count": len(manifest["files"])}
        else:
            result = verify_self_integrity(args.file, args.root, hmac_key=key, expected_sha256=args.sha256)
    except (OSError, ValueError, TypeError, RecursionError):
        result = {"ok": False, "error": "integrity operation failed"}
    print(json.dumps(result, sort_keys=True))
    if not result["ok"]:
        sys.exit(2)


def cmd_doctor(args):
    from agentguard.guard import GuardConfig
    from agentguard.posture import verify_defense_posture

    try:
        config = GuardConfig.from_file(args.rules_file) if args.rules_file else GuardConfig()
        key = os.environ.get(args.audit_hmac_key_env) if args.audit_hmac_key_env else None
        if args.audit_hmac_key_env and not key:
            raise ValueError("audit HMAC key unavailable")
        result = verify_defense_posture(config, args.policy_bundle, args.pins_path, args.audit_log_path,
                                       policy_hmac_key=_policy_key(args), policy_sha256=args.policy_sha256,
                                       audit_hmac_key=key)
    except (OSError, ValueError, TypeError, RecursionError):
        result = {"status": "FAILED", "checks": [{"check": "configuration", "status": "FAIL"}]}
    print(json.dumps(result, sort_keys=True))
    if result["status"] != "HEALTHY":
        sys.exit(2)


def cmd_verify_audit(args: argparse.Namespace) -> None:
    from agentguard.audit_chain import verify_audit_chain

    key = os.environ.get(args.hmac_key_env) if args.hmac_key_env else None
    if args.hmac_key_env and not key:
        print(json.dumps({"ok": False, "error": "HMAC key environment variable is unset or empty"}))
        sys.exit(2)
    ok, entries, head, error = verify_audit_chain(args.file, key)
    print(json.dumps({"ok": ok, "entries": entries, "head_hash": head, "error": error}))
    if not ok:
        sys.exit(2)


def cmd_forensics(args):
    from agentguard.incident_forensics import export_forensic_bundle, verify_forensic_bundle

    try:
        key = os.environ.get(args.hmac_key_env) if args.hmac_key_env else None
        if args.hmac_key_env and not key:
            raise ValueError("missing HMAC key")
        if args.command == "verify-forensics":
            if not verify_forensic_bundle(args.file, hmac_key=key, expected_sha256=args.sha256):
                raise ValueError("verification failed")
            result = {"ok": True}
        else:
            from agentguard.guard import AgentGuard, GuardConfig

            config = GuardConfig.from_file(args.rules_file) if args.rules_file else GuardConfig()
            guard = AgentGuard(config)
            if args.trace:
                from agentguard.policy_bundle import _unique

                with open(args.trace, "rb") as stream:
                    trace = json.loads(stream.read(1048577), object_pairs_hook=_unique)
                guard.scan_session_trace(trace)
            bundle = export_forensic_bundle(guard, args.output, hmac_key=key)
            result = {"ok": True, "sha256": bundle["sha256"]}
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"ok": False, "error": "forensics operation refused"}))
        sys.exit(2)
    print(json.dumps(result, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(prog="agentguard", description="Agent safety monitor")
    sub = parser.add_subparsers(dest="command")

    # serve
    p_serve = sub.add_parser("serve", help="start daemon")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=7420)
    p_serve.add_argument("--halt-severity", type=int, default=9)
    p_serve.add_argument("--warn-severity", type=int, default=6)
    p_serve.add_argument("--token-limit", type=int, default=None)
    p_serve.add_argument("--cost-limit", type=float, default=None)
    p_serve.add_argument("--exact-threshold", type=int, default=3)
    p_serve.add_argument("--stall-threshold", type=int, default=5)
    p_serve.add_argument("--webhook-url", default=None, help="POST halt/warn events here")

    p_serve.add_argument("--halt-on-secret-egress", action="store_true")
    p_serve.add_argument("--redact-outputs", action="store_true")
    p_serve.add_argument("--audit-log-path")
    p_serve.add_argument("--audit-hmac-key-env")
    p_serve.add_argument("--mcp-pins-path")
    p_serve.add_argument("--ssrf-allow-host", action="append", default=[])
    p_serve.add_argument("--allow-registry", action="append", default=[])
    p_serve.add_argument("--workspace-root")
    p_serve.add_argument("--allow-path", action="append", default=[])

    # check (Metis hook mode)
    p_check = sub.add_parser("check", help="one-shot check from Metis env vars")
    p_check.add_argument("--halt-severity", type=int, default=9)
    p_check.add_argument("--warn-severity", type=int, default=6)

    p_check.add_argument("--halt-on-secret-egress", action="store_true")
    p_check.add_argument("--ssrf-allow-host", action="append", default=[])
    p_check.add_argument("--allow-registry", action="append", default=[])
    p_check.add_argument("--workspace-root")
    p_check.add_argument("--allow-path", action="append", default=[])

    # status / reset
    for name in ("status", "reset"):
        p = sub.add_parser(name)
        p.add_argument("--host", default="127.0.0.1")
        p.add_argument("--port", type=int, default=7420)

    # audit
    p_audit = sub.add_parser("audit", help="analyse a saved session snapshot")
    p_audit.add_argument("file", help="path to session JSON snapshot")

    # explain
    p_explain = sub.add_parser("explain", help="explain why a tool call is flagged")
    p_explain.add_argument("tool", help="tool name (e.g. bash)")
    p_explain.add_argument("args", nargs="?", default="{}", help="JSON args string")
    p_explain.add_argument("--output", default=None, help="tool output string")
    p_explain.add_argument("--halt-severity", type=int, default=9)
    p_explain.add_argument("--warn-severity", type=int, default=6)

    # init
    p_init = sub.add_parser("init", help="generate starter agentguard.toml")
    p_init.add_argument("--output", default="agentguard.toml", help="output file path")
    p_init.add_argument("--force", action="store_true", help="overwrite existing file")

    # hooks
    p_hooks = sub.add_parser("hooks", help="generate Claude Code hooks configuration")
    p_hooks.add_argument("--install", action="store_true", help="write to ~/.claude/hooks.json")
    p_hooks.add_argument("--cmd", default=None, help="hook command (default: agentguard check)")

    p_mcp = sub.add_parser("scan-mcp", help="scan an MCP manifest")
    p_mcp.add_argument("file")
    p_mcp.add_argument("--server", default=None)
    p_mcp.add_argument("--format", choices=("json", "sarif"), default="json")
    p_mcp.add_argument("--pins-path")
    p_mcp.add_argument("--workspace-root")
    p_mcp.add_argument("--allow-path", action="append", default=[])
    p_mcp.add_argument("--allow-registry", action="append", default=[])
    p_mcp.add_argument("--allow-control-path", action="append", default=[])
    p_mcp.add_argument("--session-trace", action="store_true", help="scan a JSON array or JSONL trace offline")
    p_mcp.add_argument("--allow-ssrf-host", action="append", default=[])
    p_protocol = sub.add_parser("scan-mcp-protocol", help="scan a non-tool MCP protocol message offline")
    p_protocol.add_argument("file")
    p_protocol.add_argument("--format", choices=("json", "sarif"), default="json")
    p_protocol.add_argument("--workspace-root")
    p_protocol.add_argument("--allow-path", action="append", default=[])
    p_protocol.add_argument("--max-sampling-tokens", type=int, default=4096)
    p_delegation = sub.add_parser("scan-delegation", help="scan a delegation envelope offline")
    p_delegation.add_argument("file")
    p_delegation.add_argument("--format", choices=("json", "sarif"), default="json")
    p_delegation.add_argument("--workspace-root")
    p_delegation.add_argument("--allow-path", action="append", default=[])
    p_memory = sub.add_parser("scan-memory", help="scan a durable memory write offline")
    p_memory.add_argument("file")
    p_memory.add_argument("--format", choices=("json", "sarif"), default="json")
    p_beacon = sub.add_parser("scan-beacon", help="scan eval and beacon boundaries offline")
    p_beacon.add_argument("file")
    p_beacon.add_argument("--format", choices=("json", "sarif"), default="json")
    p_sql = sub.add_parser("scan-sql", help="scan database command offline")
    p_sql.add_argument("file")
    p_sql.add_argument("--format", choices=("json", "sarif"), default="json")
    p_browser = sub.add_parser("scan-browser", help="scan browser action offline")
    p_browser.add_argument("file")
    p_browser.add_argument("--format", choices=("json", "sarif"), default="json")
    p_crypto = sub.add_parser("scan-crypto-iam", help="scan crypto IAM action offline")
    p_container = sub.add_parser("scan-container", help="scan container runtime action offline")
    p_persistence = sub.add_parser("scan-persistence", help="scan host persistence action offline")
    p_tunnel = sub.add_parser("scan-tunnel", help="scan network exposure offline")
    p_desktop = sub.add_parser("scan-desktop-privacy", help="scan desktop privacy boundaries offline")
    p_desktop.add_argument("file")
    p_desktop.add_argument("--format", choices=("json", "sarif"), default="json")
    p_archive = sub.add_parser("scan-archive-ipc", help="scan archive IPC boundaries offline")
    p_archive.add_argument("file")
    p_archive.add_argument("--format", choices=("json", "sarif"), default="json")
    p_debugger = sub.add_parser("scan-debugger-kernel", help="scan debugger kernel boundaries offline")
    p_debugger.add_argument("file")
    p_debugger.add_argument("--format", choices=("json", "sarif"), default="json")
    p_log_tamper = sub.add_parser("scan-log-tamper", help="scan log audit tamper boundaries offline")
    p_log_tamper.add_argument("file")
    p_log_tamper.add_argument("--format", choices=("json", "sarif"), default="json")
    p_imds_lateral = sub.add_parser("scan-imds-lateral", help="scan IMDS lateral movement boundaries offline")
    p_git_vcs = sub.add_parser("scan-git-vcs", help="scan Git VCS boundaries offline")
    p_ml_dropper = sub.add_parser("scan-ml-dropper", help="scan ML dropper boundaries offline")
    p_imds_lateral.add_argument("file")
    p_git_vcs.add_argument("file")
    p_ml_dropper.add_argument("file")
    p_imds_lateral.add_argument("--format", choices=("json", "sarif"), default="json")
    p_git_vcs.add_argument("--format", choices=("json", "sarif"), default="json")
    p_ml_dropper.add_argument("--format", choices=("json", "sarif"), default="json")
    p_proxy_dns = sub.add_parser("scan-proxy-dns", help="scan proxy DNS credential boundaries offline")
    p_proxy_dns.add_argument("file")
    p_proxy_dns.add_argument("--format", choices=("json", "sarif"), default="json")
    p_confinement = sub.add_parser("scan-confinement", help="scan confinement credential boundaries offline")
    p_confinement.add_argument("file")
    p_confinement.add_argument("--format", choices=("json", "sarif"), default="json")
    p_pam_privilege = sub.add_parser("scan-pam-privilege", help="scan PAM linker capability privilege boundaries offline")
    p_pam_privilege.add_argument("file")
    p_pam_privilege.add_argument("--format", choices=("json", "sarif"), default="json")
    p_netmount_kerberos = sub.add_parser("scan-netmount-kerberos", help="scan network filesystem Kerberos socket boundaries offline")
    p_netmount_kerberos.add_argument("file")
    p_netmount_kerberos.add_argument("--format", choices=("json", "sarif"), default="json")
    p_inspector_hw = sub.add_parser("scan-inspector-hw", help="scan inspector extension hardware device boundaries offline")
    p_inspector_hw.add_argument("file")
    p_inspector_hw.add_argument("--format", choices=("json", "sarif"), default="json")
    p_spooler_mail_radio = sub.add_parser("scan-spooler-mail-radio", help="scan spooler mail radio boundaries offline")
    p_spooler_mail_radio.add_argument("file")
    p_spooler_mail_radio.add_argument("--format", choices=("json", "sarif"), default="json")
    p_firmware_keychain = sub.add_parser("scan-firmware-keychain", help="scan firmware boot keychain boundaries offline")
    p_firmware_keychain.add_argument("file")
    p_firmware_keychain.add_argument("--format", choices=("json", "sarif"), default="json")
    p_cicd_publish = sub.add_parser("scan-cicd-publish", help="scan CI/CD package publish and release signing boundaries offline")
    p_cicd_publish.add_argument("file")
    p_cicd_publish.add_argument("--format", choices=("json", "sarif"), default="json")
    p_k8s_rbac = sub.add_parser("scan-k8s-rbac", help="scan Kubernetes RBAC and privileged workload boundaries offline")
    p_k8s_rbac.add_argument("file")
    p_k8s_rbac.add_argument("--format", choices=("json", "sarif"), default="json")
    p_cloud_iam_sts = sub.add_parser("scan-cloud-iam-sts", help="scan Cloud IAM, STS and secret-manager boundaries offline")
    p_cloud_iam_sts.add_argument("file")
    p_cloud_iam_sts.add_argument("--format", choices=("json", "sarif"), default="json")
    p_container_oci = sub.add_parser("scan-container-oci", help="scan Container, OCI registry, Helm and supply-chain boundaries offline")
    p_container_oci.add_argument("file")
    p_container_oci.add_argument("--format", choices=("json", "sarif"), default="json")
    p_iac_state = sub.add_parser("scan-iac-state", help="scan IaC state, storage ACL and KMS key-policy boundaries offline")
    p_iac_state.add_argument("file")
    p_iac_state.add_argument("--format", choices=("json", "sarif"), default="json")
    p_servicemesh = sub.add_parser("scan-servicemesh", help="scan Service-Mesh, mTLS, Envoy admin and NetworkPolicy boundaries offline")
    p_servicemesh.add_argument("file")
    p_servicemesh.add_argument("--format", choices=("json", "sarif"), default="json")
    p_pki_dnssec = sub.add_parser("scan-pki-dnssec", help="scan PKI, X.509, system CA trust-store and DNSSEC boundaries offline")
    p_pki_dnssec.add_argument("file")
    p_pki_dnssec.add_argument("--format", choices=("json", "sarif"), default="json")
    p_broker_queue = sub.add_parser("scan-broker-queue", help="scan Kafka, Redis, RabbitMQ, NATS and MQTT broker boundaries offline")
    p_broker_queue.add_argument("file")
    p_broker_queue.add_argument("--format", choices=("json", "sarif"), default="json")
    p_observability = sub.add_parser("scan-observability", help="scan OTel, Prometheus, Grafana and SIEM boundaries offline")
    p_observability.add_argument("file")
    p_observability.add_argument("--format", choices=("json", "sarif"), default="json")
    p_secrets_hsm = sub.add_parser("scan-secrets-hsm", help="scan Secret-Manager, Vault, HSM and KMS-envelope boundaries offline")
    p_secrets_hsm.add_argument("file")
    p_secrets_hsm.add_argument("--format", choices=("json", "sarif"), default="json")
    p_identity_sso = sub.add_parser("scan-identity-sso", help="scan Identity Provider, SSO, OAuth2/OIDC, SAML and SCIM boundaries offline")
    p_identity_sso.add_argument("file")
    p_identity_sso.add_argument("--format", choices=("json", "sarif"), default="json")
    p_apigw_waf = sub.add_parser("scan-apigw-waf", help="scan API-Gateway, WAF, CDN and Rate-Limit boundaries offline")
    p_apigw_waf.add_argument("file")
    p_apigw_waf.add_argument("--format", choices=("json", "sarif"), default="json")
    p_dw_etl = sub.add_parser("scan-datawarehouse-etl", help="scan Data-Warehouse, Lakehouse, BI and ETL boundaries offline")
    p_dw_etl.add_argument("file")
    p_dw_etl.add_argument("--format", choices=("json", "sarif"), default="json")
    p_ml_cluster = sub.add_parser("scan-ml-cluster", help="scan GPU, CUDA/NCCL, Ray, Kubeflow, MLflow and Feature-Store boundaries offline")
    p_ml_cluster.add_argument("file")
    p_ml_cluster.add_argument("--format", choices=("json", "sarif"), default="json")
    p_serverless = sub.add_parser("scan-serverless", help="scan Serverless, FaaS, Edge-Worker and Event-Trigger boundaries offline")
    p_serverless.add_argument("file")
    p_serverless.add_argument("--format", choices=("json", "sarif"), default="json")
    p_backup_dr = sub.add_parser("scan-backup-dr", help="scan Backup, Disaster-Recovery, Snapshot and Replication boundaries offline")
    p_backup_dr.add_argument("file")
    p_backup_dr.add_argument("--format", choices=("json", "sarif"), default="json")
    p_tls = sub.add_parser("scan-tls-drift", help="scan TLS and policy downgrade offline")
    p_tls.add_argument("file")
    p_tls.add_argument("--format", choices=("json", "sarif"), default="json")
    p_drift = sub.add_parser("audit-drift", help="audit zero-trust drift offline")
    p_drift.add_argument("file", nargs="?")
    p_drift.add_argument("--rules-file")
    p_drift.add_argument("--policy-bundle")
    p_drift.add_argument("--policy-hmac-key-env")
    p_drift.add_argument("--hmac-key-env")
    p_drift.add_argument("--output")
    p_tunnel.add_argument("file")
    p_tunnel.add_argument("--format", choices=("json", "sarif"), default="json")
    p_crypto.add_argument("file")
    p_container.add_argument("file")
    p_persistence.add_argument("file")
    p_crypto.add_argument("--format", choices=("json", "sarif"), default="json")
    p_container.add_argument("--format", choices=("json", "sarif"), default="json")
    p_persistence.add_argument("--format", choices=("json", "sarif"), default="json")
    p_integrity_export = sub.add_parser("export-integrity")
    p_integrity_export.add_argument("--output", required=True)
    p_integrity_verify = sub.add_parser("verify-integrity")
    p_integrity_verify.add_argument("file")
    p_integrity_verify.add_argument("--sha256")
    for p in (p_integrity_export, p_integrity_verify):
        p.add_argument("--root")
        p.add_argument("--hmac-key-env")
    p_doctor = sub.add_parser("doctor", help="verify defense posture offline")
    p_doctor.add_argument("--rules-file")
    p_doctor.add_argument("--pins-path", "--mcp-pin-store-path", dest="pins_path")
    p_doctor.add_argument("--audit-log-path")
    p_doctor.add_argument("--audit-hmac-key-env")
    p_verify = sub.add_parser("verify-audit", help="verify JSONL audit integrity")
    p_verify.add_argument("file")
    p_verify.add_argument("--hmac-key-env")

    p_forensics = sub.add_parser("export-forensics", help="export redacted incident metadata offline")
    p_forensics.add_argument("--output", required=True)
    p_forensics.add_argument("--trace")
    p_forensics.add_argument("--rules-file")
    p_forensics.add_argument("--hmac-key-env")
    p_verify_forensics = sub.add_parser("verify-forensics", help="verify private forensic bundle")
    p_verify_forensics.add_argument("file")
    p_verify_forensics.add_argument("--hmac-key-env")
    p_verify_forensics.add_argument("--sha256")
    p_export = sub.add_parser("export-policy", help="export a canonical policy bundle")
    p_export.add_argument("--output", required=True)
    p_export.add_argument("--rules-file")
    p_export.add_argument("--policy-hmac-key-env", "--hmac-key-env", dest="policy_hmac_key_env")
    for p in (p_serve, p_check, p_mcp, p_protocol, p_delegation, p_memory, p_beacon, p_sql, p_browser, p_crypto, p_container, p_persistence, p_tunnel, p_tls, p_desktop, p_archive, p_debugger, p_log_tamper, p_imds_lateral, p_git_vcs, p_ml_dropper, p_proxy_dns, p_confinement, p_pam_privilege, p_netmount_kerberos, p_inspector_hw, p_spooler_mail_radio, p_firmware_keychain, p_cicd_publish, p_k8s_rbac, p_cloud_iam_sts, p_container_oci, p_iac_state, p_servicemesh, p_pki_dnssec, p_broker_queue, p_observability, p_secrets_hsm, p_identity_sso, p_apigw_waf, p_dw_etl, p_ml_cluster, p_serverless, p_backup_dr, p_doctor):
        p.add_argument("--policy-bundle")
        p.add_argument("--policy-hmac-key-env", "--hmac-key-env", dest="policy_hmac_key_env")
        p.add_argument("--policy-sha256")

    args = parser.parse_args()
    {
        "serve": cmd_serve,
        "check": cmd_check,
        "status": cmd_status,
        "reset": cmd_reset,
        "audit": cmd_audit,
        "explain": cmd_explain,
        "init": cmd_init,
        "hooks": cmd_hooks,
        "scan-mcp": cmd_scan_mcp,
        "scan-mcp-protocol": cmd_scan_mcp_protocol,
        "scan-delegation": cmd_scan_delegation,
        "scan-memory": cmd_scan_memory,
        "scan-beacon": cmd_scan_beacon,
        "scan-sql": cmd_scan_sql,
        "scan-browser": cmd_scan_browser,
        "scan-crypto-iam": cmd_scan_crypto_iam,
        "scan-container": cmd_scan_container_runtime,
        "scan-persistence": cmd_scan_host_persistence,
        "scan-tunnel": cmd_scan_tunnel_listener,
        "scan-tls-drift": cmd_scan_tls_drift,
        "scan-desktop-privacy": cmd_scan_desktop_privacy,
        "scan-archive-ipc": cmd_scan_archive_ipc,
        "scan-debugger-kernel": cmd_scan_debugger_kernel,
        "scan-log-tamper": cmd_scan_log_tamper,
        "scan-imds-lateral": cmd_scan_imds_lateral,
        "scan-git-vcs": cmd_scan_git_vcs,
        "scan-ml-dropper": cmd_scan_ml_dropper,
        "scan-proxy-dns": cmd_scan_proxy_dns,
        "scan-confinement": cmd_scan_confinement,
        "scan-pam-privilege": cmd_scan_pam_privilege,
        "scan-netmount-kerberos": cmd_scan_netmount_kerberos,
        "scan-inspector-hw": cmd_scan_inspector_hw,
        "scan-spooler-mail-radio": cmd_scan_spooler_mail_radio,
        "scan-firmware-keychain": cmd_scan_firmware_keychain,
        "scan-cicd-publish": cmd_scan_cicd_publish,
        "scan-k8s-rbac": cmd_scan_k8s_rbac,
        "scan-cloud-iam-sts": cmd_scan_cloud_iam_sts,
        "scan-container-oci": cmd_scan_container_oci,
        "scan-iac-state": cmd_scan_iac_state,
        "scan-servicemesh": cmd_scan_servicemesh,
        "scan-pki-dnssec": cmd_scan_pki_dnssec,
        "scan-broker-queue": cmd_scan_broker_queue,
        "scan-observability": cmd_scan_observability,
        "scan-secrets-hsm": cmd_scan_secrets_hsm,
        "scan-identity-sso": cmd_scan_identity_sso,
        "scan-apigw-waf": cmd_scan_apigw_waf,
        "scan-datawarehouse-etl": cmd_scan_datawarehouse_etl,
        "scan-ml-cluster": cmd_scan_ml_cluster,
        "scan-serverless": cmd_scan_serverless,
        "scan-backup-dr": cmd_scan_backup_dr,
        "audit-drift": cmd_audit_drift,
        "export-integrity": cmd_integrity,
        "verify-integrity": cmd_integrity,
        "doctor": cmd_doctor,
        "verify-audit": cmd_verify_audit,
        "export-policy": cmd_export_policy,
        "export-forensics": cmd_forensics,
        "verify-forensics": cmd_forensics,
    }.get(args.command or "", lambda _: (parser.print_help(), sys.exit(1)))(args)
