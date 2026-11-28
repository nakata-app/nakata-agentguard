"""
FastAPI daemon for stateful Metis hook integration.

Multiple named sessions supported — pass ?session=<id> to isolate parallel runs.
Default session is "default".

Start:
    agentguard serve [--port 7420] [--halt-severity 9] [--token-limit N]
"""

from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import asdict
from typing import Any

try:
    import uvicorn
    from fastapi import FastAPI, HTTPException, Query, Request
    from pydantic import BaseModel
    _FASTAPI_AVAILABLE = True
except ImportError:
    _FASTAPI_AVAILABLE = False

from agentguard.guard import AgentGuard, GuardConfig

# ── Session registry ────────────────────────────────────────────────────────

_sessions: dict[str, AgentGuard] = {}
_default_config: GuardConfig = GuardConfig()
_webhook_url: str | None = None
_server_start: float = time.time()
_total_records: int = 0


def _get_session(session_id: str) -> AgentGuard:
    if session_id not in _sessions:
        _sessions[session_id] = AgentGuard(_default_config)
    return _sessions[session_id]


def _fire_webhook(action: str, reason: str, session: str) -> None:
    if not _webhook_url:
        return
    payload = json.dumps({
        "action": action,
        "reason": reason,
        "session": session,
        "ts": time.time(),
    }).encode()
    req = urllib.request.Request(
        _webhook_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=3)
    except Exception:
        pass  # never block the agent on webhook failure


# ── Pydantic models (module-level to avoid TestClient schema issues) ─────────

if _FASTAPI_AVAILABLE:
    class RecordRequest(BaseModel):
        tool: str
        args: dict[str, Any] = {}
        output: str | None = None
        tokens: int = 0
        cost_usd: float = 0.0
        untrusted_output: bool = False

    class McpScanRequest(BaseModel):
        tools: list[dict[str, Any]] | None = None
        server: str = "default"
        tool: str | None = None
        tool_name: str | None = None
        arguments: dict[str, Any] | None = None
        args: dict[str, Any] | None = None
        output: str | None = None
        session_trace: list[dict[str, Any]] | None = None
        untrusted_output: bool = False

    class StatusResponse(BaseModel):
        action: str
        reason: str
        total_calls: int
        loop_detected: bool
        loop_type: str | None
        danger_count: int
        max_danger_severity: int
        budget_exceeded: bool
        budget_warning: bool
        total_tokens: int
        total_cost_usd: float
        dlp_flags: list[dict[str, Any]] = []
        untrusted_output_flags: list[dict[str, Any]] = []
        mcp_flags: list[dict[str, Any]] = []
        ssrf_flags: list[dict[str, Any]] = []
        tool_arg_flags: list[dict[str, Any]] = []
        supply_chain_flags: list[dict[str, Any]] = []
        correlation_flags: list[dict[str, Any]] = []
        config_tamper_flags: list[dict[str, Any]] = []
        cloud_iac_flags: list[dict[str, Any]] = []
        memory_rag_flags: list[dict[str, Any]] = []
        unicode_trojan_flags: list[dict[str, Any]] = []
        eval_beacon_flags: list[dict[str, Any]] = []
        sql_db_flags: list[dict[str, Any]] = []
        browser_cdp_flags: list[dict[str, Any]] = []
        crypto_iam_flags: list[dict[str, Any]] = []
        container_runtime_flags: list[dict[str, Any]] = []
        host_persistence_flags: list[dict[str, Any]] = []
        tunnel_listener_flags: list[dict[str, Any]] = []
        tls_drift_flags: list[dict[str, Any]] = []
        desktop_privacy_gui_flags: list[dict[str, Any]] = []
        archive_symlink_ipc_flags: list[dict[str, Any]] = []
        debugger_ptrace_ebpf_flags: list[dict[str, Any]] = []
        log_audit_tamper_flags: list[dict[str, Any]] = []
        imds_kubelet_lateral_flags: list[dict[str, Any]] = []
        git_vcs_credential_hook_flags: list[dict[str, Any]] = []
        ml_dropper_alias_shadow_flags: list[dict[str, Any]] = []
        proxy_sslkeylog_dns_poison_flags: list[dict[str, Any]] = []
        signature_sandbox_confinement_flags: list[dict[str, Any]] = []
        pam_linker_capability_privilege_flags: list[dict[str, Any]] = []
        netmount_kerberos_socket_flags: list[dict[str, Any]] = []
        inspector_extension_hw_device_flags: list[dict[str, Any]] = []
        spooler_mail_radio_flags: list[dict[str, Any]] = []
        firmware_boot_keychain_flags: list[dict[str, Any]] = []
        cicd_publish_release_flags: list[dict[str, Any]] = []
        k8s_rbac_workload_flags: list[dict[str, Any]] = []
        cloud_iam_sts_secret_flags: list[dict[str, Any]] = []
        container_oci_supplychain_flags: list[dict[str, Any]] = []
        iac_state_kms_drift_flags: list[dict[str, Any]] = []
        servicemesh_mtls_netpol_flags: list[dict[str, Any]] = []
        pki_cert_dnssec_flags: list[dict[str, Any]] = []
        broker_queue_cache_flags: list[dict[str, Any]] = []
        observability_otel_siem_flags: list[dict[str, Any]] = []
        secret_manager_vault_hsm_flags: list[dict[str, Any]] = []
        identity_sso_oauth_saml_flags: list[dict[str, Any]] = []
        apigw_waf_cdn_ratelimit_flags: list[dict[str, Any]] = []
        datawarehouse_lakehouse_etl_flags: list[dict[str, Any]] = []
        gpu_ml_cluster_featurestore_flags: list[dict[str, Any]] = []
        serverless_faas_edgeworker_flags: list[dict[str, Any]] = []
        backup_dr_replication_flags: list[dict[str, Any]] = []
        redacted_output: str | None = None
        audit_entry_hash: str | None = None


def _to_status(guard: AgentGuard) -> Any:
    report = guard.report()
    return StatusResponse(
        action=report.action.value,
        reason=report.reason,
        total_calls=report.total_calls,
        loop_detected=report.loop is not None,
        loop_type=report.loop.loop_type.value if report.loop else None,
        danger_count=len(report.dangers),
        max_danger_severity=max((d.severity for d in report.dangers), default=0),
        budget_exceeded=report.budget.is_exceeded,
        budget_warning=report.budget.is_warning,
        total_tokens=report.budget.total_tokens,
        total_cost_usd=report.budget.total_cost_usd,
        dlp_flags=[asdict(f) for f in report.dlp_flags],
        untrusted_output_flags=[asdict(f) for f in report.untrusted_output_flags],
        mcp_flags=[asdict(f) for f in report.mcp_flags],
        ssrf_flags=[asdict(f) for f in report.ssrf_flags],
        tool_arg_flags=[asdict(f) for f in report.tool_arg_flags],
        supply_chain_flags=[asdict(f) for f in report.supply_chain_flags],
        correlation_flags=[asdict(f) for f in report.correlation_flags],
        config_tamper_flags=[asdict(f) for f in report.config_tamper_flags],
        cloud_iac_flags=[asdict(f) for f in report.cloud_iac_flags],
        memory_rag_flags=[asdict(f) for f in report.memory_rag_flags],
        unicode_trojan_flags=[asdict(f) for f in report.unicode_trojan_flags],
        eval_beacon_flags=[asdict(f) for f in report.eval_beacon_flags],
        sql_db_flags=[asdict(f) for f in report.sql_db_flags],
        browser_cdp_flags=[asdict(f) for f in report.browser_cdp_flags],
        crypto_iam_flags=[asdict(f) for f in report.crypto_iam_flags],
        container_runtime_flags=[asdict(f) for f in report.container_runtime_flags],
        host_persistence_flags=[asdict(f) for f in report.host_persistence_flags],
        tunnel_listener_flags=[asdict(f) for f in report.tunnel_listener_flags],
        tls_drift_flags=[asdict(f) for f in report.tls_drift_flags],
        desktop_privacy_gui_flags=[asdict(f) for f in report.desktop_privacy_gui_flags],
        archive_symlink_ipc_flags=[asdict(f) for f in report.archive_symlink_ipc_flags],
        debugger_ptrace_ebpf_flags=[asdict(f) for f in report.debugger_ptrace_ebpf_flags],
        log_audit_tamper_flags=[asdict(f) for f in report.log_audit_tamper_flags],
        imds_kubelet_lateral_flags=[asdict(f) for f in report.imds_kubelet_lateral_flags],
        git_vcs_credential_hook_flags=[asdict(f) for f in report.git_vcs_credential_hook_flags],
        ml_dropper_alias_shadow_flags=[asdict(f) for f in report.ml_dropper_alias_shadow_flags],
        proxy_sslkeylog_dns_poison_flags=[asdict(f) for f in report.proxy_sslkeylog_dns_poison_flags],
        signature_sandbox_confinement_flags=[asdict(f) for f in report.signature_sandbox_confinement_flags],
        pam_linker_capability_privilege_flags=[asdict(f) for f in report.pam_linker_capability_privilege_flags],
        netmount_kerberos_socket_flags=[asdict(f) for f in report.netmount_kerberos_socket_flags],
        inspector_extension_hw_device_flags=[asdict(f) for f in report.inspector_extension_hw_device_flags],
        spooler_mail_radio_flags=[asdict(f) for f in report.spooler_mail_radio_flags],
        firmware_boot_keychain_flags=[asdict(f) for f in report.firmware_boot_keychain_flags],
        cicd_publish_release_flags=[asdict(f) for f in report.cicd_publish_release_flags],
        k8s_rbac_workload_flags=[asdict(f) for f in report.k8s_rbac_workload_flags],
        cloud_iam_sts_secret_flags=[asdict(f) for f in report.cloud_iam_sts_secret_flags],
        container_oci_supplychain_flags=[asdict(f) for f in report.container_oci_supplychain_flags],
        iac_state_kms_drift_flags=[asdict(f) for f in report.iac_state_kms_drift_flags],
        servicemesh_mtls_netpol_flags=[asdict(f) for f in report.servicemesh_mtls_netpol_flags],
        pki_cert_dnssec_flags=[asdict(f) for f in report.pki_cert_dnssec_flags],
        broker_queue_cache_flags=[asdict(f) for f in report.broker_queue_cache_flags],
        observability_otel_siem_flags=[asdict(f) for f in report.observability_otel_siem_flags],
        secret_manager_vault_hsm_flags=[asdict(f) for f in report.secret_manager_vault_hsm_flags],
        identity_sso_oauth_saml_flags=[asdict(f) for f in report.identity_sso_oauth_saml_flags],
        apigw_waf_cdn_ratelimit_flags=[asdict(f) for f in report.apigw_waf_cdn_ratelimit_flags],
        datawarehouse_lakehouse_etl_flags=[asdict(f) for f in report.datawarehouse_lakehouse_etl_flags],
        gpu_ml_cluster_featurestore_flags=[asdict(f) for f in report.gpu_ml_cluster_featurestore_flags],
        serverless_faas_edgeworker_flags=[asdict(f) for f in report.serverless_faas_edgeworker_flags],
        backup_dr_replication_flags=[asdict(f) for f in report.backup_dr_replication_flags],
        redacted_output=report.redacted_output,
        audit_entry_hash=report.audit_entry_hash,
    )


# ── App factory ────────────────────────────────────────────────────────────

def create_app(config: GuardConfig | None = None, webhook_url: str | None = None, *, forensics_hmac_key=None, integrity_hmac_key=None, integrity_sha256=None) -> Any:
    if not _FASTAPI_AVAILABLE:
        raise ImportError("FastAPI not installed. Run: pip install nakata-agentguard[serve]")

    global _default_config, _webhook_url, _server_start, _total_records
    _default_config = config or GuardConfig()
    _webhook_url = webhook_url
    _server_start = time.time()
    _total_records = 0
    _sessions.clear()

    app = FastAPI(
        title="agentguard",
        version="1.2.5",
        description="Agentic loop and safety monitor daemon",
    )

    @app.post("/record", response_model=StatusResponse)
    def record(
        body: RecordRequest,
        session: str = Query(default="default"),
    ):
        global _total_records
        guard = _get_session(session)
        guard.record(
            tool=body.tool,
            args=body.args,
            output=body.output,
            tokens=body.tokens,
            cost_usd=body.cost_usd,
            untrusted_output=body.untrusted_output,
        )
        _total_records += 1
        st = _to_status(guard)
        if st.action in ("halt", "warn"):
            _fire_webhook(st.action, st.reason, session)
        return st

    @app.post("/v1/mcp/scan")
    def scan_mcp(body: McpScanRequest, session: str = Query(default="default")):
        try:
            guard = _get_session(session)
            flags = []
            tool = body.tool if body.tool is not None else body.tool_name
            arguments = body.arguments if body.arguments is not None else body.args
            if body.tool is not None and body.tool_name is not None and body.tool != body.tool_name:
                raise ValueError("conflicting tool names")
            if body.arguments is not None and body.args is not None and body.arguments != body.args:
                raise ValueError("conflicting call arguments")
            if body.session_trace is not None:
                if body.untrusted_output or any(v is not None for v in (tool, arguments, body.tools, body.output)):
                    raise ValueError("ambiguous trace request")
                flags.extend(guard.scan_session_trace(body.session_trace))
                return {"ok": not flags, "flags": [asdict(f) for f in flags]}
            if tool is not None or arguments is not None:
                if not tool or arguments is None:
                    raise ValueError("invalid MCP call")
            elif body.tools is None:
                raise ValueError("missing MCP manifest or call")
            if body.tools is not None:
                flags.extend(guard.register_mcp_tools(body.tools, body.server))
            if tool is not None:
                flags.extend(f for f in guard.scan_mcp_call(tool, arguments) if f not in flags)
                if body.output is not None:
                    report = guard.record(tool, arguments, output=body.output, untrusted_output=body.untrusted_output)
                    flags.extend(f for f in report.correlation_flags if f not in flags)
        except (OSError, ValueError, TypeError):
            raise HTTPException(status_code=422, detail="invalid MCP manifest") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/mcp/protocol/scan")
    async def scan_mcp_protocol(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("protocol input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            guard = _get_session(session)
            flags = guard.scan_mcp_protocol(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid MCP protocol message") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/delegation/scan")
    async def scan_delegation(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("delegation input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_delegation(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid delegation envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/memory/scan")
    async def scan_memory(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("memory input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_memory_write(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid memory envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/beacon/scan")
    async def scan_beacon(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("beacon input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_beacon(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid beacon envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/sql/scan")
    async def scan_sql(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("SQL input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_sql(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid SQL envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/browser/scan")
    async def scan_browser(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("browser input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_browser(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid browser envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/crypto-iam/scan")
    async def scan_crypto_iam(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("crypto IAM input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_crypto_iam(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid crypto IAM envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/container/scan")
    async def scan_container_runtime(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("container runtime input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_container_runtime(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid container runtime envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/persistence/scan")
    async def scan_host_persistence(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("host persistence input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_host_persistence(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid host persistence envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/tunnel/scan")
    async def scan_tunnel_listener(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("tunnel listener input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_tunnel_listener(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid tunnel listener envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/drift/scan")
    async def scan_tls_drift(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("TLS drift input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_tls_drift(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid TLS drift envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/desktop-privacy/scan")
    async def scan_desktop_privacy(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("desktop privacy input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_desktop_privacy(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid desktop privacy envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/archive-ipc/scan")
    async def scan_archive_ipc(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("archive IPC input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_archive_ipc(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid archive IPC envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/debugger-kernel/scan")
    async def scan_debugger_kernel(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("debugger kernel input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_debugger_kernel(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid debugger kernel envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/log-tamper/scan")
    async def scan_log_tamper(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("log audit tamper input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_log_tamper(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid log audit tamper envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/imds-lateral/scan")
    async def scan_imds_lateral(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("IMDS lateral movement input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_imds_lateral(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid IMDS lateral movement envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/git-vcs/scan")
    async def scan_git_vcs(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Git VCS input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_git_vcs(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Git VCS envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/ml-dropper/scan")
    async def scan_ml_dropper(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("ML dropper input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_ml_dropper(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid ML dropper envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/proxy-dns/scan")
    async def scan_proxy_dns(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("proxy DNS input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_proxy_dns(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid proxy DNS envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/confinement/scan")
    async def scan_confinement(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("confinement input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_confinement(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid confinement envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/pam-privilege/scan")
    async def scan_pam_privilege(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("pam privilege input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_pam_privilege(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid pam privilege envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/netmount-kerberos/scan")
    async def scan_netmount_kerberos(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("network filesystem Kerberos socket input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_netmount_kerberos(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid network filesystem Kerberos socket envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/inspector-hw/scan")
    async def scan_inspector_hw(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("inspector extension hardware device input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_inspector_hw(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid inspector extension hardware device envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/spooler-mail-radio/scan")
    async def scan_spooler_mail_radio(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("spooler mail radio input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_spooler_mail_radio(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid spooler mail radio envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/firmware-keychain/scan")
    async def scan_firmware_keychain(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("firmware boot keychain input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_firmware_boot_keychain(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid firmware boot keychain envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/cicd-publish/scan")
    async def scan_cicd_publish(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("CI/CD publish release input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_cicd_publish_release(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid CI/CD publish release envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/k8s-rbac/scan")
    async def scan_k8s_rbac(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Kubernetes RBAC workload input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_k8s_rbac_workload(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Kubernetes RBAC workload envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/cloud-iam-sts/scan")
    async def scan_cloud_iam_sts(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Cloud IAM STS secret input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_cloud_iam_sts_secret(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Cloud IAM STS secret envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/container-oci/scan")
    async def scan_container_oci(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Container OCI supply-chain input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_container_oci_supplychain(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Container OCI supply-chain envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/iac-state/scan")
    async def scan_iac_state(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("IaC State KMS drift input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_iac_state_kms_drift(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid IaC State KMS drift envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/servicemesh/scan")
    async def scan_servicemesh(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Service-Mesh mTLS NetPol input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_servicemesh_mtls_netpol(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Service-Mesh mTLS NetPol envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/pki-dnssec/scan")
    async def scan_pki_dnssec(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("PKI Cert DNSSEC input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_pki_cert_dnssec(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid PKI Cert DNSSEC envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/broker-queue/scan")
    async def scan_broker_queue(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Broker Queue Cache input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_broker_queue_cache(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Broker Queue Cache envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/observability/scan")
    async def scan_observability(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Observability OTel SIEM input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_observability_otel_siem(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Observability OTel SIEM envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/secrets-hsm/scan")
    async def scan_secrets_hsm(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Secret Manager Vault HSM input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_secret_manager_vault_hsm(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Secret Manager Vault HSM envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/identity-sso/scan")
    async def scan_identity_sso(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Identity SSO OAuth SAML input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_identity_sso_oauth_saml(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Identity SSO OAuth SAML envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/apigw-waf/scan")
    async def scan_apigw_waf(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("API-Gateway WAF CDN Rate-Limit input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_apigw_waf_cdn_ratelimit(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid API-Gateway WAF CDN Rate-Limit envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/datawarehouse-etl/scan")
    async def scan_datawarehouse_etl(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Data-Warehouse Lakehouse ETL input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_datawarehouse_lakehouse_etl(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Data-Warehouse Lakehouse ETL envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/ml-cluster/scan")
    async def scan_ml_cluster(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("GPU ML-Cluster Feature-Store input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_gpu_ml_cluster_featurestore(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid GPU ML-Cluster Feature-Store envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/serverless/scan")
    async def scan_serverless(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Serverless FaaS Edge-Worker input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_serverless_faas_edgeworker(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Serverless FaaS Edge-Worker envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/backup-dr/scan")
    async def scan_backup_dr(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("Backup DR Replication input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            flags = _get_session(session).scan_backup_dr_replication(body)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid Backup DR Replication envelope") from None
        return {"ok": not flags, "flags": [asdict(f) for f in flags]}

    @app.post("/v1/drift/audit")
    async def drift_audit(request: Request, session: str = Query(default="default")):
        from agentguard.policy_bundle import _unique
        from agentguard.policy_drift import audit_policy_drift

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("drift input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            if not isinstance(body, dict) or set(body) - {"environment", "integrity_manifest"}:
                raise ValueError("invalid drift request")
            return audit_policy_drift(_get_session(session).config, body.get("environment"),
                                      integrity_manifest=body.get("integrity_manifest"),
                                      integrity_hmac_key=integrity_hmac_key, integrity_sha256=integrity_sha256)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid drift audit request") from None

    @app.post("/v1/integrity")
    async def verify_integrity(request: Request):
        from agentguard.policy_bundle import _unique
        from agentguard.self_integrity import verify_self_integrity

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1048576:
                    raise ValueError("integrity input size limit")
                raw.extend(chunk)
            body = json.loads(raw, object_pairs_hook=_unique)
            if not isinstance(body, dict):
                raise ValueError("invalid integrity envelope")
            return verify_self_integrity(body, hmac_key=integrity_hmac_key, expected_sha256=integrity_sha256)
        except (OSError, ValueError, TypeError, RecursionError):
            raise HTTPException(status_code=422, detail="invalid integrity envelope") from None

    @app.post("/v1/forensics/export")
    def forensics(session: str = Query(default="default")):
        from fastapi.responses import Response

        from agentguard.audit_chain import _canonical
        from agentguard.incident_forensics import build_forensic_bundle

        try:
            bundle = build_forensic_bundle(_get_session(session), hmac_key=forensics_hmac_key)
        except (OSError, ValueError, TypeError):
            raise HTTPException(status_code=422, detail="forensics export refused") from None
        return Response(_canonical(bundle) + b"\n", media_type="application/json",
                        headers={"Cache-Control": "no-store", "Content-Disposition": "attachment; filename=incident.json"})

    @app.get("/v1/posture")
    def posture():
        from agentguard.posture import verify_defense_posture

        # Only administrator-configured paths; never read request-supplied files.
        return verify_defense_posture(_default_config)

    @app.post("/reset")
    def reset(session: str = Query(default="default")):
        if session == "all":
            _sessions.clear()
            return {"status": "ok", "sessions_cleared": "all"}
        if session in _sessions:
            _sessions[session].reset()
        return {"status": "ok", "session": session}

    @app.get("/status", response_model=StatusResponse)
    def status(session: str = Query(default="default")):
        return _to_status(_get_session(session))

    @app.get("/stats")
    def stats(session: str = Query(default="default")):
        s = _get_session(session).stats()
        return {
            "total_calls": s.total_calls,
            "unique_tools": s.unique_tools,
            "tool_frequency": s.tool_frequency,
            "error_count": s.error_count,
            "error_rate": s.error_rate,
            "total_tokens": s.total_tokens,
            "total_cost_usd": s.total_cost_usd,
            "duration_seconds": s.duration_seconds,
            "loop_events": s.loop_events,
            "danger_events": s.danger_events,
        }

    @app.get("/sessions")
    def list_sessions():
        return {"sessions": list(_sessions.keys())}

    @app.get("/health")
    def health():
        return {"status": "ok", "sessions": len(_sessions), "uptime_seconds": round(time.time() - _server_start, 1)}

    @app.get("/metrics")
    def metrics():
        """Prometheus-compatible text exposition."""
        lines: list[str] = []
        uptime = time.time() - _server_start

        def g(name: str, value: float, help_text: str = "") -> None:
            if help_text:
                lines.append(f"# HELP agentguard_{name} {help_text}")
            lines.append(f"# TYPE agentguard_{name} gauge")
            lines.append(f"agentguard_{name} {value}")

        def c(name: str, value: float, help_text: str = "") -> None:
            if help_text:
                lines.append(f"# HELP agentguard_{name} {help_text}")
            lines.append(f"# TYPE agentguard_{name} counter")
            lines.append(f"agentguard_{name}_total {value}")

        g("uptime_seconds", round(uptime, 1), "Daemon uptime in seconds")
        g("active_sessions", len(_sessions), "Number of active sessions")
        c("records", _total_records, "Total tool calls recorded across all sessions")

        total_calls = total_loops = total_dangers = total_tokens = total_cost = 0.0
        for guard in _sessions.values():
            s = guard.stats()
            total_calls += s.total_calls
            total_loops += s.loop_events
            total_dangers += s.danger_events
            total_tokens += s.total_tokens
            total_cost += s.total_cost_usd

        c("tool_calls", total_calls, "Total tool calls across all sessions")
        c("loop_events", total_loops, "Total loop detections across all sessions")
        c("danger_events", total_dangers, "Total danger detections across all sessions")
        g("total_tokens", total_tokens, "Cumulative tokens used across all sessions")
        g("total_cost_usd", round(total_cost, 6), "Cumulative cost USD across all sessions")

        return "\n".join(lines) + "\n"

    return app


def serve(
    host: str = "127.0.0.1",
    port: int = 7420,
    config: GuardConfig | None = None,
    webhook_url: str | None = None,
    log_level: str = "warning",
) -> None:
    if not _FASTAPI_AVAILABLE:
        raise ImportError("FastAPI not installed. Run: pip install nakata-agentguard[serve]")
    app = create_app(config, webhook_url=webhook_url)
    uvicorn.run(app, host=host, port=port, log_level=log_level)
