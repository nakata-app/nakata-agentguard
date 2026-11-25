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
from agentguard.detectors.dlp import DlpFinding, SecretDlpScanner
from agentguard.detectors.mcp_firewall import McpFirewall, McpFlag
from agentguard.detectors.ssrf import SsrfEgressDetector, SsrfFlag
from agentguard.detectors.untrusted_output import UntrustedOutputFlag, UntrustedOutputScanner, wrap_untrusted_data
from agentguard.guard import AgentGuard, GuardConfig
from agentguard.models import (
    Action,
    AgentReport,
    BudgetStatus,
    DangerCategory,
    DangerFlag,
    LoopInfo,
    LoopType,
    SessionStats,
    ToolCall,
)
from agentguard.sarif import export_sarif

__version__ = "0.5.1"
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
