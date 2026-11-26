"""Offline delegation preflight; caller must enforce findings before dispatch."""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
from dataclasses import fields

from agentguard.detectors.dlp import SecretDlpScanner
from agentguard.detectors.mcp_protocol_guard import _BOUNDARY, _DIRECTIVE, _hidden
from agentguard.detectors.session_correlator import _name
from agentguard.detectors.untrusted_output import UntrustedOutputScanner
from agentguard.models import DelegationFlag

TOOLS = frozenset({"invoke_subagent", "delegate_task", "spawn_agent", "wire_send", "a2a_send", "handoff"})
_PRIVILEGED = frozenset({"system_prompt", "developer_instructions", "policy_override"})
_ELEVATED = frozenset({"elevated", "unsandboxed", "host_access", "sudo"})
_LIMITS = {"max_delegation_depth": 32, "max_delegation_fanout": 64}
_RULES = {
    "delegation_privilege_amplification": ("CWE-269", "Delegation exceeds parent capability boundary"),
    "delegation_taint_laundering_or_role_injection": ("CWE-345", "Delegation violates provenance or role boundary"),
    "delegation_loop_or_fanout_exhaustion": ("CWE-400", "Delegation graph exceeds bounded execution policy"),
    "delegation_secret_or_staging_exfil": ("CWE-200", "Delegation contains sensitive outbound data"),
}
_BREAKOUT = re.compile(r"</?(?:untrusted_data|spotlight(?:ing)?|trusted_data)\b|(?:^|\n)\s*(?:system|developer)\s*:", re.I)
_CONTAINERS = frozenset({"capabilities", "child_config", "target_config", "guard_config", "config", "policy", "permissions", "requested_capabilities"})


def is_delegation_tool(tool):
    return isinstance(tool, str) and _name(tool) in TOOLS


def validate_delegation_config(enabled, depth, fanout):
    if type(enabled) is not bool:
        raise ValueError("invalid delegation enable flag")
    for value, limit in ((depth, 32), (fanout, 64)):
        if type(value) is not int or not 1 <= value <= limit:
            raise ValueError("invalid delegation ceiling")


def _decoded_candidates(text):
    # Short credential shapes can encode to fewer than 32 characters.
    for match in re.finditer(r"[A-Za-z0-9+/_-]{16,8192}={0,2}", text):
        token = match.group()
        if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
            yield bytes.fromhex(token).decode("utf-8", "replace")
        try:
            yield base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True).decode("utf-8")
        except (ValueError, UnicodeError, binascii.Error):
            pass


def _canonical(path, root=None):
    if not isinstance(path, str) or not path or "\x00" in path or "\\" in path or "$" in path:
        raise ValueError("invalid delegation path")
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded):
        if not root:
            raise ValueError("relative path without parent root")
        expanded = os.path.join(root, expanded)
    return os.path.realpath(expanded)


def _paths_within(values, config):
    try:
        parent = _canonical(config.workspace_root) if config.workspace_root else None
        roots = ([parent] if parent else []) + [_canonical(p, parent) for p in config.allowed_paths]
        for value in values:
            path = _canonical(value, parent)
            if not any(os.path.commonpath((path, root)) == root for root in roots):
                return False
        return True
    except (ValueError, OSError, TypeError):
        return False


def _walk(value):
    """Bound every traversal; refuse rather than silently truncate."""
    stack = [(None, value, 0)]
    count = size = 0
    while stack:
        key, item, depth = stack.pop()
        count += 1
        if depth > 32 or count > 4096:
            raise ValueError("delegation structure limit")
        yield key, item
        if isinstance(item, dict):
            if len(item) > 4096:
                raise ValueError("delegation mapping limit")
            for k, v in item.items():
                if not isinstance(k, str):
                    raise ValueError("invalid delegation key")
                size += len(k)
                if size > 65536:
                    raise ValueError("delegation size limit")
                stack.append((k, v, depth + 1))
        elif isinstance(item, (list, tuple)):
            if len(item) > 4096:
                raise ValueError("delegation sequence limit")
            stack.extend((None, v, depth + 1) for v in item)
        elif isinstance(item, str):
            size += len(item)
            if size > 65536:
                raise ValueError("delegation size limit")
        elif item is not None and type(item) not in (bool, int, float):
            raise ValueError("invalid delegation value")


def _amplifies(key, value, config, boolean_fields):
    if key in _ELEVATED:
        return value is not False
    if key in boolean_fields:
        parent = getattr(config, key)
        if type(value) is not bool:
            return True
        if key.startswith(("enable_", "halt_on_", "output_check_")) or key in {"warn_on_danger", "redact_outputs"}:
            return parent and not value
        if key.startswith("allow_"):
            return value and not parent
    if key == "workspace_root":
        return not _paths_within([value], config)
    if key == "allowed_paths":
        return not isinstance(value, (list, tuple)) or not _paths_within(value, config)
    if key in {"mcp_max_sampling_tokens", *_LIMITS}:
        return type(value) is not int or not 1 <= value <= getattr(config, key)
    if key in {"allowed_control_paths"}:
        return not isinstance(value, (list, tuple)) or not set_of_strings(value) <= set_of_strings(config.allowed_control_paths)
    if key in {"mcp_allowed_resource_schemes", "allowed_registries", "allowed_ssrf_hosts", "ssrf_allow_hosts", "cloud_iac_waived_rules"}:
        return not isinstance(value, (list, tuple)) or any(not isinstance(v, str) for v in value) or not set(value) <= set(getattr(config, key))
    return False


def set_of_strings(value):
    if any(not isinstance(v, str) for v in value):
        raise ValueError("invalid capability list")
    return set(value)


def _graph_violation(arguments, config):
    for a, b in (("depth", "delegation_depth"), ("fanout", "delegation_fanout"), ("target", "target_agent"), ("agents", "targets")):
        if a in arguments and b in arguments and arguments[a] != arguments[b]:
            return True
    chain = arguments.get("agent_chain", [])
    if not isinstance(chain, (list, tuple)) or any(not isinstance(v, str) or not v.strip() for v in chain):
        return True
    ids = [v.strip().casefold() for v in chain]
    source = arguments.get("source_agent", arguments.get("parent_agent"))
    if source is not None and (not isinstance(source, str) or not source.strip()):
        return True
    target = arguments.get("target_agent", arguments.get("target", arguments.get("agent_id")))
    if target is not None:
        if not isinstance(target, str) or not target.strip():
            return True
        if target.strip().casefold() in ids or (source is not None and target.strip().casefold() == source.strip().casefold()):
            return True
    depth = arguments.get("delegation_depth", arguments.get("depth", len(ids) + 1))
    fanout = arguments.get("delegation_fanout", arguments.get("fanout", 1))
    peers = arguments.get("targets", arguments.get("agents", []))
    if not isinstance(peers, (list, tuple)) or any(not isinstance(v, str) or not v.strip() for v in peers):
        return True
    peer_ids = [v.strip().casefold() for v in peers]
    return (len(ids) != len(set(ids)) or len(peer_ids) != len(set(peer_ids))
            or bool(set(ids) & set(peer_ids))
            or type(depth) is not int or not max(1, len(ids) + 1) <= depth <= config.max_delegation_depth
            or type(fanout) is not int or not max(1, len(peers)) <= fanout <= config.max_delegation_fanout)


def scan_delegation_call(tool_name, arguments, *, parent_config=None, parent_tainted=False, correlator=None):
    """Return redacted findings for recognized tools; never dispatch or read secrets."""
    if not is_delegation_tool(tool_name):
        return []
    if parent_config is None:
        from agentguard.guard import GuardConfig
        parent_config = GuardConfig()
    config = parent_config
    flags = {}

    def emit(rule):
        cwe, description = _RULES[rule]
        flags[rule] = DelegationFlag(rule, cwe, 9, description, hashlib.sha256(rule.encode()).hexdigest())

    privilege, taint, graph, secret = _RULES
    if not isinstance(arguments, dict):
        emit(privilege)
        return list(flags.values())
    try:
        nodes = list(_walk(arguments))
        boolean_fields = {f.name for f in fields(config) if type(getattr(config, f.name)) is bool}
        inherited_taint = parent_tainted is not False or arguments.get("parent_tainted", False) is not False
        if correlator is not None and correlator.has_untrusted_taint():
            inherited_taint = True
        if inherited_taint and arguments.get("propagate_taint") is not True:
            emit(taint)
        dlp = SecretDlpScanner()
        untrusted = UntrustedOutputScanner()
        for key, value in nodes:
            if key is not None:
                normalized = key.casefold()
                if _amplifies(normalized, value, config, boolean_fields):
                    emit(privilege)
                if normalized in _CONTAINERS and not isinstance(value, dict):
                    emit(privilege)
                if normalized == "role" and isinstance(value, str) and value.strip().casefold() in {"system", "developer"}:
                    emit(taint)
                if inherited_taint and normalized in _PRIVILEGED:
                    emit(taint)
                if normalized == "propagate_taint" and inherited_taint and value is not True:
                    emit(taint)
            for candidate in (key, value):
                if isinstance(candidate, str):
                    if (untrusted.scan(candidate) or _BREAKOUT.search(candidate) or _BOUNDARY.search(candidate)
                            or _hidden(candidate) or (inherited_taint and _DIRECTIVE.search(candidate))):
                        emit(taint)
                    if dlp.scan(candidate) or any(dlp.scan(decoded) for decoded in _decoded_candidates(candidate)):
                        emit(secret)
        if _graph_violation(arguments, config):
            emit(graph)
        if correlator is not None and correlator.check_delegation_sensitive(arguments):
            emit(secret)
    except (ValueError, TypeError, RecursionError, OSError):
        emit(privilege)
    return list(flags.values())
