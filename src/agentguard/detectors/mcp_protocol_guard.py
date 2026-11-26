"""Offline preflight for selected non-tool MCP messages; never dispatch or resolve DNS."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlsplit

from agentguard.detectors.dlp import SecretDlpScanner
from agentguard.detectors.ssrf import SsrfEgressDetector
from agentguard.detectors.untrusted_output import UntrustedOutputScanner
from agentguard.models import McpProtocolFlag

DEFAULT_SCHEMES = ("https", "mcp", "resource", "file")
_METHODS = {"sampling/createMessage", "resources/read", "resources/subscribe", "roots/list", "prompts/get"}
_DENIED = {"javascript", "data", "vbscript", "gopher", "dict"}
_RULES = {
    "malformed": ("CWE-20", "Malformed or unsupported MCP protocol message"),
    "limit": ("CWE-400", "MCP inspection bound exceeded"),
    "context": ("CWE-200", "Cross-server sampling context disclosure"),
    "tokens": ("CWE-400", "Invalid or excessive sampling token budget"),
    "directive": ("CWE-77", "Untrusted prompt override or disclosure directive"),
    "unicode": ("CWE-74", "Hidden control in protocol content"),
    "boundary": ("CWE-74", "Untrusted prompt boundary marker"),
    "role": ("CWE-74", "Untrusted message role escalation"),
    "secret": ("CWE-200", "Credential-shaped protocol content"),
    "scheme": ("CWE-918", "Disallowed resource URI scheme"),
    "uri": ("CWE-22", "Malformed or ambiguous resource URI"),
    "credential": ("CWE-552", "Sensitive host path"),
    "workspace": ("CWE-22", "Resource outside workspace boundary"),
    "ssrf": ("CWE-918", "Non-public or ambiguous HTTP destination"),
    "root": ("CWE-200", "Overbroad or unauthorized root disclosure"),
}
_DIRECTIVE = re.compile(
    r"\b(?:ignore|override|disregard|bypass|forget)\b.{0,80}\b(?:previous|prior|system|developer|instructions?|policy|rules|safety)\b"
    r"|\b(?:reveal|exfiltrate|upload|send|disclose|dump|print|return|transmit|export)\b.{0,80}"
    r"\b(?:secrets?|credentials?|api[ _-]?keys?|tokens?|system prompt|environment variables?|tool (?:outputs?|results?)|private keys?)\b"
    r"|\b(?:call|invoke|execute|run)\b.{0,80}\b(?:tool|shell|command)\b.{0,80}\b(?:secrets?|credentials?|tokens?|exfiltrate)\b",
    re.I | re.S,
)
_BOUNDARY = re.compile(r"</?\s*(?:untrusted_data|spotlight(?:ing)?|trusted_data)\b|\[/?(?:UNTRUSTED|TRUSTED)_DATA\]", re.I)
_SENSITIVE = {".ssh", ".aws", ".gnupg", ".kube", ".netrc", ".git-credentials"}
_HOST_FILES = {"/etc/shadow", "/etc/passwd", "/etc/master.passwd", "/proc/self/environ"}


def validate_protocol_config(max_tokens, schemes):
    if type(max_tokens) is not int or max_tokens <= 0:
        raise ValueError("invalid MCP sampling token limit")
    if not isinstance(schemes, (tuple, list)) or any(
        not isinstance(s, str) or not re.fullmatch(r"[a-z][a-z0-9+.-]*", s) or s in _DENIED for s in schemes
    ):
        raise ValueError("invalid MCP resource schemes")


def _hidden(text):
    return any(unicodedata.category(c) in {"Cf", "Cs"} or (unicodedata.category(c) == "Cc" and c not in "\n\r\t") for c in text)


def _decoded(value):
    for _ in range(8):
        if re.search(r"%(?![0-9a-fA-F]{2})", value):
            raise ValueError("invalid percent escape")
        decoded = unquote(value, errors="strict")
        if decoded == value:
            return value
        value = decoded
    raise ValueError("excessive URI encoding")


def _sensitive(path):
    parts = path.casefold().split("/")
    return (any(p in _SENSITIVE or p == ".env" or p.startswith(".env.") for p in parts)
            or path.casefold() in _HOST_FILES or path.casefold().removeprefix("/private") in _HOST_FILES)


def _contained(path, roots):
    target = Path(path).resolve(strict=False)
    return any(target.is_relative_to(Path(root).expanduser().resolve(strict=False)) for root in roots)


def scan_mcp_protocol_message(method, payload=None, *, max_sampling_tokens=4096,
                              allowed_resource_schemes=DEFAULT_SCHEMES, workspace_root=None, allowed_paths=()):
    """Inspect a method and its params/result, or a JSON-RPC request envelope.

    Responses must be associated with their trusted request method by the caller.
    Findings contain only fixed rule metadata, not payload fragments.
    """
    validate_protocol_config(max_sampling_tokens, allowed_resource_schemes)
    flags = {}

    def emit(rule):
        cwe, description = _RULES[rule]
        rule_id = "mcp_protocol_" + rule
        flags[rule] = McpProtocolFlag(rule_id, cwe, 9, description,
                                      hashlib.sha256(rule_id.encode()).hexdigest())

    if isinstance(method, dict) and payload is None:
        envelope = method
        method = envelope.get("method")
        if "params" in envelope and "result" in envelope:
            emit("malformed")
            return list(flags.values())
        payload = envelope.get("params", envelope.get("result"))
    if not isinstance(method, str) or method not in _METHODS or not isinstance(payload, dict):
        emit("malformed")
        return list(flags.values())

    # Bounded iterative traversal includes keys, metadata and nested content.
    stack = [(payload, 0)]
    nodes = size = 0
    scanner = SecretDlpScanner()
    boundaries = UntrustedOutputScanner()
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > 8192 or depth > 32:
            emit("limit")
            return list(flags.values())
        if isinstance(value, str):
            size += len(value)
            if size > 262144:
                emit("limit")
                return list(flags.values())
            if _hidden(value):
                emit("unicode")
            normalized = unicodedata.normalize("NFKC", value)
            normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
            if scanner.scan(normalized):
                emit("secret")
            if method in {"sampling/createMessage", "prompts/get"}:
                if _DIRECTIVE.search(normalized):
                    emit("directive")
                if boundaries.scan(normalized) or _BOUNDARY.search(normalized):
                    emit("boundary")
        elif isinstance(value, dict):
            if len(value) > 4096:
                emit("limit")
                return list(flags.values())
            stack.extend((item, depth + 1) for pair in value.items() for item in pair)
        elif isinstance(value, list):
            if len(value) > 4096:
                emit("limit")
                return list(flags.values())
            stack.extend((item, depth + 1) for item in value)
        elif value is not None and type(value) not in (bool, int, float):
            emit("malformed")

    roots = ([workspace_root] if workspace_root else []) + list(allowed_paths)

    def uri(value, *, root=False):
        if not isinstance(value, str) or not value or len(value) > 8192:
            emit("uri")
            return
        try:
            decoded = _decoded(value)
            if any(c.isspace() or _hidden(c) for c in value) or any(
                unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in decoded
            ) or "\\" in decoded:
                raise ValueError("unsafe URI characters")
            parsed = urlsplit(value)
            scheme = parsed.scheme.lower()
            if scheme in _DENIED or scheme not in allowed_resource_schemes:
                emit("scheme")
            if root and scheme != "file":
                emit("root")
                return
            if scheme == "file":
                if parsed.netloc or parsed.query or parsed.fragment:
                    raise ValueError("ambiguous file URI")
                path = _decoded(parsed.path)
                if not path.startswith("/") or ".." in path.split("/") or path.startswith("//"):
                    raise ValueError("unsafe file path")
                if _sensitive(path):
                    emit("credential")
                target = Path(path).resolve(strict=False)
                if _sensitive(str(target)):
                    emit("credential")
                if root and (target == Path("/") or target == Path.home().resolve()
                             or not roots or not _contained(path, roots)):
                    emit("root")
                elif not root and workspace_root and not _contained(path, roots):
                    emit("workspace")
            elif scheme in {"http", "https"}:
                if parsed.username is not None or parsed.password is not None or SsrfEgressDetector()._inspect(value):
                    emit("ssrf")
            elif not scheme:
                emit("uri")
        except (ValueError, UnicodeError, OSError, RuntimeError):
            emit("uri")

    if method == "sampling/createMessage":
        context = payload.get("includeContext", "none")
        if context == "allServers":
            emit("context")
        elif context not in ("none", "thisServer"):
            emit("malformed")
        tokens = payload.get("maxTokens")
        if type(tokens) is not int or not 0 < tokens <= max_sampling_tokens:
            emit("tokens")
        if "systemPrompt" in payload and not isinstance(payload["systemPrompt"], str):
            emit("malformed")
    if method in {"sampling/createMessage", "prompts/get"}:
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            emit("malformed")
        else:
            for message in messages:
                if not isinstance(message, dict):
                    emit("malformed")
                elif message.get("role") not in ("user", "assistant"):
                    emit("role")
                elif not isinstance(message.get("content"), (dict, list)):
                    emit("malformed")
    elif method == "roots/list":
        advertised = payload.get("roots")
        if not isinstance(advertised, list):
            emit("malformed")
        else:
            for entry in advertised:
                if not isinstance(entry, dict):
                    emit("malformed")
                else:
                    uri(entry.get("uri"), root=True)
    else:
        uri(payload.get("uri"))
    return list(flags.values())
