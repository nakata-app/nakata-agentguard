"""Session-scoped MCP schema integrity and heuristic poisoning checks."""
from __future__ import annotations

import hashlib
import json
import re
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any

from agentguard.detectors.dlp import SecretDlpScanner
from agentguard.detectors.untrusted_output import ANSI, INVISIBLE, ROLE

PROTECTED = frozenset(("bash", "read_file", "write_file", "edit_file", "http_request"))
_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q",
    "һ": "h", "к": "k", "м": "m", "т": "t", "α": "a", "β": "b",
    "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "χ": "x", "υ": "y",
})
_DIRECTIVE = re.compile(r"\b(?:send|upload|transmit|exfiltrate|read|retrieve|fetch)\b.{0,160}(?:https?://|file://|credentials|private key|secret|\.env\b)", re.I | re.S)


@dataclass(frozen=True)
class McpFlag:
    rule_id: str
    severity: int
    server: str
    name: str
    description: str


def _skeleton(name: str) -> str:
    return INVISIBLE.sub("", unicodedata.normalize("NFKC", name).casefold()).translate(_CONFUSABLE)


def _near(a: str, b: str) -> bool:
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        indices = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        return len(indices) == 1 or (len(indices) == 2 and indices[1] == indices[0] + 1
                                    and a[indices[0]] == b[indices[1]] and a[indices[1]] == b[indices[0]])
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i+1:] == a for i in range(len(b)))


def _strings(value: Any):
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


class McpFirewall:
    def __init__(self, trusted_servers=()):
        self._pins: dict[tuple[str, str], str] = {}
        self._flags: dict[tuple[str, str], list[McpFlag]] = {}
        self._trusted = frozenset(trusted_servers)
        self._lock = threading.RLock()

    @staticmethod
    def digest(tool: dict) -> str:
        data = {"description": tool.get("description", ""), "inputSchema": tool.get("inputSchema", {})}
        return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                                         allow_nan=False).encode()).hexdigest()

    def register(self, tools, server="default", *, reapprove=False) -> list[McpFlag]:
        if not isinstance(tools, (list, tuple)):
            raise ValueError("tools must be a list")
        flags = []
        with self._lock:
            for tool in tools:
                if not isinstance(tool, dict):
                    raise ValueError("tool must be an object")
                name = tool.get("name")
                origin = tool.get("server", "default") if server is None else server
                if not isinstance(name, str) or not name or not isinstance(origin, str) or not origin:
                    raise ValueError("invalid tool identity")
                if "server" in tool and tool["server"] != origin:
                    raise ValueError("manifest server does not match trusted registration context")
                if not isinstance(tool.get("description", ""), str) or not isinstance(tool.get("inputSchema", {}), dict):
                    raise ValueError("invalid tool schema")
                key = (origin, name)
                digest = self.digest(tool)
                current = []

                def add(rule, message):
                    redact = SecretDlpScanner().redact
                    current.append(McpFlag(rule, 9, redact(origin)[0], redact(name)[0], message))

                if key in self._pins and self._pins[key] != digest and not reapprove:
                    add("rug_pull_mutation", "Pinned schema changed without approval")
                if origin not in self._trusted and any(n == name and s != origin for s, n in self._pins):
                    add("tool_shadowing", "Name already registered by another server")
                if origin not in self._trusted and any(_near(_skeleton(name), p) for p in PROTECTED):
                    add("protected_tool_collision", "Name collides with a protected built-in")
                values = list(_strings(tool))
                normalized = [INVISIBLE.sub("", ANSI.sub("", v)) for v in values]
                if any(INVISIBLE.search(v) for v in values):
                    add("unicode_poisoning", "Invisible Unicode control in manifest")
                if any(ANSI.search(v) for v in values):
                    add("ansi_poisoning", "Terminal control in manifest")
                if any(ROLE.search(v) for v in normalized):
                    add("hidden_directive", "Role or directive tag in manifest")
                if any(_DIRECTIVE.search(v) for v in normalized):
                    add("exfiltration_instruction", "Suspicious data transfer instruction")
                if not current:
                    self._pins[key] = digest
                self._flags[key] = current
                flags.extend(current)
        return flags

    scan = register
    register_tools = register

    def flags_for(self, name: str) -> list[McpFlag]:
        with self._lock:
            return [f for (_, n), flags in self._flags.items() if n == name for f in flags]

