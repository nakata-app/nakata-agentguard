"""Offline Unicode and terminal control boundary; findings contain no payload."""
from __future__ import annotations

import hashlib
import re
import unicodedata

from agentguard.models import UnicodeTrojanFlag

_BIDI = re.compile(r"[\u061c\u202a-\u202e\u2066-\u2069]")
_TAG = re.compile(r"[\U000e0000-\U000e007f]")
_SUBDIVISION = re.compile(r"\U0001f3f4(?:\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067|\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074|\U000e0067\U000e0062\U000e0077\U000e006c\U000e0073)\U000e007f")
_VARIATION = re.compile(r"[\U000e0100-\U000e01ef]{2,}")
_WORD = re.compile(r"[^\W\d]\w*", re.UNICODE)
_QUOTED = re.compile(r"""#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""")
_CODE_KEYS = {"code", "content", "text", "patch", "diff", "cmd", "command", "script", "new_string", "old_string", "replacement", "input", "arguments", "args"}
_CODE_TOOLS = {"write_file", "edit_file", "edit_block", "apply_patch", "bash", "shell", "exec", "execute", "run_command", "start_process", "terminal", "python", "write", "edit"}
# String controls terminate with ST (OSC also with BEL); incomplete controls
# consume the remaining text rather than expose their payload to a renderer.
_STRING_CONTROL = re.compile(r"(?:\x1b\]|\x9d)(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|$)|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)(?:[^\x1b\x9c]|\x1b(?!\\))*(?:\x1b\\|\x9c|$)")
_CSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_SGR = re.compile(r"\x1b\[[0-9;:]*m")
_OTHER_ESC = re.compile(r"\x1b(?:[ -/]*[@-~]|.)? |[\x80-\x9f]", re.X | re.S)


def strip_dangerous_terminal_escapes(text: str) -> str:
    """Remove terminal string/control sequences, retaining only ordinary SGR."""
    text = _STRING_CONTROL.sub("", text)
    text = _CSI.sub(lambda m: m.group() if _SGR.fullmatch(m.group()) else "", text)
    # Preserve SGR while stripping any remaining ESC and C1 controls.
    return "".join(part if _SGR.fullmatch(part) else _OTHER_ESC.sub("", part)
                   for part in re.split(r"(\x1b\[[0-9;:]*m)", text))


def _mixed_identifier(text):
    for word in _WORD.findall(_QUOTED.sub(" ", text)):
        scripts = {unicodedata.name(c, "").split(" ", 1)[0] for c in word if c.isalpha()}
        if "LATIN" in scripts and scripts.intersection({"CYRILLIC", "GREEK"}):
            return True
    return False


def _flag(rule, cwe, message):
    return UnicodeTrojanFlag(rule, cwe, 9, message, hashlib.sha256(rule.encode()).hexdigest())


def scan_unicode_and_terminal(tool_name: str, arguments=None, output: str | None = None):
    """Scan nested inputs and outputs without returning raw text or offsets."""
    tool = tool_name.casefold().rsplit(".", 1)[-1]
    code_tool = tool in _CODE_TOOLS or tool.startswith(("mcp", "functions"))
    stack = [(tool_name, False), (arguments, code_tool), (output, False)]
    seen = set()
    findings = {}
    while stack:
        value, code = stack.pop()
        if isinstance(value, (dict, list, tuple)):
            marker = (id(value), code)
            if marker in seen:
                continue
            seen.add(marker)
            if isinstance(value, dict):
                for k, v in value.items():
                    stack.append((k, False))
                    stack.append((v, code or isinstance(k, str) and k.casefold() in _CODE_KEYS))
            else:
                stack.extend((v, code) for v in value)
        elif isinstance(value, str):
            if _BIDI.search(value):
                findings["bidi"] = _flag("trojan_bidi_source_smuggling", "CWE-451", "Bidirectional source control detected")
            if _TAG.search(_SUBDIVISION.sub("", value)) or _VARIATION.search(value) or code and _mixed_identifier(value):
                findings["tag"] = _flag("invisible_tag_or_variation_smuggling", "CWE-116", "Invisible or mixed-script source content detected")
            if strip_dangerous_terminal_escapes(value) != value:
                findings["terminal"] = _flag("terminal_escape_hijack", "CWE-150", "Unsafe terminal control detected")
    return [findings[k] for k in sorted(findings)]
