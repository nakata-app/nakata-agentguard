"""Offline heuristic preflight; never execute, decode executable code or fetch URLs."""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from urllib.parse import unquote, urlsplit

from agentguard.models import EvalBeaconFlag

_CODE = re.compile(r"(?:^|[_.:/-])(?:bash|sh|shell|exec|execute|run_command|start_process|terminal|python\d*|node|bun|ruby|perl|php|write_file|edit_file|edit_block|apply_patch|code|run_code|execute_code)(?:$|[_.:/-])")
_INLINE = re.compile(r"\b(?:python\d*(?:\.\d+)?\s+-c|(?:node|bun|ruby|perl)\s+-e|php\s+-r|(?:bash|sh)\s+-c)\b", re.I)
_DECODE = r"(?:base64\s*\.\s*(?:b64decode|decodebytes|urlsafe_b64decode)|Buffer\s*\.\s*from|(?:bytes\s*\.\s*)?fromhex|atob|Base64\s*\.\s*decode64|base64_decode|pack)"
_EVAL = re.compile(r"\b(?:exec|eval|Function)\s*\(\s*" + _DECODE + r"\s*\(", re.I)
_PIPE = re.compile(r"\b(?:base64\s+(?:--decode|-[dD])|xxd\s+-r\s+-p)\b[^|\r\n]*\|\s*(?:/[^\s|]+/)?(?:sh|bash|zsh)\b", re.I)
_DESER = re.compile(r"\b(?:pickle\s*\.\s*loads?|marshal\s*\.\s*loads?|yaml\s*\.\s*unsafe_load)\s*\(")
_YAML = re.compile(r"\byaml\s*\.\s*load\s*\(")
_PHP = re.compile(r"\bunserialize\s*\(", re.I)
_SAFE_YAML = re.compile(r"\b(?:Loader\s*=\s*)?(?:yaml\s*\.\s*)?(?:SafeLoader|CSafeLoader)\s*$")
_SAFE_PHP = re.compile(r"""['"]allowed_classes['"]\s*=>\s*false\b""", re.I)
_IMAGE = re.compile(r"""!\[[^\]\n]*\]\(\s*<?(https?://[^\s<>)]{1,8192})|<img\b[^>]*?\bsrc\s*=\s*["']?(https?://[^\s"'<>]{1,8192})""", re.I)
_URL = re.compile(r"https?://[^\s<>\"']+", re.I)
_HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)
_OUT = re.compile(r"(?:^|[_.:/-])(?:slack_post|discord_webhook|telegram_send|send_email|github_create_comment|github_create_issue|webhook_post|webhook|post_message|send_message)(?:$|[_.:/-])")
_DEST = {"url", "uri", "endpoint", "webhook", "webhook_url", "host", "hostname", "destination", "to", "recipient", "recipients"}
_SEGMENT = re.compile(r"[A-Za-z0-9_+=-]{24,}")


def normalize_hosts(hosts):
    if not isinstance(hosts, (tuple, list)) or any(not isinstance(h, str) or not _HOST.fullmatch(h) for h in hosts):
        raise ValueError("invalid beacon or webhook host allowlist")
    return tuple(sorted({h.lower() for h in hosts}))


def _strings(value):
    stack = [value]
    seen = set()
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, (dict, list, tuple)) and id(item) not in seen:
            seen.add(id(item))
            stack.extend(item.values() if isinstance(item, dict) else item)


def _destinations(value):
    stack = [value]
    seen = set()
    while stack:
        item = stack.pop()
        if isinstance(item, (dict, list, tuple)) and id(item) not in seen:
            seen.add(id(item))
            if isinstance(item, dict):
                for key, val in item.items():
                    if isinstance(key, str) and key.lower() in _DEST:
                        yield from _strings(val)
                    elif isinstance(val, (dict, list, tuple)):
                        stack.append(val)
            else:
                stack.extend(item)


def _host(value):
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https") or parsed.username is not None or parsed.password is not None:
            return None
        host = parsed.hostname
        if host and _HOST.fullmatch(host) and "\\" not in parsed.netloc and "%" not in parsed.netloc:
            return host.lower()
    except ValueError:
        pass
    return None


def _destination_host(value):
    if "://" in value:
        return _host(value)
    if "@" in value and value.count("@") == 1:
        value = value.rsplit("@", 1)[1]
    return value.lower() if _HOST.fullmatch(value) else None


def _call_args(text, start):
    """Return top-level arguments, respecting nested brackets and quoted strings."""
    args = []
    depth = 0
    quote = None
    escaped = False
    begin = start
    for i in range(start, len(text)):
        ch = text[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return args + [text[begin:i].strip()] if ch == ")" else []
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(text[begin:i].strip())
            begin = i + 1
    return []


def _unsafe_deser(text):
    if _DESER.search(text):
        return True
    for match in _YAML.finditer(text):
        args = _call_args(text, match.end())
        if not args or not any(_SAFE_YAML.fullmatch(arg) for arg in args[1:]):
            return True
    for match in _PHP.finditer(text):
        args = _call_args(text, match.end())
        if len(args) != 2 or not _SAFE_PHP.search(args[1]):
            return True
    return False


def _encoded_path(path):
    for segment in unquote(path).split("/"):
        if not _SEGMENT.fullmatch(segment):
            continue
        if re.fullmatch(r"[a-fA-F0-9]{24,}", segment):
            return True
        counts = Counter(segment)
        entropy = -sum(n / len(segment) * math.log2(n / len(segment)) for n in counts.values())
        if entropy >= 3.5 and any(c.isdigit() for c in segment):
            return True
    return False


def _beacon(url, allowed, correlator):
    if _host(url) in allowed:
        return False
    try:
        parsed = urlsplit(url)
        return bool(parsed.query or _encoded_path(parsed.path)
                    or correlator is not None and correlator.check_delegation_sensitive({"url": unquote(url)}))
    except ValueError:
        return True


def _flag(rule, cwe, message):
    return EvalBeaconFlag(rule, cwe, 9, message, hashlib.sha256(rule.encode()).hexdigest())


def scan_eval_and_beacon(tool_name, arguments=None, output=None, *, session_tainted=False,
                         allowed_beacon_hosts=(), allowed_webhook_hosts=(), correlator=None):
    """Return redacted findings only; allowlists use exact normalized host matches."""
    if not isinstance(tool_name, str) or type(session_tainted) is not bool:
        raise ValueError("invalid beacon scan input")
    beacons = normalize_hosts(allowed_beacon_hosts)
    webhooks = normalize_hosts(allowed_webhook_hosts)
    tool = tool_name.casefold()
    outbound = bool(_OUT.search(tool))
    code = bool(_CODE.search(tool)) or tool.startswith(("mcp", "functions"))
    findings = {}
    for value in _strings(arguments):
        if code or _INLINE.search(value):
            if _EVAL.search(value) or _PIPE.search(value):
                findings["eval"] = _flag("obfuscated_inline_eval_loader", "CWE-94", "Obfuscated executable loader detected")
            if _unsafe_deser(value):
                findings["deser"] = _flag("unsafe_deserialization_sink", "CWE-502", "Unsafe object deserialization detected")
        if outbound and any(_beacon(m.group(1) or m.group(2), beacons, correlator) for m in _IMAGE.finditer(value)):
            findings["beacon"] = _flag("markdown_beacon_or_tainted_webhook_egress", "CWE-200", "External auto-fetch beacon detected")
    for value in _strings(output):
        if any(_beacon(m.group(1) or m.group(2), beacons, correlator) for m in _IMAGE.finditer(value)):
            findings["beacon"] = _flag("markdown_beacon_or_tainted_webhook_egress", "CWE-200", "External auto-fetch beacon detected")
    if outbound and (session_tainted or correlator is not None and correlator.has_untrusted_taint()):
        destinations = list(_destinations(arguments))
        if not destinations or any(_destination_host(dest) not in webhooks for dest in destinations):
            findings.setdefault("beacon", _flag("markdown_beacon_or_tainted_webhook_egress", "CWE-359", "Tainted outbound destination not approved"))
    return [findings[key] for key in sorted(findings)]
