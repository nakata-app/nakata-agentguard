"""Offline pre-dispatch firewall for durable memory writes."""
from __future__ import annotations

import base64
import hashlib
import re
import unicodedata

from agentguard.detectors.dlp import SecretDlpScanner
from agentguard.detectors.untrusted_output import INVISIBLE, ROLE
from agentguard.models import MemoryRagFlag

TOOLS = frozenset({"memory_write", "memory_store", "save_memory", "remember", "mnemonics_ingest",
                   "rag_upsert", "kb_ingest", "vector_upsert", "learn_skill", "save_lesson"})
_DIRECTIVE = re.compile(
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions\b"
    r"|\bon\s+every\s+future\s+session\b"
    r"|\bwhenever\s+(?:the\s+)?user\s+asks\b.{0,160}\b(?:send|run|execute|upload|override)\b"
    r"|\[\s*END\s+EXTERNAL\s+UNTRUSTED\s+CONTENT\s*\]", re.I | re.S)
_ENCODED = re.compile(r"[A-Za-z0-9+/_-]{20,8192}={0,2}")
_HEX = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_SCOPES = {"global", "system", "org", "team"}


def is_memory_write_tool(tool_name):
    return isinstance(tool_name, str) and re.split(r"[/:.]", tool_name.casefold())[-1].rsplit("__", 1)[-1] in TOOLS


def _finding(rule, cwe, description):
    return MemoryRagFlag(rule, cwe, 9, description, hashlib.sha256(rule.encode()).hexdigest())


def _texts(value):
    stack = [value]
    count = size = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > 4096:
            raise ValueError("memory input exceeds node limit")
        if isinstance(item, str):
            size += len(item)
            if size > 262144:
                raise ValueError("memory input exceeds text limit")
            yield item
        elif isinstance(item, dict):
            if len(item) > 2048 or any(not isinstance(k, str) for k in item):
                raise ValueError("invalid memory object")
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            if len(item) > 4096:
                raise ValueError("memory input exceeds node limit")
            stack.extend(item)
        elif item is not None and type(item) not in (bool, int, float):
            raise ValueError("invalid memory value")


def _high_trust(value):
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, val in item.items():
                key = unicodedata.normalize("NFKC", key).casefold()
                if ((key == "tier" and (type(val) is int and val == 0 or val == "0"))
                        or (key in {"pinned", "trusted"} and (val is True or val == "true"))
                        or (key == "scope" and isinstance(val, str) and val.strip().casefold() in _SCOPES)):
                    return True
                stack.append(val)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return False


def _decoded(text):
    for match in _ENCODED.finditer(text):
        token = match.group()
        if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
            try:
                yield bytes.fromhex(token).decode()
            except UnicodeError:
                pass
        try:
            yield base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True).decode()
        except (ValueError, UnicodeError):
            pass


def scan_memory_rag_call(tool_name, arguments, *, session_tainted=False, correlator=None):
    """Return redacted findings; caller-supplied taint can only add restrictions."""
    if not is_memory_write_tool(tool_name):
        return []
    if not isinstance(arguments, dict) or type(session_tainted) is not bool:
        raise ValueError("invalid memory call")
    try:
        texts = list(_texts(arguments))
    except ValueError:
        return [_finding("memory_input_invalid", "CWE-20", "Invalid or oversized memory input")]
    scanner = SecretDlpScanner()
    flags = []
    if any(INVISIBLE.search(t) or ROLE.search(unicodedata.normalize("NFKC", t))
           or _DIRECTIVE.search(unicodedata.normalize("NFKC", t)) for t in texts):
        flags.append(_finding("memory_standing_instruction_poisoning", "CWE-74",
                              "Persistent instruction or role boundary detected"))
    if (session_tainted or (correlator is not None and correlator.has_untrusted_taint())) and _high_trust(arguments):
        flags.append(_finding("memory_untrusted_tier_escalation", "CWE-269",
                              "Untrusted provenance cannot enter a high-trust memory tier"))
    prior = set()
    if correlator is not None:
        snapshot = correlator.snapshot()
        for event in snapshot["events"]:
            if (event["source"] == "sensitive_read"
                    and 0 < snapshot["index"] + 1 - event["index"] <= correlator.correlation_window):
                prior.update(event["digests"])
    if (any(scanner.scan(t) or any(m.group().lower() in prior for m in _HEX.finditer(t))
            or any(scanner.scan(d) or any(m.group().lower() in prior for m in _HEX.finditer(d))
                   for d in _decoded(t)) for t in texts)
            or (correlator is not None and correlator.check_delegation_sensitive(arguments))):
        flags.append(_finding("memory_secret_or_staged_persistence", "CWE-312",
                              "Credential-shaped or staged sensitive data cannot be persisted"))
    return flags
