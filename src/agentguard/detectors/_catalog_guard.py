"""Shared declarative catalog evaluator for AgentGuard pre-dispatch detectors."""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
from functools import cache, lru_cache
from pathlib import Path

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS

_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src", "kubeconfig"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec", "hcl"}
_CATALOG_PATH = Path(__file__).with_name("policy_catalog.json")


def _exe_name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


@lru_cache(maxsize=1)
def _load_catalog() -> dict:
    return json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))


@cache
def _compiled_domain(domain: str) -> dict:
    spec = _load_catalog()["domains"][domain]
    return {
        "programs": frozenset(spec["programs"]),
        "tool_aliases": {k: tuple(v) for k, v in spec.get("tool_aliases", {}).items()},
        "rules": {rid: (meta["cwe"], meta["description"]) for rid, meta in spec["rules"].items()},
        "paths": [(re.compile(r["pattern"], re.I), r["rule_id"]) for r in spec["paths"]],
        "env_vars": [(re.compile(r["pattern"], re.I), r["rule_id"]) for r in spec["env_vars"]],
        "content": [(re.compile(r["pattern"], re.I), r["rule_id"]) for r in spec["content"]],
        "commands": [
            {
                "tools": frozenset(c["tools"]),
                "p0_in": frozenset(c["p0_in"]) if "p0_in" in c else None,
                "p1_in": frozenset(c["p1_in"]) if "p1_in" in c else None,
                "p2_in": frozenset(c["p2_in"]) if "p2_in" in c else None,
                "any_in_low": tuple(c["any_in_low"]) if "any_in_low" in c else None,
                "any_ends_with": tuple(c["any_ends_with"]) if "any_ends_with" in c else None,
                "joined_includes_any": tuple(c["joined_includes_any"]) if "joined_includes_any" in c else None,
                "joined_regex": re.compile(c["joined_regex"]) if "joined_regex" in c else None,
                "joined_regex_all": tuple(re.compile(p) for p in c.get("joined_regex_all", ())),
                "rule_id": c["rule_id"],
            }
            for c in spec["commands"]
        ],
    }


def _match_path(compiled: dict, value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    for regex, rule_id in compiled["paths"]:
        if regex.search(path):
            return rule_id
    return None


def _matches_cmd_rule(rule: dict, name: str, p0: str, p1: str, p2: str, low: list[str], low_joined: str) -> bool:
    if "*" not in rule["tools"] and name not in rule["tools"]:
        return False
    if rule["p0_in"] is not None and p0 not in rule["p0_in"]:
        return False
    if rule["p1_in"] is not None and p1 not in rule["p1_in"]:
        return False
    if rule["p2_in"] is not None and p2 not in rule["p2_in"]:
        return False
    if rule["any_in_low"] is not None and not any(w in low for w in rule["any_in_low"]):
        return False
    if rule["any_ends_with"] is not None and not any(a.endswith(rule["any_ends_with"]) for a in low):
        return False
    if rule["joined_includes_any"] is not None and not any(sub in low_joined for sub in rule["joined_includes_any"]):
        return False
    if rule["joined_regex"] is not None and not rule["joined_regex"].search(low_joined):
        return False
    if rule["joined_regex_all"] and not all(rx.search(low_joined) for rx in rule["joined_regex_all"]):
        return False
    return True


def _inspect_segment(compiled: dict, tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            for regex, rule_id in compiled["env_vars"]:
                if regex.search(head):
                    found.add(rule_id)
            tokens = tokens[1:]
        elif _exe_name(head) in _WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                tokens = tokens[1:]
        else:
            break
    if not tokens:
        return

    name, args = _exe_name(tokens[0]), tokens[1:]
    alias = compiled["tool_aliases"].get(name)
    if alias and args and _exe_name(args[0]) == alias[0]:
        name, args = alias[1], args[1:]
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect_tokens(compiled, _tokens(args[i + 1]), found, depth + 1)
                break
        return

    if name not in {"echo", "printf"}:
        for value in args:
            target = value.split("=", 1)[-1].lstrip("<>|")
            hit = _match_path(compiled, target)
            if hit:
                found.add(hit)

    low = [v.lower() for v in args]
    pos = [v for v in low if not v.startswith("-")]
    p0 = pos[0] if pos else ""
    p1 = pos[1] if len(pos) > 1 else ""
    p2 = pos[2] if len(pos) > 2 else ""
    low_joined = " ".join(low)

    for rule in compiled["commands"]:
        if _matches_cmd_rule(rule, name, p0, p1, p2, low, low_joined):
            found.add(rule["rule_id"])


def _inspect_tokens(compiled: dict, tokens: list[str], found: set[str], depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("command nesting limit")
    segment: list[str] = []
    for token in [*tokens, ";"]:
        if token in _SEPS:
            if segment:
                _inspect_segment(compiled, segment, found, depth)
            segment = []
        else:
            segment.append(token)


def _walk_structured(compiled: dict, arguments: dict, found: set[str]) -> None:
    stack: list = [arguments]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if id(item) in seen or len(seen) >= 4096:
            raise ValueError("argument limit")
        seen.add(id(item))
        if isinstance(item, dict):
            for raw_key, value in item.items():
                key = str(raw_key).lower()
                if isinstance(value, (dict, list, tuple)):
                    stack.append(value)
                elif isinstance(value, str):
                    if key in _PATH_KEYS:
                        hit = _match_path(compiled, value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        for regex, rule_id in compiled["content"]:
                            if regex.search(value):
                                found.add(rule_id)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_catalog_call(domain: str, flag_cls, tool_name, arguments, *, session_tainted=False):
    """Evaluate a tool invocation against a compiled declarative domain catalog."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    compiled = _compiled_domain(domain)
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail in compiled["programs"]
    found: set[str] = set()
    try:
        _walk_structured(compiled, arguments, found)
        if direct:
            extra: list[str] = []
            for key in ("action", "subcommand", "flags", "options", "target"):
                value = arguments.get(key)
                if isinstance(value, str):
                    extra.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    extra.extend(value)
            if extra or not any(key in arguments for key in ("command", "argv", "args", "arguments")):
                _inspect_tokens(compiled, [tail, *extra], found)
        if direct or _COMMAND_TOOLS.search(tool_name):
            for tokens, raw in _commands(arguments):
                if direct and (not tokens or _exe_name(tokens[0]) != tail):
                    tokens = [tail, *tokens]
                _inspect_tokens(compiled, tokens, found)
                if "\n" in raw and not isinstance(arguments.get("argv"), (list, tuple)):
                    for line in raw.splitlines():
                        _inspect_tokens(compiled, _tokens(line), found)
    except (ValueError, TypeError, RecursionError):
        if direct or _COMMAND_TOOLS.search(tool_name):
            found.update(compiled["rules"])
    if not found:
        return []
    results = []
    for rule_id in sorted(found):
        cwe, desc = compiled["rules"][rule_id]
        fp = hashlib.sha256(f"{rule_id}:{tail}:{bool(session_tainted)}".encode()).hexdigest()
        results.append(flag_cls(rule_id=rule_id, cwe=cwe, severity=10, description=desc, fingerprint=fp))
    return results
