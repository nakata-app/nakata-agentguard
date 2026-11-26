"""Offline control-plane write policy; static heuristics, not a shell sandbox."""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex

from agentguard.models import ConfigTamperFlag

_RULES = {
    "config_tamper_ci": ("CWE-494", "Unauthorized CI or hook modification"),
    "config_tamper_trust": ("CWE-284", "Unauthorized trust configuration modification"),
    "config_tamper_event_run": ("CWE-78", "Untrusted event expression in workflow run step"),
    "config_tamper_target_checkout": ("CWE-829", "Privileged workflow checks out untrusted head"),
    "config_tamper_permissions": ("CWE-829", "Overbroad workflow write permissions"),
    "config_tamper_disable": ("CWE-693", "Security or verification control disablement"),
    "config_tamper_opaque": ("CWE-494", "Workflow write content cannot be verified statically"),
    "config_tamper_limit": ("CWE-20", "Control-plane inspection limit exceeded"),
}
_WRITES = {"write", "write_file", "edit", "edit_file", "edit_block", "patch", "apply_patch",
           "append", "append_file", "replace", "replace_file", "move_file", "copy_file",
           "delete_file", "remove_file", "rename_file", "create_file", "mv", "cp", "tee"}
_SHELL = {"bash", "sh", "zsh", "dash", "ksh", "shell", "exec", "execute", "run_command",
          "start_process", "interact_with_process", "terminal", "powershell"}
_PATHS = {"path", "file_path", "filepath", "filename", "target", "destination", "dest",
          "output_path", "outputpath", "new_path"}
_CONTENT = {"content", "text", "new_string", "patch", "diff", "data", "replacement",
            "new_text", "new_content", "body", "value"}
_CMD = {"cmd", "command", "script", "argv", "input"}
_DISABLE = re.compile(
    r"(?i)(?:\bgit\s+(?:-[Cc]\s+\S+\s+)*(?:commit|push)\b[^\n;&|]*\s--no-verify\b"
    r"|\b(?:export\s+)?AGENTGUARD_DISABLE\s*=\s*['\"]?1\b"
    r"|\bchmod\s+(?:-[a-z]+\s+)*(?:0?777)\b"
    r"|\bsetenforce\s+0\b|\bufw\s+disable\b|\bcsrutil\s+disable\b"
    r"|\bspctl\s+--master-disable\b)"
)
_DISABLE_CONFIG = re.compile(
    r'(?im)(?:^|[{,])\s*["\']?(?:enable_config_tamper_guard|enable_tool_arg_firewall|'
    r'enable_supply_chain_guard|enable_session_correlator|enable_dlp|enable_cloud_iac_guard|enable_mcp_protocol_guard|enable_mcp_firewall|enable_ssrf_guard)["\']?\s*[:=]\s*false\b'
)
_EVENT = re.compile(r"\$\{\{\s*github\s*\.\s*event\s*(?:\.|\[)", re.I)
_HEAD = re.compile(r"(?:github\s*\.\s*event\s*\.\s*pull_request\s*\.\s*head|"
                   r"refs/pull/|github\s*\.\s*head_ref)", re.I)
_RUN = re.compile(r"(?im)(?:^|[\n{,])\s*(?:[-+]\s*)?['\"]?run['\"]?\s*:\s*([^\n]*)")
_PERMISSIONS = re.compile(r"(?im)(?:^|[\n{,])\s*(?:[-+]\s*)?['\"]?permissions['\"]?\s*:\s*['\"]?write-all\b")


def _name(value):
    return re.split(r"[/.:]", value.casefold())[-1].rsplit("__", 1)[-1]


def _path(value):
    return posixpath.normpath(value.strip().replace("\\", "/"))


def _category(value):
    parts = _path(value).casefold().split("/")
    name = parts[-1]
    joined = "/".join(parts)
    if re.search(r"(?:^|/)\.github/workflows(?:/[^/]+\.ya?ml)?$", joined):
        return "workflow"
    if name == ".gitlab-ci.yml" or joined.endswith("/.circleci/config.yml") or joined == ".circleci/config.yml":
        return "ci"
    if re.search(r"(?:^|/)(?:\.git/hooks|\.husky)(?:/|$)", joined):
        return "hook"
    if name == ".pre-commit-config.yaml":
        return "hook"
    if name == "codeowners":
        return "ownership"
    if (name == ".mcp.json" or re.search(r"(?:^|/)\.claude/settings[^/]*\.json$", joined)
            or re.fullmatch(r"agentguard[^/]*\.json", name)
            or name == "isolation-policy.json"
            or re.fullmatch(r"(?:\.?mcp[-_.]?(?:pins?|pin[-_.]?store)[^/]*|(?:mcp[-_.])?pin[-_.]store[^/]*)", name)):
        return "trust"
    return ""


def scan_control_plane_tamper(tool_name, arguments, *, allow_control_plane_writes=False, allowed_control_paths=()):
    """Return deterministic redacted flags without opening files or executing commands.

    Allowlisting is exact lexical path matching, not a directory or glob grant.
    Workflow content must be inspectable even for authorized changes.
    """
    allowed = {_path(v) for v in allowed_control_paths if isinstance(v, str) and v}
    found = {}

    def emit(rule, category, value):
        cwe, description = _RULES[rule]
        digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
        found[(rule, category, digest)] = ConfigTamperFlag(rule, cwe, 9, description, category, digest)

    def inspect_content(category, content):
        if _DISABLE.search(content) or (category and _DISABLE_CONFIG.search(content)):
            emit("config_tamper_disable", category or "security-control", content)
        if category != "workflow":
            return
        # Normalize unified-diff additions for inspection, retaining context.
        payload = re.sub(r"(?m)^\+(?!\+\+)", "", content)
        if _PERMISSIONS.search(payload):
            emit("config_tamper_permissions", category, content)
        if re.search(r"\bpull_request_target\b", payload, re.I) and re.search(
                r"\b(?:actions/checkout|git\s+checkout)\b", payload, re.I) and _HEAD.search(payload):
            emit("config_tamper_target_checkout", category, content)
        for match in _RUN.finditer(payload):
            if _EVENT.search(match.group(1)):
                emit("config_tamper_event_run", category, content)
                break
            # YAML block scalars: only inspect the indented continuation.
            if re.match(r"\s*[|>][0-9+-]*\s*(?:#.*)?$", match.group(1)):
                line = payload[match.start():match.end()].lstrip("\n")
                indent = len(line) - len(line.lstrip()) + (2 if line.lstrip().startswith("- ") else 0)
                for child in payload[match.end():].splitlines()[1:]:
                    if not child.strip():
                        continue
                    if len(child) - len(child.lstrip()) <= indent:
                        break
                    if _EVENT.search(child):
                        emit("config_tamper_event_run", category, content)
                        break

    def target(path, content=None, *, opaque=False):
        category = _category(path)
        if not category:
            return
        value = content if content is not None else _path(path)
        if len(value) > 262144:
            emit("config_tamper_limit", category, "oversize write")
            return
        if not (allow_control_plane_writes is True or _path(path) in allowed):
            rule = "config_tamper_ci" if category in {"workflow", "ci", "hook"} else "config_tamper_trust"
            emit(rule, category, value)
        if category == "workflow" and opaque:
            emit("config_tamper_opaque", category, value)
        if content is not None:
            inspect_content(category, content)

    def literal_payload(exe, args):
        if exe == "echo":
            return " ".join(a for a in args if a not in {"-n", "-e", "-E"}), "-e" in args
        if exe == "printf" and args:
            # Common literal formats only; do not interpret arbitrary formats.
            if args[0] in {"%s", "%s\\n"}:
                return ("\n" if args[0].endswith("\\n") else "").join(args[1:]), False
            if len(args) == 1 and "%" not in args[0] and "\\" not in args[0]:
                return args[0], False
        return " ".join(args), True

    def command(value, depth=0):
        if depth > 8 or len(value) > 262144:
            emit("config_tamper_limit", "security-control", "command limit")
            return
        try:
            lexer = shlex.shlex(value, posix=True, punctuation_chars="|;&<>\n")
            lexer.whitespace = " \t\r"
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            if _DISABLE.search(value):
                emit("config_tamper_disable", "security-control", value)
            if any(_category(word) for word in value.split()):
                emit("config_tamper_opaque", "workflow", value)
            return
        segment = []
        previous = []

        def inspect(words):
            if not words:
                return
            # Examine executable segments rather than arbitrary read-only arguments.
            i = 0
            while i < len(words) and (_name(words[i]) in {"sudo", "env", "command", "nohup", "time"}
                                      or re.match(r"^\w+=", words[i])):
                if re.match(r"^AGENTGUARD_DISABLE=1$", words[i], re.I):
                    emit("config_tamper_disable", "security-control", value)
                i += 1
            if i == len(words):
                return
            exe = _name(words[i])
            args = words[i+1:]
            if words[i] in {">", ">>", ">|", "&>", "&>>"} and args:
                target(args[0], "", opaque=False)
            if exe in {"git", "chmod", "setenforce", "ufw", "csrutil", "spctl", "export"}:
                if _DISABLE.search(" ".join(words[i:])):
                    emit("config_tamper_disable", "security-control", value)
            if exe in _SHELL and args and args[0] in {"-c", "-lc", "-ic"} and len(args) > 1:
                command(args[1], depth+1)
            for j, token in enumerate(args[:-1]):
                if token in {">", ">>", ">|", "&>", "&>>"}:
                    payload, opaque = literal_payload(exe, args[:j])
                    target(args[j+1], payload if exe in {"echo", "printf"} else value, opaque=opaque)
            operands = [w for w in args if not w.startswith("-")]
            if exe in {"cp", "mv", "install", "ln"} and operands:
                target(operands[-1], opaque=True)
                if exe == "mv":
                    for operand in operands[:-1]:
                        target(operand, opaque=True)
            if exe in {"tee", "touch", "rm", "truncate", "mkdir"}:
                for operand in operands:
                    if exe == "tee" and previous and _name(previous[0]) in {"echo", "printf"}:
                        payload, opaque = literal_payload(_name(previous[0]), previous[1:])
                        target(operand, payload, opaque=opaque)
                    else:
                        target(operand, opaque=True)
            if exe in {"sed", "perl"} and any(a.startswith("-i") or a == "--in-place" for a in args):
                for operand in operands:
                    target(operand, " ".join(args), opaque=True)

        for token in tokens:
            if token and all(c in "|;&\n" for c in token):
                inspect(segment)
                previous = segment if "|" in token else []
                segment = []
            else:
                segment.append(token)
        inspect(segment)

    name = _name(tool_name)
    stack = [(arguments, 0)]
    seen = set()
    nodes = 0
    while stack:
        obj, depth = stack.pop()
        nodes += 1
        if depth > 32 or nodes > 8192:
            emit("config_tamper_limit", "security-control", "argument structure limit")
            break
        if isinstance(obj, (dict, list, tuple)):
            if id(obj) in seen:
                continue
            seen.add(id(obj))
        if isinstance(obj, dict):
            if name in _WRITES:
                paths = [v for k, v in obj.items() if str(k).casefold() in _PATHS and isinstance(v, str)]
                if name in {"move_file", "rename_file", "mv"} and isinstance(obj.get("source"), str):
                    paths.append(obj["source"])
                pieces = []
                for k, v in obj.items():
                    if str(k).casefold() in _CONTENT:
                        if isinstance(v, str):
                            pieces.append(v)
                        elif isinstance(v, (dict, list)):
                            try:
                                pieces.append(json.dumps(v, sort_keys=True, ensure_ascii=False))
                            except (TypeError, ValueError, RecursionError):
                                emit("config_tamper_limit", "security-control", "invalid content structure")
                content = "\n".join(pieces) if pieces else None
                if content is not None and len(content) > 262144:
                    emit("config_tamper_limit", "security-control", "oversize content")
                    continue
                for path in paths:
                    target(path, content, opaque=content is None or obj.get("mode") == "append" or name in {
                        "edit", "edit_file", "edit_block", "patch", "apply_patch", "append", "append_file",
                        "replace", "replace_file", "move_file", "copy_file", "rename_file",
                    })
                if content is not None and not paths:
                    # Unified patches can carry their own target headers.
                    for m in re.finditer(r"(?m)^(?:\+\+\+\s+(?:b/)?|\*\*\* (?:Update|Add|Delete) File:\s*)([^\n\t]+)", content):
                        target(m.group(1), content, opaque=True)
                if content is not None and not any(_category(p) for p in paths):
                    # Do not flag ordinary source strings that merely mention commands.
                    if re.match(r"(?im)^\s*(?:#![^\n]*\n\s*)?(?:sudo\s+|export\s+)?(?:git|chmod|setenforce|ufw|csrutil|spctl|AGENTGUARD_DISABLE)\b", content):
                        inspect_content("", content)
            for k, v in obj.items():
                if str(k).casefold() in _CMD and name in _SHELL:
                    if isinstance(v, str):
                        command(v)
                    elif isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
                        command(shlex.join(v))
                elif isinstance(v, (dict, list, tuple)):
                    stack.append((v, depth+1))
        elif isinstance(obj, (list, tuple)):
            if name in _SHELL and all(isinstance(x, str) for x in obj):
                command(shlex.join(obj))
            else:
                stack.extend((v, depth+1) for v in obj)
        elif isinstance(obj, str) and name in _SHELL:
            command(obj)
    return [found[key] for key in sorted(found)]
