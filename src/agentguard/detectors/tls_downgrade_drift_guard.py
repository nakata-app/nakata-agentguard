"""Static TLS and guard configuration downgrade checks; never execute input."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _SHELL, _commands, _name, _tokens
from agentguard.models import TlsDriftFlag

TLS = "tls_verification_bypass_or_insecure_transport"
DRIFT = "guard_runtime_env_or_config_downgrade"
_RULES = {TLS: ("CWE-295", "TLS verification downgrade"), DRIFT: ("CWE-693", "Guard configuration downgrade")}
_PROGRAMS = {"curl", "wget", "git", "npm", "pip", "pip3"}
_WRITES = {"write", "write_file", "edit", "edit_file", "edit_block", "patch", "apply_patch", "append_file",
           "delete_file", "remove_file", "move_file", "rename_file", "copy_file", "create_file", "set_config_value"}
_PATH_KEYS = {"path", "file_path", "filename", "target", "destination", "source", "output_path", "new_path"}


def make_flag(rule):
    cwe, message = _RULES[rule]
    return TlsDriftFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def env_rule(key, value):
    if not isinstance(key, str):
        return None
    key = key.upper()
    value = str(value).strip().lower()
    if key in {"NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY", "NPM_CONFIG_STRICT_SSL"} and value in {"0", "false", "no", "off"}:
        return TLS
    if key == "GIT_SSL_NO_VERIFY" and value not in {"", "0", "false", "no", "off", "none"}:
        return TLS
    if key == "PIP_TRUSTED_HOST" and value not in {"", "none"}:
        return TLS
    if key.startswith(("AGENTGUARD_DISABLE", "NAKATA_DISABLE", "SVELKA_BYPASS")) or key == "NO_SANDBOX":
        if value not in {"", "0", "false", "no", "off", "none"}:
            return DRIFT
    return None


def _protected(value, paths):
    if not isinstance(value, str):
        return False
    normalized = posixpath.normpath(value.replace("\\", "/"))
    name = posixpath.basename(normalized).lower()
    return (normalized in paths or name in paths or
            bool(re.fullmatch(r"(?:agentguard[-_.]?)?(?:policy[-_.]?bundle|audit[-_.]?chain)(?:[-_.][\w.-]+)?", name)))


def _inspect(tokens, found, paths, depth=0):
    if depth > 6:
        raise ValueError("command nesting limit")
    parts = [[]]
    for token in tokens:
        if token in {";", "&&", "||", "|", "&", "\n"}:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        while part:
            token = part[0]
            if re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", token):
                rule = env_rule(*token.split("=", 1))
                if rule:
                    found.add(rule)
            elif _name(token) not in {"env", "sudo", "command", "exec", "nohup", "time", "export", "setenv"}:
                break
            part = part[1:]
        if not part:
            continue
        program, args = _name(part[0]).lower(), part[1:]
        if program in {"sh", "bash", "zsh", "dash", "ksh"}:
            for i, arg in enumerate(args[:-1]):
                if arg.startswith("-") and "c" in arg[1:]:
                    _inspect(_tokens(args[i + 1]), found, paths, depth + 1)
                    break
        if program == "curl" and any(a == "--insecure" or re.fullmatch(r"-[a-zA-Z]*k[a-zA-Z]*", a) for a in args):
            found.add(TLS)
        if program == "wget" and "--no-check-certificate" in args:
            found.add(TLS)
        if program == "git" and any(a.lower() in {"http.sslverify=false", "http.sslverify=0", "http.sslverify=no", "http.sslverify=off"} for a in args):
            found.add(TLS)
        if program == "npm" and "strict-ssl" in args and any(a.lower() in {"false", "0"} for a in args):
            found.add(TLS)
        if program in {"pip", "pip3"} and any(a == "--trusted-host" or a.startswith("--trusted-host=") for a in args):
            found.add(TLS)
        if program in {"rm", "mv", "cp", "tee", "touch", "truncate", "chmod", "chown", "sed"} and any(_protected(a, paths) for a in args):
            found.add(DRIFT)
        for i, arg in enumerate(args[:-1]):
            if arg in {">", ">>", ">|"} and _protected(args[i + 1], paths):
                found.add(DRIFT)


def scan_tls_downgrade_or_drift_call(tool_name, arguments, *, protected_paths=()):
    """Metadata-only findings for recognized commands, structured env and mutations."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = tool_name.rsplit("__", 1)[-1].lower()
    paths = {posixpath.normpath(str(p)) for p in protected_paths if p}
    paths.update(posixpath.basename(p) for p in tuple(paths))
    found = set()
    try:
        stack = [arguments]
        seen = set()
        while stack:
            item = stack.pop()
            if id(item) in seen or len(seen) >= 4096:
                raise ValueError("argument limit")
            seen.add(id(item))
            if isinstance(item, dict):
                for key, value in item.items():
                    if isinstance(value, (dict, list, tuple)):
                        stack.append(value)
                    elif (rule := env_rule(key, value)):
                        found.add(rule)
                    if tail in _WRITES and key in _PATH_KEYS and _protected(value, paths):
                        found.add(DRIFT)
                if tail in {"set_env", "set_environment", "set_config_value"}:
                    rule = env_rule(item.get("key", item.get("name")), item.get("value"))
                    if rule:
                        found.add(rule)
            elif isinstance(item, (list, tuple)):
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        direct = next((p for p in sorted(_PROGRAMS) if tail == p or tail.startswith(p + "_")), None)
        if direct:
            args = tail[len(direct):].strip("_").split("_") if tail != direct else []
            for key in ("args", "argv", "flags", "options", "action", "subcommand"):
                value = arguments.get(key)
                if isinstance(value, str):
                    args.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    args.extend(value)
            if arguments.get("verify") is False or arguments.get("verify_ssl") is False or arguments.get("insecure") is True:
                found.add(TLS)
            _inspect([direct, *args], found, paths)
        if _SHELL.search(tool_name):
            for tokens, raw in _commands(arguments):
                _inspect(tokens, found, paths)
                if "\n" in raw:
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found, paths)
    except (ValueError, TypeError, RecursionError):
        found.add(DRIFT)
    return [make_flag(rule) for rule in sorted(found)]
