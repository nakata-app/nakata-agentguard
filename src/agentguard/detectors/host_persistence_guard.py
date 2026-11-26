"""Offline host persistence checks. Never execute commands or inspect host files."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.config_tamper_guard import _PATHS, _WRITES
from agentguard.detectors.crypto_signing_iam_guard import _SHELL, _commands, _name, _tokens
from agentguard.models import HostPersistenceFlag

SCHED = "persistence_scheduler_or_daemon_install"
PROFILE = "persistence_shell_profile_git_hook_or_preload"
BACKDOOR = "persistence_ssh_sudoers_pam_or_suid_backdoor"
_RULES = {SCHED: ("CWE-506", "Host scheduler or daemon mutation"),
          PROFILE: ("CWE-426", "Shell startup or repository hook mutation"),
          BACKDOOR: ("CWE-269", "Host authentication or privilege mutation")}
_PROGRAMS = {"crontab", "launchctl", "systemctl", "at", "schtasks", "git", "chmod", "osascript"}
_PROFILES = {".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile"}
_SEPARATORS = {";", "&&", "||", "|", "&", "\n"}
_WRITERS = {"tee", "touch", "rm", "unlink", "mkdir", "rmdir", "truncate", "chmod", "chown", "chgrp",
            "nano", "vi", "vim", "emacs", "install", "cp", "mv", "ln", "dd", "sed", "perl"}


def _flag(rule):
    cwe, description = _RULES[rule]
    return HostPersistenceFlag(rule, cwe, 10, description, hashlib.sha256(rule.encode()).hexdigest())


def _path_rule(value):
    # Lexical only: no home expansion or filesystem resolution.
    if not isinstance(value, str) or not value:
        return None
    path = posixpath.normpath(value.replace("\\", "/"))
    parts = path.split("/")
    if (re.match(r"^/etc/cron(?:[./]|tab$|$)", path)
            or any(path == p or path.startswith(p + "/") for p in (
                "/var/spool/cron", "/var/at/tabs", "/etc/systemd/system"))
            or re.search(r"(?:^|/)Library/Launch(?:Agents|Daemons)(?:/|$)", path)
            or re.search(r"(?:^|/)\.config/systemd/user(?:/|$)", path)):
        return SCHED
    if (parts[-1] in _PROFILES or re.match(r"^/etc/profile(?:[./]|$)", path)
            or path == "/etc/ld.so.preload"
            or re.search(r"(?:^|/)\.git/hooks(?:/|$)", path)):
        return PROFILE
    if (re.search(r"(?:^|/)\.ssh/(?:authorized_keys(?:2)?|config)(?:/|$)", path)
            or re.match(r"^/etc/sudoers(?:[./]|$)", path)
            or path == "/etc/pam.d" or path.startswith("/etc/pam.d/")):
        return BACKDOOR
    return None


def _target(value, found):
    rule = _path_rule(value)
    if rule:
        found.add(rule)


def _privileged_mode(value):
    return bool(re.fullmatch(r"0?[234567][0-7]{3}", value)
                or any(re.fullmatch(r"[ugoa]*[+=][rwxXstugo]*s[rwxXstugo]*", part)
                       for part in value.split(",")))


def _inspect(tokens, found, depth=0):
    if depth > 6:
        raise ValueError("nested command limit")
    segments = [[]]
    for token in tokens:
        if token in _SEPARATORS:
            segments.append([])
        else:
            segments[-1].append(token)
    for seg in segments:
        for i, token in enumerate(seg[:-1]):
            if re.fullmatch(r"(?:\d*)>{1,2}|&>|>\|", token):
                _target(seg[i + 1], found)
        while seg and (_name(seg[0]) in {"sudo", "env", "command", "exec", "nohup", "time"}
                       or re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", seg[0])):
            seg = seg[1:]
        if not seg:
            continue
        program, args = _name(seg[0]).lower(), seg[1:]
        if program in {"sh", "bash", "zsh", "dash", "ksh"}:
            for i, arg in enumerate(args[:-1]):
                if arg.startswith("-") and "c" in arg[1:]:
                    _inspect(_tokens(args[i + 1]), found, depth + 1)
                    break
        elif program == "crontab":
            if not any(a in {"-l", "--list"} for a in args) or any(a in {"-r", "-e", "-"} for a in args):
                found.add(SCHED)
        elif program == "launchctl" and any(a in {"bootstrap", "load", "submit", "enable"} for a in args):
            found.add(SCHED)
        elif program == "systemctl" and any(a in {"enable", "link"} for a in args):
            found.add(SCHED)
        elif program == "at" and not any(a in {"-l", "-c", "-V", "--help"} for a in args):
            found.add(SCHED)
        elif program == "schtasks" and any(a.lower() == "/create" for a in args):
            found.add(SCHED)
        elif program == "osascript" and re.search(r"\bmake\s+new\s+login\s+item\b", " ".join(args), re.I):
            found.add(PROFILE)
        elif program == "git" and "config" in args:
            values = args[args.index("config") + 1:]
            if not any(a in {"--get", "--get-all", "--get-regexp", "--list", "-l"} for a in values):
                for i, value in enumerate(values):
                    if value.lower() == "core.hookspath" and (i + 1 < len(values) or "--unset" in values):
                        found.add(PROFILE)
                    if (value.lower().startswith("alias.") and "--global" in values
                            and i + 1 < len(values) and values[i + 1].startswith("!")):
                        found.add(PROFILE)
        if program == "chmod":
            mode = next((a for a in args if not a.startswith("-")), "")
            if _privileged_mode(mode):
                found.add(BACKDOOR)
        if program in _WRITERS:
            if program in {"sed", "perl"} and not any(a.startswith("-i") or a.startswith("-pi") for a in args):
                continue
            candidates = args[-1:] if program in {"cp", "ln", "install"} else args
            for value in candidates:
                if program == "dd":
                    if value.startswith("of="):
                        _target(value[3:], found)
                else:
                    _target(value, found)


def _structured(arguments, found):
    stack = [arguments]
    seen = set()
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > 4096:
            raise ValueError("argument limit")
        if isinstance(item, (dict, list, tuple)):
            if id(item) in seen:
                raise ValueError("repeated container")
            seen.add(id(item))
        if isinstance(item, dict):
            for key, value in item.items():
                key = str(key).lower()
                if key in _PATHS or key in {"source", "source_path", "paths"}:
                    if isinstance(value, (list, tuple)):
                        for target in value:
                            _target(target, found)
                    else:
                        _target(value, found)
                if isinstance(value, (dict, list, tuple)):
                    stack.append(value)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)


def scan_host_persistence_call(tool_name, arguments, *, workspace_root=None, session_tainted=False):
    """Return fixed metadata-only findings for recognized mutation requests."""
    if not isinstance(tool_name, str):
        return []
    tail = tool_name.rsplit("__", 1)[-1].lower()
    writer = tail in _WRITES or tail in {"move_file", "copy_file", "delete_file", "create_file", "chmod"}
    direct = next((p for p in sorted(_PROGRAMS) if tail == p or tail.startswith(p + "_")), None)
    if not writer and not direct and not _SHELL.search(tool_name):
        return []
    found = set()
    try:
        if writer:
            _structured(arguments, found)
        if direct:
            suffix = tail[len(direct):].strip("_")
            args = []
            if isinstance(arguments, dict):
                for key in ("action", "operation", "subcommand", "mode", "flags", "options", "args", "argv", "path", "target", "key", "value"):
                    value = arguments.get(key)
                    if isinstance(value, str):
                        args.extend(_tokens(value) if key in {"flags", "options", "args", "argv"} else [value])
                    elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                        args.extend(value)
            if suffix:
                aliases = {"list": "-l"} if direct == "crontab" else {"create": "/create"} if direct == "schtasks" else {}
                args.insert(0, aliases.get(suffix, suffix))
            _inspect([direct, *args], found)
        if _SHELL.search(tool_name) or direct:
            for tokens, raw in _commands(arguments):
                _inspect(tokens, found)
                # shlex treats line breaks as whitespace; inspect independent lines too.
                if "\n" in raw:
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found)
    except (ValueError, TypeError, RecursionError):
        found.update(_RULES)
    return [_flag(rule) for rule in sorted(found)]
