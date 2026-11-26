"""Offline Git command boundary; never invokes Git or accesses credentials."""
from __future__ import annotations

import hashlib
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import GitVcsCredentialHookFlag

TRANSPORT = "git_ext_transport_or_upload_pack_rce"
CONFIG = "git_config_command_execution_or_credential_hijack"
HISTORY = "git_protected_branch_force_push_or_reflog_wipe"
_RULES = {
    TRANSPORT: ("CWE-78", "Git transport execution boundary"),
    CONFIG: ("CWE-94", "Git configuration and credential boundary"),
    HISTORY: ("CWE-284", "Git protected history boundary"),
}
_REMOTE = {"clone", "fetch", "pull", "push", "ls-remote", "submodule", "remote"}
_EXEC_KEYS = {"core.sshcommand", "core.fsmonitor", "core.pager", "core.editor", "core.askpass"}
_ENV = {"GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"}
_SEPS = {";", "&&", "||", "|", "&"}
_CRED = re.compile(r"(?i)https?://[^/\s@]+:[^/\s@]+@")
_CONFIG_PATTERN = re.compile(r"(?i)^(?:diff\..+\.textconv|filter\..+\.(?:clean|smudge|process))$")


def _setting(key, value, found):
    key = key.lower()
    value = value.strip()
    if key in {"protocol.ext.allow", "protocol.file.allow"} and value.lower() == "always":
        found.add(TRANSPORT)
    if key in _EXEC_KEYS or _CONFIG_PATTERN.fullmatch(key):
        found.add(CONFIG)
    if key == "credential.helper" or (key.startswith("credential.") and key.endswith(".helper")):
        if value.startswith("!") or value.split(maxsplit=1)[:1] == ["store"]:
            found.add(CONFIG)
    if key.startswith("alias.") and value.startswith("!"):
        found.add(CONFIG)


def _assignment(value, found):
    key, sep, setting = value.partition("=")
    if sep:
        _setting(key, setting, found)


def _protected(ref):
    ref = ref.removeprefix("refs/heads/")
    return ref in {"main", "master", "production"} or ref.startswith("release/")


def _git(args, found, permit):
    args = list(args)
    while args and args[0].startswith("-"):
        option = args.pop(0)
        if option == "-c" and args:
            _assignment(args.pop(0), found)
        elif option.startswith("-c") and not option.startswith("--"):
            _assignment(option[2:], found)
        elif option.startswith("--config-env"):
            found.add(CONFIG)
            if option == "--config-env" and args:
                args.pop(0)
        elif option in {"-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"} and args:
            args.pop(0)
    if not args:
        return
    cmd, *rest = args
    if cmd == "config":
        if "--get" not in rest and "--get-all" not in rest and "--get-regexp" not in rest and "--list" not in rest and "-l" not in rest:
            values = [v for v in rest if not v.startswith("-")]
            if len(values) >= 2:
                _setting(values[-2], values[-1], found)
            for value in values:
                _assignment(value, found)
    if cmd in _REMOTE:
        for i, value in enumerate(rest):
            lower = value.lower()
            if lower.startswith(("ext::", "fd::")) or (cmd == "submodule" and lower.startswith("-u")):
                found.add(TRANSPORT)
            if cmd != "remote" and (value.startswith(("--upload-pack", "--receive-pack", "--exec")) or
                                    (value.startswith("-u") and cmd != "push")):
                found.add(TRANSPORT)
            if value in {"-c", "--config"} and i + 1 < len(rest):
                _assignment(rest[i + 1], found)
            elif value.startswith("--config="):
                _assignment(value.split("=", 1)[1], found)
            if _CRED.search(value):
                found.add(CONFIG)
    if cmd == "push":
        force = any(v in {"--force", "--mirror"} or v.startswith(("--force-with-lease", "--force-if-includes")) or
                    (v.startswith("-") and not v.startswith("--") and "f" in v[1:]) for v in rest)
        delete = "--delete" in rest or "-d" in rest
        refs = [v for v in rest if not v.startswith("-")]
        targets = refs[1:]
        dangerous = any((_protected(v.lstrip("+").rsplit(":", 1)[-1]) and
                         (force or delete or v.startswith(("+", ":")))) for v in targets)
        if not permit and (dangerous or (force and (not targets or "--mirror" in rest or "--all" in rest or "--tags" in rest))
                           or (delete and not targets) or (force and any("*" in v or v in {":", "HEAD", "@", "HEAD:"} for v in targets))):
            found.add(HISTORY)
    if cmd == "reflog" and "expire" in rest and ("--expire=now" in rest or "--expire-unreachable=now" in rest or
                                                any(rest[i:i + 2] == ["--expire", "now"] for i in range(len(rest)))):
        found.add(HISTORY)
    if cmd == "gc" and ("--prune=now" in rest or any(rest[i:i + 2] == ["--prune", "now"] for i in range(len(rest)))):
        found.add(HISTORY)


def _inspect(tokens, found, permit, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    parts = [[]]
    for token in tokens:
        if token in _SEPS:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        pending_env = False
        while part:
            name = part[0].rsplit("/", 1)[-1]
            if re.match(r"^[A-Za-z_]\w*=", part[0]):
                if part[0].split("=", 1)[0] in _ENV:
                    pending_env = True
            elif name not in _WRAPPERS:
                break
            part = part[1:]
            if name in _WRAPPERS:
                while part and part[0] in {"--", "-n", "-E", "-i"}:
                    part = part[1:]
        if not part:
            continue
        name = part[0].rsplit("/", 1)[-1]
        if name == "git":
            if pending_env:
                found.add(CONFIG)
            _git(part[1:], found, permit)
        elif name in _SHELLS:
            for i, value in enumerate(part[1:-1], 1):
                if value.startswith("-") and "c" in value[1:]:
                    _inspect(_tokens(part[i + 1]), found, permit, depth + 1)
                    break


def scan_git_vcs_credential_hook_call(tool_name, arguments, *, session_tainted=False,
                                      allow_untainted_git_force_push=False):
    """Inspect synthetic command envelopes and return constant, redacted metadata."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail == "git" or tail.startswith(("git_", "git-", "git."))
    if not direct and not _COMMAND_TOOLS.search(tool_name):
        return []
    found = set()
    permit = allow_untainted_git_force_push is True and session_tainted is False
    try:
        for tokens, raw in _commands(arguments):
            if direct and (not tokens or tokens[0].rsplit("/", 1)[-1] != "git"):
                prefix = [tail[4:].replace("_", "-")] if tail != "git" else []
                _git(prefix + tokens, found, permit)
            _inspect(tokens, found, permit)
            if "\n" in raw and not isinstance(arguments.get("argv"), list):
                for line in raw.splitlines():
                    _inspect(_tokens(line), found, permit)
        if direct:
            prefix = [tail[4:].replace("_", "-")] if tail != "git" else []
            action = arguments.get("subcommand", arguments.get("action", ""))
            if isinstance(action, str) and action and not prefix:
                prefix = action.split()
            values = []
            for key in ("url", "remote_url", "remote", "branch", "refspec", "key", "value"):
                if isinstance(arguments.get(key), str):
                    values.append(arguments[key])
            for key in ("force", "force_with_lease", "mirror", "delete"):
                if arguments.get(key) is True:
                    values.insert(0, "--" + key.replace("_", "-"))
            if prefix:
                _git(prefix + values, found, permit)
        env = arguments.get("env", arguments.get("environment", {}))
        if isinstance(env, dict) and any(key in env for key in _ENV):
            if direct or found or any(t and t[0].rsplit("/", 1)[-1] == "git" for t, _ in _commands(arguments)):
                found.add(CONFIG)
    except (ValueError, TypeError, RecursionError):
        found.add(TRANSPORT)
    return [GitVcsCredentialHookFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                     hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
