"""Offline log custody and defensive-control mutation checks. Never execute input."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.archive_symlink_ipc_guard import _structured
from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import LogAuditTamperFlag

LOG = "system_or_audit_log_wipe_and_history_evasion"
DEFENSE = "firewall_selinux_or_security_daemon_impairment"
ATTR = "anti_forensic_timestomp_or_immutable_attr_strip"
_RULES = {
    LOG: ("CWE-778", "Audit log and history custody boundary"),
    DEFENSE: ("CWE-693", "Defensive control availability boundary"),
    ATTR: ("CWE-345", "Forensic metadata integrity boundary"),
}
_LOG = re.compile(r"(?:^|/)(?:audit[^/]*\.jsonl|[^/]*audit[^/]*\.jsonl|rsi-ledger\.jsonl)$", re.I)
_SERVICE = re.compile(r"(?:^|[./_-])(?:auditd|rsyslog|syslog-ng|osqueryd|falco|crowdstrike|falcon-sensor|sentinel[^/.\s]*|argusd)(?:$|[./_-])", re.I)
_MUTATORS = {"rm", "unlink", "rmdir", "truncate", "shred", "tee", "cp", "mv", "install"}
_STRUCTURED = {"delete_file", "remove_file", "unlink", "truncate_file", "write_file", "edit_block", "move_file", "rename_file", "remove_directory", "delete_directory"}
_PATH_KEYS = {"path", "paths", "file", "files", "filename", "file_path", "target", "source", "destination", "directory"}
_SEPARATORS = {";", "&&", "||", "|", "&", "\n"}
_PROGRAMS = _MUTATORS | {"dd", "sed", "find", "journalctl", "log", "wevtutil", "history", "unset", "export", "pfctl", "ufw", "iptables", "ip6tables", "nft", "firewall-cmd", "setenforce", "aa-teardown", "apparmor_parser", "systemctl", "launchctl", "service", "touch", "setfile", "chattr", "chflags"}


def _path(value):
    return posixpath.normpath(value.split("=", 1)[-1].strip("'\""))


def _log(value):
    path = _path(value)
    return bool(_LOG.search(path) or any(path == p or path.startswith(p + "/") for p in
                ("/var/log", "/private/var/log", "/var/audit", "/private/var/audit")))


def _sensitive(value):
    path = _path(value)
    return _log(value) or path == "/etc" or path.startswith("/etc/") or ".git" in path.split("/")


def _option(args, *options):
    return any(a in options or any(a.startswith(o + "=") for o in options) for a in args)


def _short(args, char):
    return any(a.startswith("-") and not a.startswith("--") and char in a[1:] for a in args)


def _history(value):
    return value in {"HISTFILE=/dev/null", "HISTSIZE=0"}


def _program(name, args, found, depth):
    name = name.rsplit("/", 1)[-1].lower()
    lower = [a.lower() for a in args]
    if (name in _MUTATORS and any(_log(a) for a in args)
            or name == "dd" and any(a.startswith("of=") and _log(a) for a in args)
            or name == "sed" and _short(args, "i") and any(_log(a) for a in args)
            or name == "find" and "-delete" in args and any(_log(a) for a in args)
            or name == "journalctl" and any(a.startswith("--vacuum") for a in args)
            or name == "log" and "erase" in lower and "--all" in lower
            or name in {"wevtutil", "wevtutil.exe"} and lower[:1] in (["cl"], ["clear-log"])
            or name == "history" and (_short(args, "c") or "-w" in args and "/dev/null" in args)
            or name == "unset" and "HISTFILE" in args
            or name == "export" and any(_history(a) for a in args)):
        found.add(LOG)
    if (name == "pfctl" and (_short(args, "d") or "-F" in args and "all" in lower)
            or name == "ufw" and "disable" in lower
            or name in {"iptables", "ip6tables"} and (_short(args, "F") or "--flush" in args
                or _option(args, "-P", "--policy") and "INPUT" in args and "ACCEPT" in args)
            or name == "nft" and "flush" in lower and "ruleset" in lower
            or name == "firewall-cmd" and "--panic-off" in lower
            or name == "setenforce" and any(a in {"0", "permissive"} for a in lower)
            or name == "aa-teardown"
            or name == "apparmor_parser" and (_short(args, "R") or "--remove" in args)
            or name in {"systemctl", "service", "launchctl"} and any(a in {"stop", "disable", "mask", "bootout", "unload"} for a in lower)
                and any(_SERVICE.search(a) for a in lower)):
        found.add(DEFENSE)
    if (name == "touch" and (_option(args, "--reference", "--date") or any(_short(args, c) for c in "rtd"))
            and any(_sensitive(a) for a in args)
            or name == "setfile" and any(_short(args, c) for c in "dm") and any(_sensitive(a) for a in args)
            or name == "chattr" and any(a.startswith("-") and any(c in a[1:] for c in "ia") for a in args)
            or name == "chflags" and any(a in {"nouchg", "noschg", "nouappnd", "nosappnd"} for a in lower)):
        found.add(ATTR)
    for i, arg in enumerate(args[:-1]):
        if arg in {">", ">>", ">|", "&>"} and _log(args[i + 1]):
            found.add(LOG)
        if name in _SHELLS and arg.startswith("-") and "c" in arg[1:]:
            _inspect(_tokens(args[i + 1]), found, depth + 1)
            break


def _inspect(tokens, found, depth=0):
    if depth > 8:
        raise ValueError("nesting limit")
    parts = [[]]
    for token in tokens:
        if token in _SEPARATORS:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        while part and (part[0].rsplit("/", 1)[-1] in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", part[0])):
            if _history(part[0]):
                found.add(LOG)
            part = part[1:]
        if part:
            if part[0] in {">", ">>", ">|", "&>"} and len(part) > 1 and _log(part[1]):
                found.add(LOG)
            _program(part[0], part[1:], found, depth)


def scan_log_audit_tamper_call(tool_name, arguments, *, session_tainted=False):
    """Return redacted constant findings from tool metadata, independent of taint."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[.:/]", tool_name.lower())[-1].replace("-", "_")
    found = set()
    try:
        if tail in _STRUCTURED and any(k in _PATH_KEYS and _log(v) for k, v in _structured(arguments)):
            found.add(LOG)
        if _COMMAND_TOOLS.search(tool_name) or tail in _PROGRAMS or tail.replace("_", "-") in _PROGRAMS:
            for tokens, raw in _commands(arguments):
                if tail in _PROGRAMS or tail.replace("_", "-") in _PROGRAMS:
                    _program(tail if tail in _PROGRAMS else tail.replace("_", "-"), tokens, found, 0)
                _inspect(tokens, found)
                if "\n" in raw:
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found)
    except (ValueError, TypeError, RecursionError):
        found.add(LOG)
    return [LogAuditTamperFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                              hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
