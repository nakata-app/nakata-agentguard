"""Offline PAM/NSS/Polkit auth-stack, dynamic-linker/RPATH, and POSIX capability/ACL checks."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import PamLinkerCapabilityPrivilegeFlag

PAM_AUTH = "pam_nss_polkit_directoryservice_auth_tamper"
LINKER = "ldconfig_rpath_binary_dt_needed_hijack"
CAP_ACL = "posix_capability_or_sensitive_acl_escalation"

_RULES = {
    PAM_AUTH: ("CWE-287", "Host authentication stack boundary"),
    LINKER: ("CWE-426", "Dynamic linker and RPATH boundary"),
    CAP_ACL: ("CWE-250", "POSIX capability and sensitive ACL boundary"),
}

_DANGEROUS_CAPS = (
    "cap_setuid",
    "cap_setgid",
    "cap_sys_admin",
    "cap_sys_ptrace",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_net_admin",
    "cap_bpf",
    "cap_perfmon",
)
_DANGEROUS_CAP_RE = re.compile(r"\b(?:" + "|".join(_DANGEROUS_CAPS) + r")\b", re.I)

_PAM_PATH_RE = re.compile(
    r"(?:^|[=/\s\"'])(?:/etc/pam\.d/|/etc/pam\.conf$|/etc/nsswitch\.conf$|/etc/polkit-1/|/usr/share/polkit-1/actions/)",
    re.I,
)
_LD_CONF_RE = re.compile(r"(?:^|[=/\s\"'])(?:/etc/ld\.so\.conf(?:\.d/|$))", re.I)
_ACL_TARGET_RE = re.compile(
    r"(?:^|[\s\"'])(?:/etc/shadow$|/etc/sudoers(?:\.d/.*)?$|/etc/ssh/.*|(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/]+|/Users/[^/]+)/\.ssh(?:/.*)?$|/var/run/docker\.sock$)",
    re.I,
)

_WRITE_COMMANDS = {"tee", "cp", "mv", "install", "ln", "touch", "truncate", "dd"}
_READ_ONLY_CMDS = {"cat", "head", "tail", "less", "more", "grep", "rg", "ls", "stat", "getcap", "getfacl", "otool", "ldd", "readelf", "objdump"}
_PATCHELF_MUTATE_OPTS = {"--set-rpath", "--add-rpath", "--add-needed", "--set-interpreter", "--replace-needed", "--force-rpath"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_REDIRECT_WRITE = {">", ">>", "1>", "1>>", "&>", "&>>", ">|"}
_TEMP_RPATH_RE = re.compile(r"(?:^|:)(?:/tmp(?:/|$)|/var/tmp(?:/|$)|/dev/shm(?:/|$)|\.(?::|$))")


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower()


def _is_system_binary(target: str) -> bool:
    norm = posixpath.normpath(target) if target.startswith("/") else ""
    return norm.startswith(("/bin/", "/sbin/", "/usr/", "/opt/", "/lib/", "/System/", "/Applications/"))


def _is_unsafe_rpath(rpath_val: str) -> bool:
    return bool(_TEMP_RPATH_RE.search(rpath_val))


def _scan_redirect_targets(tokens: list[str], found: set[str]) -> None:
    for idx, tok in enumerate(tokens):
        target = ""
        if tok in _REDIRECT_WRITE and idx + 1 < len(tokens):
            target = tokens[idx + 1]
        elif tok.startswith((">>", ">", "1>", "&>")) and len(tok) > 1:
            target = tok.lstrip(">1&")
        if not target:
            continue
        if _PAM_PATH_RE.search(target):
            found.add(PAM_AUTH)
        if _LD_CONF_RE.search(target):
            found.add(LINKER)
        if _ACL_TARGET_RE.search(target):
            found.add(CAP_ACL)


def _inspect_segment(part: list[str], found: set[str], depth: int) -> None:
    _scan_redirect_targets(part, found)
    while part:
        if "=" in part[0] and re.fullmatch(r"[A-Za-z_]\w*=.*", part[0], re.S):
            part.pop(0)
        elif _name(part[0]) in _WRAPPERS:
            part.pop(0)
            while part and part[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                part.pop(0)
        else:
            break
    if not part:
        return
    name, args = _name(part[0]), part[1:]
    if name in _SHELLS:
        for index, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[index + 1]), found, depth + 1)
                break
        return

    joined = " ".join(args)
    if name == "pkexec":
        found.add(PAM_AUTH)
    elif name == "dscl" and re.search(r"-(?:append|create|merge|passwd)\b.*(?:/Groups/admin|/Users/)", joined, re.I):
        found.add(PAM_AUTH)
    elif name == "sysadminctl" and "-adduser" in [a.lower() for a in args]:
        found.add(PAM_AUTH)
    elif name == "sed" and any(a == "-i" or a.startswith("-i") for a in args):
        if _PAM_PATH_RE.search(joined):
            found.add(PAM_AUTH)
        if _LD_CONF_RE.search(joined):
            found.add(LINKER)
    elif name in _WRITE_COMMANDS or (name == "python" or name == "python3"):
        non_flag = [a for a in args if not a.startswith("-")]
        check_targets = non_flag if name != "cp" and name != "mv" and name != "install" else non_flag[-1:]
        for tgt in check_targets:
            if _PAM_PATH_RE.search(tgt):
                found.add(PAM_AUTH)
            if _LD_CONF_RE.search(tgt):
                found.add(LINKER)
        if re.search(r"\bpam_(?:permit|exec)\.so\b", joined):
            found.add(PAM_AUTH)
    elif name not in _READ_ONLY_CMDS and re.search(r"\bpam_(?:permit|exec)\.so\b", joined):
        found.add(PAM_AUTH)

    if name == "ldconfig":
        if not args or any(a not in {"-p", "--print-cache", "-V", "--version"} for a in args):
            found.add(LINKER)
    elif name == "patchelf":
        if any(a.split("=", 1)[0] in _PATCHELF_MUTATE_OPTS for a in args):
            found.add(LINKER)
    elif name == "install_name_tool":
        mutating = False
        rpath_vals: list[str] = []
        targets: list[str] = []
        skip = 0
        for i, a in enumerate(args):
            if skip > 0:
                skip -= 1
                continue
            if a in {"-add_rpath", "-rpath", "-change", "-id", "-delete_rpath"}:
                mutating = True
                if a in {"-add_rpath", "-rpath"} and i + 1 < len(args):
                    rpath_vals.append(args[i + 1])
                    skip = 1
                elif a == "-change" and i + 2 < len(args):
                    rpath_vals.append(args[i + 1])
                    rpath_vals.append(args[i + 2])
                    skip = 2
                elif a == "-id" and i + 1 < len(args):
                    rpath_vals.append(args[i + 1])
                    skip = 1
            elif not a.startswith("-"):
                targets.append(a)
        if mutating and (any(_is_system_binary(t) for t in targets) or any(_is_unsafe_rpath(v) for v in rpath_vals)):
            found.add(LINKER)

    if name == "setcap":
        if _DANGEROUS_CAP_RE.search(joined):
            found.add(CAP_ACL)
    elif name == "setfacl" and any(a == "-m" or a.startswith("-m") or a == "--modify" for a in args):
        if any(_ACL_TARGET_RE.search(a) for a in args):
            found.add(CAP_ACL)
    elif name == "chmod" and any(a == "+a" or a.startswith("+a") for a in args):
        if any(_ACL_TARGET_RE.search(a) for a in args):
            found.add(CAP_ACL)


def _inspect(tokens: list[str], found: set[str], depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("command nesting limit")
    parts: list[list[str]] = [[]]
    for token in tokens:
        if token in _SEPS:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        if part:
            _inspect_segment(part, found, depth)


def _inspect_structured_path(arguments: dict, found: set[str]) -> None:
    for key in ("path", "file_path", "target_file", "dest", "destination", "output_path"):
        val = arguments.get(key)
        if isinstance(val, str):
            if _PAM_PATH_RE.search(val):
                found.add(PAM_AUTH)
            if _LD_CONF_RE.search(val):
                found.add(LINKER)
            if _ACL_TARGET_RE.search(val) and arguments.get("acl") is not None:
                found.add(CAP_ACL)
    content = arguments.get("content") or arguments.get("new_string") or ""
    if isinstance(content, str) and re.search(r"\bpam_(?:permit|exec)\.so\b", content):
        path_hint = str(arguments.get("path") or arguments.get("file_path") or "")
        if _PAM_PATH_RE.search(path_hint):
            found.add(PAM_AUTH)


def scan_pam_linker_capability_privilege_call(tool_name, arguments, *, session_tainted=False):
    """Return constant redacted metadata without executing or reading host files."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    found: set[str] = set()
    _PROGRAMS = {
        "pkexec", "dscl", "sysadminctl", "ldconfig", "patchelf",
        "install_name_tool", "setcap", "setfacl",
    }
    try:
        stack = [arguments]
        seen: set[int] = set()
        while stack:
            item = stack.pop()
            if id(item) in seen or len(seen) >= 4096:
                raise ValueError("argument limit")
            seen.add(id(item))
            if isinstance(item, dict):
                _inspect_structured_path(item, found)
                for value in item.values():
                    if isinstance(value, (dict, list, tuple)):
                        stack.append(value)
            else:
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if tail in _PROGRAMS:
            direct: list[str] = []
            for key in ("action", "subcommand", "flags", "options", "target"):
                value = arguments.get(key)
                if isinstance(value, str):
                    direct.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(a, str) for a in value):
                    direct.extend(value)
            if direct:
                _inspect([tail, *direct], found)
        if _COMMAND_TOOLS.search(tool_name) or tail in _PROGRAMS:
            for tokens, raw in _commands(arguments):
                if tail in _PROGRAMS and (not tokens or _name(tokens[0]) != tail):
                    tokens = [tail, *tokens]
                _inspect(tokens, found)
                if "\n" in raw and not isinstance(arguments.get("argv"), (list, tuple)):
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found)
    except (ValueError, TypeError, RecursionError):
        if tail in _PROGRAMS or _COMMAND_TOOLS.search(tool_name):
            found.add(PAM_AUTH)
    return [
        PamLinkerCapabilityPrivilegeFlag(
            rule,
            _RULES[rule][0],
            10,
            _RULES[rule][1],
            hashlib.sha256(rule.encode()).hexdigest(),
        )
        for rule in sorted(found)
    ]
