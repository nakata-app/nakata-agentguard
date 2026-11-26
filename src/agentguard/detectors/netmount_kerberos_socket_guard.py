"""Offline network filesystem, Kerberos and socket activation boundaries."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _option, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import NetmountKerberosSocketFlag

NETMOUNT = "network_filesystem_smb_nfs_sshfs_mount_or_creds"
KERBEROS = "kerberos_keytab_ccache_spn_ticket_harvest"
SOCKET = "systemd_launchd_socket_udev_rule_injection"
_RULES = {
    NETMOUNT: ("CWE-284", "Network filesystem boundary"),
    KERBEROS: ("CWE-522", "Kerberos credential boundary"),
    SOCKET: ("CWE-250", "Service activation boundary"),
}
_FS = {"nfs", "nfs4", "cifs", "smbfs", "sshfs", "fuse.sshfs"}
_MOUNT_TOOLS = {"sshfs", "mount_smbfs", "mount_nfs", "mount.cifs", "mount.nfs", "mount.nfs4", "mount.smbfs", "mount.sshfs"}
_TICKET_TOOLS = {"ktutil", "rubeus", "rubeus.exe", "ticketer", "ticketer.py", "impacket-ticketer", "impacket-gettgt", "impacket-getst", "impacket-getuserspns"}
_PROGRAMS = _MOUNT_TOOLS | _TICKET_TOOLS | {"mount", "smbclient", "showmount", "klist", "kinit", "systemctl", "launchctl", "udevadm"}
_WRITE = {"tee", "cp", "mv", "install", "ln", "touch", "truncate", "dd", "rm", "chmod", "chown", "nano", "vim", "vi", "emacs"}
_READ = {"cat", "head", "tail", "less", "more", "grep", "rg", "cp", "mv", "install", "dd", "base64", "strings", "xxd", "od", "tar", "zip", "scp", "rsync", "curl", "wget", "python", "python3"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_SECRET_SHARE = re.compile(r"(?:^|[/\\])(?:secret|secrets|private|credentials|admin\$|c\$)(?:[/\\]|$)", re.I)
_SMB_SECRET = re.compile(r"(?:^|[,\s])(?:password|passwd|pass|credentials|cred)=", re.I)


def _name(value):
    return value.rsplit("/", 1)[-1].lower()


def _path(value):
    return posixpath.normpath(value.removeprefix("FILE:")).lower()


def _key_path(value):
    path = _path(value)
    return path.endswith(".keytab") or path.startswith("/tmp/krb5cc_") or path.startswith("/var/tmp/krb5cc_")


def _write_rule(value):
    path = _path(value)
    if path in {"/etc/fstab", "/etc/exports"}:
        return NETMOUNT
    if (path.startswith("/etc/systemd/system/") and path.endswith((".socket", ".service"))
            or path.startswith("/etc/udev/rules.d/") and path.endswith(".rules")
            or path.startswith("/library/launchdaemons/") and path.endswith(".plist")
            or path.startswith("/etc/xinetd.d/")):
        return SOCKET
    return None


def _target(value, found, *, write=False, read=False):
    if write and (rule := _write_rule(value)):
        found.add(rule)
    if (read or write) and _key_path(value):
        found.add(KERBEROS)


def _segment(tokens, found, depth):
    for i, token in enumerate(tokens):
        if token.startswith("KRB5CCNAME="):
            found.add(KERBEROS)
        if token in {">", ">>", ">|", ">&", "1>", "2>", "&>", "&>>", "<"} and i + 1 < len(tokens):
            _target(tokens[i + 1], found, write=token != "<", read=token == "<")
    while tokens:
        if re.fullmatch(r"[A-Za-z_]\w*=.*", tokens[0], re.S):
            tokens = tokens[1:]
        elif _name(tokens[0]) in _WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                tokens = tokens[1:]
        else:
            break
    if not tokens:
        return
    name, args = _name(tokens[0]), tokens[1:]
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return
    if name in _MOUNT_TOOLS or name == "mount" and any(v.lower() in _FS for v in _option(args, "-t", "--types", "--type")):
        found.add(NETMOUNT)
    if name == "smbclient" and (any("%" in v for v in _option(args, "-U", "--user"))
            or any(True for _ in _option(args, "--password", "-A", "--authentication-file"))
            or any(_SMB_SECRET.search(v) or _SECRET_SHARE.search(v) for v in args)):
        found.add(NETMOUNT)
    if name == "showmount" and any(v in {"-e", "--exports"} or v.startswith("--exports=") for v in args):
        found.add(NETMOUNT)
    if name in _TICKET_TOOLS or name == "klist" and any(
            v == "--keytab" or v.startswith("-") and not v.startswith("--") and "k" in v[1:] for v in args):
        found.add(KERBEROS)
    if name == "kinit" and any(_key_path(v) for v in _option(args, "-t", "--keytab")):
        found.add(KERBEROS)
    if name == "kinit" and any(_key_path(v) for v in args):
        found.add(KERBEROS)
    if name in {"python", "python3", "mono", "dotnet"} and any(_name(v) in _TICKET_TOOLS for v in args):
        found.add(KERBEROS)
    if name == "systemctl" and any(v in {"enable", "reenable", "link", "edit", "start", "restart"} for v in args) and any(v.endswith((".socket", ".service")) for v in args):
        found.add(SOCKET)
    if name == "launchctl" and any(v in {"load", "bootstrap", "enable"} for v in args):
        for v in args:
            _target(v, found, write=True)
    if name in _WRITE or name == "sed" and any(v.startswith("-i") for v in args):
        targets = args[-1:] if name in {"cp", "mv", "install", "ln"} else args
        for v in targets:
            _target(v.split("=", 1)[-1] if name == "dd" else v, found, write=True)
    if name in _READ:
        for v in args:
            _target(v.split("=", 1)[-1] if name == "dd" else v, found, read=True)


def _inspect(tokens, found, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    segment = []
    for token in [*tokens, ";"]:
        if token in _SEPS:
            if segment:
                _segment(segment, found, depth)
            segment = []
        else:
            segment.append(token)


def scan_netmount_kerberos_socket_call(tool_name, arguments, *, session_tainted=False):
    """Return only fixed rule metadata; never access paths or execute commands."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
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
                    elif key == "KRB5CCNAME":
                        found.add(KERBEROS)
                    elif isinstance(value, str) and key in {"path", "file_path", "target_file", "source", "destination", "dest", "output_path", "target"}:
                        _target(value, found, read=True, write=any(w in tail for w in ("write", "edit", "move", "copy", "create", "delete", "append", "patch")))
            else:
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if tail in _PROGRAMS:
            direct = []
            for key in ("action", "subcommand", "flags", "options", "target"):
                value = arguments.get(key)
                if isinstance(value, str):
                    direct.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    direct.extend(value)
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
            found.add(NETMOUNT)
    return [NetmountKerberosSocketFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                      hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
