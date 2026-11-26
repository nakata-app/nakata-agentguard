"""Offline command and structured-tool boundary checks; no operations are dispatched."""
from __future__ import annotations

import ast
import hashlib
import re
from pathlib import PurePosixPath

from agentguard.detectors.crypto_signing_iam_guard import _commands, _option, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import ArchiveSymlinkIpcFlag

ARCHIVE = "archive_zip_slip_or_unsafe_extract"
IPC = "privileged_unix_socket_or_ipc_escape"
BLOCK = "raw_block_device_or_volume_destruction"
_RULES = {
    ARCHIVE: ("CWE-22", "Archive extraction and symlink boundary"),
    IPC: ("CWE-284", "Privileged local IPC boundary"),
    BLOCK: ("CWE-250", "Raw block device destruction boundary"),
}
_SOCKET = re.compile(r"(?:docker\.sock|containerd\.sock|podman\.sock|crio\.sock|argusd\.sock|system_bus_socket|ssh_auth_sock|(?:^|/)agent\.[^/\s]+|gpg-agent)", re.I)
_DEVICE = re.compile(r"^/dev/(?:r?disk|sd|nvme|loop|vd|mmcblk)", re.I)
_ARCHIVE_TOOLS = {"extract_archive", "archive_extract", "extract_zip", "extract_tar", "unzip", "untar", "extractall", "archive_unpack", "unpack_archive"}
_SOCKET_TOOLS = {"socket_connect", "connect_socket", "unix_socket", "unix_socket_connect", "socket_request", "ipc_connect", "ipc_call", "connect_unix_socket"}
_DEST = {"destination", "dest", "target", "output", "output_dir", "extract_dir", "path", "directory", "member", "filename", "members", "entries", "link_target"}
_SOCKET_FIELDS = {"socket", "socket_path", "unix_socket", "address", "target", "path", "endpoint"}
_WRITES = {"mkfs", "fdisk", "sfdisk", "parted", "wipefs"}


def _flag(rule):
    cwe, message = _RULES[rule]
    return ArchiveSymlinkIpcFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def _unsafe_path(value):
    path = PurePosixPath(value.replace("\\", "/"))
    return (path.is_absolute() or ".." in path.parts or value.startswith(("~", "$", "%"))
            or bool(re.match(r"^[A-Za-z]:", value)))


def _python(script, found, tainted):
    if not re.search(r"\b(?:extractall|extract|unpack_archive)\s*\(", script):
        return
    try:
        tree = ast.parse(script)
    except (SyntaxError, ValueError):
        found.add(ARCHIVE)
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "attr", getattr(node.func, "id", ""))
        if name not in {"extractall", "extract", "unpack_archive"}:
            continue
        safe_filter = any(k.arg == "filter" and isinstance(k.value, ast.Constant)
                          and k.value.value == "data" for k in node.keywords)
        paths = node.args if name == "extractall" else node.args[1:]
        destinations = [*paths, *(k.value for k in node.keywords if k.arg in {"path", "extract_dir"})]
        if (tainted or not safe_filter or name == "unpack_archive"
                or any(not isinstance(p, ast.Constant) or not isinstance(p.value, str)
                       or _unsafe_path(p.value) for p in destinations)):
            found.add(ARCHIVE)


def _program(program, args, found, tainted, depth):
    name = program.rsplit("/", 1)[-1].lower()
    if name in {"tar", "bsdtar", "gtar"}:
        short = [a.lstrip("-") for a in args if re.fullmatch(r"-[A-Za-z]+", a)]
        if args and re.fullmatch(r"[ctxrvzjJfP]+", args[0]):
            short.append(args[0])
        extract = any("x" in a for a in short) or "--extract" in args or "--get" in args
        if extract and (tainted or any("P" in a for a in short)
                        or any(a in {"--absolute-names", "--keep-directory-symlink", "--overwrite"} for a in args)
                        or any(_unsafe_path(a) for a in _option(args, "-C", "--directory"))):
            found.add(ARCHIVE)
    if name in {"unzip", "7z", "7za", "7zz"}:
        if (name == "unzip" and not any(a in {"-l", "-t", "-Z", "-p"} for a in args)
                or name != "unzip" and args and args[0] in {"x", "e"}):
            if tainted or any(_unsafe_path(a) for a in _option(args, "-d", "-o")):
                found.add(ARCHIVE)
    if name.startswith(("python", "pypy")):
        for i, arg in enumerate(args[:-1]):
            if arg == "-c":
                _python(args[i + 1], found, tainted)
    if (name == "curl" and any(a.split("=", 1)[0] in {"--unix-socket", "--abstract-unix-socket"} for a in args)
            or name in {"nc", "netcat", "ncat"} and any(re.fullmatch(r"-[A-Za-z]*U[A-Za-z]*", a) for a in args)
            or name == "socat" and any(re.match(r"UNIX-(?:CONNECT|CLIENT):", a, re.I) for a in args)
            or name == "gdbus" and "call" in args and "--system" in args
            or name == "busctl" and any(a in {"call", "set-property", "emit"} for a in args)
            or name == "launchctl" and "asuser" in args):
        found.add(IPC)
    if (name == "dd" and any(a.startswith("of=") and _DEVICE.match(a[3:]) for a in args)
            or name == "diskutil" and (any(a.lower() in {"erasedisk", "erasevolume", "partitiondisk", "deletecontainer"} for a in args))
            or name in _WRITES or name.startswith("mkfs.")
            or name == "shred" and any(a.startswith("/dev/") for a in args)):
        found.add(BLOCK)
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg.startswith("-") and "c" in arg[1:]:
                _inspect(_tokens(args[i + 1]), found, tainted, depth + 1)
                break


def _inspect(tokens, found, tainted, depth=0):
    if depth > 8:
        raise ValueError("nesting limit")
    parts = [[]]
    for token in tokens:
        if token in {";", "&&", "||", "|", "&", "\n", "(", ")"}:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        while part and (part[0].rsplit("/", 1)[-1] in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", part[0])):
            part = part[1:]
        if part:
            _program(part[0], part[1:], found, tainted, depth)


def _structured(arguments):
    stack = [(None, arguments)]
    seen = set()
    count = 0
    while stack:
        key, value = stack.pop()
        count += 1
        if count > 4096:
            raise ValueError("argument limit")
        if isinstance(value, (dict, list, tuple)):
            if id(value) in seen:
                raise ValueError("repeated container")
            seen.add(id(value))
            if isinstance(value, dict):
                stack.extend((k, v) for k, v in value.items())
            else:
                stack.extend((key, v) for v in value)
        elif isinstance(value, str):
            if len(value) > 65536:
                raise ValueError("argument limit")
            yield key, value


def scan_archive_symlink_ipc_call(tool_name, arguments, *, session_tainted=False):
    """Inspect synthetic metadata only and return constant redacted findings."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[.:/]", tool_name.lower())[-1].replace("-", "_")
    tainted = session_tainted is not False
    found = set()
    try:
        if tail in _ARCHIVE_TOOLS:
            if tainted or any(k in _DEST and _unsafe_path(v) or k in {"type", "entry_type"} and v.lower() in {"symlink", "hardlink"}
                              for k, v in _structured(arguments)):
                found.add(ARCHIVE)
        if tail in _SOCKET_TOOLS and any(k in _SOCKET_FIELDS and _SOCKET.search(v) for k, v in _structured(arguments)):
            found.add(IPC)
        if _COMMAND_TOOLS.search(tool_name) or tail in {"python", "python3"}:
            for tokens, raw in _commands(arguments):
                if tail in {"python", "python3"}:
                    _python(raw, found, tainted)
                _inspect(tokens, found, tainted)
                if "\n" in raw:
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found, tainted)
    except (ValueError, TypeError, RecursionError):
        found.add(ARCHIVE)
    return [_flag(rule) for rule in sorted(found)]
