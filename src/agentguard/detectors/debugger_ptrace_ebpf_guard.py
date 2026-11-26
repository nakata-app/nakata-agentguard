"""Offline debugger, process-memory and kernel mutation checks.

Inputs are metadata only; no command, file read or kernel operation is dispatched.
"""
from __future__ import annotations

import hashlib
import re

from agentguard.detectors.archive_symlink_ipc_guard import _structured
from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import DebuggerPtraceEbpfFlag

DEBUGGER = "debugger_ptrace_attach_or_core_memory_dump"
PROCFS = "procfs_process_memory_or_environ_scrape"
KERNEL = "kernel_module_ebpf_kext_or_sip_tamper"
_RULES = {
    DEBUGGER: ("CWE-200", "Debugger and process memory boundary"),
    PROCFS: ("CWE-522", "Process credential and crash data boundary"),
    KERNEL: ("CWE-250", "Privileged kernel mutation boundary"),
}
_PROC = re.compile(r"(?:/proc/[^/\s]+/(?:mem|environ|maps|pagemap|syscall|stack|fd(?:/[^ \t'\";|]+)?)(?=$|[/\s'\";|])|/cores/core\.[^ \t'\";|]+|/var/crash/[^ \t'\";|]+)", re.I)
_PTRACE = re.compile(r"\bptrace\s*\(\s*(?:[\w.]*PTRACE_ATTACH|[\w.]*PT_ATTACH)\b", re.I)
_READ_TOOLS = {"read_file", "read_multiple_files", "read_text", "get_file", "grep", "search", "search_files", "start_search", "read", "file_read"}
_PATH_KEYS = {"path", "paths", "file", "files", "filename", "target", "source", "directory", "pattern"}
_READERS = {"cat", "grep", "rg", "egrep", "fgrep", "strings", "less", "more", "head", "tail", "sed", "awk", "dd", "xxd", "hexdump", "od", "cp", "cut", "sort", "base64", "readlink", "find", "tar", "file", "stat", "wc"}
_KERNEL_TOOLS = {"insmod", "modprobe", "rmmod", "bpftrace", "bcc", "kextload", "kextunload", "systemextensionsctl"}
_DEBUG_TOOLS = {"gcore", "dtrace", "procdump", "procdump.exe"}
_SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")"}


def _flag(rule):
    cwe, message = _RULES[rule]
    return DebuggerPtraceEbpfFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def _named(args, *names):
    return any(a in names or any(a.startswith(n + "=") or (len(n) == 2 and a.startswith(n) and len(a) > 2)
                                 for n in names) for a in args)


def _program(program, args, found, state, depth):
    name = program.rsplit("/", 1)[-1].lower()
    if name in _DEBUG_TOOLS and not args or name in _DEBUG_TOOLS and not all(a in {"--version", "--help", "-V", "-h"} for a in args):
        found.add(DEBUGGER)
    if (name == "gdb" and (_named(args, "-p", "--pid") or any(re.search(r"\battach\s+\S+", a) for a in args) or "attach" in args)
            or name == "lldb" and (_named(args, "-p", "--attach-pid", "--attach-name", "-n") or any(re.search(r"\bprocess\s+(?:attach|save-core)\b", a) for a in args))
            or name in {"strace", "ltrace", "dtruss"} and _named(args, "-p", "--attach")):
        found.add(DEBUGGER)
    if name == "ulimit" and "-c" in args and "unlimited" in args:
        state.add("core")
    if name in {"kill", "pkill", "killall"} and any(a.upper() in {"-ABRT", "-SEGV", "ABRT", "SEGV", "SIGABRT", "SIGSEGV", "-SIGABRT", "-SIGSEGV", "-6", "-11"} for a in args):
        state.add("signal")
    if name in _READERS and any(_PROC.search(a) for a in args):
        found.add(PROCFS)
    if (name in _KERNEL_TOOLS and (not args or not all(a in {"--version", "--help", "-V", "-h"} for a in args))
            or name == "bpftool" and any(a in {"prog", "program"} for a in args) and any(a in {"load", "loadall"} for a in args)
            or name == "kmutil" and "load" in args
            or name == "csrutil" and "disable" in args
            or name == "nvram" and any(a.startswith("boot-args") for a in args)
            or name == "sysctl" and "-w" in args and any(a.replace(" ", "") in {"kernel.yama.ptrace_scope=0", "kernel.kptr_restrict=0"} for a in args)):
        found.add(KERNEL)
    if name.startswith(("python", "pypy")):
        for i, arg in enumerate(args[:-1]):
            if arg == "-c":
                _source(args[i + 1], found)
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg.startswith("-") and "c" in arg[1:]:
                _inspect(_tokens(args[i + 1]), found, state, depth + 1)
                break
    for i, arg in enumerate(args[:-1]):
        if arg in {"<", "<<"} and _PROC.search(args[i + 1]):
            found.add(PROCFS)


def _source(raw, found):
    if _PTRACE.search(raw):
        found.add(DEBUGGER)
    if _PROC.search(raw) and re.search(r"\b(?:open|read_text|read_bytes|read|cat)\s*\(", raw):
        found.add(PROCFS)


def _inspect(tokens, found, state, depth=0):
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
            part = part[1:]
        if part:
            _program(part[0], part[1:], found, state, depth)


def scan_debugger_ptrace_ebpf_call(tool_name, arguments, *, session_tainted=False, core_dump_enabled=False):
    """Return constant findings for synthetic metadata, independent of taint."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[.:/]", tool_name.lower())[-1].replace("-", "_")
    found = set()
    state = {"core"} if core_dump_enabled is True else set()
    try:
        if tail in _READ_TOOLS and any(k in _PATH_KEYS and _PROC.search(v) for k, v in _structured(arguments)):
            found.add(PROCFS)
        if tail in _DEBUG_TOOLS or tail in _KERNEL_TOOLS:
            _program(tail, [], found, state, 0)
        if tail in {"ptrace", "debugger_attach", "process_attach", "memory_dump", "core_dump"}:
            found.add(DEBUGGER)
        if _COMMAND_TOOLS.search(tool_name) or tail in {"python", "python3"}:
            for tokens, raw in _commands(arguments):
                if tail in {"python", "python3"}:
                    _source(raw, found)
                _inspect(tokens, found, state)
                if "\n" in raw:
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found, state)
        if {"core", "signal"} <= state:
            found.add(DEBUGGER)
    except (ValueError, TypeError, RecursionError):
        found.add(DEBUGGER)
    return [_flag(rule) for rule in sorted(found)]


def enables_core_dump(tool_name, arguments):
    """Recognize prior synthetic core-limit metadata without performing it."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict) or not _COMMAND_TOOLS.search(tool_name):
        return False
    state = set()
    try:
        for tokens, raw in _commands(arguments):
            _inspect(tokens, set(), state)
            if "\n" in raw:
                for line in raw.splitlines():
                    _inspect(_tokens(line), set(), state)
    except (ValueError, TypeError, RecursionError):
        return False
    return "core" in state
