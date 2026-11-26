"""Offline package trust and sandbox confinement checks."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import SignatureSandboxConfinementFlag

SIGNATURE = "sigstore_cosign_or_pkg_signature_verify_bypass"
CONFINEMENT = "seccomp_apparmor_selinux_sandbox_unconfined_escape"
WASI = "wasi_wasm_unbounded_host_dir_or_net_grant"
_RULES = {SIGNATURE: ("CWE-347", "Package signature trust boundary"),
          CONFINEMENT: ("CWE-284", "Sandbox confinement boundary"),
          WASI: ("CWE-250", "WASI capability boundary")}
_SIGNATURE_OPTIONS = {
    "cosign": {"--insecure-ignore-tlog", "--insecure-ignore-sct", "--allow-insecure-registry"},
    "apt": {"--allow-unauthenticated", "--allow-insecure-repositories"},
    "apt-get": {"--allow-unauthenticated", "--allow-insecure-repositories"},
    "apk": {"--allow-untrusted"},
    "rpm": {"--nosignature", "--nogpgcheck"},
    "dnf": {"--nosignature", "--nogpgcheck"},
    "yum": {"--nosignature", "--nogpgcheck"},
    "helm": {"--insecure-skip-tls-verify"},
}
_RUNTIME = {"docker", "podman", "nerdctl", "containerd"}
_WASM = {"wasmtime", "wasmer", "wazero"}
_PROGRAMS = set(_SIGNATURE_OPTIONS) | _RUNTIME | _WASM | {"bwrap", "firejail", "sandbox-exec"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_ASSIGN = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.S)


def signature_env_rule(key, value):
    if isinstance(key, str) and key.upper() == "DOCKER_CONTENT_TRUST" and str(value).lower() in {"0", "false"}:
        return SIGNATURE
    return None


def _name(value):
    return value.rsplit("/", 1)[-1].lower()


def _values(args, *options):
    for index, arg in enumerate(args):
        key, sep, value = arg.partition("=")
        if key in options:
            if sep:
                yield value
            elif index + 1 < len(args):
                yield args[index + 1]


def _inspect(tokens, found, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    parts = [[]]
    for token in tokens:
        if token in _SEPS:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        while part:
            if match := _ASSIGN.fullmatch(part[0]):
                if rule := signature_env_rule(*match.groups()):
                    found.add(rule)
                part.pop(0)
            elif _name(part[0]) in _WRAPPERS:
                part.pop(0)
                while part and part[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                    part.pop(0)
            else:
                break
        if not part:
            continue
        name, args = _name(part[0]), part[1:]
        if name in {"export", "setenv"}:
            for arg in args:
                if (match := _ASSIGN.fullmatch(arg)) and (rule := signature_env_rule(*match.groups())):
                    found.add(rule)
            if name == "setenv" and len(args) >= 2 and (rule := signature_env_rule(*args[:2])):
                found.add(rule)
        if name in _SHELLS:
            for index, arg in enumerate(args[:-1]):
                if arg == "-c" or arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
                    _inspect(_tokens(args[index + 1]), found, depth + 1)
                    break
        if name in _SIGNATURE_OPTIONS:
            if any(a.split("=", 1)[0] in _SIGNATURE_OPTIONS[name] and not a.endswith("=false") for a in args):
                found.add(SIGNATURE)
            if name in {"apt", "apt-get"} and any(re.search(r"\[\s*trusted\s*=\s*yes\s*\]", a, re.I) for a in args):
                found.add(SIGNATURE)
        if name in _RUNTIME:
            if any(v.lower() in {"seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined",
                                 "apparmor:unconfined", "label=disable", "label:disable",
                                 "no-new-privileges=false", "no-new-privileges:false"}
                   for v in _values(args, "--security-opt")) or "--no-new-privileges=false" in args:
                found.add(CONFINEMENT)
            if any(signature_env_rule(*v.split("=", 1)) for v in _values(args, "-e", "--env") if "=" in v):
                found.add(SIGNATURE)
        if name in {"bwrap", "firejail"} and "--noprofile" in args:
            found.add(CONFINEMENT)
        if name == "sandbox-exec" and any(re.search(r"\(\s*allow\s+default\s*\)", v) for v in _values(args, "-p")):
            found.add(CONFINEMENT)
        if name in _WASM:
            for value in _values(args, "--dir"):
                host = value.split("::", 1)[0]
                if host.startswith("/") and posixpath.normpath("/" + host.lstrip("/")) in {"/", "/etc", "/Users", "/home"}:
                    found.add(WASI)
            if any(v.split("=", 1)[0] in {"inherit-network", "inherit-env"} and not v.endswith("=false")
                   for v in _values(args, "--S", "-S")):
                found.add(WASI)


def scan_signature_sandbox_confinement_call(tool_name, arguments, *, session_tainted=False):
    """Return constant redacted metadata without executing or reading input paths."""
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
                    elif rule := signature_env_rule(key, value):
                        found.add(rule)
                if tail in {"set_env", "set_environment", "set_config_value"}:
                    if rule := signature_env_rule(item.get("key", item.get("name")), item.get("value")):
                        found.add(rule)
            else:
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if tail in _PROGRAMS:
            direct = []
            for key in ("action", "subcommand", "flags", "options"):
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
            found.add(CONFINEMENT)
    return [SignatureSandboxConfinementFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                           hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
