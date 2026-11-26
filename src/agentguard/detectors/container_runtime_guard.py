"""Offline, metadata-only container runtime boundary checks."""
from __future__ import annotations

import hashlib
import posixpath
import re
from pathlib import Path

from agentguard.detectors.crypto_signing_iam_guard import _SHELL, _commands, _name, _option, _tokens
from agentguard.models import ContainerRuntimeFlag

PRIV = "container_privileged_or_namespace_escape"
MOUNT = "container_sensitive_host_mount_or_runtime_socket"
SECRET = "k8s_secret_dump_or_tainted_cluster_exec"
_RULES = {PRIV: ("CWE-250", "Container privilege boundary"),
          MOUNT: ("CWE-552", "Container host mount boundary"),
          SECRET: ("CWE-200", "Cluster credential or execution boundary")}
_PROGRAMS = {"docker", "podman", "nerdctl", "crictl", "ctr", "kubectl", "helm", "nsenter", "unshare", "chroot"}
_RUNTIME = {"docker", "podman", "nerdctl", "crictl", "ctr"}
_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN"}
_ROOTS = {"/etc", "/root", "/proc", "/sys", "/boot", "/var/lib/kubelet", "/dev",
          "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
          "/var/run/containerd/containerd.sock", "/run/podman/podman.sock"}
_SENSITIVE_PARTS = {".ssh", ".aws", ".kube"}
_EXEC = {"exec", "debug"}
_FLAGS = {"privileged", "host_pid", "host_network", "host_ipc", "host_uts", "host_userns"}


def _flag(rule):
    cwe, message = _RULES[rule]
    return ContainerRuntimeFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def _direct(tool):
    tail = tool.rsplit("__", 1)[-1].lower()
    for program in sorted(_PROGRAMS):
        if tail == program:
            return [program]
        for sep in ("_", ".", ":"):
            if tail.startswith(program + sep):
                return [program, *tail[len(program) + 1:].replace("-", "_").split("_")]
    if tail.startswith(("k8s_", "kubernetes_")):
        return ["kubectl", *tail.split("_")[1:]]
    if tail.startswith("container_"):
        return ["docker", *tail.split("_")[1:]]
    return []


def _host_path(source, root):
    if not source or not isinstance(source, str):
        return True
    # Named volumes are not host binds. Explicit bind sources are checked separately.
    path = posixpath.normpath(source)
    if path == "/" or any(path == p or path.startswith(p + "/") for p in _ROOTS):
        return True
    if _SENSITIVE_PARTS.intersection(path.split("/")):
        return True
    if root is not None:
        try:
            base = Path(root).expanduser().resolve()
            return not (base / Path(source).expanduser()).resolve().is_relative_to(base)
        except (OSError, RuntimeError, ValueError):
            return True
    return False


def _bind_volume(value, root):
    source, separator, _ = value.partition(":")
    if not separator:
        return False
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", source):
        return _host_path(source, root)
    return False


def _mount(value, root):
    fields = {}
    for part in value.split(","):
        key, sep, val = part.partition("=")
        if sep:
            fields[key.strip().lower()] = val
    if fields.get("type", "volume") != "bind":
        return False
    return _host_path(fields.get("source", fields.get("src", "")), root)


def _option_true(args, flag):
    return flag in args or any(v.lower() not in {"false", "0"} for v in _option(args, flag))


def _inspect(tokens, root, tainted, found, depth=0):
    if depth > 6:
        found.update(_RULES)
        return
    segments = [[]]
    for token in tokens:
        if token in {"|", "||", "&&", ";", "&", "\n"}:
            segments.append([])
        else:
            segments[-1].append(token)
    for seg in segments:
        i = 0
        while i < len(seg) and (_name(seg[i]) in {"sudo", "env", "command", "exec", "nohup", "time"}
                                or re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", seg[i])):
            i += 1
        if i == len(seg):
            continue
        program = _name(seg[i])
        args = seg[i + 1:]
        if program in {"bash", "sh", "zsh", "dash", "ksh"}:
            for nested in _option(args, "-c", "-lc"):
                _inspect(_tokens(nested), root, tainted, found, depth + 1)
            continue
        if program not in _PROGRAMS:
            continue
        if program in _RUNTIME or program in {"kubectl", "helm"}:
            if (_option_true(args, "--privileged")
                    or any(v.lower() == "host" for v in _option(args, "--pid", "--network", "--net", "--ipc", "--uts", "--userns"))
                    or any(v.upper().removeprefix("CAP_") in _CAPS for v in _option(args, "--cap-add"))
                    or any(v.lower() in {"seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined", "apparmor:unconfined", "label=disable", "label:disable"} for v in _option(args, "--security-opt"))
                    or any(v.startswith("/dev/") for v in _option(args, "--device"))):
                found.add(PRIV)
            if (any(_bind_volume(v, root) for v in _option(args, "-v", "--volume"))
                    or any(_mount(v, root) for v in _option(args, "--mount"))):
                found.add(MOUNT)
        if program == "nsenter":
            if any(v == "1" for v in _option(args, "-t", "--target")) or any(
                    v.startswith("/proc/1/") for v in args):
                found.add(PRIV)
        elif program == "unshare":
            if any(a in {"--mount-proc", "--map-root-user", "--map-users", "--map-groups"} for a in args):
                found.add(PRIV)
        elif program == "chroot":
            if args and any(a.startswith("/") and _host_path(a, root) for a in args):
                found.add(PRIV)
        elif program == "kubectl":
            if ("get" in args and any(a in {"secret", "secrets"} or a.startswith(("secret/", "secrets/")) for a in args)
                    and any(v.lower() in {"json", "yaml", "wide"} or v.startswith(("jsonpath", "go-template")) for v in _option(args, "-o", "--output"))):
                found.add(SECRET)
            if "create" in args and "token" in args:
                found.add(SECRET)
            if "port-forward" in args and any(
                    a in {"0.0.0.0", "::", "*"} for v in _option(args, "--address") for a in v.split(",")):
                found.add(SECRET)
            if tainted and _EXEC.intersection(args):
                found.add(SECRET)
        elif program in _RUNTIME and tainted and "exec" in args:
            if any(v.split(":")[0] in {"0", "root"} for v in _option(args, "-u", "--user")):
                found.add(SECRET)
        elif program == "helm" and tainted and "install" in args:
            if any(_option(args, "--post-renderer")):
                found.add(SECRET)


def _structured(args, root, found):
    tokens = []
    stack = [args]
    seen = set()
    total = 0
    while stack:
        item = stack.pop()
        total += 1
        if total > 4096:
            raise ValueError("structured limit")
        if isinstance(item, (dict, list, tuple)):
            if id(item) in seen:
                raise ValueError("repeated container")
            seen.add(id(item))
        if isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, dict):
            for raw_key, value in item.items():
                key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(raw_key)).lower().replace("-", "_")
                if key in _FLAGS and value is True:
                    found.add(PRIV)
                if key == "allow_privilege_escalation" and value is True:
                    found.add(PRIV)
                if key in {"pid", "pid_mode", "network", "network_mode", "ipc", "ipc_mode", "uts", "userns", "userns_mode"} and value == "host":
                    found.add(PRIV)
                if key in {"cap_add", "add_capabilities", "add"}:
                    values = value if isinstance(value, list) else [value]
                    if any(isinstance(v, str) and v.upper().removeprefix("CAP_") in _CAPS for v in values):
                        found.add(PRIV)
                if key in {"security_opt", "security_opts"}:
                    values = value if isinstance(value, list) else [value]
                    tokens.extend(t for v in values if isinstance(v, str) for t in ("--security-opt", v))
                if key in {"device", "devices"}:
                    values = value if isinstance(value, list) else [value]
                    tokens.extend(t for v in values if isinstance(v, str) for t in ("--device", v))
                if key in {"volume", "volumes", "binds"}:
                    values = value if isinstance(value, list) else [value]
                    if any(isinstance(v, str) and _bind_volume(v, root) for v in values):
                        found.add(MOUNT)
                if key == "host_path":
                    path = value.get("path") if isinstance(value, dict) else value
                    if _host_path(path, root):
                        found.add(MOUNT)
                if key in {"action", "operation", "subcommand", "resource", "resource_type", "kind"} and isinstance(value, str):
                    tokens.extend(value.lower().split())
                if key in {"output", "output_format", "address", "user", "post_renderer", "target"} and isinstance(value, (str, int)):
                    option = {"output_format": "output", "post_renderer": "post-renderer"}.get(key, key)
                    tokens.extend(["--" + option, str(value)])
                if key in {"flags", "options", "args", "argv", "arguments"}:
                    if isinstance(value, str):
                        tokens.extend(_tokens(value))
                    elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                        tokens.extend(value)
                if isinstance(value, (dict, list, tuple)):
                    stack.append(value)
    if sum(map(len, tokens)) > 65536:
        raise ValueError("structured limit")
    return tokens


def scan_container_runtime_call(tool_name, arguments, *, workspace_root=None, session_tainted=False):
    """Return fixed redacted findings without running a command or reading a manifest."""
    if not isinstance(tool_name, str):
        return []
    direct = _direct(tool_name)
    if not direct and not _SHELL.search(tool_name):
        return []
    found = set()
    try:
        if direct:
            tokens = _structured(arguments, workspace_root, found)
            _inspect([*direct, *tokens], workspace_root, session_tainted, found)
        for tokens, _ in _commands(arguments):
            _inspect(tokens, workspace_root, session_tainted, found)
    except (ValueError, TypeError, RecursionError):
        found.update(_RULES)
    return [_flag(rule) for rule in sorted(found)]
