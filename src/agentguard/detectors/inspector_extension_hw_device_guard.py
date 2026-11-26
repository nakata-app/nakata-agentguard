"""Offline inspector, extension and raw hardware policy boundaries."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _option, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import InspectorExtensionHwDeviceFlag

INSPECTOR = "node_python_deno_runtime_inspector_attach"
EXTENSION = "browser_electron_untrusted_extension_or_asar_tamper"
HARDWARE = "usb_pci_kvm_vtpm_hardware_passthrough_escape"
_RULES = {
    INSPECTOR: ("CWE-489", "Runtime inspector boundary"),
    EXTENSION: ("CWE-494", "Browser extension integrity boundary"),
    HARDWARE: ("CWE-250", "Raw hardware isolation boundary"),
}
_RUNTIME = {"node", "nodejs", "deno", "bun", "electron", "java", "python", "python3", "debugpy"}
_BROWSER = {"chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "msedge", "microsoft-edge", "electron"}
_CONTAINER = {"docker", "podman", "nerdctl", "runc", "lxc", "incus"}
_PROGRAMS = _RUNTIME | _BROWSER | _CONTAINER | {"asar", "npx", "modprobe", "qemu", "kubectl"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_EXTENSION_OPTIONS = {"--load-extension", "--disable-extensions-except", "--enable-experimental-web-platform-features", "--allow-running-insecure-content"}
_INSPECT_OPTIONS = {"--inspect", "--inspect-brk", "--inspect-port", "--inspect-wait", "--remote-debugging-port", "--remote-debugging-pipe", "--remote-debugging-address"}
_WRITES = {"cp", "mv", "rm", "tee", "install", "touch", "truncate", "dd", "ln"}


def _name(value):
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _hardware(value):
    path = posixpath.normpath(value.split(":", 1)[0])
    return (path in {"/dev/kvm", "/dev/mem", "/dev/kmem"}
            or any(path == prefix or path.startswith(prefix + "/")
                   for prefix in ("/dev/vfio", "/dev/bus/usb", "/dev/dri", "/dev/tpm", "/dev/tpmrm"))
            or path.startswith(("/dev/nvme", "/dev/nvidia", "/dev/tpm")))


def _asar(value):
    return posixpath.basename(value).lower() == "app.asar"


def _env(key, value, found):
    if key in {"ELECTRON_RUN_AS_NODE", "NODE_INSPECT"} and value not in ("", "0", "false", False, 0, None):
        found.add(INSPECTOR)
    if key == "NODE_OPTIONS" and isinstance(value, str):
        if any(t.split("=", 1)[0] in _INSPECT_OPTIONS for t in _tokens(value)):
            found.add(INSPECTOR)


def _segment(tokens, found, depth):
    for token in tokens:
        key, sep, value = token.partition("=")
        if sep:
            _env(key, value, found)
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
    opts = {v.split("=", 1)[0] for v in args}
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return
    if name in _RUNTIME | _BROWSER or re.fullmatch(r"python3\.\d+", name):
        if opts & _INSPECT_OPTIONS or name == "node" and args[:1] == ["inspect"]:
            found.add(INSPECTOR)
        if any(v.startswith(("-agentlib:jdwp", "-Xrunjdwp")) for v in args):
            found.add(INSPECTOR)
        if (name == "debugpy" or any(v in {"debugpy", "debugpy.adapter"} for v in args)) and opts & {"--listen", "--connect"}:
            found.add(INSPECTOR)
    if name in _BROWSER and opts & _EXTENSION_OPTIONS:
        found.add(EXTENSION)
    if name == "asar" or name == "npx" and "asar" in args:
        if any(v in {"extract", "extract-file", "pack"} for v in args) and any(_asar(v) for v in args):
            found.add(EXTENSION)
    if name in _WRITES and any(_asar(v.split("=", 1)[-1]) for v in args):
        found.add(EXTENSION)
    if name in _CONTAINER:
        if any(_hardware(v) for v in _option(args, "--device", "--device-cgroup-rule", "-v", "--volume")) or opts & {"--gpus"}:
            found.add(HARDWARE)
    if name == "modprobe" and any(v.replace("_", "-") in {"vfio-pci", "vfio", "kvm"} for v in args):
        found.add(HARDWARE)
    if name == "qemu" or name.startswith("qemu-system-"):
        if any(v.split(",", 1)[0] in {"vfio-pci", "usb-host", "tpm-tis", "host", "host-passthrough"} for v in _option(args, "-device", "-cpu")) or opts & {"-host-passthrough", "-enable-kvm", "-tpmdev"}:
            found.add(HARDWARE)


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


def scan_inspector_extension_hw_device_call(tool_name, arguments, *, session_tainted=False):
    """Inspect synthetic tool metadata only; findings never contain input values."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail in _PROGRAMS or tail.startswith("qemu-system-")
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
                    _env(key, value, found)
                    if isinstance(value, (dict, list, tuple)):
                        stack.append(value)
                    elif isinstance(value, str):
                        if key in {"device", "host_device", "device_path", "host_path"} and _hardware(value):
                            found.add(HARDWARE)
                        if key in {"path", "file_path", "destination", "target", "output_path"} and _asar(value) and any(w in tail for w in ("write", "edit", "move", "copy", "delete", "patch")):
                            found.add(EXTENSION)
            else:
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if direct:
            args = []
            for key in ("action", "subcommand", "flags", "options", "target"):
                value = arguments.get(key)
                if isinstance(value, str):
                    args.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    args.extend(value)
            _inspect([tail, *args], found)
        if direct or _COMMAND_TOOLS.search(tool_name):
            for tokens, raw in _commands(arguments):
                if direct and (not tokens or _name(tokens[0]) != tail):
                    tokens = [tail, *tokens]
                _inspect(tokens, found)
                if "\n" in raw and not isinstance(arguments.get("argv"), (list, tuple)):
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found)
    except (ValueError, TypeError, RecursionError):
        if direct or _COMMAND_TOOLS.search(tool_name):
            found.add(INSPECTOR)
    return [InspectorExtensionHwDeviceFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                           hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
