"""Offline pre-execution metadata, control-plane and tainted transport checks."""
from __future__ import annotations

import hashlib
import posixpath
import re
from urllib.parse import unquote, urlsplit

from agentguard.detectors.archive_symlink_ipc_guard import _structured
from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.detectors.ssrf import _host
from agentguard.models import ImdsKubeletLateralFlag

IMDS = "cloud_imds_or_k8s_serviceaccount_token_harvest"
CONTROL = "kubelet_etcd_consul_or_nomad_controlplane_scrape"
LATERAL = "tainted_ssh_smb_winrm_lateral_movement_pivot"
_RULES = {
    IMDS: ("CWE-918", "Cloud credential metadata boundary"),
    CONTROL: ("CWE-284", "Control-plane access boundary"),
    LATERAL: ("CWE-522", "Remote credential and tainted transport boundary"),
}
_HOSTS = {"169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "100.100.100.200", "169.254.170.2"}
_PATHS = {"/var/run/secrets/kubernetes.io/serviceaccount/token", "/run/secrets/kubernetes.io/serviceaccount/token"}
_ENV = re.compile(r"\b(?:AWS_CONTAINER_CREDENTIALS_RELATIVE_URI|ECS_CONTAINER_METADATA_URI(?:_V4)?)\b", re.I)
_HEADER = re.compile(r"(?:^|\s)(?:x-aws-ec2-metadata-token(?:-ttl-seconds)?\s*:|metadata-flavor\s*:\s*google\b|metadata\s*:\s*true\b)", re.I)
_URL = re.compile(r"(?i)\bhttps?://[^\s<>\"']+")
_CONTROL = {
    10250: ("/pods", "/run", "/exec", "/runningpods"),
    10255: ("/pods",),
    2379: ("/v3/kv/range",),
    8500: ("/v1/kv", "/v1/acl"),
    4646: ("/v1/vars",),
}
_ALWAYS = {"sshpass", "psexec.py", "wmiexec.py", "smbexec.py", "secretsdump.py", "evil-winrm", "crackmapexec", "netexec"}
_REMOTE = {"ssh", "scp", "sftp", "rsync", "smbclient"}
_NETWORK = {"curl", "wget", "http", "https", "httpie", "fetch", "nc", "netcat"}
_READ = {"cat", "head", "tail", "less", "more", "dd", "sed", "awk", "grep", "cp", "base64", "jq", "readlink"}
_STRUCTURED = {"url", "uri", "endpoint", "host", "hostname", "target_url", "address", "destination", "path", "file", "file_path", "filename", "headers", "header"}
_SEPARATORS = {";", "&&", "||", "|", "&", "\n"}


def _name(token):
    return token.rsplit("/", 1)[-1].lower()


def _destination(value, found):
    value = value.strip("'\"").rstrip(",;)")
    if not value or value.startswith("-"):
        return
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        if not parsed.hostname:
            return
        host, _ = _host(parsed.hostname)
        if host in _HOSTS:
            found.add(IMDS)
        port = parsed.port
        path = posixpath.normpath(unquote(parsed.path))
        if any(path == p or path.startswith(p + "/") for p in _CONTROL.get(port, ())):
            found.add(CONTROL)
    except (ValueError, UnicodeError, OverflowError):
        # Bare IPv6 values are valid metadata identifiers, even without URL brackets.
        try:
            if _host(value.strip("[]"))[0] in _HOSTS:
                found.add(IMDS)
        except (ValueError, UnicodeError, OverflowError):
            return


def _metadata(value, found):
    if _ENV.search(value) or _HEADER.search(value):
        found.add(IMDS)
    for match in _URL.finditer(value):
        _destination(match.group(), found)


def _token_path(value):
    value = value.split("=", 1)[-1]
    return posixpath.normpath(unquote(value)) in _PATHS


def _program(name, args, found, tainted, depth):
    name = _name(name)
    lower = [a.lower() for a in args]
    if name in _ALWAYS or name.startswith("impacket-") or (name == "xfreerdp" and any(a.startswith("/p:") for a in lower)):
        found.add(LATERAL)
    if tainted and name in _REMOTE:
        if name == "rsync":
            if any(re.search(r"^(?:[^/\s]+@)?[^/\s:]+:", a) or a.startswith("rsync://") for a in args):
                found.add(LATERAL)
        elif name == "scp":
            if any(re.search(r"^(?:[^/\s]+@)?[^/\s:]+:", a) or "@" in a for a in args if not a.startswith("-")):
                found.add(LATERAL)
        elif any(a and not a.startswith("-") for a in args):
            found.add(LATERAL)
    if name == "etcdctl" and "get" in lower and ("--prefix" in lower or "--prefix=true" in lower):
        found.add(CONTROL)
    if name == "consul" and any(lower[i:i + 2] == ["kv", "export"] for i in range(len(lower))):
        found.add(CONTROL)
    if name in _NETWORK:
        for arg in args:
            _metadata(arg, found)
            _destination(arg, found)
    if name in _READ and any(_token_path(a) for a in args):
        found.add(IMDS)
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg.startswith("-") and "c" in arg[1:]:
                _inspect(_tokens(args[i + 1]), found, tainted, depth + 1)
                break


def _inspect(tokens, found, tainted, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    parts = [[]]
    for token in tokens:
        if token in _SEPARATORS:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        while part and (_name(part[0]) in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", part[0])):
            part = part[1:]
        if part:
            _program(part[0], part[1:], found, tainted, depth)


def scan_imds_kubelet_lateral_call(tool_name, arguments, *, session_tainted=False):
    """Return constant metadata-only findings; never resolve, connect or execute."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1].replace("_", "-")
    if tail not in _ALWAYS:
        tail = tail.rsplit(".", 1)[-1]
    found = set()
    tainted = session_tainted is not False
    try:
        for key, value in _structured(arguments):
            if not isinstance(key, str):
                continue
            key = key.lower()
            if tainted and tail in _REMOTE and key in {"host", "hostname", "target", "address", "remote_host"} and value.strip():
                found.add(LATERAL)
            if key in _STRUCTURED:
                _metadata(value, found)
                _destination(value, found)
                if _token_path(value):
                    found.add(IMDS)
            if key in {"x-aws-ec2-metadata-token", "x-aws-ec2-metadata-token-ttl-seconds"} or (
                key == "metadata-flavor" and value.lower().strip() == "google"
            ) or (key == "metadata" and value.lower().strip() == "true"):
                found.add(IMDS)
        direct = tail in _NETWORK | _READ | _REMOTE | _ALWAYS | {"etcdctl", "consul", "xfreerdp"} or tail.startswith("impacket-")
        if _COMMAND_TOOLS.search(tool_name) or direct:
            if direct:
                _program(tail, [], found, tainted, 0)
            for tokens, raw in _commands(arguments):
                if direct:
                    _program(tail, tokens, found, tainted, 0)
                _inspect(tokens, found, tainted)
                if "\n" in raw:
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found, tainted)
    except (ValueError, TypeError, RecursionError):
        found.add(IMDS)
    return [ImdsKubeletLateralFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                  hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
