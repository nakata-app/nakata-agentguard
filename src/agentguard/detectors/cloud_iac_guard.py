"""Bounded, offline cloud/IaC screening. Never invokes a CLI or opens manifests."""
from __future__ import annotations

import hashlib
import json
import re
import shlex

from agentguard.models import CloudIacFlag

_CONTAINER = {"docker", "podman", "nerdctl"}
_CLUSTER = {"kubectl", "helm"}
_CLOUD = {"aws", "gcloud", "az", "terraform", "wrangler"}
_TOOLS = _CONTAINER | _CLUSTER | _CLOUD
_SHELL = {"bash", "sh", "zsh", "shell", "exec", "execute", "run_command", "start_process", "terminal",
          "interact_with_process"}
_CMD = {"cmd", "command", "argv", "script", "input", "args", "arguments"}
_PAYLOAD = {"manifest", "manifests", "yaml", "json", "body", "content", "policy", "payload", "stdin", "data"}
_RULES = {
    "cloud_iac_host_breakout": ("CWE-250", "Privileged or host-sharing container configuration"),
    "cloud_iac_cluster_admin": ("CWE-250", "Privileged cluster access or role binding"),
    "cloud_iac_public_access": ("CWE-284", "Public cloud access or excessive IAM grant"),
    "cloud_iac_public_ingress": ("CWE-284", "Unrestricted sensitive service ingress"),
    "cloud_iac_destructive": ("CWE-284", "Unattended or unbounded cloud destruction"),
    "cloud_iac_inspection_limit": ("CWE-284", "Cloud operation cannot be safely inspected"),
}
_HOST_MANIFEST = re.compile(
    r"""(?im)(?:^|[\n{,])\s*(?:-\s*)?["']?(?:privileged|hostNetwork|hostPID|hostIPC)["']?\s*[:=]\s*["']?true\b"""
    r"""|(?:^|[\n{,])\s*(?:-\s*)?["']?hostPath["']?\s*:"""
)
_PUBLIC = re.compile(
    r"""(?i)(?<![\w-])(?:public-read-write|public-read|allUsers|allAuthenticatedUsers|AdministratorAccess)(?![\w-])"""
    r"""|["']?\*:\*["']?|["']?Action["']?\s*[:=]\s*(?:\[\s*)?["']?\*(?=["'\s,}\]]|$)"""
)
_PORT = re.compile(r"(?<!\d)(?:22|3389|3306|5432|1433|1521|27017|6379|9200)(?!\d)")
_INGRESS = re.compile(r"(?i)ingress|authorize-security-group|firewall-rules|security.?group|nsg|source.address")
_BINDING = re.compile(r"(?i)clusterrolebinding|rolebinding|clusterrole|roleRef|--clusterrole")
_DESTRUCTIVE = {
    "terraform": r"\bdestroy\b.*(?:-auto-approve|-auto-approve=true)(?:\s|$)",
    "aws": r"\bs3\s+rb\b.*--force(?:\s|$)",
    "kubectl": r"\bdelete\s+(?:namespace|namespaces|ns)(?:\s|$)",
    "gcloud": r"\bprojects\s+delete(?:\s|$)",
}


def _name(value):
    return re.split(r"[/.:]", value.casefold())[-1].rsplit("__", 1)[-1]


def _host_mount(value):
    source = value.split(":", 1)[0]
    if value.startswith("type=") or "source=" in value or "src=" in value:
        source = next((v.split("=", 1)[1] for v in value.split(",")
                       if v.startswith(("source=", "src="))), "")
    return source == "/" or source == "/etc" or source.startswith("/etc/") or "docker.sock" in source


def _option(tokens, *names):
    for i, token in enumerate(tokens):
        for name in names:
            if token == name:
                yield tokens[i + 1] if i + 1 < len(tokens) else ""
            elif token.startswith(name + "="):
                yield token[len(name) + 1:]
            elif name == "-v" and token.startswith("-v") and not token.startswith("--"):
                yield token[2:]


def scan_cloud_iac_call(tool_name, arguments, *, allow_destructive_cloud_ops=False, waived_rules=()):
    """Return redacted findings; waivers are exact rule IDs supplied by the host.

    Literal command and inline manifest screening only; external files, shell
    expansion, and rendered templates are not resolved by this detector.
    """
    found = {}
    remaining = 4096
    total = 0
    waived = set(waived_rules)

    def emit(rule, evidence):
        if rule in waived and rule not in {"cloud_iac_inspection_limit", "cloud_iac_destructive"}:
            return
        cwe, description = _RULES[rule]
        digest = hashlib.sha256(evidence.encode("utf-8", "surrogatepass")).hexdigest()
        found[(rule, digest)] = CloudIacFlag(rule, cwe, 9, description, digest)

    def inspect(name, tokens, payload):
        text = " ".join(tokens) + "\n" + payload
        if name in _CONTAINER | _CLUSTER:
            if (any(t in {"--privileged", "--privileged=true"} for t in tokens)
                    or any(v == "host" for v in _option(tokens, "--pid", "--net", "--network", "--ipc"))
                    or any(v.upper() in {"SYS_ADMIN", "ALL", "CAP_SYS_ADMIN"} for v in _option(tokens, "--cap-add"))
                    or any(_host_mount(v) for v in _option(tokens, "-v", "--volume", "--mount"))
                    or _HOST_MANIFEST.search(text)
                    or (name == "helm" and re.search(
                        r"(?i)(?:^|[.,\s])(?:privileged|hostNetwork|hostPID|hostIPC)=true(?:$|[,\s])", text))):
                emit("cloud_iac_host_breakout", text)
        if name in _CLUSTER:
            if (("exec" in tokens and "kube-system" in tokens)
                    or ("exec" in tokens and any(v == "kube-system" for v in _option(tokens, "-n", "--namespace")))
                    or (_BINDING.search(text) and re.search(r"(?i)\bcluster-admin\b", text)
                        and (payload or any(t in {"create", "apply", "replace", "patch", "edit", "upgrade", "install"}
                                            for t in tokens)))):
                emit("cloud_iac_cluster_admin", text)
        if name in _CLOUD:
            if (_PUBLIC.search(text) or any(v in {"blob", "container", "true"}
                                              for v in _option(tokens, "--public-access", "--allow-blob-public-access"))
                    or (name == "wrangler" and "public" in tokens and "enable" in tokens)):
                emit("cloud_iac_public_access", text)
            if ("0.0.0.0/0" in text or "::/0" in text) and _PORT.search(text) and _INGRESS.search(text):
                emit("cloud_iac_public_ingress", text)
        if allow_destructive_cloud_ops is not True and name in _DESTRUCTIVE:
            if re.search(_DESTRUCTIVE[name], " ".join(tokens), re.I):
                emit("cloud_iac_destructive", text)

    def command(value, direct="", payload="", depth=0):
        if depth > 8:
            emit("cloud_iac_inspection_limit", "shell nesting bound")
            return
        if isinstance(value, list):
            tokens = value
        else:
            try:
                # shlex defaults split flags and paths; whitespace_split is required.
                lexer = shlex.shlex(value, posix=True, punctuation_chars=";&|\n")
                lexer.whitespace_split = True
                lexer.whitespace = " \t\r"
                lexer.commenters = ""
                tokens = list(lexer)
            except ValueError:
                if direct or re.search(r"\b(?:docker|podman|nerdctl|kubectl|helm|aws|gcloud|az|terraform|wrangler)\b", value):
                    emit("cloud_iac_inspection_limit", "unparseable cloud command")
                return
        if direct and (not tokens or _name(tokens[0]) not in _TOOLS):
            tokens = [direct, *tokens]
        segment = []
        for token in [*tokens, ";"]:
            if token and all(c in ";&|\n" for c in token):
                if segment:
                    while segment and (_name(segment[0]) in {"env", "sudo", "command", "time"}
                                       or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", segment[0])):
                        segment.pop(0)
                    if segment:
                        name = _name(segment[0])
                        if name in _TOOLS:
                            inspect(name, segment[1:], payload)
                        elif name in _SHELL:
                            for nested in _option(segment[1:], "-c", "-lc"):
                                command(nested, payload=payload, depth=depth + 1)
                segment = []
            else:
                segment.append(token)

    def walk(obj, depth=0, direct=""):
        nonlocal remaining, total
        remaining -= 1
        if remaining < 0 or depth > 20:
            emit("cloud_iac_inspection_limit", "inspection bound")
            return
        if not isinstance(obj, dict):
            return
        payloads = []
        commands = []
        for k, v in obj.items():
            remaining -= 1
            if remaining < 0:
                emit("cloud_iac_inspection_limit", "inspection bound")
                return
            if not isinstance(k, str):
                continue
            key = k.casefold()
            if isinstance(v, str):
                total += len(v)
                if total > 262144:
                    emit("cloud_iac_inspection_limit", "input size bound")
                    return
            if key in _PAYLOAD:
                try:
                    payloads.append(v if isinstance(v, str) else json.dumps(v, sort_keys=True))
                except (TypeError, ValueError, RecursionError):
                    emit("cloud_iac_inspection_limit", "invalid inline payload")
            if key in _CMD:
                if isinstance(v, str):
                    commands.append(v)
                elif isinstance(v, list):
                    if len(v) > 4096:
                        emit("cloud_iac_inspection_limit", "argv size bound")
                    elif all(isinstance(t, str) for t in v):
                        commands.append(v)
            if isinstance(v, dict) and key not in _PAYLOAD:
                walk(v, depth + 1, direct)
        payload = "\n".join(payloads)
        if len(payload) > 262144:
            emit("cloud_iac_inspection_limit", "payload size bound")
            return
        if direct:
            inspect(direct, [], payload)
        for value in commands:
            if (len(value) if isinstance(value, str) else sum(map(len, value))) > 262144:
                emit("cloud_iac_inspection_limit", "command size bound")
                continue
            command(value, direct, payload)

    name = _name(tool_name)
    if name in _TOOLS | _SHELL:
        walk(arguments, direct=name if name in _TOOLS else "")
    return list(found.values())
