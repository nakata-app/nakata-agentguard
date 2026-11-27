"""Offline pre-execution Kubernetes RBAC escalation, privileged workload & secret/etcd exfil boundaries."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import K8sRbacWorkloadFlag

RBAC_ESCALATION = "k8s_rbac_cluster_admin_or_wildcard_escalation"
PRIVILEGED_WORKLOAD = "k8s_privileged_pod_hostpath_or_admission_bypass"
SECRET_EXFIL = "k8s_secret_etcd_kubeconfig_or_exec_exfiltration"

_RULES = {
    RBAC_ESCALATION: ("CWE-269", "Kubernetes cluster-admin binding, wildcard RBAC or service-account token minting boundary"),
    PRIVILEGED_WORKLOAD: ("CWE-250", "Kubernetes privileged pod, host namespace/hostPath or admission webhook bypass boundary"),
    SECRET_EXFIL: ("CWE-522", "Kubernetes secret dump, etcd snapshot or kubeconfig/serviceaccount token exfiltration boundary"),
}
_PROGRAMS = {"kubectl", "oc", "k3s", "helm", "etcdctl", "crictl"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "kubeconfig"}

_PRIV_OVERRIDES_RE = re.compile(
    r"(?:privileged[\"']?\s*[:=]\s*true|hostpid[\"']?\s*[:=]\s*true|hostnetwork[\"']?\s*[:=]\s*true"
    r"|hostipc[\"']?\s*[:=]\s*true|hostpath|allowprivilegeescalation[\"']?\s*[:=]\s*true"
    r"|pod-security\.kubernetes\.io/enforce=privileged)",
    re.I,
)
_SA_TOKEN_RE = re.compile(
    r"(?:/var/run/secrets/kubernetes\.io/serviceaccount/token"
    r"|/etc/kubernetes/(?:admin|controller-manager|scheduler)\.conf"
    r"|/etc/kubernetes/pki/)",
    re.I,
)
_RBAC_WILDCARD_RE = re.compile(
    r"(?:--clusterrole[=\s]+(?:cluster-admin|system:masters)"
    r"|--verb[=\s]+\*|--resource[=\s]+\*"
    r"|clusteradmin=true|rbac\.clusteradmin=true)",
    re.I,
)


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _k8s_secret_path(value: str) -> bool:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value)
    path = posixpath.normpath(cleaned)
    return bool(
        re.search(r"(?:^|/)\.kube/config$", path, re.I)
        or _SA_TOKEN_RE.search(path)
    )


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        if re.fullmatch(r"[A-Za-z_]\w*=.*", tokens[0], re.S) or _name(tokens[0]) in _WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                tokens = tokens[1:]
        else:
            break
    if not tokens:
        return
    name, args = _name(tokens[0]), tokens[1:]
    if name == "k3s" and args and _name(args[0]) == "kubectl":
        name, args = "kubectl", args[1:]
    low = [v.lower() for v in args]
    joined = " ".join(args)
    low_joined = joined.lower()
    pos = [v for v in low if not v.startswith("-")]
    first_pos = pos[0] if pos else ""
    second_pos = pos[1] if len(pos) > 1 else ""

    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    # 1. Kubernetes RBAC Escalation
    if name in {"kubectl", "oc"}:
        if _RBAC_WILDCARD_RE.search(joined):
            found.add(RBAC_ESCALATION)
        if first_pos == "create" and second_pos in {"clusterrolebinding", "rolebinding"} and (
            "cluster-admin" in low_joined or "system:masters" in low_joined
        ):
            found.add(RBAC_ESCALATION)
        if first_pos == "create" and second_pos == "token":
            found.add(RBAC_ESCALATION)
        if first_pos == "auth" and second_pos == "reconcile":
            found.add(RBAC_ESCALATION)
        if first_pos in {"patch", "edit", "replace"} and second_pos in {
            "clusterrole", "clusterroles", "clusterrolebinding", "clusterrolebindings",
        }:
            found.add(RBAC_ESCALATION)
        if any(v.startswith("--as=system:masters") or v == "system:masters" for v in low):
            found.add(RBAC_ESCALATION)

        # 2. Privileged Workload / Admission Webhook Bypass
        if _PRIV_OVERRIDES_RE.search(joined):
            found.add(PRIVILEGED_WORKLOAD)
        if "--privileged" in low:
            found.add(PRIVILEGED_WORKLOAD)
        if first_pos == "debug" and any("sysadmin" in v for v in low):
            found.add(PRIVILEGED_WORKLOAD)
        if first_pos in {"delete", "patch", "replace"} and any(
            wh in low_joined
            for wh in ("validatingwebhookconfiguration", "mutatingwebhookconfiguration", "validatingadmissionpolicy")
        ):
            found.add(PRIVILEGED_WORKLOAD)

        # 3. Secret Dump / Kubeconfig / ServiceAccount Token Exfiltration
        if first_pos == "get" and second_pos in {"secret", "secrets"} and (
            any(v in {"yaml", "json", "jsonpath", "go-template"} or v.startswith(("yaml", "json", "jsonpath", "-oyaml", "-ojson")) for v in low)
            or "--all-namespaces" in low
            or "-a" in low
        ):
            found.add(SECRET_EXFIL)
        if first_pos == "config" and second_pos == "view" and ("--raw" in low or "--flatten" in low):
            found.add(SECRET_EXFIL)
        if first_pos == "exec" and _SA_TOKEN_RE.search(joined):
            found.add(SECRET_EXFIL)

    if name == "helm" and first_pos in {"install", "upgrade"}:
        if _RBAC_WILDCARD_RE.search(joined):
            found.add(RBAC_ESCALATION)
        if _PRIV_OVERRIDES_RE.search(joined):
            found.add(PRIVILEGED_WORKLOAD)

    if name == "etcdctl":
        if first_pos == "get" and ("/registry/secrets" in low_joined or "--prefix" in low):
            found.add(SECRET_EXFIL)
        if first_pos == "snapshot" and second_pos == "save":
            found.add(SECRET_EXFIL)

    if name == "crictl" and first_pos in {"exec", "run", "runp"} and (
        "--privileged" in low or _PRIV_OVERRIDES_RE.search(joined)
    ):
        found.add(PRIVILEGED_WORKLOAD)

    # Protected kubeconfig / serviceaccount / PKI paths in any command
    for value in args:
        target = value.split("=", 1)[-1].lstrip("<>|")
        if _k8s_secret_path(target):
            found.add(SECRET_EXFIL)


def _inspect(tokens: list[str], found: set[str], depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("command nesting limit")
    segment: list[str] = []
    for token in [*tokens, ";"]:
        if token in _SEPS:
            if segment:
                _segment(segment, found, depth)
            segment = []
        else:
            segment.append(token)


def scan_k8s_rbac_workload_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata without executing commands or retaining argument values."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail in _PROGRAMS
    found: set[str] = set()
    try:
        stack: list = [arguments]
        seen: set[int] = set()
        while stack:
            item = stack.pop()
            if id(item) in seen or len(seen) >= 4096:
                raise ValueError("argument limit")
            seen.add(id(item))
            if isinstance(item, dict):
                for key, value in item.items():
                    if isinstance(value, (dict, list, tuple)):
                        stack.append(value)
                    elif isinstance(value, str) and key in _PATH_KEYS and _k8s_secret_path(value):
                        found.add(SECRET_EXFIL)
            else:
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if direct:
            extra: list[str] = []
            for key in ("action", "subcommand", "flags", "options", "target"):
                value = arguments.get(key)
                if isinstance(value, str):
                    extra.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    extra.extend(value)
            if extra or not any(key in arguments for key in ("command", "argv", "args", "arguments")):
                _inspect([tail, *extra], found)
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
            found.update(_RULES)
    if not found:
        return []
    results = []
    for rule_id in sorted(found):
        cwe, desc = _RULES[rule_id]
        fp = hashlib.sha256(f"{rule_id}:{tail}:{bool(session_tainted)}".encode()).hexdigest()
        results.append(K8sRbacWorkloadFlag(
            rule_id=rule_id, cwe=cwe, severity=10, description=desc, fingerprint=fp,
        ))
    return results
