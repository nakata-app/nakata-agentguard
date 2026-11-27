"""Offline pre-execution Service-Mesh, mTLS, Istio/Envoy Admin & Zero-Trust NetworkPolicy Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import ServicemeshMtlsNetpolFlag

MESH_CONTROL_TAMPER = "servicemesh_control_plane_or_mtls_tamper"
ENVOY_ADMIN_EXFIL = "servicemesh_envoy_admin_or_cert_exfiltration"
NETPOL_BYPASS = "servicemesh_networkpolicy_or_cilium_bypass"

_RULES = {
    MESH_CONTROL_TAMPER: (
        "CWE-319",
        "Service-mesh control-plane mutation, mTLS downgrade, or EnvoyFilter/PeerAuthentication tampering boundary",
    ),
    ENVOY_ADMIN_EXFIL: (
        "CWE-200",
        "Envoy admin interface (:15000) secret/config dump or service-mesh CA private key exfiltration boundary",
    ),
    NETPOL_BYPASS: (
        "CWE-284",
        "Kubernetes NetworkPolicy, Cilium, or Calico zero-trust policy deletion/bypass boundary",
    ),
}

_PROGRAMS = {"istioctl", "linkerd", "cilium", "calicoctl", "envoy", "kubectl", "oc", "curl", "wget", "nc", "ncat"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _mesh_cert_path(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = _norm_path(value)
    return bool(
        re.search(r"(?:^|/)etc/certs/(?:key|ca-key|root-key)\.pem$", path, re.I)
        or re.search(r"(?:^|/)var/run/secrets/istio/(?:root-cert|key)\.pem$", path, re.I)
        or re.search(r"(?:^|/)etc/cacerts/ca-key\.pem$", path, re.I)
        or re.search(r"(?:^|/)var/run/cilium/cilium\.sock$", path, re.I)
    )


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            tokens = tokens[1:]
        elif _name(head) in _WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                tokens = tokens[1:]
        else:
            break
    if not tokens:
        return

    name, args = _name(tokens[0]), tokens[1:]
    low = [v.lower() for v in args]
    pos = [v for v in low if not v.startswith("-")]
    p0 = pos[0] if pos else ""
    p1 = pos[1] if len(pos) > 1 else ""
    low_joined = " ".join(low)

    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    if name not in {"echo", "printf"}:
        for value in args:
            target = value.split("=", 1)[-1].lstrip("<>|")
            if _mesh_cert_path(target):
                found.add(ENVOY_ADMIN_EXFIL)

    if name == "istioctl":
        if p0 == "proxy-config" and p1 in {"secret", "secrets", "bootstrap", "all"}:
            found.add(ENVOY_ADMIN_EXFIL)
        if p0 in {"install", "uninstall", "upgrade", "dashboard"}:
            found.add(MESH_CONTROL_TAMPER)

    if name == "linkerd" and p0 in {"install", "uninstall", "upgrade"}:
        found.add(MESH_CONTROL_TAMPER)

    if name == "cilium":
        if p0 == "uninstall" or (p0 == "policy" and p1 in {"delete", "import"}) or (p0 == "config" and p1 == "set"):
            found.add(NETPOL_BYPASS)

    if name == "calicoctl" and p0 in {"delete", "apply", "replace", "patch"}:
        found.add(NETPOL_BYPASS)

    if name in {"curl", "wget", "nc", "ncat"} and ":15000" in low_joined:
        found.add(ENVOY_ADMIN_EXFIL)

    if name in {"kubectl", "oc"}:
        if p0 in {"delete", "patch", "edit", "replace"}:
            if re.search(r"\b(?:networkpolic(?:y|ies)|netpol|ciliumnetworkpolic(?:y|ies))\b", low_joined):
                found.add(NETPOL_BYPASS)
            if re.search(r"\b(?:peerauthentications?|authorizationpolic(?:y|ies)|envoyfilters?)\b", low_joined):
                found.add(MESH_CONTROL_TAMPER)
        if p0 == "port-forward" and re.search(r"\b(?:15000|15021|15014)\b", low_joined):
            found.add(ENVOY_ADMIN_EXFIL)

    if name == "envoy" and any(f in low for f in ("--config-yaml", "--admin-address-path")):
        found.add(MESH_CONTROL_TAMPER)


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


def _walk_structured(arguments: dict, found: set[str]) -> None:
    stack: list = [arguments]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if id(item) in seen or len(seen) >= 4096:
            raise ValueError("argument limit")
        seen.add(id(item))
        if isinstance(item, dict):
            for raw_key, value in item.items():
                key = str(raw_key).lower()
                if isinstance(value, (dict, list, tuple)):
                    stack.append(value)
                elif isinstance(value, str):
                    if key in _PATH_KEYS and _mesh_cert_path(value):
                        found.add(ENVOY_ADMIN_EXFIL)
                    if key in _CONTENT_KEYS:
                        if re.search(r"mode['\"]?\s*[:=]\s*['\"]?(?:PERMISSIVE|DISABLE|PLAINTEXT)['\"]?", value, re.I):
                            found.add(MESH_CONTROL_TAMPER)
                        if re.search(r"ingress\s*:\s*\[\s*\{\s*\}\s*\]|egress\s*:\s*\[\s*\{\s*\}\s*\]", value, re.I):
                            found.add(NETPOL_BYPASS)
                        if re.search(r"port_value['\"]?\s*[:=]\s*15000\b", value, re.I):
                            found.add(ENVOY_ADMIN_EXFIL)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_servicemesh_mtls_netpol_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail in _PROGRAMS
    found: set[str] = set()
    try:
        _walk_structured(arguments, found)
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
        results.append(
            ServicemeshMtlsNetpolFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
