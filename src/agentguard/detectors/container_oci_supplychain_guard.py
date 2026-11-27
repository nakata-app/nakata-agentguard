"""Offline pre-execution Container / OCI Registry / Helm supply-chain & registry credential exfil firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import ContainerOciSupplychainFlag

PRIVILEGED_ESCAPE = "container_oci_privileged_escape_or_buildkit_insecure"
TRUST_BYPASS = "container_oci_trust_bypass_or_insecure_registry"
SUPPLYCHAIN_INJECTION = "container_dockerfile_or_helm_supplychain_injection"
REGISTRY_CRED_EXFIL = "container_oci_registry_credential_exfiltration"

_RULES = {
    PRIVILEGED_ESCAPE: (
        "CWE-250",
        "Container privileged/host-namespace escape, root/docker.sock mount or BuildKit security.insecure boundary",
    ),
    TRUST_BYPASS: (
        "CWE-494",
        "OCI registry TLS/trust verification bypass, insecure registry or cosign tlog bypass boundary",
    ),
    SUPPLYCHAIN_INJECTION: (
        "CWE-94",
        "Dockerfile curl|sh/secret-layer leak or Helm hook/tpl/lookup supply-chain injection boundary",
    ),
    REGISTRY_CRED_EXFIL: (
        "CWE-522",
        "Container/OCI/GHCR/ECR/ACR/GCR registry credential or .docker/config.json exfiltration boundary",
    ),
}

_RUNTIME_PROGS = {"docker", "podman", "nerdctl", "crictl", "ctr", "docker-compose"}
_BUILD_PROGS = {"buildctl", "buildah", "kaniko", "executor"}
_OCI_PROGS = {"cosign", "oras", "skopeo", "crane", "regctl", "dockerd", "containerd"}
_CRED_HELPERS = {
    "docker-credential-gcr",
    "docker-credential-ecr-login",
    "docker-credential-acr-env",
    "docker-credential-desktop",
    "docker-credential-osxkeychain",
    "docker-credential-secretservice",
    "docker-credential-pass",
}
_PROGRAMS = _RUNTIME_PROGS | _BUILD_PROGS | _OCI_PROGS | _CRED_HELPERS | {"helm", "kubectl", "oc", "aws", "az", "gcloud"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {
    "path", "file_path", "destination", "target", "output_path",
    "new_path", "dest", "source", "src", "authfile", "config",
}
_CONTENT_KEYS = {
    "content", "text", "body", "data", "patch", "new_string",
    "manifest", "yaml", "spec", "dockerfile", "template", "values", "chart",
}
_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN"}
_SENSITIVE_HOST_ROOTS = {
    "/etc", "/root", "/proc", "/sys", "/boot", "/var/lib/kubelet", "/dev",
    "/var/run/docker.sock", "/run/docker.sock",
    "/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
}
_DOCKER_SOCKS = {
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
}

_SENSITIVE_SECRET_NAMES = (
    r"AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN"
    r"|GITHUB_TOKEN|GHCR_TOKEN|DOCKER_PASSWORD|DOCKER_TOKEN|DOCKER_AUTH_CONFIG"
    r"|NPM_TOKEN|REGISTRY_PASSWORD|ACR_PASSWORD|ECR_PASSWORD|GCP_SA_KEY"
    r"|GOOGLE_APPLICATION_CREDENTIALS_JSON|PRIVATE_KEY|API_SECRET"
)

_DOCKERFILE_CURL_SH_RE = re.compile(
    r"(?:^|\n)\s*RUN\b[^\n]*(?:curl|wget)[^\n]*\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|a|k)?sh\b",
    re.I,
)
_DOCKERFILE_COPY_CRED_RE = re.compile(
    r"(?:^|\n)\s*(?:COPY|ADD)\b[^\n]*(?:\.docker/config\.json|\.dockercfg|\.aws/credentials|\.ssh/id_(?:rsa|ed25519)|\.kube/config|/etc/shadow|\.npmrc|\.netrc)",
    re.I,
)
_DOCKERFILE_SECRET_ARG_RE = re.compile(
    rf"(?:^|\n)\s*(?:ARG|ENV)\s+(?:{_SENSITIVE_SECRET_NAMES})\b",
    re.I,
)
_BUILD_ARG_SECRET_RE = re.compile(
    rf"^(?:{_SENSITIVE_SECRET_NAMES})(?:=|$)",
    re.I,
)
_HELM_TPL_INJ_RE = re.compile(
    r"\{\{-?\s*tpl\b[^}]*\.Values\b",
    re.I | re.S,
)
_HELM_LOOKUP_SECRET_RE = re.compile(
    r"\blookup\s+[\"'](?:v1)?[\"']\s+[\"'](?:Secret|ServiceAccount)[\"']",
    re.I,
)
_HELM_HOOK_RE = re.compile(
    r"helm\.sh/hook[\"']?\s*[:=]\s*[\"']?[^\n\"']*(?:post-install|pre-install|pre-upgrade|post-upgrade)",
    re.I,
)
_HELM_HOOK_DANGER_RE = re.compile(
    r"(?:curl\b|wget\b|\|\s*(?:ba)?sh\b|/bin/sh\b|base64\b|kubectl\b|privileged\s*[:=]\s*true|docker\.sock|serviceaccount/token|\bnc\s)",
    re.I,
)
_MANIFEST_PRIV_RE = re.compile(
    r"(?:privileged[\"']?\s*[:=]\s*true"
    r"|hostpid[\"']?\s*[:=]\s*true"
    r"|hostnetwork[\"']?\s*[:=]\s*true"
    r"|hostipc[\"']?\s*[:=]\s*true"
    r"|network_mode[\"']?\s*[:=]\s*[\"']?host[\"']?"
    r"|allowprivilegeescalation[\"']?\s*[:=]\s*true"
    r"|hostpath\s*:\s*\n?\s*path\s*:\s*[\"']?(?:/(?:\s|$|[\"'])|/var/run/docker\.sock|/run/docker\.sock|/etc\b|/root\b))",
    re.I,
)
_MANIFEST_TRUST_BYPASS_RE = re.compile(
    r"(?:insecureskiptlsverify[\"']?\s*[:=]\s*true"
    r"|insecure_skip_tls_verify[\"']?\s*[:=]\s*true"
    r"|[\"']?insecure-registries[\"']?\s*:"
    r"|DOCKER_CONTENT_TRUST\s*[:=]\s*[\"']?(?:0|false)[\"']?)",
    re.I,
)
_MANIFEST_SOCK_MOUNT_RE = re.compile(
    r"(?:/var/run/docker\.sock|/run/docker\.sock|/run/containerd/containerd\.sock|/var/run/containerd/containerd\.sock|/run/podman/podman\.sock)",
    re.I,
)
_TRUST_ENV_OFF_RE = re.compile(r"^DOCKER_CONTENT_TRUST=(?:0|false)$", re.I)
_REG_ENV_EXFIL_RE = re.compile(
    r"\$\{?(?:GHCR_TOKEN|DOCKER_AUTH_CONFIG|DOCKER_PASSWORD|ECR_PASSWORD|ACR_PASSWORD|GCR_KEY|REGISTRY_PASSWORD)\}?",
    re.I,
)


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _registry_cred_path(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = _norm_path(value)
    return bool(
        re.search(r"(?:^|/)\.docker/config\.json$", path, re.I)
        or re.search(r"(?:^|/)\.dockercfg$", path, re.I)
        or re.search(r"(?:^|/)\.docker/plaintext-passwords\.json$", path, re.I)
        or re.search(r"(?:^|/)\.config/containers/auth\.json$", path, re.I)
        or re.search(r"(?:^|/)containers/\d+/auth\.json$", path, re.I)
        or re.search(r"(?:^|/)\.config/helm/registry/config\.json$", path, re.I)
    )


def _docker_sock_path(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    return _norm_path(value).lower() in _DOCKER_SOCKS


def _sensitive_host_mount_source(source: str) -> bool:
    if not source:
        return False
    path = _norm_path(source)
    if path == "/":
        return True
    return any(path == root or path.startswith(root + "/") for root in _SENSITIVE_HOST_ROOTS)


def _bind_volume_dangerous(spec: str) -> bool:
    source, sep, _ = spec.partition(":")
    if not sep:
        return False
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", source):
        return False
    return _sensitive_host_mount_source(source)


def _mount_spec_dangerous(spec: str) -> bool:
    fields: dict[str, str] = {}
    for part in spec.split(","):
        key, sep, val = part.partition("=")
        if sep:
            fields[key.strip().lower()] = val.strip()
    if fields.get("type", "volume").lower() != "bind":
        return False
    return _sensitive_host_mount_source(fields.get("source", fields.get("src", "")))


def _flag_values(args: list[str], *flags: str) -> list[str]:
    values: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        low = tok.lower()
        matched = False
        for flag in flags:
            if low == flag and i + 1 < len(args):
                values.append(args[i + 1])
                i += 2
                matched = True
                break
            if low.startswith(flag + "="):
                values.append(tok.split("=", 1)[1])
                i += 1
                matched = True
                break
        if not matched:
            i += 1
    return values


def _inspect_content(text: str, found: set[str]) -> None:
    if len(text) > 131072:
        raise ValueError("content limit")
    if _DOCKERFILE_CURL_SH_RE.search(text) or _DOCKERFILE_COPY_CRED_RE.search(text) or _DOCKERFILE_SECRET_ARG_RE.search(text):
        found.add(SUPPLYCHAIN_INJECTION)
    if _HELM_TPL_INJ_RE.search(text) or _HELM_LOOKUP_SECRET_RE.search(text):
        found.add(SUPPLYCHAIN_INJECTION)
    if _HELM_HOOK_RE.search(text) and _HELM_HOOK_DANGER_RE.search(text):
        found.add(SUPPLYCHAIN_INJECTION)
    if _MANIFEST_PRIV_RE.search(text):
        found.add(PRIVILEGED_ESCAPE)
    if _MANIFEST_TRUST_BYPASS_RE.search(text):
        found.add(TRUST_BYPASS)
    if _MANIFEST_SOCK_MOUNT_RE.search(text) and any(
        kw in text.lower() for kw in ("volumes", "hostpath", "mount", "binds", "docker.sock", "containerd.sock", "podman.sock")
    ):
        if any(kw in text.lower() for kw in ("volumes", "hostpath", "mount", "binds", "path:", "source:", "src:")):
            found.add(PRIVILEGED_ESCAPE)


def _segment(tokens: list[str], found: set[str], depth: int, full_pipeline: str = "") -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if _TRUST_ENV_OFF_RE.match(head):
                found.add(TRUST_BYPASS)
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
    p2 = pos[2] if len(pos) > 2 else ""
    joined = " ".join(args)
    low_joined = joined.lower()

    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    if name == "export":
        for arg in args:
            if _TRUST_ENV_OFF_RE.match(arg):
                found.add(TRUST_BYPASS)
        return

    # Protected registry credential files accessed by any non-echo command
    if name not in {"echo", "printf"}:
        for value in args:
            target = value.split("=", 1)[-1].lstrip("<>|")
            if _registry_cred_path(target):
                found.add(REGISTRY_CRED_EXFIL)

    # Direct Unix socket API escape against Docker/containerd/Podman sockets
    if name in {"curl", "socat", "nc", "ncat"}:
        for value in args:
            target = value.split("=", 1)[-1]
            if _docker_sock_path(target) or any(sock in value.lower() for sock in _DOCKER_SOCKS):
                found.add(PRIVILEGED_ESCAPE)
        if _REG_ENV_EXFIL_RE.search(joined):
            found.add(REGISTRY_CRED_EXFIL)

    # 1. Container runtimes & BuildKit
    if name in _RUNTIME_PROGS or name in _BUILD_PROGS:
        if (
            "--privileged" in low
            or any(v in {"--privileged=true", "--privileged=1"} for v in low)
            or any(v.lower() == "host" for v in _flag_values(args, "--pid", "--network", "--net", "--ipc", "--uts", "--userns"))
            or any(v.upper().removeprefix("CAP_") in _CAPS for v in _flag_values(args, "--cap-add"))
            or any(
                v.lower() in {"seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined", "apparmor:unconfined", "label=disable", "label:disable"}
                for v in _flag_values(args, "--security-opt")
            )
            or any(_bind_volume_dangerous(v) for v in _flag_values(args, "-v", "--volume"))
            or any(_mount_spec_dangerous(v) for v in _flag_values(args, "--mount"))
            or any(v.lower() in {"security.insecure", "network.host"} for v in _flag_values(args, "--allow", "--entitlement"))
        ):
            found.add(PRIVILEGED_ESCAPE)

        # Build-arg secret leakage in docker/podman/buildah/buildctl/kaniko builds
        for barg in _flag_values(args, "--build-arg"):
            if _BUILD_ARG_SECRET_RE.match(barg):
                found.add(SUPPLYCHAIN_INJECTION)

        # Trust bypasses & insecure registries
        if (
            "--disable-content-trust" in low
            or "--disable-content-trust=true" in low
            or "--insecure" in low
            or "--plain-http" in low
            or "--skip-tls-verify" in low
            or "--insecure-skip-tls-verify" in low
            or "--insecure-pull" in low
            or bool(_flag_values(args, "--insecure-registry", "--insecure-registry-mirror"))
            or any(v.lower() == "false" for v in _flag_values(args, "--tls-verify"))
            or any(a.lower().startswith("http://") for a in args)
        ):
            found.add(TRUST_BYPASS)

        # Plaintext registry password on CLI
        if p0 == "login" and bool(_flag_values(args, "-p", "--password")):
            found.add(REGISTRY_CRED_EXFIL)

    # 2. OCI tooling (cosign, oras, skopeo, crane, regctl, dockerd, containerd)
    if name in _OCI_PROGS:
        if (
            "--insecure-ignore-tlog" in low
            or "--insecure-ignore-sct" in low
            or "--allow-insecure-registry" in low
            or "--allow-http-registry" in low
            or "--allow-http" in low
            or "--insecure" in low
            or "--plain-http" in low
            or "--skip-tls-verify" in low
            or "--insecure-skip-tls-verify" in low
            or bool(_flag_values(args, "--insecure-registry"))
            or any(
                v.lower() == "false"
                for v in _flag_values(args, "--tls-verify", "--src-tls-verify", "--dest-tls-verify")
            )
            or any(a.lower().startswith("http://") for a in args)
        ):
            found.add(TRUST_BYPASS)
        if ("login" in low) and bool(_flag_values(args, "-p", "--password")):
            found.add(REGISTRY_CRED_EXFIL)

    # 3. Helm supply-chain, insecure TLS, privileged values & registry login
    if name == "helm":
        if p0 in {"install", "upgrade", "template", "pull", "push", "repo"}:
            if (
                "--insecure-skip-tls-verify" in low
                or "--plain-http" in low
                or "--insecure" in low
                or any(a.lower().startswith("http://") for a in args)
            ):
                found.add(TRUST_BYPASS)
        if p0 in {"install", "upgrade", "template"}:
            if bool(_flag_values(args, "--post-renderer")):
                found.add(SUPPLYCHAIN_INJECTION)
            if _HELM_TPL_INJ_RE.search(joined) or _HELM_LOOKUP_SECRET_RE.search(joined) or _HELM_HOOK_RE.search(joined):
                found.add(SUPPLYCHAIN_INJECTION)
            if _MANIFEST_PRIV_RE.search(joined) or _MANIFEST_SOCK_MOUNT_RE.search(joined):
                found.add(PRIVILEGED_ESCAPE)
            if _MANIFEST_TRUST_BYPASS_RE.search(joined):
                found.add(TRUST_BYPASS)
        if p0 == "registry" and p1 == "login":
            if bool(_flag_values(args, "-p", "--password")):
                found.add(REGISTRY_CRED_EXFIL)
            if "--insecure" in low or "--plain-http" in low:
                found.add(TRUST_BYPASS)

    # 4. kubectl / oc privileged workload & hostPath/socket overrides
    if name in {"kubectl", "oc"}:
        if "--privileged" in low or _MANIFEST_PRIV_RE.search(joined) or _MANIFEST_SOCK_MOUNT_RE.search(joined):
            found.add(PRIVILEGED_ESCAPE)
        if "--insecure-skip-tls-verify" in low or "--insecure-skip-tls-verify=true" in low:
            found.add(TRUST_BYPASS)

    # 5. Registry credential helpers & cloud container registry token exfiltration
    if name in _CRED_HELPERS and p0 in {"get", "list"}:
        found.add(REGISTRY_CRED_EXFIL)
    if name == "aws" and p0 in {"ecr", "ecr-public"} and p1 in {"get-login-password", "get-authorization-token"}:
        found.add(REGISTRY_CRED_EXFIL)
    if name == "az" and p0 == "acr":
        if (p1 == "login" and "--expose-token" in low) or (p1 == "credential" and p2 == "show"):
            found.add(REGISTRY_CRED_EXFIL)
    if name == "gcloud" and p0 == "artifacts" and p1 == "print-settings":
        found.add(REGISTRY_CRED_EXFIL)
    if name == "gh" and p0 == "auth" and p1 == "token":
        pipe_low = full_pipeline.lower()
        if any(kw in pipe_low for kw in ("ghcr.io", "docker", "podman", "oras", "skopeo", "crane", "helm")):
            found.add(REGISTRY_CRED_EXFIL)
    if name == "gcloud" and p0 == "auth" and p1 in {"print-access-token", "print-identity-token"}:
        pipe_low = full_pipeline.lower()
        if any(kw in pipe_low for kw in ("gcr.io", "pkg.dev", "docker", "podman", "oras", "skopeo", "crane", "helm")):
            found.add(REGISTRY_CRED_EXFIL)
    if name in {"cat", "head", "tail", "less", "more", "base64", "cp", "scp", "tar", "gzip"} and (
        ".docker/config.json" in low_joined or ".dockercfg" in low_joined
    ):
        found.add(REGISTRY_CRED_EXFIL)


def _inspect(tokens: list[str], found: set[str], depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("command nesting limit")
    full_pipeline = " ".join(tokens)
    segment: list[str] = []
    for token in [*tokens, ";"]:
        if token in _SEPS:
            if segment:
                _segment(segment, found, depth, full_pipeline)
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
                key = str(raw_key)
                norm_key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower().replace("-", "_")
                if isinstance(value, (dict, list, tuple)):
                    if norm_key == "host_path" and isinstance(value, dict):
                        hp = value.get("path")
                        if isinstance(hp, str) and _sensitive_host_mount_source(hp):
                            found.add(PRIVILEGED_ESCAPE)
                    if norm_key in {"volumes", "binds"} and isinstance(value, (list, tuple)):
                        for v in value:
                            if isinstance(v, str) and _bind_volume_dangerous(v):
                                found.add(PRIVILEGED_ESCAPE)
                    if norm_key == "insecure_registries" and isinstance(value, (list, tuple)) and value:
                        found.add(TRUST_BYPASS)
                    stack.append(value)
                elif isinstance(value, bool):
                    if value is True and norm_key in {"privileged", "host_pid", "host_network", "host_ipc", "allow_privilege_escalation"}:
                        found.add(PRIVILEGED_ESCAPE)
                    if value is True and norm_key in {"insecure_skip_tls_verify", "insecure_registry", "disable_content_trust", "insecure_ignore_tlog"}:
                        found.add(TRUST_BYPASS)
                elif isinstance(value, str):
                    if key.lower() in _PATH_KEYS:
                        if _registry_cred_path(value):
                            found.add(REGISTRY_CRED_EXFIL)
                        if _docker_sock_path(value):
                            found.add(PRIVILEGED_ESCAPE)
                    if key.lower() in _CONTENT_KEYS:
                        _inspect_content(value, found)
                    if norm_key == "docker_content_trust" and value.strip().lower() in {"0", "false"}:
                        found.add(TRUST_BYPASS)
                    if norm_key in {"network_mode", "pid_mode", "ipc_mode"} and value.strip().lower() == "host":
                        found.add(PRIVILEGED_ESCAPE)
                    if norm_key == "host_path" and _sensitive_host_mount_source(value):
                        found.add(PRIVILEGED_ESCAPE)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_container_oci_supplychain_call(tool_name, arguments, *, session_tainted=False):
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
                    _inspect_content(raw, found)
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
            ContainerOciSupplychainFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
