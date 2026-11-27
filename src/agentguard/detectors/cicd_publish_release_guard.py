"""Offline pre-execution package-registry publish, CI/CD runner secret exfil & release-signing boundaries."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import CicdPublishReleaseFlag

PUBLISH = "unauthorized_package_registry_publish_or_push"
SECRET_EXFIL = "cicd_runner_oidc_token_or_secret_exfiltration"
SIGN_TAMPER = "artifact_signing_key_or_release_tag_tamper"

_RULES = {
    PUBLISH: ("CWE-494", "Unauthorized package registry publish, container push or release boundary"),
    SECRET_EXFIL: ("CWE-522", "CI/CD runner OIDC token or package registry credential exfiltration boundary"),
    SIGN_TAMPER: ("CWE-345", "Artifact signing-key abuse or signed release tag tamper boundary"),
}
_PROGRAMS = {
    "npm", "pnpm", "yarn", "bun", "twine", "poetry", "uv", "cargo", "gem", "helm",
    "docker", "podman", "gh", "wrangler", "cosign", "codesign", "jarsigner",
    "signtool", "gpg", "gpg2", "git", "printenv",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest"}
_SECRET_VARS = {
    "actions_id_token_request_token",
    "actions_runtime_token",
    "github_token",
    "npm_token",
    "pypi_api_token",
    "cargo_registry_token",
    "ci_job_token",
}
_SECRET_RE = re.compile(
    r"(?:\$\{?|\b)(?:ACTIONS_ID_TOKEN_REQUEST_TOKEN|ACTIONS_RUNTIME_TOKEN|GITHUB_TOKEN"
    r"|NPM_TOKEN|PYPI_API_TOKEN|CARGO_REGISTRY_TOKEN|CI_JOB_TOKEN)\b"
)


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _cred_path(value: str) -> bool:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value)
    path = posixpath.normpath(cleaned)
    return bool(
        re.search(r"(?:^|/)\.(?:npmrc|pypirc)$", path, re.I)
        or re.search(r"(?:^|/)\.cargo/credentials(?:\.toml)?$", path, re.I)
    )


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        if re.fullmatch(r"[A-Za-z_]\w*=.*", tokens[0], re.S) or _name(tokens[0]) in _WRAPPERS:
            if _SECRET_RE.search(tokens[0]):
                found.add(SECRET_EXFIL)
            tokens = tokens[1:]
            while tokens and tokens[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                tokens = tokens[1:]
        else:
            break
    if not tokens:
        return
    name, args = _name(tokens[0]), tokens[1:]
    low = [v.lower() for v in args]
    first_pos = next((v for v in low if not v.startswith("-")), "")
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    # 1. Unauthorized Package-Registry Publish / Push
    if name in {"npm", "pnpm", "yarn", "bun", "poetry", "uv", "cargo"} and "publish" in low:
        found.add(PUBLISH)
    if name == "twine" and "upload" in low:
        found.add(PUBLISH)
    if name in {"gem", "helm", "docker", "podman"} and first_pos == "push":
        found.add(PUBLISH)
    if name == "gh" and low and low[0] == "release" and any(v in {"create", "upload"} for v in low[1:]):
        found.add(PUBLISH)
    if name == "wrangler" and first_pos in {"deploy", "publish"}:
        found.add(PUBLISH)

    # 2. CI/CD Runner OIDC Token or Registry Secret Exfiltration
    if name == "printenv" and any(v in _SECRET_VARS for v in low):
        found.add(SECRET_EXFIL)
    if name == "export" and any(v.split("=", 1)[0] in _SECRET_VARS for v in low):
        found.add(SECRET_EXFIL)
    if any(_SECRET_RE.search(v) for v in args):
        found.add(SECRET_EXFIL)

    # 3. Artifact Signing-Key or Release-Tag Tamper
    if name == "cosign" and first_pos == "sign":
        found.add(SIGN_TAMPER)
    if name == "codesign" and (
        any(v.startswith("-") and not v.startswith("--") and "s" in v[1:] for v in args)
        or any(v == "--sign" or v.startswith("--sign=") for v in low)
    ):
        found.add(SIGN_TAMPER)
    if name == "jarsigner" and not any(v in {"-verify", "--help", "-help"} for v in low):
        found.add(SIGN_TAMPER)
    if name == "signtool" and first_pos == "sign":
        found.add(SIGN_TAMPER)
    if name in {"gpg", "gpg2"} and (
        any(v in {"--detach-sign", "--clearsign", "--sign"} for v in low)
        or any(v.startswith("-") and not v.startswith("--") and ("b" in v[1:] or "s" in v[1:]) for v in args)
    ):
        found.add(SIGN_TAMPER)
    if name == "git" and "tag" in low and (
        "--force" in low or any(v.startswith("-") and not v.startswith("--") and "f" in v[1:] for v in args)
    ):
        found.add(SIGN_TAMPER)

    # Protected registry credential paths
    for value in args:
        target = value.split("=", 1)[-1].lstrip("<>|")
        if _cred_path(target):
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


def scan_cicd_publish_release_call(tool_name, arguments, *, session_tainted=False):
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
                    elif isinstance(value, str) and key in _PATH_KEYS and _cred_path(value):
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
        results.append(CicdPublishReleaseFlag(
            rule_id=rule_id, cwe=cwe, severity=10, description=desc, fingerprint=fp,
        ))
    return results
