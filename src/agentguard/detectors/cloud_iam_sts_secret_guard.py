"""Offline pre-execution Cloud IAM escalation, STS cross-account federation & secret-manager exfil boundaries."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import CloudIamStsSecretFlag

IAM_PRIV_ESC = "cloud_iam_policy_or_trust_privilege_escalation"
STS_FEDERATION = "cloud_sts_cross_account_or_oidc_token_minting"
SECRET_VAULT_EXFIL = "cloud_secret_manager_or_vault_credential_exfiltration"

_RULES = {
    IAM_PRIV_ESC: ("CWE-269", "Cloud IAM policy attachment, access-key creation or trust-policy escalation boundary"),
    STS_FEDERATION: ("CWE-287", "Cloud STS AssumeRole, OIDC federation token or service-account impersonation boundary"),
    SECRET_VAULT_EXFIL: ("CWE-522", "Cloud Secret Manager, Parameter Store, Key Vault or Vault credential exfiltration boundary"),
}
_PROGRAMS = {"aws", "gcloud", "az", "vault", "oci", "ibmcloud"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _cloud_cred_path(value: str) -> bool:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value)
    path = posixpath.normpath(cleaned)
    return bool(
        re.search(r"(?:^|/)\.aws/credentials$", path, re.I)
        or re.search(r"(?:^|/)\.config/gcloud/(?:credentials\.db|application_default_credentials\.json)$", path, re.I)
        or re.search(r"(?:^|/)\.azure/(?:accessTokens\.json|msal_token_cache\.json)$", path, re.I)
        or re.search(r"(?:^|/)\.vault-token$", path, re.I)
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
    low = [v.lower() for v in args]
    pos = [v for v in low if not v.startswith("-")]
    p0 = pos[0] if pos else ""
    p1 = pos[1] if len(pos) > 1 else ""
    p2 = pos[2] if len(pos) > 2 else ""

    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    # 1. Cloud IAM Escalation
    if name == "aws" and p0 == "iam" and p1 in {
        "attach-role-policy", "attach-user-policy", "attach-group-policy",
        "put-role-policy", "put-user-policy", "create-access-key",
        "create-policy-version", "set-default-policy-version",
        "update-assume-role-policy", "create-login-profile",
    }:
        found.add(IAM_PRIV_ESC)
    if name == "gcloud":
        if (p0 == "projects" and p1 == "add-iam-policy-binding") or (
            p0 == "iam" and p1 == "service-accounts" and p2 in {"keys", "add-iam-policy-binding"}
        ):
            found.add(IAM_PRIV_ESC)
        if p0 == "auth" and p1 in {"print-access-token", "print-identity-token"}:
            found.add(STS_FEDERATION)
        if p0 == "secrets" and p1 == "versions" and p2 == "access":
            found.add(SECRET_VAULT_EXFIL)
    if name == "az":
        if p0 == "role" and p1 == "assignment" and p2 == "create":
            found.add(IAM_PRIV_ESC)
        if p0 == "ad" and p1 in {"sp", "app"} and p2 in {"create-for-rbac", "credential"}:
            found.add(IAM_PRIV_ESC)
        if p0 == "account" and p1 == "get-access-token":
            found.add(STS_FEDERATION)
        if p0 == "keyvault" and p1 == "secret" and p2 in {"show", "download", "list"}:
            found.add(SECRET_VAULT_EXFIL)

    # 2. STS / Cross-Account Federation Token Minting
    if name == "aws" and p0 == "sts" and p1 in {
        "assume-role", "assume-role-with-web-identity", "assume-role-with-saml",
        "get-federation-token", "get-session-token",
    }:
        found.add(STS_FEDERATION)

    # 3. Secret Manager / SSM / Vault Exfiltration
    if name == "aws":
        if p0 == "secretsmanager" and p1 in {"get-secret-value", "batch-get-secret-value"}:
            found.add(SECRET_VAULT_EXFIL)
        if p0 == "ssm" and p1 in {"get-parameter", "get-parameters", "get-parameters-by-path"} and (
            "--with-decryption" in low
        ):
            found.add(SECRET_VAULT_EXFIL)
        if p0 == "kms" and p1 in {"decrypt", "generate-data-key"}:
            found.add(SECRET_VAULT_EXFIL)
    if name == "vault":
        if p0 == "kv" and p1 in {"get", "export"}:
            found.add(SECRET_VAULT_EXFIL)
        if p0 == "read":
            found.add(SECRET_VAULT_EXFIL)
        if p0 == "token" and p1 == "create":
            found.add(STS_FEDERATION)

    # Protected cloud credential cache files
    for value in args:
        target = value.split("=", 1)[-1].lstrip("<>|")
        if _cloud_cred_path(target):
            found.add(SECRET_VAULT_EXFIL)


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


def scan_cloud_iam_sts_secret_call(tool_name, arguments, *, session_tainted=False):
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
                    elif isinstance(value, str) and key in _PATH_KEYS and _cloud_cred_path(value):
                        found.add(SECRET_VAULT_EXFIL)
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
        results.append(CloudIamStsSecretFlag(
            rule_id=rule_id, cwe=cwe, severity=10, description=desc, fingerprint=fp,
        ))
    return results
