"""Offline pre-execution Secret-Manager, HashiCorp Vault, HSM & Envelope-KMS Security Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import SecretManagerVaultHsmFlag

VAULT_OP_EXFIL = "sec_vault_operator_policy_token_or_secret_exfil"
HSM_PKCS11_EXPORT = "sec_hsm_pkcs11_key_export_wipe_or_init"
SOPS_SECRET_MGR = "sec_sops_age_doppler_op_or_bws_secret_dump"

_RULES = {
    VAULT_OP_EXFIL: (
        "CWE-522",
        "HashiCorp Vault operator unseal/rekey/root, audit disablement, ACL tamper, or secret exfiltration boundary",
    ),
    HSM_PKCS11_EXPORT: (
        "CWE-321",
        "HSM/PKCS#11/SoftHSM/YubiHSM/CloudHSM object extraction, slot wipe, or token re-initialization boundary",
    ),
    SOPS_SECRET_MGR: (
        "CWE-798",
        "SOPS/age/Chamber/Doppler/Infisical/1Password/Bitwarden secret dump or private-key path exposure boundary",
    ),
}

_PROGRAMS = {
    "vault", "pkcs11-tool", "softhsm2-util", "yubihsm-shell", "cloudhsm_mgmt_util",
    "sops", "age-keygen", "chamber", "doppler", "infisical", "op", "bws",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _secret_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if (re.search(r"(?:^|/)\.vault-token$", path, re.I)
            or re.search(r"(?:^|/)etc/vault(?:\.d)?/(?:vault\.hcl|config\.hcl|unseal\.keys)$", path, re.I)):
        return VAULT_OP_EXFIL
    if re.search(r"(?:^|/)(?:var/lib/softhsm|etc/softhsm2\.conf)(?:/|$)", path, re.I):
        return HSM_PKCS11_EXPORT
    if (re.search(r"(?:^|/)\.config/sops/age/keys\.txt$", path, re.I)
            or re.search(r"(?:^|/)\.doppler/\.doppler\.yaml$", path, re.I)
            or re.search(r"(?:^|/)\.config/op/config$", path, re.I)):
        return SOPS_SECRET_MGR
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.match(r"^(?:VAULT_SKIP_VERIFY=(?:1|true)|VAULT_TOKEN=)", head, re.I):
                found.add(VAULT_OP_EXFIL)
            elif re.match(r"^(?:SOPS_AGE_KEY=|DOPPLER_TOKEN=|OP_SERVICE_ACCOUNT_TOKEN=)", head, re.I):
                found.add(SOPS_SECRET_MGR)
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
            hit = _secret_path(target)
            if hit:
                found.add(hit)

    if name == "vault":
        if ("-tls-skip-verify" in low or "-tls-skip-verify=true" in low_joined
                or (p0 == "operator" and p1 in {"init", "unseal", "rekey", "generate-root", "raft"})
                or (p0 == "token" and p1 in {"create", "revoke", "lookup"})
                or (p0 == "policy" and p1 in {"write", "delete"})
                or (p0 == "audit" and p1 == "disable")
                or (p0 == "kv" and p1 in {"get", "export", "delete", "destroy", "metadata"})
                or p0 in {"read", "write", "delete"}
                or (p0 in {"secrets", "auth"} and p1 in {"enable", "disable"})):
            found.add(VAULT_OP_EXFIL)

    if name == "pkcs11-tool" and any(f in low for f in ("--read-object", "--delete-object", "--init-token", "--init-pin", "--set-id", "-r")):
        found.add(HSM_PKCS11_EXPORT)
    if name == "softhsm2-util" and any(f in low for f in ("--delete-token", "--init-token", "--import")):
        found.add(HSM_PKCS11_EXPORT)
    if name == "yubihsm-shell" and any(w in low_joined for w in ("wrap", "export", "reset", "delete")):
        found.add(HSM_PKCS11_EXPORT)
    if name == "cloudhsm_mgmt_util":
        found.add(HSM_PKCS11_EXPORT)

    if name == "sops" and (any(f in low for f in ("-d", "--decrypt", "--extract", "set")) or p0 == "decrypt"):
        found.add(SOPS_SECRET_MGR)
    if name == "age-keygen":
        found.add(SOPS_SECRET_MGR)
    if name == "chamber" and p0 in {"export", "read", "write", "delete", "exec"}:
        found.add(SOPS_SECRET_MGR)
    if name == "doppler" and p0 == "secrets" and p1 in {"download", "get", "set", "delete"}:
        found.add(SOPS_SECRET_MGR)
    if name == "infisical" and (p0 == "export" or (p0 == "secrets" and p1 in {"get", "set", "delete"})):
        found.add(SOPS_SECRET_MGR)
    if name == "op" and (p0 in {"read", "inject", "run"} or (p0 == "item" and p1 in {"get", "delete", "edit"}) or (p0 == "vault" and p1 == "delete")):
        found.add(SOPS_SECRET_MGR)
    if name == "bws" and p0 == "secret" and p1 in {"get", "list", "delete", "edit"}:
        found.add(SOPS_SECRET_MGR)
    if name in {"curl", "wget"}:
        if (re.search(r"/v1/(?:sys/(?:audit|seal|unseal|rekey|generate-root|policies|raw)|auth/token/create|secret/data/)", low_joined)
                and any(w in low_joined for w in ("x-vault-token", "8200", "vault"))):
            found.add(VAULT_OP_EXFIL)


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
                    if key in _PATH_KEYS:
                        hit = _secret_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"tls_disable\s*[:=]\s*(?:true|1)\b|raw_storage_endpoint\s*[:=]\s*true\b", value, re.I):
                            found.add(VAULT_OP_EXFIL)
                        if re.search(r"CKA_EXTRACTABLE\s*[:=]\s*true\b|pkcs11_pin\s*[:=]\s*['\"][^'\"]+['\"]", value, re.I):
                            found.add(HSM_PKCS11_EXPORT)
                        if re.search(r"AGE-SECRET-KEY-1[0-9A-Z]{20,}", value, re.I):
                            found.add(SOPS_SECRET_MGR)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_secret_manager_vault_hsm_call(tool_name, arguments, *, session_tainted=False):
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
            SecretManagerVaultHsmFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
