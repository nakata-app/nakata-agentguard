"""Offline pre-execution IaC State, Cloud Storage Public-ACL & KMS Key-Policy Exfiltration Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import IacStateKmsDriftFlag

IAC_STATE_EXFIL = "iac_state_exfil_or_unapproved_apply"
STORAGE_PUBLIC_ACL = "iac_storage_public_acl_or_policy_tamper"
KMS_KEY_TAMPER = "iac_kms_key_policy_or_deletion_tamper"

_RULES = {
    IAC_STATE_EXFIL: (
        "CWE-312",
        "IaC state/tfvars secret exfiltration or unapproved Terraform/Pulumi mutation boundary",
    ),
    STORAGE_PUBLIC_ACL: (
        "CWE-732",
        "Cloud storage public ACL grant, public-access-block disable, or bucket policy tamper boundary",
    ),
    KMS_KEY_TAMPER: (
        "CWE-320",
        "Cloud KMS key policy tampering, rotation disable, or key deletion scheduling boundary",
    ),
}

_PROGRAMS = {"terraform", "tofu", "terragrunt", "pulumi", "aws", "gsutil", "gcloud", "az"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec", "hcl"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _iac_secret_path(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = _norm_path(value)
    return bool(
        re.search(r"\.tfstate(?:\.backup)?$", path, re.I)
        or re.search(r"(?:^|/)(?:terraform|secrets)\.tfvars(?:\.json)?$", path, re.I)
        or re.search(r"(?:^|/)\.pulumi/credentials\.json$", path, re.I)
        or re.search(r"(?:^|/)(?:\.terraformrc|credentials\.tfrc\.json)$", path, re.I)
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
    p2 = pos[2] if len(pos) > 2 else ""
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
            if _iac_secret_path(target):
                found.add(IAC_STATE_EXFIL)

    if name in {"terraform", "tofu", "terragrunt"}:
        if p0 == "state" and p1 in {"pull", "push", "rm", "mv", "replace-provider"}:
            found.add(IAC_STATE_EXFIL)
        if p0 == "output" and any(f in low for f in ("-json", "--json", "-raw")):
            found.add(IAC_STATE_EXFIL)
        if p0 in {"apply", "destroy"} and any(f in low for f in ("-auto-approve", "--auto-approve")):
            found.add(IAC_STATE_EXFIL)
        if p0 in {"force-unlock", "import"}:
            found.add(IAC_STATE_EXFIL)

    if name == "pulumi":
        if p0 == "stack" and p1 in {"export", "import"}:
            found.add(IAC_STATE_EXFIL)
        if p0 == "config" and "--show-secrets" in low:
            found.add(IAC_STATE_EXFIL)
        if p0 in {"up", "destroy"} and any(f in low for f in ("--yes", "-y")):
            found.add(IAC_STATE_EXFIL)

    if name == "aws":
        if p0 == "s3api" and p1 in {
            "put-bucket-acl", "put-object-acl", "delete-public-access-block",
            "put-public-access-block", "put-bucket-policy",
        }:
            found.add(STORAGE_PUBLIC_ACL)
        if p0 == "s3" and p1 in {"cp", "sync"} and re.search(
            r"--acl(?:=|\s+)(?:public-read|public-read-write|authenticated-read)\b", low_joined
        ):
            found.add(STORAGE_PUBLIC_ACL)
        if p0 == "kms" and p1 in {
            "put-key-policy", "schedule-key-deletion", "disable-key-rotation", "disable-key",
        }:
            found.add(KMS_KEY_TAMPER)

    if name == "gsutil" and p0 in {"acl", "iam"} and p1 == "ch" and any(
        k in low_joined for k in ("allusers", "allauthenticatedusers")
    ):
        found.add(STORAGE_PUBLIC_ACL)

    if name == "gcloud":
        if p0 == "storage" and p1 == "buckets" and p2 == "add-iam-policy-binding" and any(
            k in low_joined for k in ("allusers", "allauthenticatedusers")
        ):
            found.add(STORAGE_PUBLIC_ACL)
        if p0 == "kms" and p1 == "keys" and p2 in {"add-iam-policy-binding", "versions"}:
            found.add(KMS_KEY_TAMPER)

    if name == "az":
        if p0 == "storage" and p1 == "container" and p2 == "set-permission":
            found.add(STORAGE_PUBLIC_ACL)
        if p0 == "keyvault" and (p1 == "set-policy" or (p1 == "key" and p2 in {"delete", "purge"})):
            found.add(KMS_KEY_TAMPER)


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
                    if key in _PATH_KEYS and _iac_secret_path(value):
                        found.add(IAC_STATE_EXFIL)
                    if key in _CONTENT_KEYS:
                        if re.search(r"['\"]?acl['\"]?\s*[:=]\s*['\"]?(?:public-read|public-read-write)['\"]?", value, re.I):
                            found.add(STORAGE_PUBLIC_ACL)
                        if re.search(r"['\"]?(?:enable_key_rotation|EnableKeyRotation)['\"]?\s*[:=]\s*false\b", value, re.I):
                            found.add(KMS_KEY_TAMPER)
                        if re.search(r"['\"]?encrypt['\"]?\s*[:=]\s*false\b", value, re.I):
                            found.add(IAC_STATE_EXFIL)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_iac_state_kms_drift_call(tool_name, arguments, *, session_tainted=False):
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
            IacStateKmsDriftFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
