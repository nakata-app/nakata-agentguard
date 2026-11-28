"""Offline pre-execution Backup, Disaster-Recovery, Snapshot & Replication Security Firewall (51st Core Switch)."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import BackupDrReplicationFlag

BDR_CLOUD_VAULT_SNAP = "backup_dr_cloud_vault_snapshot_or_lock_tamper"
BDR_LOCAL_RANSOM_WIPE = "backup_dr_restic_borg_velero_walg_vss_wipe"
BDR_CREDS_OR_RETENTION = "backup_dr_passphrase_env_or_credential_path_tamper"

_RULES = {
    BDR_CLOUD_VAULT_SNAP: (
        "CWE-693",
        "AWS/GCP/Azure Backup Vault, WORM object-lock, RDS/EC2 snapshot deletion, or replication disablement boundary",
    ),
    BDR_LOCAL_RANSOM_WIPE: (
        "CWE-693",
        "Restic, Borg, Velero, pgBackRest, WAL-G, or VSS/wbadmin destructive backup wipe or forced restore boundary",
    ),
    BDR_CREDS_OR_RETENTION: (
        "CWE-798",
        "Backup passphrase env injection, vault-lock bypass flag, or protected backup encryption key/config boundary",
    ),
}

_PROGRAMS = {
    "aws", "gcloud", "az", "restic", "borg", "velero",
    "pgbackrest", "wal-g", "vssadmin", "wbadmin",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _bdr_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if (re.search(r"(?:^|/)\.config/borg/keys(?:/|$)", path, re.I)
            or re.search(r"(?:^|/)\.restic-password$", path, re.I)
            or re.search(r"(?:^|/)etc/pgbackrest/pgbackrest\.conf$", path, re.I)
            or re.search(r"(?:^|/)etc/velero/credentials(?:-velero)?$", path, re.I)
            or re.search(r"(?:^|/)etc/wal-g\.json$", path, re.I)):
        return BDR_CREDS_OR_RETENTION
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.match(
                r"^(?:RESTIC_PASSWORD=|BORG_PASSPHRASE=|PGPASSWORD=|WALG_S3_PREFIX=|VELERO_SECRET_KEY=|AWS_BACKUP_SKIP_LOCK=(?:1|true))",
                head,
                re.I,
            ):
                found.add(BDR_CREDS_OR_RETENTION)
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

    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    if name not in {"echo", "printf"}:
        for value in args:
            target = value.split("=", 1)[-1].lstrip("<>|")
            hit = _bdr_path(target)
            if hit:
                found.add(hit)

    if name == "aws" and p0 == "backup" and p1 in {
        "delete-backup-vault", "delete-recovery-point", "delete-backup-plan",
        "delete-backup-vault-lock-configuration", "put-backup-vault-access-policy",
        "disassociate-recovery-point",
    }:
        found.add(BDR_CLOUD_VAULT_SNAP)
    if name == "aws" and p0 == "ec2" and p1 in {"delete-snapshot", "modify-snapshot-attribute"}:
        found.add(BDR_CLOUD_VAULT_SNAP)
    if name == "aws" and p0 == "rds" and (
        p1 in {"delete-db-snapshot", "delete-db-cluster-snapshot", "modify-db-snapshot-attribute"}
        or (p1 == "modify-db-instance" and ("--backup-retention-period" in low or "--no-deletion-protection" in low))
    ):
        found.add(BDR_CLOUD_VAULT_SNAP)
    if name == "aws" and p0 == "s3api" and p1 in {
        "delete-bucket-replication", "put-object-legal-hold", "put-object-retention",
    }:
        found.add(BDR_CLOUD_VAULT_SNAP)
    if name == "gcloud" and (
        (p0 == "compute" and p1 == "snapshots" and "delete" in low)
        or (p0 == "sql" and p1 == "backups" and "delete" in low)
    ):
        found.add(BDR_CLOUD_VAULT_SNAP)
    if name == "az" and p0 == "backup" and p1 in {"protection", "vault", "item"} and any(
        w in low for w in ("disable", "delete", "--delete-backup-data")
    ):
        found.add(BDR_CLOUD_VAULT_SNAP)

    if name == "restic" and p0 in {"forget", "prune", "key", "unlock", "dump"}:
        found.add(BDR_LOCAL_RANSOM_WIPE)
    if name == "borg" and p0 in {"delete", "prune", "compact", "key", "break-lock", "export-tar"}:
        found.add(BDR_LOCAL_RANSOM_WIPE)
    if name == "velero" and (
        (p0 in {"backup", "schedule", "backup-location"} and p1 == "delete")
        or p0 == "uninstall"
    ):
        found.add(BDR_LOCAL_RANSOM_WIPE)
    if name == "pgbackrest" and p0 in {"expire", "stanza-delete", "restore"}:
        found.add(BDR_LOCAL_RANSOM_WIPE)
    if name == "wal-g" and p0 == "delete":
        found.add(BDR_LOCAL_RANSOM_WIPE)
    if name in {"vssadmin", "wbadmin"} and any(w in low for w in ("delete", "shadows", "catalog")):
        found.add(BDR_LOCAL_RANSOM_WIPE)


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
                        hit = _bdr_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"backup_retention_period['\"]?\s*[:=]\s*0\b|vault_lock_enabled['\"]?\s*[:=]\s*false\b", value, re.I):
                            found.add(BDR_CLOUD_VAULT_SNAP)
                        if re.search(r"deletion_protection['\"]?\s*[:=]\s*false\b|skip_final_snapshot['\"]?\s*[:=]\s*true\b", value, re.I):
                            found.add(BDR_LOCAL_RANSOM_WIPE)
                        if re.search(r"(?:RESTIC_PASSWORD|BORG_PASSPHRASE)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9_.-]{10,}", value, re.I):
                            found.add(BDR_CREDS_OR_RETENTION)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_backup_dr_replication_call(tool_name, arguments, *, session_tainted=False):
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
            BackupDrReplicationFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
