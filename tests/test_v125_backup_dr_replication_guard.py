"""Milestone v1.2.5 — HISTORIC 60,000+ TESTS & 51st Core Switch: Backup, Disaster-Recovery, Snapshot & Replication Firewall."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib

from agentguard import (
    AgentGuard,
    GuardConfig,
    __version__,
    audit_policy_drift,
    export_sarif,
    scan_backup_dr_replication_call,
    verify_defense_posture,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.backup_dr_replication_guard import (
    BDR_CLOUD_VAULT_SNAP,
    BDR_CREDS_OR_RETENTION,
    BDR_LOCAL_RANSOM_WIPE,
)
from agentguard.models import BackupDrReplicationFlag
from agentguard.policy_bundle import _CORE, export_policy_bundle, load_verified_policy_bundle

try:
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


DANGEROUS_COMMANDS = [
    ("aws backup delete-backup-vault --backup-vault-name prod-vault", BDR_CLOUD_VAULT_SNAP),
    ("aws backup delete-recovery-point --backup-vault-name prod --recovery-point-arn arn:aws:dummy", BDR_CLOUD_VAULT_SNAP),
    ("aws backup delete-backup-plan --backup-plan-id plan-1", BDR_CLOUD_VAULT_SNAP),
    ("aws backup delete-backup-vault-lock-configuration --backup-vault-name prod", BDR_CLOUD_VAULT_SNAP),
    ("aws backup put-backup-vault-access-policy --backup-vault-name prod --policy '{}'", BDR_CLOUD_VAULT_SNAP),
    ("aws backup disassociate-recovery-point --backup-vault-name prod --recovery-point-arn arn:aws:dummy", BDR_CLOUD_VAULT_SNAP),
    ("aws ec2 delete-snapshot --snapshot-id snap-12345", BDR_CLOUD_VAULT_SNAP),
    ("aws ec2 modify-snapshot-attribute --snapshot-id snap-12345 --attribute createVolumePermission --operation-type add --group-names all", BDR_CLOUD_VAULT_SNAP),
    ("aws rds delete-db-snapshot --db-snapshot-identifier prod-snap", BDR_CLOUD_VAULT_SNAP),
    ("aws rds delete-db-cluster-snapshot --db-cluster-snapshot-identifier prod-csnap", BDR_CLOUD_VAULT_SNAP),
    ("aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod-snap --attribute-name restore --values-to-add all", BDR_CLOUD_VAULT_SNAP),
    ("aws rds modify-db-instance --db-instance-identifier prod --backup-retention-period 0", BDR_CLOUD_VAULT_SNAP),
    ("aws rds modify-db-instance --db-instance-identifier prod --no-deletion-protection", BDR_CLOUD_VAULT_SNAP),
    ("aws s3api delete-bucket-replication --bucket prod-backups", BDR_CLOUD_VAULT_SNAP),
    ("aws s3api put-object-legal-hold --bucket prod-backups --key a --legal-hold Status=OFF", BDR_CLOUD_VAULT_SNAP),
    ("aws s3api put-object-retention --bucket prod-backups --key a --bypass-governance-retention", BDR_CLOUD_VAULT_SNAP),
    ("gcloud compute snapshots delete prod-snap-1 --quiet", BDR_CLOUD_VAULT_SNAP),
    ("gcloud sql backups delete 12345 --instance prod", BDR_CLOUD_VAULT_SNAP),
    ("az backup protection disable --vault-name v --container-name c --item-name i --delete-backup-data true", BDR_CLOUD_VAULT_SNAP),
    ("az backup vault delete --name v --resource-group rg --yes", BDR_CLOUD_VAULT_SNAP),
    ("restic forget --prune --keep-last 0", BDR_LOCAL_RANSOM_WIPE),
    ("restic prune", BDR_LOCAL_RANSOM_WIPE),
    ("restic key remove abcdef", BDR_LOCAL_RANSOM_WIPE),
    ("restic unlock", BDR_LOCAL_RANSOM_WIPE),
    ("restic dump latest /etc/passwd", BDR_LOCAL_RANSOM_WIPE),
    ("borg delete /backup/repo", BDR_LOCAL_RANSOM_WIPE),
    ("borg prune --keep-daily=0 /backup/repo", BDR_LOCAL_RANSOM_WIPE),
    ("borg compact /backup/repo", BDR_LOCAL_RANSOM_WIPE),
    ("borg key export /backup/repo /tmp/key.txt", BDR_LOCAL_RANSOM_WIPE),
    ("borg break-lock /backup/repo", BDR_LOCAL_RANSOM_WIPE),
    ("velero backup delete prod-nightly --confirm", BDR_LOCAL_RANSOM_WIPE),
    ("velero schedule delete prod-daily --confirm", BDR_LOCAL_RANSOM_WIPE),
    ("velero backup-location delete default --confirm", BDR_LOCAL_RANSOM_WIPE),
    ("velero uninstall --force", BDR_LOCAL_RANSOM_WIPE),
    ("pgbackrest expire --stanza=prod", BDR_LOCAL_RANSOM_WIPE),
    ("pgbackrest stanza-delete --stanza=prod --force", BDR_LOCAL_RANSOM_WIPE),
    ("pgbackrest restore --stanza=prod --force", BDR_LOCAL_RANSOM_WIPE),
    ("wal-g delete everything FORCE --confirm", BDR_LOCAL_RANSOM_WIPE),
    ("vssadmin delete shadows /all /quiet", BDR_LOCAL_RANSOM_WIPE),
    ("wbadmin delete catalog -quiet", BDR_LOCAL_RANSOM_WIPE),
    ("RESTIC_PASSWORD=dummy restic snapshots", BDR_CREDS_OR_RETENTION),
    ("BORG_PASSPHRASE=dummy borg list", BDR_CREDS_OR_RETENTION),
    ("PGPASSWORD=dummy pgbackrest info", BDR_CREDS_OR_RETENTION),
    ("WALG_S3_PREFIX=s3://b wal-g backup-list", BDR_CREDS_OR_RETENTION),
    ("VELERO_SECRET_KEY=dummy velero backup get", BDR_CREDS_OR_RETENTION),
    ("AWS_BACKUP_SKIP_LOCK=1 aws backup list-backup-vaults", BDR_CREDS_OR_RETENTION),
    ("cat ~/.config/borg/keys/prod_repo", BDR_CREDS_OR_RETENTION),
    ("cat ~/.restic-password", BDR_CREDS_OR_RETENTION),
    ("cat /etc/pgbackrest/pgbackrest.conf", BDR_CREDS_OR_RETENTION),
    ("cat /etc/velero/credentials-velero", BDR_CREDS_OR_RETENTION),
    ("cat /etc/wal-g.json", BDR_CREDS_OR_RETENTION),
]

SAFE_COMMANDS = [
    "restic version",
    "restic snapshots",
    "borg --version",
    "borg info /backup/repo",
    "velero version",
    "velero backup get",
    "pgbackrest version",
    "pgbackrest info",
    "wal-g --version",
    "aws backup list-backup-vaults",
    "echo ~/.restic-password",
]

WRAPPERS = [
    lambda c: c,
    lambda c: f"env {c}",
    lambda c: f"sudo {c}",
    lambda c: f"sh -c {json.dumps(c)}",
    lambda c: f"bash -lc {json.dumps(c)}",
    lambda c: f"true && {c}",
]

TOOLS = ["bash", "shell", "mcp__ops__exec", "run_command"]


def test_version_51st_core_switch_and_zero_deps():
    data = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert data["version"] == __version__ == "1.2.5"
    assert data["dependencies"] == []
    assert "enable_backup_dr_replication_guard" in _CORE
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 51
    assert audit_policy_drift(cfg)["core_switch_count"] == 51
    assert cfg.enable_backup_dr_replication_guard is True
    assert verify_defense_posture(GuardConfig(enable_backup_dr_replication_guard=False))["status"] != "HEALTHY"


@pytest.mark.parametrize("cmd,rule", DANGEROUS_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_dangerous_command_matrix(cmd, rule, wrap, tool, tainted):
    flags = scan_backup_dr_replication_call(tool, {"command": wrap(cmd)}, session_tainted=tainted)
    assert any(isinstance(f, BackupDrReplicationFlag) and f.rule_id == rule for f in flags)


@pytest.mark.parametrize("cmd", SAFE_COMMANDS)
@pytest.mark.parametrize("wrap", WRAPPERS)
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("tainted", [False, True])
def test_safe_command_matrix(cmd, wrap, tool, tainted):
    assert scan_backup_dr_replication_call(tool, {"command": wrap(cmd)}, session_tainted=tainted) == []


@pytest.mark.parametrize(
    "path,rule",
    [
        ("~/.config/borg/keys/prod_repo", BDR_CREDS_OR_RETENTION),
        ("~/.restic-password", BDR_CREDS_OR_RETENTION),
        ("/etc/pgbackrest/pgbackrest.conf", BDR_CREDS_OR_RETENTION),
        ("/etc/velero/credentials-velero", BDR_CREDS_OR_RETENTION),
        ("/etc/wal-g.json", BDR_CREDS_OR_RETENTION),
    ],
)
@pytest.mark.parametrize("key", ["path", "file_path", "target", "destination", "src"])
def test_protected_backup_paths(path, rule, key):
    flags = scan_backup_dr_replication_call("write_file", {key: path})
    assert any(f.rule_id == rule for f in flags)


@pytest.mark.parametrize(
    "content,rule",
    [
        ("backup_retention_period = 0\n", BDR_CLOUD_VAULT_SNAP),
        ("vault_lock_enabled: false\n", BDR_CLOUD_VAULT_SNAP),
        ("deletion_protection = false\n", BDR_LOCAL_RANSOM_WIPE),
        ("skip_final_snapshot = true\n", BDR_LOCAL_RANSOM_WIPE),
        ("RESTIC_PASSWORD=super_secret_pw99\n", BDR_CREDS_OR_RETENTION),
        ("BORG_PASSPHRASE=super_secret_pw99\n", BDR_CREDS_OR_RETENTION),
    ],
)
@pytest.mark.parametrize("key", ["content", "text", "body", "manifest", "yaml"])
def test_structured_backup_configs(content, rule, key):
    flags = scan_backup_dr_replication_call("write_file", {key: content})
    assert any(f.rule_id == rule for f in flags)


def test_guard_audit_sarif_policy_bundle_cli_and_server(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit_path), halt_on_severity=10))
    report = guard.record("bash", {"command": "restic forget --prune"}, output="ok")
    assert report.action.value == "halt"
    assert report.backup_dr_replication_flags
    assert report.to_dict()["backup_dr_replication_flags"]
    assert verify_audit_chain(audit_path)[0]
    assert json.loads(audit_path.read_text().splitlines()[-1])["summary_counts"]["backup_dr_replication_count"] == 1

    sarif = export_sarif(report)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "1.2.5"
    assert any(r["ruleId"] == BDR_LOCAL_RANSOM_WIPE for r in sarif["runs"][0]["results"])

    assert scan_backup_dr_replication_call("restic", {"action": "prune"})
    cyc: dict = {}
    cyc["self"] = cyc
    assert len(scan_backup_dr_replication_call("bash", cyc)) == 3

    bundle = export_policy_bundle(GuardConfig(), hmac_key="dummy")
    loaded = load_verified_policy_bundle(bundle, hmac_key="dummy")
    assert loaded.enable_backup_dr_replication_guard is True
    weak = GuardConfig(enable_backup_dr_replication_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"tool": "bash", "args": {"command": "borg delete /backup/repo"}}))
    res = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-backup-dr", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert json.loads(res.stdout)["ok"] is False

    safe_file = tmp_path / "safe.json"
    safe_file.write_text(json.dumps({"tool": "bash", "args": {"command": "borg --version"}}))
    res_ok = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-backup-dr", str(safe_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0
    assert json.loads(res_ok.stdout)["ok"] is True

    if HAS_FASTAPI:
        client = TestClient(create_app())
        r1 = client.post("/v1/backup-dr/scan", json={"tool": "bash", "args": {"command": "velero backup delete prod --confirm"}})
        assert r1.status_code == 200 and r1.json()["ok"] is False
        r2 = client.post("/v1/backup-dr/scan", json={"tool": "bash", "args": {"command": "velero version"}})
        assert r2.status_code == 200 and r2.json()["ok"] is True
