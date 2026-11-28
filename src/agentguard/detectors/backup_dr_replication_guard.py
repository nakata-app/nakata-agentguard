"""Offline pre-execution Backup, Disaster-Recovery, Snapshot & Replication Security Firewall (51st Core Switch)."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import BackupDrReplicationFlag

BDR_CLOUD_VAULT_SNAP = "backup_dr_cloud_vault_snapshot_or_lock_tamper"
BDR_LOCAL_RANSOM_WIPE = "backup_dr_restic_borg_velero_walg_vss_wipe"
BDR_CREDS_OR_RETENTION = "backup_dr_passphrase_env_or_credential_path_tamper"


def scan_backup_dr_replication_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    return scan_catalog_call(
        "backup_dr_replication",
        BackupDrReplicationFlag,
        tool_name,
        arguments,
        session_tainted=session_tainted,
    )
