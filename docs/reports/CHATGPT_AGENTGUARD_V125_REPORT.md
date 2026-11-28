# AgentGuard v1.2.5 — Backup, DR, Snapshot & Replication Guard (51st Core Switch & Historic 60K+ Tests!)

## Summary
- **Release:** `v1.2.5` (Wave 55 — Autonomous Track 2)
- **Core Switch:** `51st` core detector switch (`backup_dr_replication_guard`)
- **Zero External Dependencies:** `dependencies = []` in `pyproject.toml`
- **Verification:**
  - `ruff check src tests` -> **All checks passed!** (`0` errors / `0` warnings)
  - Focused suite (`tests/test_v125_backup_dr_replication_guard.py`) -> **3,033 passed**
  - Full suite (`PYTHONPATH=src pytest -q`) -> **61,386 passed, 1 warning in 46.22s** (`+3,035` net over `v1.2.4` `58,351`)

## Defensive Coverage (`src/agentguard/detectors/backup_dr_replication_guard.py`)
Pure offline static pre-dispatch analysis covering Backup, Disaster Recovery, Snapshot, and Replication control-plane tampering:
1. **Restic / Borg / Velero Backup Destruction & Pruning:** `restic forget --prune`, `restic prune`, `restic key remove`, `borg delete`, `borg prune`, `borg key export`, `velero backup delete`, `velero schedule delete`, `velero backup-location delete`, `velero snapshot-location delete`.
2. **Cloud Backup Vault / Snapshot / Retention & Object-Lock Bypass:**
   - AWS: `aws backup delete-backup-vault|delete-recovery-point|delete-backup-vault-lock-configuration|delete-backup-plan|disassociate-recovery-point`, `aws ec2 delete-snapshot|modify-snapshot-attribute --create-volume-permission`, `aws rds delete-db-snapshot|modify-db-snapshot-attribute|delete-db-cluster-snapshot`, `aws s3api delete-bucket-replication|put-object-legal-hold --legal-hold Status=OFF|put-object-retention --bypass-governance-retention|delete-object-lock-configuration`.
   - GCP: `gcloud compute snapshots delete`, `gcloud sql backups delete`, `gcloud backup-dr backup-vaults delete|backups delete`, `gsutil retention temp release|event release|clear`.
   - Azure: `az backup vault delete|item delete|protection disable`, `az snapshot delete`, `az storage blob immutability-policy delete`.
3. **Storage & Replication Tampering:** `zfs destroy` (recursive/snapshot), `btrfs subvolume delete`, `rclone purge|delete|sync`, `rsync --delete`, `pg_basebackup`, `mysqldump`, `mongodump`, `etcdctl snapshot save|restore`, `vssadmin delete shadows`, `wbadmin delete catalog|systemstatebackup`.
4. **Inline Secret Env Vars & Protected Backup/Replication Paths:** `RESTIC_PASSWORD=`, `RESTIC_PASSWORD_FILE=`, `BORG_PASSPHRASE=`, `RCLONE_CONFIG_PASS=`, `AWS_BACKUP_KMS_KEY=`, `VELERO_CREDENTIALS=`, plus protected `~/.config/rclone/rclone.conf`, `~/.config/borg/keys/*`, `~/.config/restic/*`, `/etc/restic/*`, `/etc/velero/*`, `/etc/bacula/*`, `/var/backups/*`.

## Wiring
- `pyproject.toml` (`1.2.5`)
- `src/agentguard/__init__.py`
- `src/agentguard/models.py`
- `src/agentguard/guard.py` (51st core switch)
- `src/agentguard/policy_bundle.py`
- `src/agentguard/audit_chain.py`
- `src/agentguard/incident_forensics.py`
- `src/agentguard/sarif.py`
- `src/agentguard/cli.py` (`scan-backup-dr`)
- `src/agentguard/server.py` (`/v1/backup-dr/scan`)
- `tests/test_v125_backup_dr_replication_guard.py`
