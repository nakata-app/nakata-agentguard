# AgentGuard v1.1.2 Milestone Report — Cloud IAM, STS Cross-Account Federation & Secret-Manager Exfiltration Firewall

**Version:** `1.1.2` (`pyproject.toml`, `dependencies = []`, pure Python stdlib zero-runtime-dependency core)
**Core Posture Switches:** `38` (`enable_cloud_iam_sts_secret_guard: bool = True` added as 38th switch)
**Wave:** Wave 42 (`2/6`)

## Summary of Changes
1. **New Pre-Dispatch Detector (`src/agentguard/detectors/cloud_iam_sts_secret_guard.py`):**
   - `cloud_iam_policy_or_trust_privilege_escalation` (`CWE-269`): blocks AWS `iam attach-*-policy`/`put-*-policy`/`create-access-key`/`create-policy-version`/`update-assume-role-policy`, GCP `add-iam-policy-binding`/`service-accounts keys`, and Azure `role assignment create`/`ad sp create-for-rbac`.
   - `cloud_sts_cross_account_or_oidc_token_minting` (`CWE-287`): blocks AWS `sts assume-role`/`assume-role-with-web-identity`/`get-federation-token`/`get-session-token`, GCP `auth print-access-token`/`print-identity-token`, Azure `account get-access-token`, and Vault `token create`.
   - `cloud_secret_manager_or_vault_credential_exfiltration` (`CWE-522`): blocks AWS `secretsmanager get-secret-value`/`ssm get-parameter --with-decryption`/`kms decrypt`, GCP `secrets versions access`, Azure `keyvault secret show|download|list`, Vault `kv get|export`/`read`, and file access to `~/.aws/credentials`, `~/.config/gcloud/credentials.db|application_default_credentials.json`, `~/.azure/accessTokens.json|msal_token_cache.json`, `~/.vault-token`.
2. **Core Guard, Policy, Forensics, Audit, SARIF, CLI & ASGI Integration:**
   - Wired `enable_cloud_iam_sts_secret_guard: bool = True` across `src/agentguard/{__init__,models,guard,policy_bundle,incident_forensics,audit_chain,sarif,cli,server}.py`.
   - Added CLI `scan-cloud-iam-sts` and ASGI `/v1/cloud-iam-sts/scan`.

## Independent Verification Gates
- **Focused suite (`tests/test_v112_cloud_iam_sts_secret_guard.py`):** `1,740 passed, 0 failed` (`1.36s`)
- **Full suite (`pytest -p no:cacheprovider -q`):** `27,580 passed, 0 failed (`21.65s`)`
- **Linter (`ruff check --no-cache src tests`):** `All checks passed! (0 errors)`
- **ARGUS Repo Audit (`argus_audit_repo`):** `PASS / 0 findings` (`61` files scanned)
- **Runtime dependencies:** `dependencies = []` preserved
