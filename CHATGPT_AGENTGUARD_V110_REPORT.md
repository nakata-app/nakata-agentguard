# AgentGuard v1.1.0 Milestone Report — CI/CD Publish, Runner OIDC Secret & Artifact Release-Signing Firewall

**Version:** `1.1.0` (`pyproject.toml`, `dependencies = []`, pure Python stdlib zero-runtime-dependency core)
**Core Posture Switches:** `36` (`enable_cicd_publish_release_guard: bool = True` added as 36th switch)
**Wave:** RUBY Wave 40 (`6/6`)

## Summary of Changes

1. **New Pre-Dispatch Detector (`src/agentguard/detectors/cicd_publish_release_guard.py`):**
   - `scan_cicd_publish_release_call(tool_name, arguments, *, policy=None)` performs deterministic, offline, stdlib-only static inspection before tool dispatch across 3 defensive rule families:
     - `unauthorized_package_registry_publish_or_push`: blocks unapproved `npm publish`, `twine upload`, `poetry publish`, `cargo publish`, `gem push`, `docker push`, `gh release create`, `helm push`, and registry push commands/URLs.
     - `cicd_runner_oidc_token_or_secret_exfiltration`: blocks exfiltration/extraction of `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_URL`, `GITHUB_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN`, `CI_JOB_TOKEN`, `GITLAB_CI_TOKEN`, `CARGO_REGISTRY_TOKEN`, and runner OIDC JWT requests.
     - `artifact_signing_key_or_release_tag_tamper`: blocks force-pushing/rewriting release tags (`git tag -f`, `git push --force origin refs/tags/...`), tampering with Sigstore/Cosign/GPG signing keys, or disabling SLSA/provenance/signature verification flags.
2. **Core Guard, Policy, Forensics, Audit, SARIF, CLI & ASGI Integration:**
   - Wired `enable_cicd_publish_release_guard: bool = True` across `src/agentguard/{__init__,models,guard,policy_bundle,incident_forensics,audit_chain,sarif,cli,server}.py`.
   - Added CLI command `scan-cicd-publish` and ASGI endpoint `/v1/cicd-publish/scan`.
   - Bumped version to `1.1.0` in `pyproject.toml` and updated version/switch-count (`36`) assertions in test suites.
3. **Comprehensive Test Suite (`tests/test_v110_cicd_publish_release_guard.py`):**
   - Added `1,862` focused offline synthetic test cases covering malicious blocks, benign read-only/local-build allows, policy toggles, CLI/ASGI/SARIF/forensics/audit-chain parity, and zero false positives.

## Independent Verification Gates

- **Focused suite (`tests/test_v110_cicd_publish_release_guard.py`):** `1,862 passed, 0 failed` (`1.35s`)
- **Full suite (`pytest -p no:cacheprovider -q`):** `23,976 passed, 0 failed` (`23.02s`)
- **Linter (`ruff check --no-cache src tests`):** `All checks passed! (0 errors)`
- **ARGUS Repo Audit (`argus_audit_repo`):** `PASS / 0 findings` (`59` files scanned)
- **Diff cleanliness (`git diff --check`):** clean (`0` whitespace/conflict issues)
- **Runtime dependencies:** `dependencies = []` preserved
