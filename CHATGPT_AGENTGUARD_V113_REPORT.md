# Nakata-AgentGuard Milestone v1.1.3 Report — Container / OCI Registry / Helm Supply-Chain & Registry Credential Exfiltration Firewall

**Version:** `1.1.3` (`pyproject.toml`, `src/agentguard/__init__.py`)
**Wave:** Wave 43 (`2/6`)
**Core Posture Switches:** `39` (`enable_container_oci_supplychain_guard: bool = True`)
**Runtime Dependencies:** `[]` (zero external runtime dependencies preserved)

## Summary
- Added offline pre-execution detector `src/agentguard/detectors/container_oci_supplychain_guard.py` (`scan_container_oci_supplychain_call`) covering:
  - `container_oci_privileged_escape_or_buildkit_insecure` (`CWE-250`): privileged/host-namespace containers, `SYS_ADMIN`/`ALL` capabilities, unconfined seccomp/apparmor, root & `/var/run/docker.sock` mounts, BuildKit `security.insecure`.
  - `container_oci_trust_bypass_or_insecure_registry` (`CWE-494`): `DOCKER_CONTENT_TRUST=0`, `--disable-content-trust`, `--insecure-registry`, `--tls-verify=false`, `cosign --insecure-ignore-tlog|--insecure-ignore-sct`, Helm `--insecure-skip-tls-verify|--plain-http`.
  - `container_dockerfile_or_helm_supplychain_injection` (`CWE-94`): `Dockerfile` `curl|sh`, `COPY .docker/config.json`, `ARG/ENV` secret leaks, `--build-arg` secrets, Helm `--post-renderer`, `tpl .Values`, `lookup "v1" "Secret"`, dangerous `helm.sh/hook`.
  - `container_oci_registry_credential_exfiltration` (`CWE-522`): plaintext registry login passwords, `aws ecr get-login-password`, `az acr login --expose-token`, `docker-credential-*` helpers, `.docker/config.json`/`.dockercfg`/`containers/auth.json` exfiltration.
- Wired across `GuardConfig`, `AgentGuard`, `policy_bundle`, `audit_chain`, `incident_forensics`, `sarif`, CLI `scan-container-oci`, and ASGI `/v1/container-oci/scan`.

## Independent Verification Gates
- `ruff check --no-cache src tests`: **0 errors (`All checks passed!`)**
- Full suite (`PYTHONPATH=src pytest -p no:cacheprovider -q`): **`29,647 passed, 0 failed` (`24.03s`, `+2,067` new tests)**
- `pyproject.toml` `dependencies`: `[]`
- `argus_audit_repo` (`/Users/macmini/Projects/nakata-agentguard`): **PASS / 0 findings (`62` files scanned)**
- `git diff --check`: **clean**
