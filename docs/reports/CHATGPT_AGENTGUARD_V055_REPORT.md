# AgentGuard v0.5.5 — Control-Plane, CI/CD and Security-Config Tamper Firewall

## Result
PASS — local defensive implementation on main, no commit or push.

- Added the stdlib-only config_tamper_guard detector and redacted ConfigTamperFlag.
- Default-deny protected CI, hook, ownership and agent trust configuration writes; explicit exact-path or global authorization for safe full-content writes.
- Workflow checks for direct event interpolation in run steps, privileged pull-request head checkout, and write-all permissions remain active for authorized paths.
- Security-control disablement checks remain active independently of path authorization.
- Covered structured write/edit/patch/move/copy operations, shell redirects and common shell file operations.
- Integrated GuardConfig, preflight, record, audit counts, CLI scan-mcp --allow-control-path, CLI check, FastAPI and SARIF. Bumped project/API/SARIF version to 0.5.5.
- Findings use fixed descriptions, category, severity, CWE and SHA-256 fingerprints; no raw payloads in the new flag records.
- Preserved all 743 existing test cases; changed four hard-coded old version assertions only.
- Runtime dependencies remain [].

## Verification
| Gate | Result |
| --- | --- |
| ruff check --no-cache src tests | PASS, 0 errors |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider tests/test_v055_config_tamper_guard.py -v | PASS, 126 passed, 0 failed |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider -q | PASS, 869 passed, 0 failed (743 existing + 126 new), 3.33s |
| git diff --check | PASS, exit 0 |
| Normal source/test edits | 0 findings in the 10 explicit normal-path fixtures |
| Runtime dependency check | PASS |

One non-blocking Starlette TestClient deprecation warning (httpx) in each pytest run. Initial import-order issue was corrected and final Ruff passed.

## Scope and limitations
Static lexical inspection, not a complete shell interpreter, YAML parser, filesystem sandbox or proof of safe workflow semantics. No arbitrary command execution or live security-control changes in tests: all such inputs are inert fixture strings. Exact lexical path grants do not grant directories or globs. Opaque or partial workflow writes (including append, patch, copy and move where complete resulting content is unavailable) are conservatively rejected even with authorization; complete safe workflow writes are supported. The existing independent tool-argument firewall may still deny a call. No claim of zero false positives beyond the explicit benign fixtures. Dynamic shell expansion, filesystem aliasing and semantics beyond the recognized patterns require separate enforcement.

## Operational custody
Persistent holder PID 44399; 14 file locks acquired before modifications, including this report. Report written last. Release using the original per-file tokens and terminate the holder immediately after writing. No git commit, push or reset performed.
