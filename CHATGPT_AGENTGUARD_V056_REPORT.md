# AgentGuard v0.5.6 — 1,000-test milestone

Date: 2026-11-26. Branch: main. Baseline: clean v0.5.5 working tree.
Disposition: PASS for the specified verification gates (offline defensive static analysis).

## Implementation
- Added cloud_iac_guard.py: bounded, redacted literal command/argv and inline manifest screening for container host sharing, privileged cluster access, public ACL/IAM, unrestricted sensitive service ingress and unattended destructive operations. CWE-250/CWE-284. Default-on. Destructive opt-in is separate from exact-rule host-side waivers.
- Added policy_bundle.py: canonical JSON, duplicate-key refusal, bounded 1 MiB reader, no-follow/nonblocking open, owner/mode/link/regular-file checks, SHA-256 and optional HMAC-SHA256 constant-time verification, externally supplied SHA pin, strict field validation and default refusal of weakened core firewalls/cloud waivers. Exclusive 0600 export.
- Added GuardConfig fields for cloud, MCP and SSRF switches; wired cloud flags into MCP preflight, record HALT, report serialization, audit summary counts, ASGI and SARIF. Old audit count schemas remain verifiable.
- CLI export-policy and policy-bundle options for scan-mcp/check/serve, with optional HMAC environment key and digest pin. Verified policy takes precedence over CLI defaults; check with a bundle evaluates locally rather than delegating to a daemon with unknown policy.
- Version 0.5.6 in package, pyproject, server and SARIF. Updated only six hard-coded version assertions across four previous test modules; no existing test removed. No runtime dependencies added.

## Verification
Actual Mac mini execution, Python 3.14.6, pytest 9.0.3:
| Gate | Result |
| --- | --- |
| Existing suite after integration | 869 passed, 0 failed (3.15s) |
| New focused test module | 217 passed, 0 failed (0.99s) |
| Full suite | 1086 passed, 0 failed, 0 skipped (4.40s) |
| ruff check --no-cache src tests | All checks passed (exit 0) |
| git diff --check | clean (exit 0) |
| ARGUS repo_auditor._scan_python over all 26 src Python files | F7_UNUSED_GATE_CHECK = 0; all F7 findings = 0 |
| pyproject runtime dependencies | [] |

Both pytest gates used PYTHONDONTWRITEBYTECODE=1, PYTHONPATH=src and -p no:cacheprovider. One existing Starlette/httpx TestClient deprecation warning; no failures. Safe fixtures docker build ., kubectl get pods, terraform plan and aws s3 ls produced zero cloud detector findings. Tests use synthetic strings and in-process/temporary local files, no cloud or container execution.

## Boundaries and design decisions
This is a static heuristic, not a shell interpreter, full YAML/HCL semantic parser, runtime sandbox or guarantee of complete coverage. It does not resolve external manifests, rendered Helm templates, aliases, variable substitutions or arbitrary wrapper programs. Inspect resolved content at the actual dispatch boundary and retain runtime admission controls. Exact rule-ID waivers cover that rule, not a wildcard; use only trusted host settings. Unsigned SHA-256 alone is integrity checking, not authenticity; require an independently trusted HMAC key or pinned digest for adversarial distribution. Export intentionally refuses embedding audit HMAC secrets or mutable external rules-file references; CLI can export resolved rule-file settings only when no custom danger patterns are present. Existing MCP pin/audit file references are local resources rather than signed file contents. A policy bundle is not a substitute for securing those files. Bundle-backed CLI check is stateless per invocation. No live services or credentials were used or modified.

## Custody
Persistent holder: PID 74057, peer ChatGPT-AgentGuard-v056. Seventeen per-file locks acquired before writes. No git commit/push/reset. Report written last; locks to be released with their original tokens and holder stopped immediately afterward.
