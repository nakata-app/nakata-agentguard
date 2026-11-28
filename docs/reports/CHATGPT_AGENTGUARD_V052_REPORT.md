# AgentGuard v0.5.2 — Pre-execution tool argument firewall

Status: PASS (local engineering verification; not committed or pushed).
Repository: /Users/macmini/Projects/nakata-agentguard
Branch: main
Baseline: 0b8b23d, 319 passing tests, clean initial worktree.

## Implementation
- Added stdlib-only deterministic tool-argument screening for sensitive credential paths (CWE-552), lexical and point-in-time realpath containment, file URI/control/bidi rejection (CWE-22), quote-aware shell operators, substitutions, destructive root/home operations and sensitive pipelines (CWE-78).
- Findings carry fixed descriptions, severity and SHA-256 fingerprints rather than raw arguments. Exact normalized allowed paths waive only the sensitive-path rule, not containment or shell rules.
- GuardConfig supports enable_tool_arg_firewall (default true), workspace_root, allowed_paths and allow_shell_operators; configuration-file parsing validates types. AgentGuard.scan_mcp_call provides a preflight, preserves manifest/SSRF checks and configured DLP blocking, and does not increment executed-call statistics. record() also halts on tool-argument findings.
- CLI scan-mcp supports existing manifests and call JSON (tool/arguments or tool_name/args), --workspace-root, --allow-path, and JSON/SARIF. Serve and check also expose workspace/allow-path options. FastAPI /v1/mcp/scan accepts manifest and/or call; policies are server configuration, not request overrides. Conflicting aliases fail closed.
- Audit records optionally include hash-covered summary_counts.tool_arg_count; legacy entries remain verifiable. New SARIF findings map to the three requested CWEs. Version 0.5.2 in package metadata, public API, FastAPI and SARIF driver.
- 124 new deterministic tests; existing SARIF driver version assertion updated from 0.5.1 to 0.5.2 only.

## Verification
| Gate | Result |
|---|---|
| ruff check --no-cache src tests | PASS — 0 errors |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider tests/test_v052_tool_arg_firewall.py -v | PASS — 124 passed, 0 failed, 1 warning |
| PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /opt/homebrew/bin/python3 -m pytest -p no:cacheprovider -q | PASS — 443 passed, 0 failed, 1 warning |
| git diff --check | PASS |
| Runtime dependencies | dependencies = [] |
| Baseline regression | 319/319 preserved |

Warning: existing Starlette TestClient/httpx deprecation warning. No runtime dependencies added; FastAPI remains optional.

## Boundaries
This is a conservative static heuristic, not a complete shell interpreter or OS sandbox. Dynamic expansions, arbitrary interpreter semantics, command-specific argument conventions and filesystem TOCTOU require execution-layer enforcement. Workspace containment is enabled when a root is configured; realpath checks are performed when that root exists. No real credential contents were accessed and test commands were inspected, not executed. The preflight endpoint reports a decision; the caller must enforce it before invoking tools. No git commit, push or reset was run.

## Custody
Persistent sleep holder PID 86366, peer ChatGPT-AgentGuard-v052. Twelve file locks acquired before writes; this report is the last repository write by this task. Locks are released using their recorded tokens and the holder is terminated immediately after report creation, with cleanup verified separately.
