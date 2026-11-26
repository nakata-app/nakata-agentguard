# AgentGuard v0.6.2 — eval, deserialization and beacon boundary
Date: 2026-11-26
Branch: main (no commit, push or reset)
Verdict: PASS — milestone exceeded.

## Implementation
- Offline stdlib-only scan_eval_and_beacon with three redacted rule families:
  obfuscated_inline_eval_loader (CWE-94), unsafe_deserialization_sink (CWE-502),
  markdown_beacon_or_tainted_webhook_egress (CWE-200/359).
- Inline code/command and nested arguments checked without executing fixtures;
  Markdown/HTML external images checked for query strings, encoded-looking paths,
  and staged sensitive overlap. Tainted outbound messages require explicit approved
  destinations; host allowlists default empty and use exact normalized matches.
- GuardConfig validation/file loading, AgentGuard preflight, record, trace, MCP protocol,
  untrusted output, incident accounting, output redaction, audit summary schema,
  SARIF 2.1.0, policy bundle fail-closed defaults and posture (14 core switches).
- CLI scan-beacon (JSON/SARIF), optional FastAPI POST /v1/beacon/scan.
- Version 0.6.2 in project, package, server, SARIF. Required dependencies remain [].
- Existing version/posture expectations updated for the requested release; no existing
  test cases removed. One extra legacy parametrized posture test arises from the new switch.

## Executed verification
| Gate | Result |
|---|---|
| ruff check --no-cache src tests | PASS, 0 errors |
| Focused pytest -p no:cacheprovider -v | 291 passed, 0 failed |
| Existing regression suite before adding new file | 2087 passed, 0 failed |
| Full pytest -p no:cacheprovider -q | 2378 passed, 0 failed (8.65s) |
| git diff --check | PASS |
| ARGUS read-only repository audit | PASS, 0 total findings, F7_UNUSED_GATE_CHECK=0 |
| Required runtime dependencies | [] |

All Python checks used PYTHONDONTWRITEBYTECODE=1 and PYTHONPATH=src
(ARGUS invocation used its own repository PYTHONPATH). Test fixtures use dummy
data and reserved example domains; no fixture execution or network dispatch.
One existing Starlette/httpx deprecation warning; no failures or skips.

## Scope and limitations
Static signature/heuristic detection is not a complete language parser or a network
enforcement layer. The passing synthetic negative fixtures do not establish universal
zero false positives. Host allowlists match exact names and do not validate live DNS,
redirects, or destination ownership. Consumers must honor preflight findings and prevent
dispatch/rendering on refusal. Policy bundles with older exact config schemas are not
automatically migrated; legacy audit count schemas remain accepted.
No live services were modified. Locks acquired with persistent sleep PID 6770; cleanup
is performed after this report is written. No Git commit/push/reset.
