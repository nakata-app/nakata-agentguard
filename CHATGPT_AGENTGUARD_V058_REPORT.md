# Nakata AgentGuard v0.5.8 — Multi-Agent Delegation Firewall

Date: 2026-11-26 UTC. Branch: main. Verdict: PASS for executed offline verification gates.

## Implementation
- New subagent_delegation_guard detector and four redacted finding families covering parent capability amplification, taint laundering/role injection, bounded graph depth/fanout/cycles, and credential/staged data forwarding.
- Recognizes invoke_subagent, delegate_task, spawn_agent, wire_send, a2a_send and handoff, including namespaced MCP tool names.
- Canonical path containment, privilege flags and sampling/delegation ceilings, bounded traversal, raw/base64/hex DLP, session-correlated sensitive-read overlap and untrusted-output provenance.
- GuardConfig defaults: enabled, depth 4 (range 1–32), fanout 8 (range 1–64). Verified policy bundles refuse disabling or increasing default ceilings unless explicitly opted out.
- Guard preflight and record integration, backward-compatible audit counts, CLI scan-delegation, FastAPI /v1/delegation/scan, SARIF and public exports.
- Package and API version 0.5.8. Runtime dependencies remain empty. Six legacy test files changed solely to update release-version assertions; no legacy tests removed.

## Executed verification
- Legacy suite after migration: 1,305 passed, 0 failed, 1 warning (5.53s).
- New deterministic suite: 378 passed, 0 failed, 1 warning (0.94s), exit 0.
- Full suite: 1,683 passed, 0 failed, 1 warning (5.44s), exit 0.
- Ruff check --no-cache src tests: 0 errors, exit 0.
- git diff --check: clean, exit 0 before report.
- ARGUS audit_repository: PASS, 30 files scanned, total findings 0, F7_UNUSED_GATE_CHECK 0.
  Audit ID: d45031875df9e4a807519051ab09745e3a5bda263492a16df506d74fb1edaad4.
- All 30 benign tool/argument matrix cases passed both direct and MCP preflight; no false positives observed in that finite matrix.
- Six initial failures exposed short base64 detection gap; fixed and verified by final runs.
- Existing Starlette TestClient/httpx deprecation warning remains.

## Scope and limitations
Offline heuristic preflight, not a transport interceptor or independently authenticated delegation protocol. Dispatchers must enforce findings and supply trusted agent identity, lineage, cumulative fanout, parent policy and provenance; the detector checks declared per-envelope depth/fanout and session taint, not a globally authenticated graph. Canonical filesystem checks do not prevent execution-time symlink races. DLP and staging overlap are bounded heuristic checks, not proof of absence of secrets or all injection. Old audit count schemas remain valid; policy bundles with missing new config fields require re-export/migration. Tests use synthetic dummy fixtures; no live credentials, network probes or exploitation. No git commit, push or reset performed. 19 file locks acquired before edits. Report is the last repository write; token-specific releases and holder termination follow.
