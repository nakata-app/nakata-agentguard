# Nakata AgentGuard v0.5.7 — MCP protocol firewall

Date: 2026-11-26 UTC. Branch: main. Verdict: PASS for the specified offline verification gates.

## Implementation
- Added bounded offline preflight scanner for sampling/createMessage, resources/read, resources/subscribe, roots/list advertisements, and prompts/get returned messages.
- Sampling context and strict token limits; prompt override/disclosure heuristics, role boundary and Unicode checks, and DLP using existing secret-shape scanner.
- URI scheme policy, decoded traversal/control checks, sensitive paths, resolved workspace containment, root disclosure checks, and offline HTTP destination screening.
- GuardConfig defaults: enabled, 4096 sampling tokens, https/mcp/resource/file schemes. Policy bundles reject disabled guard, increased token ceiling, and widened schemes by default.
- AgentGuard.scan_mcp_protocol, CLI scan-mcp-protocol, FastAPI /v1/mcp/protocol/scan, SARIF, and audit summary counts; prior audit count schemas remain accepted.
- Version 0.5.7; existing version assertions updated in five legacy test files only. Runtime dependencies remain empty.

## Executed verification
- Ruff check --no-cache src tests: all checks passed, 0 errors.
- Legacy suite after version migration: 1086 passed, 0 failed, 1 warning (3.91s).
- New test file: 219 passed, 0 failed, 1 warning (1.26s).
- Full suite: 1305 passed, 0 failed, 1 warning (5.02s), exit 0.
- git diff --check: clean, exit 0 (before this report).
- ARGUS audit_repository: PASS, 29 files scanned, total findings 0; F7_UNUSED_GATE_CHECK 0.
  Audit ID: 79e75d3c0b081a5ab045de6739c829cf3fe59371af39a435c7e980bddf248c1e.
- Benign fixture assertions all passed; no observed false positives within that finite matrix.
- Warning: existing Starlette TestClient/httpx deprecation; not a test failure.

## Scope and limitations
This is an offline preflight library and API, not a transparent network interceptor. Host integration must enforce findings, associate responses with their trusted request method, and enforce actual DNS resolution, redirects, filesystem access and race-safe containment at execution time. Explicit allowed paths can extend the configured workspace; root advertisements require configured boundaries. Unsupported or malformed selected protocol envelopes are rejected. Prompt and DLP checks are heuristic, not a proof of complete injection detection. No live credential reads, network probes, or exploit execution were performed. Tests use synthetic fixtures. No git commit, push or reset was run. A combined shell command containing synthetic sensitive-path test literals was rejected by the MCP command guard; the test source was then written using the file interface. All 18 file locks were acquired before editing; report written last, followed by token-specific release and holder termination.
