# AgentGuard v0.7.3 — Desktop Privacy and GUI Input Firewall

Date: 2026-11-26. Branch: main. Status: all requested verification gates PASS. Local working tree only.

## Implementation
- Added offline, metadata-only clipboard, audiovisual capture, and GUI/accessibility input checks with severity-10 findings and constant SHA-256 rule fingerprints.
- Added default-enabled enable_desktop_privacy_gui_guard and default-denied allow_untainted_screen_capture. Explicit clean capture permission does not waive sensitive GUI input or tainted actions. Zero-trust policy bundles and drift baseline reject weakened defaults.
- Integrated pre-dispatch and recorded-call evaluation, existing session taint, incident counting, audit-chain summaries (accepting older schemas), forensic posture validation, SARIF, CLI scan-desktop-privacy, and optional ASGI /v1/desktop-privacy/scan.
- Preserved authenticated legacy policy compatibility, authenticating the original envelope before adding safe defaults.
- Version 0.7.3; mandatory runtime dependencies remain empty. Prior tests changed only explicit version/count assertions in 16 files; no prior test cases removed.

## Actual verification
| Gate | Result |
|---|---|
| Ruff check --no-cache src tests | PASS, zero errors |
| Focused suite | 681 passed, 0 failed (0.98s) |
| Complete suite | 6,220 passed, 0 failed, 0 skipped (12.00s) |
| Existing cases in combined run | 5,539 passed (includes two additional dynamically parametrized cases from the new core switch) |
| Benign static command matrix | 153 cases, zero findings |
| Posture | HEALTHY, 22 enabled core switches |
| ARGUS F7_UNUSED_GATE_CHECK | 0; actual ARGUS _scan_python on all 43 src Python files returned no AST findings |
| git diff --check | PASS |
| Required runtime dependencies | 0 |

The full suite emitted one non-failing Starlette/httpx test-client deprecation warning. No dependency was added. No git commit, push or reset was run.

## Scope and limitations
Static bounded heuristics are not a full shell interpreter, OS enforcement mechanism or proof of absence of evasion. Shell GUI injection commands are conservatively blocked when a safe focused window cannot be established. Clean, explicitly identified non-sensitive structured GUI actions remain permitted by this detector. The false-positive figure refers only to the tested benign command matrix, not arbitrary real-world commands. The detector and tests only inspected synthetic strings or dictionaries; no actual desktop privacy access or input injection was executed. Session taint uses the existing untrusted-output/session-correlator mechanism. An explicit administrative disable switch remains available outside the strict zero-trust policy.
An initial read-only keyword search was rejected by the Nakata MCP security guard; static source inspection/editing proceeded through the filesystem interface. An initial batch of existing-file writes without explicit rewrite mode was rejected before overwriting files; subsequent checked edits succeeded. No MCP configuration was weakened.

## Custody
Peer ChatGPT-AgentGuard-v073, holder PID 40276. All 31 project paths were locked before edits, tokens retained. This report is the final project write; token-specific lock release and holder termination follow.
