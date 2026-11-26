# AgentGuard v1.0.4 — verification report

Date: 2026-11-27 (Istanbul) | Branch: main | Requested test and static audit gates: PASS

## Implementation

- Added src/agentguard/detectors/spooler_mail_radio_guard.py and scan_spooler_mail_radio_call, with metadata-only severity-10 findings for cups_spooler_driver_or_ppd_filter_injection (CWE-78; associated privilege boundary CWE-250), sendmail_postfix_mutt_outbound_mail_exfiltration (CWE-200), and wifi_bluetooth_airdrop_radio_interface_tamper (CWE-284).
- Default-on enable_spooler_mail_radio_guard, strict bool configuration, preflight and record enforcement, CLI scan-spooler-mail-radio, optional ASGI /v1/spooler-mail-radio/scan, SARIF, incident forensics, audit-chain counters, HMAC policy bundle, package scanner export and version 1.0.4. Posture and policy drift share the core registry in policy_bundle.py; no independent edit needed.
- Mandatory dependencies remain empty; FastAPI optional.
- Added 1,618 deterministic synthetic tests. Existing tests: 28 modified files, 62 explicit version/count assertion lines only; no cases removed. Independent line-by-line comparison against HEAD found zero unexpected changes. Full collection contains 20,490 tests, including 18,872 preexisting cases.

## Verification

| Gate | Actual result |
|---|---|
| ruff check --no-cache src tests | All checks passed; 0 errors |
| Focused pytest, no cache provider, PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src | 1,618 passed, 0 failed, 1 warning, 26.00s |
| Full pytest, same environment, -q --tb=short | 20,490 passed, 0 failed, 0 skipped, 1 warning, 161.71s |
| git diff --check | Exit 0 |
| Defense posture | HEALTHY, 34 core switches |
| Policy drift | PASS |
| Self-integrity | True |
| Policy bundle HMAC, weakened-policy rejection, CLI, ASGI, SARIF | PASS in focused suite |
| Benign synthetic fixtures | 405 passing negative cases, zero false positives in those cases |
| ARGUS audit_repository, S0_mock, src | PASS, 55 files, 0 findings |
| F7_UNUSED_GATE_CHECK | 0 |

ARGUS audit ID: e2535545f4b195063234f95e3832329f86d1de36a58ae7449b29b6b872618e9a.

## Scope and limitations

Static lexical and tool-envelope enforcement, not a proof of universal non-bypassability. Runtime expansion, arbitrary scripts and unmodeled command variants are outside the demonstrated coverage. Outbound mail commands are conservatively denied except recognized help/version-only forms; legitimate outbound mail can be blocked by design. Spooler findings use the primary CWE-78 field, not two simultaneous CWE tags. The zero-false-positive result is limited to the synthetic negative fixtures. No printer, mail relay, or radio operation was executed. The single preexisting Starlette TestClient httpx deprecation warning remains; no dependency changes.

No git commit, push or reset. No pytest/ruff cache enabled. All writes made using dedicated file editing tools. Persistent holder PID 7355; 41 file locks acquired, including this report. Report written last, before token-based release and termination of holder.
