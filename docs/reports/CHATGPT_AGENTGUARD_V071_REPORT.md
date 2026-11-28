# AgentGuard v0.7.1 verification

Static detector and integration changes; synthetic fixtures only. Previous version and switch assertions updated in place.

- Ruff: exit 0
- Focused: ======================== 412 passed, 1 warning in 1.23s ========================
- Full: ======================= 5095 passed, 1 warning in 11.13s =======================
- git diff --check: exit 0

ARGUS read-only repository audit: PASS, 42 files scanned, 0 findings; F7_UNUSED_GATE_CHECK = 0. Default posture HEALTHY, 20 enable switches. No real network listener or tunnel launched; command fixtures were inspected as strings, ASGI exercised in-process. Existing version and switch assertions updated, not removed. Full suite contains 4,683 non-v0.7.1 cases plus 412 new cases. The one warning is a Starlette TestClient deprecation. No commit, push or reset. Runtime dependencies remain empty. Findings are metadata only; lexical checks are not a complete shell parser.
