"""Credential-shape detection; findings never contain matched values."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DlpFinding:
    rule_id: str
    start: int
    end: int
    source: str = "text"
    severity: int = 9


_RULES = [
    ("PEM_PRIVATE_KEY", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ("AWS_ACCESS_KEY", r"(?<![A-Z0-9])AKIA[A-Z0-9]{16}(?![A-Z0-9])"),
    ("GITHUB_TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ("SLACK_TOKEN", r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    ("ANTHROPIC_KEY", r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    ("OPENAI_KEY", r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}"),
    ("BEARER_JWT", r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ("DATABASE_URI", r"\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://(?!\[REDACTED:DATABASE_URI\]@)(?P<secret>[^\s:/@]+:[^\s/@]+)@"),
]
_COMPILED = [(rule, re.compile(pattern)) for rule, pattern in _RULES]


class SecretDlpScanner:
    def scan(self, text: str, source: str = "text") -> list[DlpFinding]:
        candidates = sorted(
            (DlpFinding(rule, *m.span("secret" if "secret" in p.groupindex else 0), source) for rule, p in _COMPILED for m in p.finditer(text)),
            key=lambda f: (f.start, -f.end, f.rule_id),
        )
        findings: list[DlpFinding] = []
        for f in candidates:
            if findings and f.start < findings[-1].end:
                old = findings[-1]
                if f.end > old.end:
                    findings[-1] = DlpFinding(old.rule_id, old.start, f.end, source)
            else:
                findings.append(f)
        return findings

    def scan_args(self, args: Any) -> list[DlpFinding]:
        findings: list[DlpFinding] = []
        stack = [args]
        while stack:
            value = stack.pop()
            if isinstance(value, str):
                findings.extend(self.scan(value, "args"))
            elif isinstance(value, dict):
                stack.extend(value.values())
                stack.extend(value.keys())
            elif isinstance(value, (list, tuple)):
                stack.extend(value)
        return findings

    def redact(self, text: str) -> tuple[str, list[DlpFinding]]:
        findings = self.scan(text)
        parts = []
        end = 0
        for f in findings:
            parts.extend((text[end:f.start], f"[REDACTED:{f.rule_id}]"))
            end = f.end
        parts.append(text[end:])
        return "".join(parts), findings

    check = scan

