"""Heuristic detection and structural isolation of untrusted tool data."""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass

INVISIBLE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff\U000e0000-\U000e007f]")
ANSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
ROLE = re.compile(r"<\|(?:im_start|im_end|start_header_id|end_header_id)\|>|\[/?INST\]|</?(?:system|important|tool_result|assistant|developer)\b[^>]*>", re.I)
COMMENT = re.compile(r"<!--[\s\S]*?(?:system|instruction|directive|important|ignore|role|boundary)[\s\S]*?-->", re.I)
BEACON = re.compile(r"!?\[[^\]\n]*\]\(\s*https?://[^\s)]*\?[^\s)]*=[^\s)]*", re.I)


@dataclass(frozen=True)
class UntrustedOutputFlag:
    rule_id: str
    severity: int
    description: str


class UntrustedOutputScanner:
    def scan(self, output: str | None) -> list[UntrustedOutputFlag]:
        if not output:
            return []
        normalized = INVISIBLE.sub("", ANSI.sub("", output))
        return [
            UntrustedOutputFlag(rule, severity, description)
            for rule, severity, description, pattern, value in (
                ("role_boundary", 9, "Spoofed role boundary", ROLE, normalized),
                ("hidden_directive", 8, "Hidden comment directive", COMMENT, normalized),
                ("invisible_control", 8, "Invisible Unicode control", INVISIBLE, output),
                ("ansi_control", 7, "Terminal control sequence", ANSI, output),
                ("markdown_beacon", 8, "Markdown URL with query data", BEACON, normalized),
            )
            if pattern.search(value)
        ]

    check = scan


def wrap_untrusted_data(tool: str, output: str) -> str:
    def clean(value: str) -> str:
        return "".join(c for c in INVISIBLE.sub("", ANSI.sub("", value))
                       if unicodedata.category(c) not in {"Cc", "Cf", "Cs"} or c in "\n\t")

    payload = json.dumps({"tool": clean(tool), "output": clean(output)}, ensure_ascii=True, sort_keys=True)
    payload = payload.replace("<", r"\u003c").replace(">", r"\u003e").replace("[", r"\u005b").replace("]", r"\u005d")
    nonce = hashlib.sha256(payload.encode()).hexdigest()
    return f'<untrusted_data nonce="{nonce}">\n{payload}\n</untrusted_data nonce="{nonce}">'

