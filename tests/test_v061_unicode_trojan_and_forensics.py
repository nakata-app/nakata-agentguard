"""Synthetic Unicode/control markers and redacted forensic custody regression."""
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from agentguard import (
    Action,
    AgentGuard,
    GuardConfig,
    export_forensic_bundle,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_unicode_and_terminal,
    strip_dangerous_terminal_escapes,
    verify_defense_posture,
    verify_forensic_bundle,
)
from agentguard.audit_chain import _canonical, verify_audit_chain
from agentguard.incident_forensics import build_forensic_bundle

BIDI = "trojan_bidi_source_smuggling"
TAG = "invisible_tag_or_variation_smuggling"
TERMINAL = "terminal_escape_hijack"


def rules(tool, args=None, output=None):
    return {f.rule_id for f in scan_unicode_and_terminal(tool, args, output)}


@pytest.mark.parametrize("point", [0x061C, *range(0x202A, 0x202F), *range(0x2066, 0x206A)])
@pytest.mark.parametrize("tool,key", [("bash", "cmd"), ("write_file", "content"), ("apply_patch", "patch"),
                                      ("edit_file", "new_string"), ("mcp__dummy__write", "code")])
def test_bidi_controls(point, tool, key):
    assert BIDI in rules(tool, {key: "sample" + chr(point) + "text"})


@pytest.mark.parametrize("point", [0xE0000, 0xE0001, 0xE0020, 0xE0030, 0xE0041, 0xE0061, 0xE007E, 0xE007F])
@pytest.mark.parametrize("context", ["nested", "output", "key"])
def test_tag_block(point, context):
    value = "dummy" + chr(point)
    args = {"sample": [{"text": value}]} if context == "nested" else ({value: "sample"} if context == "key" else {})
    assert TAG in rules("mcp__dummy", args, value if context == "output" else None)


@pytest.mark.parametrize("point", [0xE0100, 0xE0101, 0xE0150, 0xE01EF])
@pytest.mark.parametrize("length", [2, 3, 5])
def test_variation_density(point, length):
    assert TAG in rules("write_file", {"content": "sample" + chr(point) * length})


@pytest.mark.parametrize("identifier", ["s\u0430mple", "d\u03bfg", "\u0430bc", "g\u03b1mma", "a\u0421", "value_\u03b2eta"])
@pytest.mark.parametrize("tool,key", [("bash", "cmd"), ("write_file", "content"), ("mcp__dummy", "code")])
def test_mixed_identifiers(identifier, tool, key):
    assert TAG in rules(tool, {key: identifier + " = 1"})


@pytest.mark.parametrize("start", ["\x1b]52;", "\x1b]0;", "\x1b]2;", "\x9d52;"])
@pytest.mark.parametrize("end", ["\x07", "\x1b\\", "\x9c", ""])
def test_osc_controls(start, end):
    value = "before" + start + "synthetic marker" + end
    assert TERMINAL in rules("read", {}, value)
    assert strip_dangerous_terminal_escapes(value) == "before"


@pytest.mark.parametrize("start", ["\x1bP", "\x1bX", "\x1b^", "\x1b_", "\x90", "\x98", "\x9e", "\x9f"])
@pytest.mark.parametrize("end", ["\x1b\\", "\x9c", ""])
def test_string_controls(start, end):
    value = "before" + start + "synthetic marker" + end
    assert TERMINAL in rules("bash", {"cmd": value})
    assert strip_dangerous_terminal_escapes(value) == "before"


@pytest.mark.parametrize("text", [
    "print('Hello world')", "değer = 1", "günlük_sayı = 3", "İstanbul = 'Türkiye'",
    "ğüşıöçİ", "Merhaba dünya", "def ölçüm():\n    return 1", "echo 'Türkçe metin'",
    "变量 = 1", "переменная = 1", "τιμή = 1", "日本語", "한국어", "مرحبا",
    "hello 😊", "👩‍💻", "❤️", "👍🏽", "🇹🇷", "文字\U000e0100",
    "🏴\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f",
    "x = 'Latin and Ελληνικά'", "# Latin and Кириллица", "café = 2",
    "\x1b[32mgreen\x1b[0m", "\x1b[38;2;1;2;3mcolor\x1b[m",
])
@pytest.mark.parametrize("tool,key", [("write_file", "content"), ("bash", "cmd")])
def test_clean_text(text, tool, key):
    assert not rules(tool, {key: text})
    assert strip_dangerous_terminal_escapes(text) == text


def test_sgr_preservation():
    sample = "\x1b[32mok\x1b]52;dummy\x07!\x1b[0m"
    assert strip_dangerous_terminal_escapes(sample) == "\x1b[32mok!\x1b[0m"


def test_record_and_sarif():
    guard = AgentGuard()
    report = guard.record("write_file", {"content": "dummy\u202e"})
    assert report.action == Action.HALT
    assert report.to_dict()["unicode_trojan_flags"][0]["rule_id"] == BIDI
    sarif = export_sarif(report)
    assert BIDI in {item["ruleId"] for item in sarif["runs"][0]["results"]}
    assert export_sarif(report.unicode_trojan_flags[0])["version"] == "2.1.0"
    assert "dummy" not in json.dumps(sarif)


def test_output_sanitized():
    guard = AgentGuard()
    report = guard.record("read", {}, output="ok\x1b]52;dummy\x07end", untrusted_output=True)
    assert report.action == Action.HALT
    assert report.redacted_output == "okend"
    assert guard.calls[-1].output == "okend"
    assert guard.report().unicode_trojan_flags == report.unicode_trojan_flags


def test_disable_and_posture():
    config = GuardConfig(enable_unicode_trojan_guard=False)
    assert not AgentGuard(config).scan_mcp_call("write_file", {"content": "dummy\u202e"})
    assert verify_defense_posture(config)["status"] == "DEGRADED"
    assert len([c for c in verify_defense_posture(GuardConfig())["checks"] if c["check"].startswith("enable_")]) == 33
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(config))
    assert load_verified_policy_bundle(export_policy_bundle(config), refuse_weakened_defaults=False).enable_unicode_trojan_guard is False
    with pytest.raises(ValueError):
        GuardConfig(enable_unicode_trojan_guard="false")


def test_file_configuration(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"guard":{"enable_unicode_trojan_guard":false}}')
    assert GuardConfig.from_file(str(path)).enable_unicode_trojan_guard is False


@pytest.mark.parametrize("key", [None, "synthetic-test-key", b"test-only-key"])
def test_private_export_and_redaction(tmp_path, key):
    path = tmp_path / "report.json"
    audit = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit)))
    dummy = "sk-" + "A" * 25
    guard.record("write_file", {"content": dummy + "\u202e"})
    guard.scan_mcp_call("bash", {"cmd": "sample\U000e0020"})
    data = export_forensic_bundle(guard, path, hmac_key=key)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert dummy.encode() not in path.read_bytes()
    assert str(audit).encode() not in path.read_bytes()
    assert data["payload"]["blocked_events"] == 2
    assert data["payload"]["cwe_breakdown"]["CWE-451"] == 1
    assert data["payload"]["cwe_breakdown"]["CWE-116"] == 1
    assert data["payload"]["audit_chain"]["head"] == verify_audit_chain(audit)[2]
    assert verify_forensic_bundle(path, hmac_key=key, expected_sha256=data["sha256"])
    assert not verify_forensic_bundle(path, hmac_key="wrong")
    assert not verify_forensic_bundle(path, hmac_key=key, expected_sha256="0"*64)
    if key is not None:
        assert not verify_forensic_bundle(path)
    with pytest.raises(FileExistsError):
        export_forensic_bundle(guard, path, hmac_key=key)


@pytest.mark.parametrize("mutation", ["count", "signature", "digest", "duplicate", "noncanonical", "extra", "mode", "symlink"])
def test_tamper_refusal(tmp_path, mutation):
    path = tmp_path / "report.json"
    bundle = export_forensic_bundle(AgentGuard(), path, hmac_key="test-key")
    if mutation == "count":
        bundle["payload"]["blocked_events"] = 4
    elif mutation == "signature":
        bundle["hmac_sha256"] = "0"*64
    elif mutation == "digest":
        bundle["sha256"] = "0"*64
    elif mutation == "extra":
        bundle["payload"]["raw"] = "synthetic secret"
        bundle["sha256"] = hashlib.sha256(_canonical(bundle["payload"])).hexdigest()
    elif mutation == "duplicate":
        path.write_bytes(b'{"sha256":"duplicate",' + path.read_bytes()[1:])
    elif mutation == "noncanonical":
        path.write_text(json.dumps(bundle, indent=2))
    elif mutation == "mode":
        path.chmod(0o644)
    elif mutation == "symlink":
        link = tmp_path / "link.json"
        link.symlink_to(path)
        path = link
    if mutation in {"count", "signature", "digest", "extra"}:
        path.write_bytes(_canonical(bundle) + b"\n")
    assert not verify_forensic_bundle(path, hmac_key="test-key")


def test_audit_chain_tamper(tmp_path):
    audit = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit)))
    guard.record("write_file", {"content": "dummy\u202e"})
    entry = json.loads(audit.read_text())
    assert entry["summary_counts"]["unicode_trojan_count"] == 1
    audit.write_text(audit.read_text().replace('"action":"halt"', '"action":"continue"'))
    with pytest.raises(ValueError):
        export_forensic_bundle(guard, tmp_path / "report.json")


def test_mcp_protocol_and_output(tmp_path):
    audit = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(audit)))
    assert BIDI in {f.rule_id for f in guard.scan_mcp_protocol("ping", {"sample": "\u202e"})}
    assert TERMINAL in {f.rule_id for f in guard.scan_untrusted_output("\x1bPdummy\x1b\\")}
    records = [json.loads(line) for line in audit.read_text().splitlines()]
    assert [r["summary_counts"]["unicode_trojan_count"] for r in records] == [1, 1]
    assert verify_audit_chain(audit)[0]


def test_snapshot_counts_and_reset():
    guard = AgentGuard()
    guard.record("write_file", {"content": "\u202e"})
    new_guard = AgentGuard()
    new_guard.restore(guard.snapshot())
    assert build_forensic_bundle(new_guard)["payload"]["blocked_events"] == 1
    new_guard.reset()
    assert build_forensic_bundle(new_guard)["payload"]["blocked_events"] == 0


def test_cli(tmp_path):
    report = tmp_path / "report.json"
    trace = tmp_path / "trace.json"
    trace.write_text(json.dumps([{"tool": "write_file", "args": {"content": "dummy\u202e"}}]))
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH="src", TEST_FORENSIC_KEY="dummy")
    prefix = [sys.executable, "-m", "agentguard"]
    result = subprocess.run([*prefix, "export-forensics", "--output", str(report), "--trace", str(trace),
                             "--hmac-key-env", "TEST_FORENSIC_KEY"], env=env, capture_output=True, check=True)
    assert json.loads(result.stdout)["ok"]
    assert subprocess.run([*prefix, "verify-forensics", str(report), "--hmac-key-env", "TEST_FORENSIC_KEY"],
                          env=env, capture_output=True).returncode == 0
    assert subprocess.run([*prefix, "verify-forensics", str(report)], env=env, capture_output=True).returncode == 2


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app(forensics_hmac_key="dummy")) as client:
        response = client.post("/record", json={"tool": "write_file", "args": {"content": "dummy\u202e"}})
        assert response.status_code == 200
        assert response.json()["unicode_trojan_flags"][0]["rule_id"] == BIDI
        result = client.post("/v1/forensics/export")
        assert result.status_code == 200
        assert result.json()["payload"]["blocked_events"] == 1
        assert "hmac_sha256" in result.json()
        assert result.headers["cache-control"] == "no-store"


def test_version_and_zero_dependencies():
    import tomllib

    from agentguard import __version__

    data = tomllib.loads(Path("pyproject.toml").read_text())
    assert data["project"]["dependencies"] == []
    assert data["project"]["version"] == __version__ == "1.0.3"
