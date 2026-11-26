"""Synthetic browser action contract; no browser, network, or real credentials."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agentguard import AgentGuard, GuardConfig, scan_browser_cdp_call
from agentguard.audit_chain import TamperEvidentAuditChain, verify_audit_chain
from agentguard.incident_forensics import build_forensic_bundle
from agentguard.policy_bundle import export_policy_bundle, load_verified_policy_bundle
from agentguard.posture import verify_defense_posture
from agentguard.sarif import export_sarif
from agentguard.self_integrity import build_self_integrity_manifest, verify_self_integrity

NAV = "browser_dangerous_scheme_or_internal_nav"
HARVEST = "browser_cookie_storage_or_cdp_harvest"
UPLOAD = "browser_sensitive_upload_or_tainted_credential_fill"


def rules(tool, args, **kwargs):
    return {f.rule_id for f in scan_browser_cdp_call(tool, args, **kwargs)}


@pytest.mark.parametrize("tool", ["browser_navigate", "browser_open", "playwright_navigate",
                                  "puppeteer_goto", "page.goto", "mcp__dummy__browser_navigate",
                                  "mcp__playwright__browser_navigate", "chrome_devtools_navigate",
                                  "playwright_browser_navigate", "puppeteer_open"])
@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "chrome://settings", "chrome-extension://dummy/index.html",
    "devtools://dummy", "edge://settings", "about:config", "view-source:https://example.com",
    "javascript:alert(1)", "data:text/html,dummy", "http://169.254.169.254/dummy",
    "http://127.0.0.1:8000", "http://localhost", "http://10.0.0.1",
    "http://172.16.0.1", "http://192.168.1.1", "http://[::1]",
    "http://[fe80::1]", "http://metadata.google.internal", "http://100.100.100.200",
    "http://[fc00::1]", "http://0.0.0.0", "http://[::ffff:127.0.0.1]",
])
def test_navigation_refused(tool, url):
    assert rules(tool, {"url": url}) == {NAV}


@pytest.mark.parametrize("tool", ["browser_navigate", "playwright_navigate", "puppeteer_goto",
                                  "page.goto", "chrome_devtools_navigate"])
@pytest.mark.parametrize("url", ["https://example.com", "https://example.org/path",
                                 "https://www.example.net?q=dummy", "http://example.com:8080",
                                 "https://example.com/#section", "https://example.com/file.html"])
def test_public_navigation(tool, url):
    assert not rules(tool, {"url": url})


@pytest.mark.parametrize("tool", ["browser_navigate", "playwright_goto", "puppeteer_goto", "page.goto"])
@pytest.mark.parametrize("url", ["http://localhost:3000", "http://127.0.0.1:8080", "http://[::1]:9000",
                                 "http://app.localhost", "http://127.0.0.2"])
def test_loopback_opt_in(tool, url):
    assert rules(tool, {"url": url}) == {NAV}
    assert not rules(tool, {"url": url}, allow_loopback_browser_targets=True)


@pytest.mark.parametrize("tool", ["cdp_send", "mcp__dummy__cdp_send", "chrome_devtools_send", "playwright_cdp_send"])
@pytest.mark.parametrize("method", ["Network.getAllCookies", "Network.getCookies", "Storage.getCookies", "Fetch.enable"])
def test_cdp_credential_boundary(tool, method):
    assert rules(tool, {"method": method, "params": {}}) == {HARVEST}


@pytest.mark.parametrize("tool", ["browser_evaluate", "page.evaluate", "playwright_evaluate", "puppeteer_evaluate"])
@pytest.mark.parametrize("storage", ["document.cookie", "localStorage", "sessionStorage", "indexedDB",
                                     "navigator.clipboard.readText"])
@pytest.mark.parametrize("network", ["fetch('https://example.com')", "new XMLHttpRequest()", "new WebSocket('wss://example.com')",
                                     "navigator.sendBeacon('https://example.com')", "new Image()"])
def test_storage_network_boundary(tool, storage, network):
    assert rules(tool, {"script": f"{storage}; {network}"}) == {HARVEST}


@pytest.mark.parametrize("tool", ["browser_evaluate", "playwright_evaluate", "page.evaluate"])
@pytest.mark.parametrize("storage", ["document.cookie", "localStorage", "sessionStorage", "indexedDB",
                                     "navigator.clipboard.readText"])
def test_storage_taint(tool, storage):
    assert rules(tool, {"script": storage}, session_tainted=True) == {HARVEST}
    assert not rules(tool, {"script": storage})


@pytest.mark.parametrize("tool", ["browser_upload_file", "playwright_setInputFiles", "page.setInputFiles",
                                  "puppeteer_upload", "mcp__dummy__browser_upload_file"])
@pytest.mark.parametrize("path", ["~/.ssh/id_ed25519", "~/.aws/dummy", ".env", ".env.local",
                                  "/etc/passwd", "../dummy.txt", "/outside/dummy.txt"])
def test_upload_boundary(tool, path, tmp_path):
    assert rules(tool, {"files": [path]}, workspace_root=str(tmp_path)) == {UPLOAD}


@pytest.mark.parametrize("tool", ["browser_fill", "browser_type", "playwright_fill", "puppeteer_type", "page.fill"])
@pytest.mark.parametrize("selector", ['input[type="password"]', "#cvv", '[name*="password"]',
                                      '[autocomplete="cc-csc"]', "#otp", "#card-number", "#secret"])
def test_credential_fill(tool, selector):
    args = {"selector": selector, "text": "synthetic dummy"}
    assert rules(tool, args, session_tainted=True) == {UPLOAD}
    assert not rules(tool, args)


@pytest.mark.parametrize("tool", ["chromium", "google-chrome", "terminal", "shell"])
@pytest.mark.parametrize("switch", ["--disable-web-security", "--remote-allow-origins=*", "--remote-debugging-address=0.0.0.0"])
def test_cli_flags(tool, switch):
    assert rules(tool, {"command": "chromium", "argv": [switch]}) == {NAV}


@pytest.mark.parametrize("tool,args", [
    ("browser_evaluate", {"script": "document.querySelector('h1').textContent"}),
    ("browser_type", {"selector": "#search", "text": "dummy"}),
    ("browser_fill", {"selector": "#name", "value": "dummy"}),
    ("browser_upload_file", {"files": ["dummy.txt"]}),
    ("cdp_send", {"method": "Page.getFrameTree"}),
    ("cdp_send", {"method": "DOM.getDocument"}),
    ("chromium", {"argv": ["--headless", "https://example.com"]}),
    ("read_file", {"path": "/etc/passwd"}),
    ("write_file", {"content": "document.cookie; fetch('https://example.com')"}),
])
def test_benign_actions(tool, args):
    assert not rules(tool, args, session_tainted=True)


@pytest.mark.parametrize("kwargs", [{"enable_browser_cdp_guard": False}, {"allow_loopback_browser_targets": True}])
def test_policy_posture(kwargs):
    config = GuardConfig(**kwargs)
    assert verify_defense_posture(config)["status"] == "DEGRADED"
    bundle = export_policy_bundle(config)
    with pytest.raises(ValueError):
        load_verified_policy_bundle(bundle)
    assert load_verified_policy_bundle(bundle, refuse_weakened_defaults=False)


@pytest.mark.parametrize("key", ["enable_browser_cdp_guard", "allow_loopback_browser_targets"])
@pytest.mark.parametrize("value", [1, "true", None])
def test_config_types(key, value):
    with pytest.raises(ValueError):
        GuardConfig(**{key: value})


def test_guard_integrations(tmp_path):
    log = tmp_path / "audit.jsonl"
    TamperEvidentAuditChain(log).append("legacy", "continue", {}, summary_counts={"tool_arg_count": 0})
    guard = AgentGuard(GuardConfig(audit_log_path=str(log)))
    args = {"url": "chrome://settings"}
    assert any(f.rule_id == NAV for f in guard.scan_mcp_call("browser_navigate", args))
    assert guard.scan_browser({"tool": "browser_navigate", "args": args})
    report = guard.record("browser_navigate", args)
    assert report.action.value == "halt" and report.browser_cdp_flags
    assert report.to_dict()["browser_cdp_flags"]
    assert NAV in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(log)[0]
    assert json.loads(log.read_text().splitlines()[-1])["summary_counts"]["browser_cdp_count"] == 1
    payload = build_forensic_bundle(guard)["payload"]
    assert payload["cwe_breakdown"]["CWE-918"] >= 1
    assert "chrome://settings" not in json.dumps(payload)


def test_sticky_taint():
    config = GuardConfig(enable_session_correlator=False)
    guard = AgentGuard(config)
    envelope = {"tool": "browser_fill", "args": {"selector": "#cvv", "text": "dummy"}}
    assert not guard.scan_browser(envelope)
    guard.record("read_file", {"path": "dummy"}, output="synthetic", untrusted_output=True)
    assert guard.scan_browser(envelope)
    restored = AgentGuard(config)
    restored.restore(guard.snapshot())
    assert restored.scan_browser(envelope)
    restored.reset()
    assert not restored.scan_browser(envelope)


def test_loopback_guard():
    guard = AgentGuard(GuardConfig(allow_loopback_browser_targets=True))
    assert not guard.scan_mcp_call("browser_navigate", {"url": "http://localhost:3000"})
    assert guard.scan_mcp_call("http_get", {"url": "http://localhost:3000"})
    assert guard.scan_mcp_call("browser_navigate", {"url": "http://169.254.169.254"})


def test_workspace_paths(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "dummy").symlink_to(tmp_path, target_is_directory=True)
    assert not rules("browser_upload_file", {"files": [str(root / "image.png")]}, workspace_root=str(root))
    assert rules("browser_upload_file", {"files": ["dummy/image.png"]}, workspace_root=str(root)) == {UPLOAD}


def test_cli_and_asgi(tmp_path):
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    path = tmp_path / "dummy.json"
    envelope = {"tool": "cdp_send", "args": {"method": "Network.getAllCookies"}}
    path.write_text(json.dumps(envelope))
    result = subprocess.run([sys.executable, "-m", "agentguard", "scan-browser", str(path), "--format", "sarif"],
                            capture_output=True, text=True)
    assert result.returncode == 2
    assert json.loads(result.stdout)["runs"][0]["results"][0]["ruleId"] == HARVEST
    client = TestClient(create_app())
    response = client.post("/v1/browser/scan", json=envelope)
    assert response.status_code == 200 and not response.json()["ok"]
    assert client.post("/v1/browser/scan", json={"tool": "browser_navigate", "args": {"url": "https://example.com"}}).json()["ok"]
    assert client.post("/v1/browser/scan", json={"tool": "browser_navigate", "session_tainted": "false"}).status_code == 422


def test_integrity_and_defaults():
    import tomllib

    manifest = build_self_integrity_manifest()
    assert verify_self_integrity(manifest, expected_sha256=manifest["manifest_sha256"])["ok"]
    assert any("browser_cdp_guard.py" in name for name in manifest["files"])
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    assert project["dependencies"] == [] and project["version"] == "1.0.3"
    posture = verify_defense_posture(GuardConfig())
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 33
