"""Synthetic offline verification for persistent pins, outbound guard and SARIF."""
import json
import os
import stat
import sys

import pytest

from agentguard import Action, AgentGuard, GuardConfig, McpFirewall, SsrfEgressDetector, export_sarif
from agentguard.cli import main
from agentguard.detectors.dlp import DlpFinding
from agentguard.detectors.mcp_firewall import MAX_PIN_BYTES, McpFlag
from agentguard.detectors.ssrf import SsrfFlag


def manifest(description="Synthetic weather lookup", name="weather"):
    return [{"name": name, "description": description, "inputSchema": {"type": "object"}}]


def write_private(path, content):
    path.write_text(content)
    path.chmod(0o600)


def test_round_trip(tmp_path):
    path = tmp_path / "pins.json"
    fw = McpFirewall()
    assert not fw.register(manifest(), "weather-server")
    fw.save_pins(path)
    data = json.loads(path.read_text())
    assert data == {"format": "agentguard.mcp-pins.v1", "pins": [
        {"server": "weather-server", "tool": "weather", "sha256": fw.digest(manifest()[0])}
    ]}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "Synthetic weather lookup" not in path.read_text()
    fw2 = McpFirewall()
    fw2.load_pins(path)
    assert not fw2.register(manifest(), "weather-server")
    assert fw2.register(manifest("Changed"), "weather-server")[0].rule_id == "rug_pull_mutation"


def test_deterministic_pins(tmp_path):
    path = tmp_path / "pins.json"
    fw = McpFirewall()
    fw.register(manifest(name="weather"), "z")
    fw.register(manifest(name="forecast"), "a")
    fw.save_pins(path)
    first = path.read_bytes()
    fw.save_pins(path)
    assert path.read_bytes() == first
    assert not list(tmp_path.glob(".agentguard-pins-*"))


def test_cross_session_halt(tmp_path):
    path = tmp_path / "pins.json"
    cfg = GuardConfig(mcp_pins_path=str(path))
    first = AgentGuard(cfg)
    second = AgentGuard(cfg)
    assert not first.register_mcp_tools(manifest(), "a")
    assert second.register_mcp_tools(manifest("Changed"), "a")[0].rule_id == "rug_pull_mutation"
    assert second.record("weather", {}).action == Action.HALT
    assert not AgentGuard(cfg).register_mcp_tools(manifest(), "a")


def test_reset_keeps_persistent_pins(tmp_path):
    g = AgentGuard(GuardConfig(mcp_pins_path=str(tmp_path / "pins")))
    g.register_mcp_tools(manifest())
    g.reset()
    assert g.register_mcp_tools(manifest("changed"))


def test_restore_keeps_persistent_pins(tmp_path):
    g = AgentGuard(GuardConfig(mcp_pins_path=str(tmp_path / "pins")))
    g.register_mcp_tools(manifest())
    g.restore(g.snapshot())
    assert g.register_mcp_tools(manifest("changed"))


def test_explicit_reapproval(tmp_path):
    cfg = GuardConfig(mcp_pins_path=str(tmp_path / "pins"))
    g = AgentGuard(cfg)
    g.register_mcp_tools(manifest())
    assert not g.register_mcp_tools(manifest("changed"), reapprove=True)
    assert not AgentGuard(cfg).register_mcp_tools(manifest("changed"))
    assert AgentGuard(cfg).register_mcp_tools(manifest())


def test_multiple_sessions_merge(tmp_path):
    cfg = GuardConfig(mcp_pins_path=str(tmp_path / "pins"))
    a, b = AgentGuard(cfg), AgentGuard(cfg)
    a.register_mcp_tools(manifest(name="weather"), "a")
    b.register_mcp_tools(manifest(name="forecast"), "b")
    c = AgentGuard(cfg)
    assert c.register_mcp_tools(manifest("changed", "weather"), "a")
    assert c.register_mcp_tools(manifest("changed", "forecast"), "b")


@pytest.mark.parametrize("kind", ["symlink", "dangling", "fifo", "hardlink", "directory", "group", "world", "readable"])
def test_unsafe_store(tmp_path, kind):
    path = tmp_path / "pins"
    other = tmp_path / "other"
    write_private(other, '{"format":"agentguard.mcp-pins.v1","pins":[]}')
    if kind == "symlink":
        path.symlink_to(other)
    elif kind == "dangling":
        path.symlink_to(tmp_path / "missing")
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "hardlink":
        os.link(other, path)
    elif kind == "directory":
        path.mkdir()
    else:
        path.write_bytes(other.read_bytes())
        path.chmod({"group": 0o620, "world": 0o602, "readable": 0o644}[kind])
    fw = McpFirewall()
    with pytest.raises((OSError, ValueError)):
        fw.load_pins(path)
    with pytest.raises((OSError, ValueError)):
        fw.save_pins(path)
    assert other.exists()


@pytest.mark.parametrize("payload", [
    '{"format":"agentguard.mcp-pins.v1","format":"agentguard.mcp-pins.v1","pins":[]}',
    '{"format":"agentguard.mcp-pins.v1","pins":NaN}',
    '{"format":"agentguard.mcp-pins.v1","pins":Infinity}',
    '{"format":"agentguard.mcp-pins.v1","pins":-Infinity}',
    '{"format":"unknown","pins":[]}',
    '{"format":"agentguard.mcp-pins.v1","pins":[{}]}',
    '{"format":"agentguard.mcp-pins.v1","pins":[{"server":"a","tool":"b","sha256":"bad"}]}',
    '{"format":"agentguard.mcp-pins.v1","pins":[],"description":"unexpected"}',
    '[]',
    'not json',
])
def test_invalid_pin_manifest(tmp_path, payload):
    path = tmp_path / "pins"
    write_private(path, payload)
    with pytest.raises(ValueError):
        McpFirewall().load_pins(path)


def test_duplicate_identity(tmp_path):
    row = {"server": "a", "tool": "b", "sha256": "a" * 64}
    path = tmp_path / "pins"
    write_private(path, json.dumps({"format": "agentguard.mcp-pins.v1", "pins": [row, row]}))
    with pytest.raises(ValueError):
        McpFirewall().load_pins(path)


def test_bounded_store(tmp_path):
    path = tmp_path / "pins"
    write_private(path, " " * (MAX_PIN_BYTES + 1))
    with pytest.raises(ValueError):
        McpFirewall().load_pins(path)


def test_invalid_load_does_not_clear_existing(tmp_path):
    fw = McpFirewall()
    fw.register(manifest())
    path = tmp_path / "pins"
    write_private(path, "invalid")
    with pytest.raises(ValueError):
        fw.load_pins(path)
    assert fw.register(manifest("changed"))


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/",
    "http://100.100.100.200/",
    "http://[fd00:ec2::254]/",
    "http://metadata.google.internal/",
    "http://METADATA.GOOGLE.INTERNAL./",
    "http://127.0.0.1/",
    "http://127.254.3.2/",
    "http://10.1.2.3/",
    "http://172.16.0.1/",
    "http://172.31.255.255/",
    "http://192.168.2.3/",
    "http://100.64.0.1/",
    "http://169.254.10.2/",
    "http://224.0.0.1/",
    "http://0.0.0.0/",
    "http://[::]/",
    "http://[::1]/",
    "http://[fc00::1]/",
    "http://[fe80::1]/",
    "http://[ff02::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://[::ffff:7f00:1]/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://127.1/",
    "http://%31%32%37.0.0.1/",
    "http://127。0。0。1/",
    "http://trusted.example@169.254.169.254/",
    "http://localhost/",
    "https://sub.localhost/",
    "file:///synthetic.txt",
    "gopher://example.invalid/",
    "dict://example.invalid/",
    "ftp://example.invalid/",
    "http://[broken/",
    "http://example.invalid:99999/",
    "http://example.invalid\\@example.org/",
])
def test_ssrf_blocked(url):
    flags = SsrfEgressDetector().scan_args({"request": {"url": url}})
    assert flags and flags[0].severity == 9
    assert AgentGuard().record("fetch", {"url": url}).action == Action.HALT


@pytest.mark.parametrize("url", [
    "https://example.invalid/",
    "https://example.invalid/path?text=ordinary",
    "https://example.invalid:443/",
    "https://example.invalid@public.example/",
    "http://172.32.1.2/",
    "http://100.128.0.1/",
    "https://metadata.google.internal.example.invalid/",
])
def test_ssrf_benign(url):
    assert not SsrfEgressDetector().scan_args({"url": url})


def test_allowlist_is_exact_and_normalized():
    detector = SsrfEgressDetector(["127.0.0.1", "LOCALHOST."])
    assert not detector.scan_args(["http://127.0.0.1/", "http://LOCALHOST./"])
    assert detector.scan_args(["http://127.0.0.2/", "http://sub.localhost/"])
    assert detector.scan_args("gopher://localhost/")


def test_metadata_never_exempt():
    assert SsrfEgressDetector(["169.254.169.254"]).scan_args("http://169.254.169.254/")


def test_nested_multiple_and_no_secret_leak():
    flags = SsrfEgressDetector().scan_args({"nested": ["http://127.0.0.1/?secret=synthetic", {"http://10.0.0.1/": 1}]})
    assert len(flags) == 2
    assert "synthetic" not in repr(flags)


def test_guard_allowlist_and_report():
    cfg = GuardConfig(ssrf_allow_hosts=["127.0.0.1"])
    g = AgentGuard(cfg)
    assert not g.record("fetch", {"url": "http://127.0.0.1/"}).ssrf_flags
    report = g.record("fetch", {"url": "http://10.0.0.1/"})
    assert report.to_dict()["ssrf_flags"]
    assert g.report().action == Action.HALT


def test_config_file(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"guard": {"mcp_pins_path": "pins.json", "ssrf_allow_hosts": ["localhost"]}}))
    cfg = GuardConfig.from_file(str(path))
    assert cfg.mcp_pins_path == "pins.json" and cfg.ssrf_allow_hosts == ["localhost"]


def test_sarif_structure_and_determinism():
    findings = [SsrfFlag("ssrf_metadata", 9, "sensitive synthetic input"),
                McpFlag("rug_pull_mutation", 9, "a", "b", "secret synthetic text"),
                DlpFinding("PEM_PRIVATE_KEY", 0, 1)]
    sarif = export_sarif(findings, artifact_uri="fixture file.json")
    assert sarif == export_sarif(reversed(findings), artifact_uri="fixture file.json")
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "nakata-agentguard" and driver["version"] == "0.6.0"
    assert len(driver["rules"]) == len(run["results"]) == 3
    for result in run["results"]:
        rule = driver["rules"][result["ruleIndex"]]
        assert rule["id"] == result["ruleId"]
        assert any(tag.startswith("external/cwe/") for tag in rule["properties"]["tags"])
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "fixture%20file.json"
        assert result["level"] == "error" and result["message"]["text"]
    assert "synthetic" not in json.dumps(sarif)


def test_sarif_report_and_empty():
    report = AgentGuard().record("fetch", {"url": "http://127.0.0.1/"})
    assert any(r["ruleId"] == "ssrf_nonpublic" for r in export_sarif(report)["runs"][0]["results"])
    assert export_sarif([])["runs"][0]["results"] == []


@pytest.mark.parametrize("bad", [False, True])
def test_cli_sarif(tmp_path, monkeypatch, capsys, bad):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest(name="bash" if bad else "weather")))
    monkeypatch.setattr(sys, "argv", ["agentguard", "scan-mcp", str(path), "--format", "sarif"])
    if bad:
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
    else:
        main()
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == "2.1.0"
    assert bool(data["runs"][0]["results"]) is bad


def test_cli_invalid_sarif(tmp_path, monkeypatch, capsys):
    path = tmp_path / "manifest.json"
    path.write_text("invalid")
    monkeypatch.setattr(sys, "argv", ["agentguard", "scan-mcp", str(path), "--format", "sarif"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    assert json.loads(capsys.readouterr().out)["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_server_ssrf_and_persistent_pins(tmp_path):
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    cfg = GuardConfig(mcp_pins_path=str(tmp_path / "pins"))
    client = TestClient(create_app(cfg))
    assert client.post("/v1/mcp/scan?session=a", json={"tools": manifest()}).json()["ok"]
    assert not client.post("/v1/mcp/scan?session=b", json={"tools": manifest("changed")}).json()["ok"]
    assert client.post("/record?session=b", json={"tool": "weather", "args": {}}).json()["action"] == "halt"
    result = client.post("/record", json={"tool": "fetch", "args": {"url": "http://127.0.0.1/"}}).json()
    assert result["action"] == "halt" and result["ssrf_flags"]
