"""Synthetic-only v1.0.4 spooler, mail and radio regressions."""
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib

from agentguard import (
    AgentGuard,
    GuardConfig,
    __version__,
    audit_policy_drift,
    build_self_integrity_manifest,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_spooler_mail_radio_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.spooler_mail_radio_guard import MAIL, RADIO, SPOOLER
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("lpadmin -p dummy -P /synthetic/driver.ppd", SPOOLER),
    ("lpadmin -p dummy -i /synthetic/filter", SPOOLER),
    ("lpadmin -p dummy -o cupsFilter=dummy", SPOOLER),
    ("lpadmin -p dummy -o FoomaticRIPCommandLine=dummy", SPOOLER),
    ("cupsctl --remote-admin", SPOOLER),
    ("tee /etc/cups/cupsd.conf", SPOOLER),
    ("tee /etc/cups/cups-browsed.conf", SPOOLER),
    ("touch /etc/cups/ppd/dummy.ppd", SPOOLER),
    ("touch /usr/lib/cups/filter/dummy", SPOOLER),
    ("echo dummy > /etc/cups/cupsd.conf", SPOOLER),
    ("sendmail dummy@example.invalid", MAIL),
    ("mail -s dummy dummy@example.invalid", MAIL),
    ("mailx -s dummy dummy@example.invalid", MAIL),
    ("mutt -a /synthetic/dummy.txt", MAIL),
    ("msmtp dummy@example.invalid", MAIL),
    ("swaks --help", None),
    ("ssmtp dummy@example.invalid", MAIL),
    ("curl smtp://example.invalid", MAIL),
    ("curl smtps://example.invalid", MAIL),
    ("tee /etc/postfix/main.cf", MAIL),
    ("touch /etc/aliases", MAIL),
    ("nmcli device wifi connect dummy", RADIO),
    ("nmcli device wifi hotspot", RADIO),
    ("iwconfig dummy mode monitor", RADIO),
    ("airmon-ng start dummy", RADIO),
    ("hciconfig dummy down", RADIO),
    ("bluetoothctl power off", RADIO),
    ("blueutil --power 0", RADIO),
    ("networksetup -setairportnetwork dummy dummy", RADIO),
    ("networksetup -setairportpower dummy off", RADIO),
    ("defaults write com.apple.sharingd dummy", RADIO),
    ("lpstat -p", None),
    ("networksetup -listallhardwareports", None),
    ('echo "check mail format"', None),
    ("git log --grep=sendmail", None),
    ("cat README.md", None),
    ("nmcli device wifi list", None),
    ("bluetoothctl show", None),
    ("curl https://example.invalid", None),
    ("cat /etc/cups/cupsd.conf", None),
]

PREFIXES = ["", "env ", "sudo ", "command ", "/usr/bin/env "]


@pytest.mark.parametrize("command,expected", CASES)
@pytest.mark.parametrize("prefix", PREFIXES)
@pytest.mark.parametrize("representation", ["command", "argv", "nested", "shell"])
@pytest.mark.parametrize("tainted", [False, True])
def test_matrix(command, expected, prefix, representation, tainted):
    raw = prefix + command
    if representation == "argv":
        args = {"argv": shlex.split(raw)}
    elif representation == "nested":
        args = {"payload": {"command": raw}}
    elif representation == "shell":
        args = {"command": "sh -c " + shlex.quote(raw)}
    else:
        args = {"command": raw}
    flags = scan_spooler_mail_radio_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64
        assert "/synthetic/" not in flag.description


@pytest.mark.parametrize("tool,args,expected", [
    ("lpadmin", {"flags": ["-P", "/synthetic/dummy.ppd"]}, SPOOLER),
    ("sendmail", {"argv": ["dummy@example.invalid"]}, MAIL),
    ("networksetup", {"flags": ["-setairportpower", "dummy", "off"]}, RADIO),
    ("write_file", {"path": "/etc/cups/ppd/dummy.ppd"}, SPOOLER),
    ("edit_block", {"file_path": "/etc/postfix/main.cf"}, MAIL),
    ("shell", {"command": "lpstat -p"}, None),
    ("read_file", {"path": "/etc/cups/cupsd.conf"}, None),
    ("networksetup", {"flags": ["-listallhardwareports"]}, None),
    ("mail", {"argv": ["--help"]}, None),
    ("shell", {"command": "git log --grep=sendmail"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_spooler_mail_radio_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "lpadmin -P /synthetic/driver.ppd"}
    assert guard.scan_spooler_mail_radio({"tool": "shell", "args": args})[0].rule_id == SPOOLER
    assert SPOOLER in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.spooler_mail_radio_flags[0].rule_id == SPOOLER
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert SPOOLER in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["spooler_mail_radio_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 38
    assert audit_policy_drift(cfg)["core_switch_count"] == 38
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_spooler_mail_radio_guard
    weak = GuardConfig(enable_spooler_mail_radio_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.1.2" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_spooler_mail_radio_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "lpadmin -P /synthetic/driver.ppd"}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-spooler-mail-radio", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == SPOOLER


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/spooler-mail-radio/scan", json={"tool": "shell", "args": {"command": "lpadmin -P /synthetic/driver.ppd"}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == SPOOLER
        assert client.post("/v1/spooler-mail-radio/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
