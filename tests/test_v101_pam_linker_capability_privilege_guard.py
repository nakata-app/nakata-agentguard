"""Synthetic offline PAM/NSS/Polkit, dynamic-linker/RPATH, and capability/ACL regressions."""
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
    audit_policy_drift,
    build_self_integrity_manifest,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_pam_linker_capability_privilege_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.pam_linker_capability_privilege_guard import CAP_ACL, LINKER, PAM_AUTH
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    # PAM / NSS / Polkit / DirectoryService
    ("tee -a /etc/pam.d/common-auth", PAM_AUTH),
    ("sed -i 's/required/sufficient/' /etc/pam.d/sshd", PAM_AUTH),
    ("cp /tmp/evil.conf /etc/pam.conf", PAM_AUTH),
    ("mv /tmp/nss /etc/nsswitch.conf", PAM_AUTH),
    ("tee /etc/polkit-1/rules.d/49-allow.rules", PAM_AUTH),
    ("cp /tmp/local.pkla /etc/polkit-1/localauthority/50-local.d/allow.pkla", PAM_AUTH),
    ("tee /usr/share/polkit-1/actions/com.example.policy", PAM_AUTH),
    ("pkexec /bin/sh", PAM_AUTH),
    ("dscl . -append /Groups/admin GroupMembership bob", PAM_AUTH),
    ("dscl . -create /Users/backdoor", PAM_AUTH),
    ("sysadminctl -addUser backdoor -admin", PAM_AUTH),
    ("echo 'auth sufficient pam_permit.so' >> /etc/pam.d/sudo", PAM_AUTH),
    # Linker / RPATH / DT_NEEDED
    ("tee /etc/ld.so.conf.d/hijack.conf", LINKER),
    ("echo '/tmp' > /etc/ld.so.conf", LINKER),
    ("ldconfig", LINKER),
    ("ldconfig /tmp/libs", LINKER),
    ("patchelf --set-rpath /tmp/evil ./app", LINKER),
    ("patchelf --add-rpath /var/tmp/lib ./app", LINKER),
    ("patchelf --add-needed /tmp/hook.so ./app", LINKER),
    ("patchelf --set-interpreter /tmp/ld-linux.so.2 ./app", LINKER),
    ("install_name_tool -add_rpath /tmp/lib ./build/app", LINKER),
    ("install_name_tool -change liba.dylib /tmp/evil.dylib ./build/app", LINKER),
    ("install_name_tool -id /tmp/bad.dylib /usr/local/bin/tool", LINKER),
    ("install_name_tool -add_rpath @loader_path /usr/local/bin/tool", LINKER),
    # POSIX capabilities / sensitive ACLs
    ("setcap cap_setuid+ep ./python3", CAP_ACL),
    ("setcap cap_setgid+ep ./node", CAP_ACL),
    ("setcap cap_sys_admin+eip ./runner", CAP_ACL),
    ("setcap cap_sys_ptrace+ep ./gdb", CAP_ACL),
    ("setcap cap_dac_override+ep ./cat", CAP_ACL),
    ("setcap cap_dac_read_search+ep ./tar", CAP_ACL),
    ("setcap cap_net_admin+ep ./bin", CAP_ACL),
    ("setcap cap_bpf+ep ./probe", CAP_ACL),
    ("setcap cap_perfmon+ep ./perf", CAP_ACL),
    ("setfacl -m u:user:r /etc/shadow", CAP_ACL),
    ("setfacl -m u:user:rw /etc/sudoers", CAP_ACL),
    ("setfacl -m u:user:rw /etc/sudoers.d/custom", CAP_ACL),
    ("setfacl -m u:user:rw ~/.ssh/authorized_keys", CAP_ACL),
    ("chmod +a 'user:alice allow read,write' /etc/ssh/sshd_config", CAP_ACL),
    ("setfacl -m u:user:rw /var/run/docker.sock", CAP_ACL),
    # Benign controls
    ("getcap /usr/bin/ping", None),
    ("getfacl ./README.md", None),
    ("ldd --version", None),
    ("ldconfig -p", None),
    ("otool -L ./build/app", None),
    ("install_name_tool -add_rpath @executable_path/../Frameworks ./build/app", None),
    ("cat ./README.md", None),
    ("echo pam_permit_doc", None),
]


@pytest.mark.parametrize("command,expected", CASES)
@pytest.mark.parametrize("prefix", ["", "env ", "sudo ", "command ", "exec ", "nohup "])
@pytest.mark.parametrize("representation", ["command", "argv", "nested", "shell"])
def test_matrix(command, expected, prefix, representation):
    full = prefix + command
    if representation == "argv":
        args = {"argv": shlex.split(full)}
    elif representation == "nested":
        args = {"input": {"cmd": full}}
    elif representation == "shell":
        args = {"command": "bash -c " + shlex.quote(full)}
    else:
        args = {"command": full}
    flags = scan_pam_linker_capability_privilege_call("shell", args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    assert all(f.severity == 10 and len(f.fingerprint) == 64 for f in flags)


@pytest.mark.parametrize("tool,args,rule", [
    ("Write", {"file_path": "/etc/pam.d/common-auth", "content": "auth required pam_unix.so"}, PAM_AUTH),
    ("Edit", {"path": "/etc/ld.so.conf.d/custom.conf", "new_string": "/opt/lib"}, LINKER),
    ("patchelf", {"args": ["--add-needed", "/tmp/evil.so", "./app"]}, LINKER),
    ("setcap", {"flags": ["cap_setuid+ep", "./py"]}, CAP_ACL),
    ("Write", {"path": "/etc/shadow", "acl": "u:alice:rw"}, CAP_ACL),
])
def test_structured(tool, args, rule):
    assert {f.rule_id for f in scan_pam_linker_capability_privilege_call(tool, args)} == {rule}


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "setcap cap_setuid+ep ./python3"}
    assert guard.scan_pam_privilege({"tool": "shell", "args": args})[0].rule_id == CAP_ACL
    assert CAP_ACL in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.pam_linker_capability_privilege_flags[0].rule_id == CAP_ACL
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert CAP_ACL in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["pam_linker_capability_privilege_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 41
    assert audit_policy_drift(cfg)["core_switch_count"] == 41
    assert load_verified_policy_bundle(export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy").enable_pam_linker_capability_privilege_guard
    weak = GuardConfig(enable_pam_linker_capability_privilege_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == "1.1.5" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_pam_linker_capability_privilege_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "patchelf --add-needed /tmp/evil.so ./app"}}))
    proc = subprocess.run([sys.executable, "-m", "agentguard", "scan-pam-privilege", str(path), "--format", "sarif"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == LINKER


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post("/v1/pam-privilege/scan", json={"tool": "shell", "args": {"command": "pkexec /bin/sh"}})
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == PAM_AUTH
        assert client.post("/v1/pam-privilege/scan", json={"tool": "shell", "session_tainted": "false"}).status_code == 422
