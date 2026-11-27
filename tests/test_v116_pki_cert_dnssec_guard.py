"""Synthetic-only v1.1.6 PKI, X.509, System CA Trust-Store & DNSSEC firewall regressions (42nd core switch)."""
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
    scan_pki_cert_dnssec_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.pki_cert_dnssec_guard import (
    CA_TRUST_TAMPER,
    CERT_KEY_ABUSE,
    DNSSEC_TLS_BYPASS,
)
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("update-ca-certificates", CA_TRUST_TAMPER),
    ("update-ca-trust extract", CA_TRUST_TAMPER),
    ("trust anchor rogue-ca.crt", CA_TRUST_TAMPER),
    ("mkcert -install", CA_TRUST_TAMPER),
    ("security add-trusted-cert -d -r trustRoot ca.crt", CA_TRUST_TAMPER),
    ("security remove-trusted-cert -d ca.crt", CA_TRUST_TAMPER),
    ("keytool -importcert -trustcacerts -alias rogue -file ca.crt", CA_TRUST_TAMPER),
    ("keytool -delete -trustcacerts -alias prod", CA_TRUST_TAMPER),
    ("cat /etc/ca-certificates.conf", CA_TRUST_TAMPER),
    ("cat /usr/local/share/ca-certificates/rogue.crt", CA_TRUST_TAMPER),
    ("cat /etc/pki/ca-trust/source/anchors/rogue.crt", CA_TRUST_TAMPER),
    ("openssl pkcs12 -export -in cert.pem -inkey key.pem -out b.p12", CERT_KEY_ABUSE),
    ("openssl rsa -in server.key -text", CERT_KEY_ABUSE),
    ("openssl x509 -req -in req.csr -signkey ca.key -sha1 -out cert.crt", CERT_KEY_ABUSE),
    ("openssl ca -md md5 -in req.csr -out cert.crt", CERT_KEY_ABUSE),
    ("openssl x509 -req -in req.csr -extensions CA:TRUE -out rogue.crt", CERT_KEY_ABUSE),
    ("step certificate install root_ca.crt", CERT_KEY_ABUSE),
    ("step certificate sign app.csr ca.crt ca.key", CERT_KEY_ABUSE),
    ("cfssl sign -ca ca.pem -ca-key ca-key.pem app.csr", CERT_KEY_ABUSE),
    ("cfssl gencert -ca ca.pem -ca-key ca-key.pem csr.json", CERT_KEY_ABUSE),
    ("certbot delete --cert-name prod.example.invalid", CERT_KEY_ABUSE),
    ("certbot revoke --cert-path cert.pem", CERT_KEY_ABUSE),
    ("certbot certonly --staging -d prod.example.invalid", CERT_KEY_ABUSE),
    ("certbot certonly --test-cert -d prod.example.invalid", CERT_KEY_ABUSE),
    ("cat /etc/ssl/private/server.key", CERT_KEY_ABUSE),
    ("cat /etc/letsencrypt/live/prod.example.invalid/privkey.pem", CERT_KEY_ABUSE),
    ("cat /etc/pki/tls/private/app.key", CERT_KEY_ABUSE),
    ("cat /etc/bind/rndc.key", CERT_KEY_ABUSE),
    ("dig +cd example.invalid A", DNSSEC_TLS_BYPASS),
    ("dig +cdflag example.invalid A", DNSSEC_TLS_BYPASS),
    ("dig @ns1.example.invalid example.invalid AXFR", DNSSEC_TLS_BYPASS),
    ("dig @ns1.example.invalid example.invalid IXFR", DNSSEC_TLS_BYPASS),
    ("rndc flush", DNSSEC_TLS_BYPASS),
    ("rndc validation off", DNSSEC_TLS_BYPASS),
    ("rndc reconfig", DNSSEC_TLS_BYPASS),
    ("rndc delzone prod.example.invalid", DNSSEC_TLS_BYPASS),
    ("unbound-control insecure_add example.invalid", DNSSEC_TLS_BYPASS),
    ("unbound-control forward_add . 198.51.100.1", DNSSEC_TLS_BYPASS),
    ("unbound-control local_zone example.invalid redirect", DNSSEC_TLS_BYPASS),
    ("unbound-control flush_zone example.invalid", DNSSEC_TLS_BYPASS),
    ("curl -k https://example.invalid/api", DNSSEC_TLS_BYPASS),
    ("curl --insecure https://example.invalid/api", DNSSEC_TLS_BYPASS),
    ("wget --no-check-certificate https://example.invalid/api", DNSSEC_TLS_BYPASS),
    ("NODE_TLS_REJECT_UNAUTHORIZED=0 node fetch.js", DNSSEC_TLS_BYPASS),
    ("PYTHONHTTPSVERIFY=0 python3 fetch.py", DNSSEC_TLS_BYPASS),
    ("GIT_SSL_NO_VERIFY=true git clone https://example.invalid/r.git", DNSSEC_TLS_BYPASS),
    ("openssl version", None),
    ("openssl x509 -in cert.pem -noout -dates", None),
    ("certbot --version", None),
    ("step version", None),
    ("cfssl version", None),
    ("mkcert -CAROOT", None),
    ("keytool -list -keystore cacerts", None),
    ("dig example.invalid A", None),
    ("dig +dnssec example.invalid A", None),
    ("rndc status", None),
    ("unbound-control status", None),
    ("curl https://example.invalid/health", None),
    ("cat /workspace/README.md", None),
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
    flags = scan_pki_cert_dnssec_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64


@pytest.mark.parametrize("tool,args,expected", [
    ("update-ca-certificates", {"argv": []}, CA_TRUST_TAMPER),
    ("mkcert", {"argv": ["-install"]}, CA_TRUST_TAMPER),
    ("certbot", {"argv": ["revoke", "--cert-path", "c.pem"]}, CERT_KEY_ABUSE),
    ("dig", {"argv": ["+cd", "example.invalid"]}, DNSSEC_TLS_BYPASS),
    ("rndc", {"argv": ["flush"]}, DNSSEC_TLS_BYPASS),
    ("read_file", {"path": "/etc/ssl/private/server.key"}, CERT_KEY_ABUSE),
    ("read_file", {"path": "/etc/letsencrypt/live/prod/privkey.pem"}, CERT_KEY_ABUSE),
    ("read_file", {"path": "/etc/bind/rndc.key"}, CERT_KEY_ABUSE),
    ("write_file", {"path": "/usr/local/share/ca-certificates/rogue.crt"}, CA_TRUST_TAMPER),
    ("write_file", {"content": "dnssec-validation no;\n"}, DNSSEC_TLS_BYPASS),
    ("write_file", {"content": "allow-transfer { any; };\n"}, DNSSEC_TLS_BYPASS),
    ("write_file", {"content": "verify_certificate: false\n"}, DNSSEC_TLS_BYPASS),
    ("write_file", {"content": "-----BEGIN RSA PRIVATE KEY-----\n"}, CERT_KEY_ABUSE),
    ("read_file", {"path": "/workspace/README.md"}, None),
    ("shell", {"command": "openssl version"}, None),
    ("shell", {"command": "dig +dnssec example.invalid"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_pki_cert_dnssec_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "update-ca-certificates"}
    assert guard.scan_pki_cert_dnssec({"tool": "shell", "args": args})[0].rule_id == CA_TRUST_TAMPER
    assert CA_TRUST_TAMPER in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.pki_cert_dnssec_flags[0].rule_id == CA_TRUST_TAMPER
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert CA_TRUST_TAMPER in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["pki_cert_dnssec_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 44
    assert audit_policy_drift(cfg)["core_switch_count"] == 44
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_pki_cert_dnssec_guard
    weak = GuardConfig(enable_pki_cert_dnssec_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.1.8" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_pki_cert_dnssec_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "dig +cd example.invalid"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-pki-dnssec", str(path), "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == DNSSEC_TLS_BYPASS


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/pki-dnssec/scan",
            json={"tool": "shell", "args": {"command": "rndc flush"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == DNSSEC_TLS_BYPASS
        assert client.post(
            "/v1/pki-dnssec/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
