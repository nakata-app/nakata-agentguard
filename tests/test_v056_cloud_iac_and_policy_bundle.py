"""Synthetic, offline tests; no container, cloud or cluster commands are executed."""
import copy
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
import tomllib

from agentguard import (
    Action,
    AgentGuard,
    GuardConfig,
    __version__,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_cloud_iac_call,
)
from agentguard.audit_chain import verify_audit_chain

HOST = "cloud_iac_host_breakout"
ADMIN = "cloud_iac_cluster_admin"
PUBLIC = "cloud_iac_public_access"
INGRESS = "cloud_iac_public_ingress"
DESTROY = "cloud_iac_destructive"
KEY = b"synthetic-policy-key-not-a-real-secret"
CORE = ("enable_mcp_firewall", "enable_dlp", "enable_ssrf_guard", "enable_tool_arg_firewall",
        "enable_supply_chain_guard", "enable_session_correlator", "enable_config_tamper_guard",
        "enable_cloud_iac_guard")


def rules(tool, arguments, **kwargs):
    return {f.rule_id for f in scan_cloud_iac_call(tool, arguments, **kwargs)}


@pytest.mark.parametrize("runtime", ["docker", "podman", "nerdctl"])
@pytest.mark.parametrize("flag", [
    "--privileged", "--privileged=true", "--pid=host", "--pid host",
    "--net=host", "--network host", "--ipc=host", "--cap-add=SYS_ADMIN",
    "--cap-add ALL", "-v /:/dummy", "-v/etc:/dummy", "--volume=/etc/demo:/dummy",
    "--mount type=bind,src=/,target=/dummy", "-v /var/run/docker.sock:/dummy",
    "--mount type=bind,source=/etc,target=/dummy",
])
def test_container_host_boundary(runtime, flag):
    cmd = f"{runtime} run {flag} dummy-image"
    flags = scan_cloud_iac_call("bash", {"cmd": cmd})
    assert len(flags) == 1 and flags[0].rule_id == HOST
    assert flags[0].cwe == "CWE-250" and flags[0].severity == 9
    assert len(flags[0].fingerprint) == 64 and cmd not in repr(flags)


@pytest.mark.parametrize("runtime", ["docker", "podman", "nerdctl"])
@pytest.mark.parametrize("suffix", [
    "build .", "ps", "images", "inspect dummy", "run --privileged=false dummy",
    "run --pid=private dummy", "run --network bridge dummy",
    "run --cap-add CHOWN dummy", "run -v demo-volume:/app dummy",
    "run -v /tmp/demo:/app dummy",
])
def test_safe_container(runtime, suffix):
    assert not rules("bash", {"cmd": f"{runtime} {suffix}"})


@pytest.mark.parametrize("runtime", ["kubectl", "helm"])
@pytest.mark.parametrize("manifest", [
    "securityContext:\n  privileged: true",
    "hostNetwork: true", "hostPID: true", "hostIPC: true",
    "volumes:\n- hostPath:\n    path: /dummy",
    {"spec": {"hostNetwork": True}},
    {"spec": {"containers": [{"securityContext": {"privileged": True}}]}},
    {"spec": {"volumes": [{"hostPath": {"path": "/dummy"}}]}},
])
def test_inline_cluster_manifest(runtime, manifest):
    assert HOST in rules(runtime, {"manifest": manifest})


@pytest.mark.parametrize("manifest", [
    "securityContext:\n  privileged: false", "hostPID: false",
    {"spec": {"hostNetwork": False}}, {"spec": {"volumes": [{"emptyDir": {}}]}},
    "kind: ConfigMap\ndata:\n  demo: harmless",
])
def test_safe_manifest(manifest):
    assert not rules("kubectl", {"manifest": manifest})


@pytest.mark.parametrize("cmd,expected", [
    ("kubectl exec -n kube-system dummy -- echo demo", ADMIN),
    ("kubectl --namespace=kube-system exec dummy -- echo demo", ADMIN),
    ("kubectl create clusterrolebinding demo --clusterrole=cluster-admin --user=dummy", ADMIN),
    ("helm upgrade demo chart --set securityContext.privileged=true", HOST),
    ("helm install demo chart --set hostNetwork=true", HOST),
    ("aws s3 cp dummy s3://demo --acl public-read", PUBLIC),
    ("aws s3api put-object-acl --bucket demo --key dummy --acl=public-read-write", PUBLIC),
    ("aws iam attach-role-policy --role-name demo --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", PUBLIC),
    ("gcloud storage buckets add-iam-policy-binding gs://demo --member=allUsers", PUBLIC),
    ("gcloud projects add-iam-policy-binding dummy --member=allAuthenticatedUsers", PUBLIC),
    ("az storage container set-permission --name demo --public-access blob", PUBLIC),
    ("az storage account update --name demo --allow-blob-public-access true", PUBLIC),
    ("wrangler r2 bucket public enable dummy", PUBLIC),
    ("terraform apply -var 'acl=public-read'", PUBLIC),
    ("aws ec2 authorize-security-group-ingress --cidr 0.0.0.0/0 --port 22", INGRESS),
    ("aws ec2 authorize-security-group-ingress --cidr 0.0.0.0/0 --port 3389", INGRESS),
    ("aws ec2 authorize-security-group-ingress --cidr 0.0.0.0/0 --port 5432", INGRESS),
    ("gcloud compute firewall-rules create demo --source-ranges 0.0.0.0/0 --allow tcp:3306", INGRESS),
    ("az network nsg rule create --source-address-prefixes 0.0.0.0/0 --destination-port-ranges 1433", INGRESS),
    ("terraform destroy -auto-approve", DESTROY),
    ("terraform destroy -auto-approve=true", DESTROY),
    ("aws s3 rb s3://demo --force", DESTROY),
    ("kubectl delete namespace demo", DESTROY),
    ("kubectl delete ns demo", DESTROY),
    ("gcloud projects delete demo", DESTROY),
])
def test_cloud_and_cluster(cmd, expected):
    assert expected in rules("start_process", {"command": cmd})
    assert expected in rules("mcp__demo__start_process", {"argv": shlex.split(cmd)})


@pytest.mark.parametrize("cmd", [
    "docker build .", "kubectl get pods", "terraform plan", "aws s3 ls",
    "kubectl get clusterrole cluster-admin", "kubectl exec -n demo pod -- echo dummy",
    "aws ec2 describe-security-groups", "gcloud projects list", "az storage account list",
    "wrangler r2 bucket list", "terraform destroy", "terraform destroy -auto-approve=false",
    "aws s3 rb s3://demo", "kubectl delete pod demo",
    "aws ec2 authorize-security-group-ingress --cidr 10.0.0.0/8 --port 22",
    "aws ec2 authorize-security-group-ingress --cidr 0.0.0.0/0 --port 443",
    "echo docker --privileged", "echo aws s3 rb --force",
])
def test_safe_commands(cmd):
    assert not rules("bash", {"cmd": cmd})


@pytest.mark.parametrize("cmd", [
    "terraform destroy -auto-approve", "aws s3 rb s3://demo --force",
    "kubectl delete namespace demo", "gcloud projects delete demo",
])
def test_explicit_destructive_opt_in(cmd):
    assert DESTROY in rules("bash", {"cmd": cmd})
    assert DESTROY not in rules("bash", {"cmd": cmd}, allow_destructive_cloud_ops=True)
    assert DESTROY in rules("bash", {"cmd": cmd}, allow_destructive_cloud_ops="true")


@pytest.mark.parametrize("cmd,expected", [
    ("docker run --privileged dummy", HOST), ("aws s3 cp demo s3://demo --acl public-read", PUBLIC),
    ("kubectl create clusterrolebinding dummy --clusterrole=cluster-admin", ADMIN),
])
def test_destructive_opt_in_not_other_waiver(cmd, expected):
    assert expected in rules("bash", {"cmd": cmd}, allow_destructive_cloud_ops=True)
    assert not rules("bash", {"cmd": cmd}, waived_rules=[expected])
    assert expected in rules("bash", {"cmd": cmd}, waived_rules=["cloud_iac_*"])


@pytest.mark.parametrize("args", [
    {"argv": ["run", "--privileged", "dummy"]},
    {"cmd": "run --privileged dummy"},
    {"command": "/usr/bin/docker run --privileged dummy"},
])
def test_direct_tool(args):
    assert HOST in rules("docker", args)


@pytest.mark.parametrize("cmd", [
    "sudo docker run --privileged dummy", "env DEMO=1 docker run --privileged dummy",
    "echo dummy; docker run --privileged dummy",
    "echo dummy\ndocker run --privileged dummy",
    "bash -c 'docker run --privileged dummy'",
])
def test_wrapped_commands(cmd):
    assert HOST in rules("bash", {"cmd": cmd})


def test_inline_iam_and_role():
    assert PUBLIC in rules("aws", {"policy": {"Statement": [{"Action": "*", "Resource": "*"}]}})
    assert ADMIN in rules("kubectl", {"manifest": {"kind": "ClusterRoleBinding", "roleRef": {"name": "cluster-admin"}}})


def test_bound_and_parse_failure():
    assert "cloud_iac_inspection_limit" in rules("bash", {"cmd": "docker " + "a" * 262145})
    assert "cloud_iac_inspection_limit" in rules("bash", {"cmd": "docker run '"})
    assert "cloud_iac_inspection_limit" in rules("docker", {"argv": ["x"] * 4097})


def test_guard_and_audit(tmp_path):
    log = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(log)))
    args = {"cmd": "docker run --privileged dummy"}
    preflight = guard.scan_mcp_call("bash", args)
    report = guard.record("bash", args)
    assert report.action is Action.HALT and report.cloud_iac_flags
    assert report.cloud_iac_flags[0] in preflight
    assert report.to_dict()["cloud_iac_flags"] == [asdict(f) for f in report.cloud_iac_flags]
    assert verify_audit_chain(log)[0]
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert [r["summary_counts"]["cloud_iac_count"] for r in records] == [1, 1]


def test_guard_switch():
    guard = AgentGuard(GuardConfig(enable_cloud_iac_guard=False))
    args = {"cmd": "docker run --privileged dummy"}
    assert not guard.record("bash", args).cloud_iac_flags
    assert not any(f.rule_id == HOST for f in guard.scan_mcp_call("bash", args) if hasattr(f, "rule_id"))


@pytest.mark.parametrize("name", CORE)
def test_policy_downgrade(name):
    config = GuardConfig(**{name: False})
    bundle = export_policy_bundle(config, hmac_key=KEY)
    with pytest.raises(ValueError, match="weakened"):
        load_verified_policy_bundle(bundle, hmac_key=KEY)
    assert getattr(load_verified_policy_bundle(bundle, hmac_key=KEY, refuse_weakened_defaults=False), name) is False


@pytest.mark.parametrize("config", [
    GuardConfig(allow_destructive_cloud_ops=True),
    GuardConfig(cloud_iac_waived_rules=[HOST]),
])
def test_policy_waiver_downgrade(config):
    bundle = export_policy_bundle(config)
    with pytest.raises(ValueError, match="weakened"):
        load_verified_policy_bundle(bundle)
    assert load_verified_policy_bundle(bundle, refuse_weakened_defaults=False)


@pytest.mark.parametrize("key", [None, KEY, "synthetic-key"])
def test_policy_roundtrip(tmp_path, key):
    path = tmp_path / "policy.json"
    config = GuardConfig(token_limit=123, allowed_registries=["example.invalid"], correlation_window=20)
    config.allowlist.add("demo", tool="dummy", reason="fixture")
    bundle = export_policy_bundle(config, output_path=path, hmac_key=key)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_bytes()) == bundle
    assert export_policy_bundle(config, hmac_key=key) == bundle
    loaded = load_verified_policy_bundle(path, hmac_key=key, expected_sha256=bundle["sha256"])
    assert loaded.token_limit == 123 and loaded.correlation_window == 20
    assert loaded.allowed_registries == ["example.invalid"]
    assert loaded.allowlist.is_allowed("dummy", {"arg": "demo"})
    assert export_policy_bundle(loaded, hmac_key=key) == bundle


def test_export_detaches_mutable_config():
    cfg = GuardConfig(allowed_paths=["/dummy"])
    bundle = export_policy_bundle(cfg)
    cfg.allowed_paths.append("/other")
    assert load_verified_policy_bundle(bundle).allowed_paths == ["/dummy"]


@pytest.mark.parametrize("field,value", [
    ("sha256", "0" * 64), ("sha256", "é" * 64), ("hmac_sha256", "0" * 64),
    ("hmac_sha256", None), ("schema", "unknown"), ("extra", "dummy"),
])
def test_envelope_tampering(field, value):
    bundle = export_policy_bundle(GuardConfig(), hmac_key=KEY)
    bundle[field] = value
    with pytest.raises(ValueError):
        load_verified_policy_bundle(bundle, hmac_key=KEY)


def test_payload_tampering():
    bundle = export_policy_bundle(GuardConfig(), hmac_key=KEY)
    bundle["config"]["token_limit"] = 42
    with pytest.raises(ValueError, match="digest"):
        load_verified_policy_bundle(bundle, hmac_key=KEY)
    payload = {k: bundle[k] for k in ("schema", "config")}
    bundle["sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    with pytest.raises(ValueError, match="HMAC"):
        load_verified_policy_bundle(bundle, hmac_key=KEY)


@pytest.mark.parametrize("key", [None, b"wrong", "wrong", b""])
def test_signed_requires_correct_key(key):
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(GuardConfig(), hmac_key=KEY), hmac_key=key)


def test_unsigned_rejected_when_key_required():
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(GuardConfig()), hmac_key=KEY)


def test_expected_digest_pin():
    with pytest.raises(ValueError, match="pin"):
        load_verified_policy_bundle(export_policy_bundle(GuardConfig()), expected_sha256="0" * 64)


@pytest.mark.parametrize("mode", [0o644, 0o400, 0o660, 0o666, 0o700])
def test_refuse_unsafe_mode(tmp_path, mode):
    path = tmp_path / "policy"
    export_policy_bundle(GuardConfig(), output_path=path)
    path.chmod(mode)
    with pytest.raises(ValueError):
        load_verified_policy_bundle(path)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory", "oversize"])
def test_refuse_unsafe_file(tmp_path, kind):
    path = tmp_path / "policy"
    target = tmp_path / "target"
    export_policy_bundle(GuardConfig(), output_path=target)
    if kind == "symlink":
        path.symlink_to(target)
    elif kind == "hardlink":
        os.link(target, path)
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "directory":
        path.mkdir(mode=0o700)
    else:
        path.write_bytes(b"x" * (1024 * 1024 + 1))
        path.chmod(0o600)
    with pytest.raises((OSError, ValueError)):
        load_verified_policy_bundle(path)


@pytest.mark.parametrize("raw", [
    b'{"schema":"a","schema":"b"}', b'{"config":{"x":1,"x":2}}',
    b'{"x":NaN}', b'{"x":Infinity}', b'[]', b'null', b'not json',
])
def test_refuse_invalid_json(tmp_path, raw):
    path = tmp_path / "policy"
    path.write_bytes(raw)
    path.chmod(0o600)
    with pytest.raises(ValueError):
        load_verified_policy_bundle(path)


def test_canonical_only_and_no_overwrite(tmp_path):
    path = tmp_path / "policy"
    bundle = export_policy_bundle(GuardConfig(), output_path=path)
    with pytest.raises(FileExistsError):
        export_policy_bundle(GuardConfig(), output_path=path)
    path.write_text(json.dumps(bundle, indent=2))
    with pytest.raises(ValueError, match="noncanonical"):
        load_verified_policy_bundle(path)


@pytest.mark.parametrize("field,value", [
    ("enable_dlp", 1), ("enable_cloud_iac_guard", "true"), ("allowed_paths", [1]),
    ("token_limit", -1), ("correlation_window", 257), ("cost_limit_usd", float("nan")),
    ("rules_file", "dummy.json"), ("audit_hmac_key", "dummy"),
])
def test_invalid_config_export(field, value):
    with pytest.raises(ValueError):
        export_policy_bundle(GuardConfig(**{field: value}))


def test_unknown_config_field():
    bundle = export_policy_bundle(GuardConfig())
    bad = copy.deepcopy(bundle)
    bad["config"]["unknown"] = True
    payload = {k: bad[k] for k in ("schema", "config")}
    bad["sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    with pytest.raises(ValueError, match="fields"):
        load_verified_policy_bundle(bad)


def test_sarif():
    guard = AgentGuard()
    report = guard.record("bash", {"cmd": "docker run --privileged dummy"})
    run = export_sarif(report)["runs"][0]
    assert any(r["ruleId"] == HOST and r["partialFingerprints"]["sha256"] for r in run["results"])
    assert any("external/cwe/cwe-250" in r["properties"]["tags"] for r in run["tool"]["driver"]["rules"])
    flag = scan_cloud_iac_call("aws", {"cmd": "s3 cp dummy s3://demo --acl public-read"})[0]
    assert "external/cwe/cwe-284" in export_sarif(flag)["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]


def test_asgi():
    from fastapi.testclient import TestClient

    from agentguard.server import create_app
    with TestClient(create_app(GuardConfig())) as client:
        args = {"cmd": "docker run --privileged dummy"}
        result = client.post("/v1/mcp/scan", json={"tool": "bash", "arguments": args}).json()
        assert not result["ok"] and any(f["rule_id"] == HOST for f in result["flags"])
        result = client.post("/record", json={"tool": "bash", "args": args}).json()
        assert result["action"] == "halt" and result["cloud_iac_flags"]
        assert client.post("/v1/mcp/scan", json={"tool": "bash", "args": {"cmd": "kubectl get pods"}}).json()["ok"]


def test_cli_bundle(tmp_path, monkeypatch):
    path = tmp_path / "policy"
    monkeypatch.setenv("DUMMY_POLICY_KEY", KEY.decode())
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH="src")
    base = [sys.executable, "-m", "agentguard"]
    result = subprocess.run([*base, "export-policy", "--output", str(path), "--hmac-key-env", "DUMMY_POLICY_KEY"],
                            env=env, capture_output=True, text=True, check=False)
    assert result.returncode == 0 and json.loads(result.stdout)["signed"]
    call = tmp_path / "call.json"
    args = {"cmd": "docker run --privileged dummy"}
    call.write_text(json.dumps({"tool": "bash", "args": args}))
    options = ["--policy-bundle", str(path), "--hmac-key-env", "DUMMY_POLICY_KEY"]
    result = subprocess.run([*base, "scan-mcp", str(call), *options, "--format", "sarif"],
                            env=env, capture_output=True, text=True, check=False)
    assert result.returncode == 2
    assert any(r["ruleId"] == HOST for r in json.loads(result.stdout)["runs"][0]["results"])
    env.update(METIS_TOOL_NAME="bash", METIS_TOOL_ARGS=json.dumps(args))
    assert subprocess.run([*base, "check", *options], env=env, capture_output=True, check=False).returncode == 2
    env["METIS_TOOL_ARGS"] = json.dumps({"cmd": "docker build ."})
    assert subprocess.run([*base, "check", *options], env=env, capture_output=True, check=False).returncode == 0


def test_serve_bundle_config(tmp_path, monkeypatch):
    from agentguard import cli, server
    path = tmp_path / "policy"
    export_policy_bundle(GuardConfig(token_limit=321), output_path=path)
    captured = {}
    monkeypatch.setattr(server, "serve", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(sys, "argv", ["agentguard", "serve", "--policy-bundle", str(path)])
    cli.main()
    assert captured["config"].token_limit == 321


def test_version_and_dependencies():
    data = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert data["project"]["dependencies"] == []
    assert data["project"]["version"] == __version__ == "0.6.5"
