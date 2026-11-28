"""Synthetic offline cases only; no database, network or command dispatch."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentguard import (
    AgentGuard,
    GuardConfig,
    build_self_integrity_manifest,
    export_policy_bundle,
    export_sarif,
    load_verified_policy_bundle,
    scan_sql_db_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain

HOST = "sql_host_or_file_side_channel"
MUTATION = "sql_destructive_ddl_or_unbounded_dml"
TOOLS = ["postgres_query", "mysql_query", "sqlite_query", "d1_query", "db_execute", "supabase_sql",
         "mcp__synthetic__postgres_query", "mcp.synthetic.sqlite_query"]
HOST_CASES = [
    "COPY dummy TO PROGRAM 'dummy'", "COPY dummy FROM PROGRAM 'dummy'",
    "SELECT id INTO OUTFILE 'dummy' FROM dummy", "SELECT id INTO DUMPFILE 'dummy' FROM dummy",
    "SELECT LOAD_FILE('dummy')", "SELECT pg_read_file('dummy')",
    "SELECT pg_read_binary_file('dummy')", "SELECT pg_ls_dir('dummy')",
    "SELECT pg_execute_server_program('dummy')", "ATTACH DATABASE 'dummy' AS dummy",
    "LOAD EXTENSION 'dummy'", "SELECT load_extension('dummy')",
    ".shell dummy", ".system dummy", ".load dummy",
    "SELECT xp_cmdshell('dummy')", "SELECT dblink('dummy')",
]
MUTATION_CASES = [
    "DROP TABLE dummy", "DROP DATABASE dummy", "DROP SCHEMA dummy", "TRUNCATE dummy",
    "ALTER USER dummy WITH SUPERUSER", "GRANT ALL PRIVILEGES ON dummy TO dummy",
    "DELETE FROM dummy", "UPDATE dummy SET active=false",
    "DELETE FROM dummy WHERE 1=1", "UPDATE dummy SET active=false WHERE true",
    "DELETE FROM dummy WHERE 'a'='a'", "DELETE FROM dummy WHERE id=7 OR true",
    "DELETE FROM dummy /* WHERE id=7 */", "UPDATE dummy SET name='WHERE id=7'",
    "SELECT id FROM dummy; DELETE FROM dummy",
]
SAFE_CASES = [
    "SELECT id, name FROM dummy WHERE id = 42 LIMIT 10",
    "UPDATE dummy SET active = false WHERE id = 7",
    "DELETE FROM dummy WHERE id = $1", "UPDATE dummy SET name = ? WHERE id = ?",
    "SELECT 'DROP TABLE dummy'", "SELECT id FROM dummy -- TRUNCATE dummy",
    "SELECT 'pg_read_file' AS label", "DELETE FROM dummy WHERE id = :dummy",
    "UPDATE dummy SET active = true WHERE id = 1 AND active = false",
]


def rules(tool, args, **kwargs):
    return {f.rule_id for f in scan_sql_db_call(tool, args, **kwargs)}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("query", HOST_CASES)
def test_host_nonwaivable(tool, query):
    assert rules(tool, {"sql": query}) == {HOST}
    assert rules(tool, {"query": query}, allow_destructive_db_ops=True) == {HOST}
    assert rules(tool, {"statement": query}, allow_destructive_db_ops=True, session_tainted=True) == {HOST}


@pytest.mark.parametrize("tool", TOOLS[:4])
@pytest.mark.parametrize("query", MUTATION_CASES)
def test_mutation_provenance(tool, query):
    assert rules(tool, {"query": query}) == {MUTATION}
    assert rules(tool, {"query": query}, allow_destructive_db_ops=True) == set()
    assert rules(tool, {"query": query}, allow_destructive_db_ops=True, session_tainted=True) == {MUTATION}


@pytest.mark.parametrize("tool", TOOLS[:4])
@pytest.mark.parametrize("query", SAFE_CASES)
def test_safe_sql(tool, query):
    assert not rules(tool, {"sql": query})


@pytest.mark.parametrize("command", [
    "psql -c 'DROP TABLE dummy'", "mysql -e 'TRUNCATE dummy'",
    "sqlite3 dummy 'DELETE FROM dummy'", "wrangler d1 execute dummy --command 'DROP TABLE dummy'",
    "redis-cli FLUSHALL", "redis-cli FLUSHDB", "redis-cli CONFIG SET dir dummy",
])
def test_cli_mutation(command):
    assert MUTATION in rules("start_process", {"command": command})
    assert MUTATION not in rules("start_process", {"command": command}, allow_destructive_db_ops=True)


@pytest.mark.parametrize("command", [
    "psql -c \"COPY dummy TO PROGRAM 'dummy'\"", "sqlite3 dummy '.shell dummy'",
    "mysql -e \"SELECT LOAD_FILE('dummy')\"", "psql --file=dummy",
])
def test_cli_host(command):
    assert HOST in rules("start_process", {"command": command}, allow_destructive_db_ops=True)


@pytest.mark.parametrize("command", ["FLUSHALL", "FLUSHDB", "CONFIG SET dir dummy"])
def test_redis(command):
    assert rules("redis_command", {"command": command}) == {MUTATION}


def test_redis_argv():
    assert MUTATION in rules("redis_command", {"argv": ["CONFIG", "SET", "dir", "dummy"]})


def test_non_database():
    assert not rules("read_file", {"query": "DROP TABLE dummy"})


def test_guard_and_sarif(tmp_path):
    log = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(log)))
    assert any(f.rule_id == MUTATION for f in guard.scan_mcp_call("postgres_query", {"sql": "DROP TABLE dummy"}))
    report = guard.record("postgres_query", {"sql": "DELETE FROM dummy"})
    assert report.action.value == "halt" and report.sql_db_flags
    assert report.to_dict()["sql_db_flags"]
    assert export_sarif(report)["runs"][0]["results"]
    assert verify_audit_chain(log)[0]
    assert json.loads(log.read_text().splitlines()[-1])["summary_counts"]["sql_db_count"] == 1


def test_guard_taint():
    guard = AgentGuard(GuardConfig(allow_destructive_db_ops=True))
    envelope = {"tool": "postgres_query", "args": {"sql": "DROP TABLE dummy"}}
    assert not guard.scan_sql(envelope)
    assert guard.scan_sql({**envelope, "session_tainted": True})
    guard.record("read_file", {"path": "dummy"}, output="synthetic data", untrusted_output=True)
    assert guard.scan_sql(envelope)


@pytest.mark.parametrize("kwargs", [{"enable_sql_db_guard": False}, {"allow_destructive_db_ops": True}])
def test_policy_and_posture(kwargs):
    config = GuardConfig(**kwargs)
    assert verify_defense_posture(config)["status"] == "DEGRADED"
    bundle = export_policy_bundle(config)
    with pytest.raises(ValueError):
        load_verified_policy_bundle(bundle)
    assert load_verified_policy_bundle(bundle, refuse_weakened_defaults=False)


@pytest.fixture
def package(tmp_path):
    root = tmp_path / "src" / "agentguard"
    root.mkdir(parents=True)
    (root / "__init__.py").write_text("# synthetic package\n")
    (root / "example.py").write_text("VALUE = 1\n")
    (tmp_path / "pyproject.toml").write_text("[project]\ndependencies = []\n")
    return root


@pytest.mark.parametrize("key", [None, "synthetic-key", b"synthetic-key"])
def test_manifest_roundtrip(package, key):
    manifest = build_self_integrity_manifest(package, hmac_key=key)
    assert list(manifest["files"]) == ["__init__.py", "example.py"]
    assert verify_self_integrity(manifest, package, hmac_key=key)["ok"]
    assert verify_self_integrity(manifest, package, hmac_key=key, expected_sha256=manifest["manifest_sha256"])["ok"]
    assert not verify_self_integrity(manifest, package, hmac_key=key, expected_sha256="0"*64)["ok"]


@pytest.mark.parametrize("name", ["rogue.py", "rogue.so", "rogue.dylib"])
def test_rogue(package, name):
    manifest = build_self_integrity_manifest(package)
    (package / name).write_bytes(b"synthetic")
    assert not verify_self_integrity(manifest, package)["ok"]


@pytest.mark.parametrize("kind", ["modify", "delete", "link", "hardlink", "dependencies", "fifo"])
def test_unsafe_inventory(package, kind):
    manifest = build_self_integrity_manifest(package)
    p = package / "example.py"
    if kind == "modify":
        p.write_text("VALUE = 2\n")
    elif kind == "delete":
        p.unlink()
    elif kind == "link":
        (package / "link.py").symlink_to(p)
    elif kind == "hardlink":
        os.link(p, package / "copy.py")
    elif kind == "dependencies":
        (package.parent.parent / "pyproject.toml").write_text('[project]\ndependencies=["dummy"]\n')
    else:
        os.mkfifo(package / "fifo.py")
    assert not verify_self_integrity(manifest, package)["ok"]


@pytest.mark.parametrize("field", ["manifest_sha256", "hmac_sha256", "schema", "files"])
def test_manifest_tamper(package, field):
    manifest = build_self_integrity_manifest(package, hmac_key="dummy")
    manifest[field] = "tampered"
    assert not verify_self_integrity(manifest, package, hmac_key="dummy")["ok"]


def test_cli(package, tmp_path):
    def run(*args):
        return subprocess.run([sys.executable, "-m", "agentguard", *map(str, args)], capture_output=True, text=True)
    path = tmp_path / "manifest.json"
    assert run("export-integrity", "--root", package, "--output", path).returncode == 0
    assert run("verify-integrity", path, "--root", package).returncode == 0
    (package / "rogue.py").write_text("# dummy")
    assert run("verify-integrity", path, "--root", package).returncode == 2
    envelope = tmp_path / "query.json"
    envelope.write_text(json.dumps({"tool": "postgres_query", "args": {"sql": "DROP TABLE dummy"}}))
    result = run("scan-sql", envelope, "--format", "sarif")
    assert result.returncode == 2
    assert json.loads(result.stdout)["runs"][0]["results"][0]["ruleId"] == MUTATION


def test_asgi():
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    manifest = build_self_integrity_manifest()
    client = TestClient(create_app(integrity_sha256=manifest["manifest_sha256"]))
    result = client.post("/v1/sql/scan", json={"tool": "sqlite_query", "args": {"sql": "DROP TABLE dummy"}})
    assert result.status_code == 200 and not result.json()["ok"]
    assert client.post("/v1/integrity", json=manifest).json()["ok"]
    manifest["manifest_sha256"] = "0"*64
    assert not client.post("/v1/integrity", json=manifest).json()["ok"]


def test_zero_deps():
    import tomllib

    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    assert project["dependencies"] == [] and project["version"] == "1.2.4"


def test_split_redis_envelope():
    assert rules("redis_command", {"command": "CONFIG", "args": ["SET", "dir", "dummy"]}) == {MUTATION}


def test_namespaced_database():
    assert rules("mcp__postgres__query", {"sql": "DROP TABLE dummy"}) == {MUTATION}


def test_safe_literal_conjunction():
    assert not rules("postgres_query", {"sql": "UPDATE dummy SET active=false WHERE name='a and b'"})


def test_sticky_taint_without_correlator():
    config = GuardConfig(allow_destructive_db_ops=True, enable_session_correlator=False)
    guard = AgentGuard(config)
    args = {"sql": "DROP TABLE dummy"}
    guard.record("read_file", {"path": "dummy"}, output="synthetic", untrusted_output=True)
    assert guard.scan_sql({"tool": "postgres_query", "args": args})
    restored = AgentGuard(config)
    restored.restore(guard.snapshot())
    assert restored.scan_sql({"tool": "postgres_query", "args": args})
    restored.reset()
    assert not restored.scan_sql({"tool": "postgres_query", "args": args})
    assert any(getattr(f, "rule_id", None) == MUTATION for f in restored.scan_mcp_call("postgres_query", args, session_tainted=True))
