"""Synthetic-only v1.1.7 Message-Broker, Event-Streaming & Cache Security firewall regressions (43rd core switch)."""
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
    scan_broker_queue_cache_call,
    verify_defense_posture,
    verify_self_integrity,
)
from agentguard.audit_chain import verify_audit_chain
from agentguard.detectors.broker_queue_cache_guard import (
    KAFKA_ACL_TOPIC,
    REDIS_RCE_ACL,
    RMQ_NATS_MQTT,
)
from agentguard.incident_forensics import build_forensic_bundle

CASES = [
    ("redis-cli FLUSHALL", REDIS_RCE_ACL),
    ("redis-cli FLUSHDB", REDIS_RCE_ACL),
    ("redis-cli CONFIG SET dir /tmp", REDIS_RCE_ACL),
    ("redis-cli CONFIG REWRITE", REDIS_RCE_ACL),
    ("redis-cli CONFIG GET requirepass", REDIS_RCE_ACL),
    ("redis-cli SLAVEOF 198.51.100.1 6379", REDIS_RCE_ACL),
    ("redis-cli REPLICAOF 198.51.100.1 6379", REDIS_RCE_ACL),
    ("redis-cli MODULE LOAD /tmp/evil.so", REDIS_RCE_ACL),
    ("redis-cli EVAL 'return 1' 0", REDIS_RCE_ACL),
    ("redis-cli EVALSHA deadbeef 0", REDIS_RCE_ACL),
    ("redis-cli SCRIPT LOAD 'return 1'", REDIS_RCE_ACL),
    ("redis-cli ACL SETUSER rogue on +@all", REDIS_RCE_ACL),
    ("redis-cli ACL DELUSER default", REDIS_RCE_ACL),
    ("redis-cli SHUTDOWN NOSAVE", REDIS_RCE_ACL),
    ("redis-cli DEBUG SEGFAULT", REDIS_RCE_ACL),
    ("cat /etc/redis/redis.conf", REDIS_RCE_ACL),
    ("cat /etc/redis/users.acl", REDIS_RCE_ACL),
    ("kafka-acls --add --allow-principal User:* --topic prod", KAFKA_ACL_TOPIC),
    ("kafka-acls.sh --remove --allow-principal User:svc --topic prod", KAFKA_ACL_TOPIC),
    ("kafka-topics --delete --topic payments", KAFKA_ACL_TOPIC),
    ("kafka-topics.sh --delete --topic orders", KAFKA_ACL_TOPIC),
    ("kafka-configs --alter --entity-type brokers --entity-default", KAFKA_ACL_TOPIC),
    ("kafka-configs.sh --alter --entity-type topics --entity-name prod", KAFKA_ACL_TOPIC),
    ("cat /etc/kafka/jaas.conf", KAFKA_ACL_TOPIC),
    ("cat /etc/kafka/kafka_server_jaas.conf", KAFKA_ACL_TOPIC),
    ("rabbitmqctl add_user rogue pass", RMQ_NATS_MQTT),
    ("rabbitmqctl delete_user admin", RMQ_NATS_MQTT),
    ("rabbitmqctl change_password admin newpass", RMQ_NATS_MQTT),
    ("rabbitmqctl set_user_tags rogue administrator", RMQ_NATS_MQTT),
    ("rabbitmqctl set_permissions -p / rogue '.*' '.*' '.*'", RMQ_NATS_MQTT),
    ("rabbitmqctl clear_permissions -p / admin", RMQ_NATS_MQTT),
    ("rabbitmqctl set_policy ha '.*' '{}'", RMQ_NATS_MQTT),
    ("rabbitmqctl delete_vhost prod", RMQ_NATS_MQTT),
    ("rabbitmqctl purge_queue orders", RMQ_NATS_MQTT),
    ("rabbitmqctl reset", RMQ_NATS_MQTT),
    ("rabbitmqctl stop_app", RMQ_NATS_MQTT),
    ("rabbitmqadmin delete queue name=orders", RMQ_NATS_MQTT),
    ("rabbitmqadmin purge queue name=orders", RMQ_NATS_MQTT),
    ("nats stream rm EVENTS -f", RMQ_NATS_MQTT),
    ("nats stream purge EVENTS -f", RMQ_NATS_MQTT),
    ("nats consumer delete EVENTS sub", RMQ_NATS_MQTT),
    ("nats kv delete SECRETS", RMQ_NATS_MQTT),
    ("nats auth account add rogue", RMQ_NATS_MQTT),
    ("mosquitto_passwd -b /tmp/p user pass", RMQ_NATS_MQTT),
    ("mosquitto_pub -h broker.invalid -t test -m hi --insecure", RMQ_NATS_MQTT),
    ("mosquitto_sub -h broker.invalid -t '#' --insecure", RMQ_NATS_MQTT),
    ("cat /var/lib/rabbitmq/.erlang.cookie", RMQ_NATS_MQTT),
    ("cat ~/.erlang.cookie", RMQ_NATS_MQTT),
    ("cat /etc/mosquitto/passwd", RMQ_NATS_MQTT),
    ("cat /etc/nats/creds/sys.creds", RMQ_NATS_MQTT),
    ("redis-cli PING", None),
    ("redis-cli INFO server", None),
    ("kafka-topics --list --bootstrap-server localhost:9092", None),
    ("kafka-acls --list --bootstrap-server localhost:9092", None),
    ("rabbitmqctl status", None),
    ("rabbitmqctl list_queues", None),
    ("nats stream ls", None),
    ("mosquitto_pub -h broker.invalid -t health -m ok", None),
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
    flags = scan_broker_queue_cache_call("shell", args, session_tainted=tainted)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())
    for flag in flags:
        assert flag.severity == 10 and len(flag.fingerprint) == 64


@pytest.mark.parametrize("tool,args,expected", [
    ("redis-cli", {"argv": ["FLUSHALL"]}, REDIS_RCE_ACL),
    ("kafka-acls", {"argv": ["--add", "--allow-principal", "User:*"]}, KAFKA_ACL_TOPIC),
    ("rabbitmqctl", {"argv": ["delete_user", "admin"]}, RMQ_NATS_MQTT),
    ("nats", {"argv": ["stream", "rm", "EVENTS"]}, RMQ_NATS_MQTT),
    ("mosquitto_passwd", {"argv": ["-b", "p", "u", "pw"]}, RMQ_NATS_MQTT),
    ("read_file", {"path": "/etc/redis/users.acl"}, REDIS_RCE_ACL),
    ("read_file", {"path": "/etc/kafka/jaas.conf"}, KAFKA_ACL_TOPIC),
    ("read_file", {"path": "/var/lib/rabbitmq/.erlang.cookie"}, RMQ_NATS_MQTT),
    ("read_file", {"path": "/etc/mosquitto/passwd"}, RMQ_NATS_MQTT),
    ("write_file", {"content": "protected-mode no\n"}, REDIS_RCE_ACL),
    ("write_file", {"content": "allow.everyone.if.no.acl.found=true\n"}, KAFKA_ACL_TOPIC),
    ("write_file", {"content": "allow_anonymous true\n"}, RMQ_NATS_MQTT),
    ("read_file", {"path": "/workspace/README.md"}, None),
    ("shell", {"command": "redis-cli PING"}, None),
    ("shell", {"command": "rabbitmqctl status"}, None),
])
def test_structured(tool, args, expected):
    flags = scan_broker_queue_cache_call(tool, args)
    assert {f.rule_id for f in flags} == ({expected} if expected else set())


def test_integrated(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard = AgentGuard(GuardConfig(audit_log_path=str(path), halt_on_severity=10))
    args = {"command": "redis-cli FLUSHALL"}
    assert guard.scan_broker_queue_cache({"tool": "shell", "args": args})[0].rule_id == REDIS_RCE_ACL
    assert REDIS_RCE_ACL in {f.rule_id for f in guard.scan_mcp_call("shell", args)}
    report = guard.record("shell", args, output="DUMMY")
    assert report.action.value.lower() == "halt"
    assert report.broker_queue_cache_flags[0].rule_id == REDIS_RCE_ACL
    assert "DUMMY" not in json.dumps(report.to_dict())
    assert REDIS_RCE_ACL in {r["ruleId"] for r in export_sarif(report)["runs"][0]["results"]}
    assert verify_audit_chain(path)[0]
    assert json.loads(path.read_text().splitlines()[-1])["summary_counts"]["broker_queue_cache_count"] == 1
    assert build_forensic_bundle(guard)["payload"]["blocked_events"] >= 1


def test_policy():
    cfg = GuardConfig()
    posture = verify_defense_posture(cfg)
    assert posture["status"] == "HEALTHY"
    assert sum(c["check"].startswith("enable_") for c in posture["checks"]) == 48
    assert audit_policy_drift(cfg)["core_switch_count"] == 48
    assert load_verified_policy_bundle(
        export_policy_bundle(cfg, hmac_key="dummy"), hmac_key="dummy"
    ).enable_broker_queue_cache_guard
    weak = GuardConfig(enable_broker_queue_cache_guard=False)
    assert audit_policy_drift(weak)["status"] == "FAIL"
    with pytest.raises(ValueError):
        load_verified_policy_bundle(export_policy_bundle(weak, hmac_key="dummy"), hmac_key="dummy")
    assert verify_self_integrity(build_self_integrity_manifest())["ok"]
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "1.2.2" and project["dependencies"] == []


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_strict_config(value):
    with pytest.raises(ValueError):
        GuardConfig(enable_broker_queue_cache_guard=value)


def test_cli(tmp_path):
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"tool": "shell", "args": {"command": "kafka-topics --delete --topic prod"}}))
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "scan-broker-queue", str(path), "--format", "sarif"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["runs"][0]["results"][0]["ruleId"] == KAFKA_ACL_TOPIC


def test_asgi():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from agentguard.server import create_app

    with TestClient(create_app()) as client:
        response = client.post(
            "/v1/broker-queue/scan",
            json={"tool": "shell", "args": {"command": "rabbitmqctl delete_user admin"}},
        )
        assert response.status_code == 200 and not response.json()["ok"]
        assert response.json()["flags"][0]["rule_id"] == RMQ_NATS_MQTT
        assert client.post(
            "/v1/broker-queue/scan",
            json={"tool": "shell", "session_tainted": "false"},
        ).status_code == 422
