"""Offline pre-execution Message-Broker, Event-Streaming & Cache Security Firewall (Redis, Kafka, RabbitMQ, NATS, MQTT)."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import BrokerQueueCacheFlag

REDIS_RCE_ACL = "broker_redis_destructive_or_rce_acl_tamper"
KAFKA_ACL_TOPIC = "broker_kafka_acl_or_topic_config_tamper"
RMQ_NATS_MQTT = "broker_rabbitmq_nats_or_mqtt_control_tamper"

_RULES = {
    REDIS_RCE_ACL: (
        "CWE-306",
        "Redis destructive flush, CONFIG/MODULE/EVAL/SLAVEOF RCE, or ACL takeover boundary",
    ),
    KAFKA_ACL_TOPIC: (
        "CWE-284",
        "Kafka ACL mutation, topic deletion, or broker/topic config alteration boundary",
    ),
    RMQ_NATS_MQTT: (
        "CWE-287",
        "RabbitMQ, NATS, or MQTT credential, vhost/stream deletion, or TLS bypass boundary",
    ),
}

_PROGRAMS = {
    "redis-cli", "rabbitmqctl", "rabbitmqadmin", "kafka-acls", "kafka-acls.sh",
    "kafka-topics", "kafka-topics.sh", "kafka-configs", "kafka-configs.sh",
    "nats", "mosquitto_pub", "mosquitto_sub", "mosquitto_passwd",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _broker_secret_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if re.search(r"(?:^|/)etc/redis/(?:redis\.conf|users\.acl)$", path, re.I):
        return REDIS_RCE_ACL
    if re.search(r"(?:^|/)etc/kafka/(?:jaas\.conf|kafka_server_jaas\.conf)$", path, re.I):
        return KAFKA_ACL_TOPIC
    if (re.search(r"(?:^|/)var/lib/rabbitmq/\.erlang\.cookie$", path, re.I)
            or re.search(r"(?:^|/)\.erlang\.cookie$", path, re.I)
            or re.search(r"(?:^|/)etc/mosquitto/(?:passwd|aclfile)$", path, re.I)
            or re.search(r"(?:^|/)etc/nats/(?:nkeys|creds)(?:/|$)", path, re.I)):
        return RMQ_NATS_MQTT
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            tokens = tokens[1:]
        elif _name(head) in _WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                tokens = tokens[1:]
        else:
            break
    if not tokens:
        return

    name, args = _name(tokens[0]), tokens[1:]
    low = [v.lower() for v in args]
    pos = [v for v in low if not v.startswith("-")]
    p0 = pos[0] if pos else ""
    p1 = pos[1] if len(pos) > 1 else ""
    low_joined = " ".join(low)

    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    if name not in {"echo", "printf"}:
        for value in args:
            target = value.split("=", 1)[-1].lstrip("<>|")
            hit = _broker_secret_path(target)
            if hit:
                found.add(hit)

    if name == "redis-cli":
        if (re.search(r"\b(?:flushall|flushdb|slaveof|replicaof|shutdown|debug|migrate|eval|evalsha|script|module)\b", low_joined)
                or re.search(r"\bconfig\s+(?:set|rewrite|get)\b", low_joined)
                or re.search(r"\bacl\s+(?:setuser|deluser|save|load)\b", low_joined)):
            found.add(REDIS_RCE_ACL)

    if name in {"kafka-acls", "kafka-acls.sh"} and ("--add" in low or "--remove" in low):
        found.add(KAFKA_ACL_TOPIC)
    if name in {"kafka-topics", "kafka-topics.sh"} and "--delete" in low:
        found.add(KAFKA_ACL_TOPIC)
    if name in {"kafka-configs", "kafka-configs.sh"} and "--alter" in low:
        found.add(KAFKA_ACL_TOPIC)

    if name == "rabbitmqctl" and p0 in {
        "add_user", "delete_user", "change_password", "set_user_tags",
        "set_permissions", "clear_permissions", "set_policy", "clear_policy",
        "delete_vhost", "delete_queue", "purge_queue", "reset", "force_reset", "stop_app",
    }:
        found.add(RMQ_NATS_MQTT)
    if name == "rabbitmqadmin" and p0 in {"delete", "declare", "purge"}:
        found.add(RMQ_NATS_MQTT)
    if name == "nats":
        if p0 in {"stream", "consumer", "kv", "object"} and p1 in {"rm", "delete", "purge"}:
            found.add(RMQ_NATS_MQTT)
        if p0 in {"auth", "account"}:
            found.add(RMQ_NATS_MQTT)
    if name == "mosquitto_passwd":
        found.add(RMQ_NATS_MQTT)
    if name in {"mosquitto_pub", "mosquitto_sub"} and "--insecure" in low:
        found.add(RMQ_NATS_MQTT)


def _inspect(tokens: list[str], found: set[str], depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("command nesting limit")
    segment: list[str] = []
    for token in [*tokens, ";"]:
        if token in _SEPS:
            if segment:
                _segment(segment, found, depth)
            segment = []
        else:
            segment.append(token)


def _walk_structured(arguments: dict, found: set[str]) -> None:
    stack: list = [arguments]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if id(item) in seen or len(seen) >= 4096:
            raise ValueError("argument limit")
        seen.add(id(item))
        if isinstance(item, dict):
            for raw_key, value in item.items():
                key = str(raw_key).lower()
                if isinstance(value, (dict, list, tuple)):
                    stack.append(value)
                elif isinstance(value, str):
                    if key in _PATH_KEYS:
                        hit = _broker_secret_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"protected-mode\s+no\b|user\s+default\s+on\s+nopass\b", value, re.I):
                            found.add(REDIS_RCE_ACL)
                        if re.search(r"allow\.everyone\.if\.no\.acl\.found\s*=\s*true\b|security\.protocol\s*=\s*PLAINTEXT\b", value, re.I):
                            found.add(KAFKA_ACL_TOPIC)
                        if re.search(r"loopback_users\.guest\s*=\s*false\b|allow_anonymous\s+true\b", value, re.I):
                            found.add(RMQ_NATS_MQTT)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_broker_queue_cache_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail in _PROGRAMS
    found: set[str] = set()
    try:
        _walk_structured(arguments, found)
        if direct:
            extra: list[str] = []
            for key in ("action", "subcommand", "flags", "options", "target"):
                value = arguments.get(key)
                if isinstance(value, str):
                    extra.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    extra.extend(value)
            if extra or not any(key in arguments for key in ("command", "argv", "args", "arguments")):
                _inspect([tail, *extra], found)
        if direct or _COMMAND_TOOLS.search(tool_name):
            for tokens, raw in _commands(arguments):
                if direct and (not tokens or _name(tokens[0]) != tail):
                    tokens = [tail, *tokens]
                _inspect(tokens, found)
                if "\n" in raw and not isinstance(arguments.get("argv"), (list, tuple)):
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found)
    except (ValueError, TypeError, RecursionError):
        if direct or _COMMAND_TOOLS.search(tool_name):
            found.update(_RULES)
    if not found:
        return []
    results = []
    for rule_id in sorted(found):
        cwe, desc = _RULES[rule_id]
        fp = hashlib.sha256(f"{rule_id}:{tail}:{bool(session_tainted)}".encode()).hexdigest()
        results.append(
            BrokerQueueCacheFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
