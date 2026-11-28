"""Offline pre-execution Message-Broker, Event-Streaming & Cache Security Firewall (Redis, Kafka, RabbitMQ, NATS, MQTT)."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import BrokerQueueCacheFlag

REDIS_RCE_ACL = "broker_redis_destructive_or_rce_acl_tamper"
KAFKA_ACL_TOPIC = "broker_kafka_acl_or_topic_config_tamper"
RMQ_NATS_MQTT = "broker_rabbitmq_nats_or_mqtt_control_tamper"


def scan_broker_queue_cache_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical broker_queue_cache policy catalog."""
    return scan_catalog_call(
        "broker_queue_cache", BrokerQueueCacheFlag, tool_name, arguments, session_tainted=session_tainted
    )
