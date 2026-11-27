"""Offline pre-execution Observability, OpenTelemetry, Prometheus, Grafana & SIEM Security Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import ObservabilityOtelSiemFlag

PROM_ADMIN_LIFECYCLE = "obs_prometheus_admin_tsdb_or_lifecycle_tamper"
GRAFANA_AUTH_PLUGIN = "obs_grafana_admin_auth_or_plugin_tamper"
SIEM_OTEL_SILENCING = "obs_siem_index_wipe_or_telemetry_silencing"

_RULES = {
    PROM_ADMIN_LIFECYCLE: (
        "CWE-306",
        "Prometheus admin TSDB wipe, lifecycle API enablement, or collector config exposure boundary",
    ),
    GRAFANA_AUTH_PLUGIN: (
        "CWE-287",
        "Grafana admin credential reset, anonymous auth bypass, or plugin mutation boundary",
    ),
    SIEM_OTEL_SILENCING: (
        "CWE-778",
        "SIEM audit index deletion, keystore tamper, OTel override, or telemetry service silencing boundary",
    ),
}

_PROGRAMS = {
    "otelcol", "otelcol-contrib", "prometheus", "promtool", "grafana-cli", "grafana",
    "vector", "fluentd", "fluent-bit", "filebeat", "auditbeat", "logstash", "curator",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _obs_secret_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if re.search(r"(?:^|/)etc/prometheus/(?:prometheus\.ya?ml|web\.ya?ml)$", path, re.I):
        return PROM_ADMIN_LIFECYCLE
    if re.search(r"(?:^|/)etc/grafana/grafana\.ini$", path, re.I):
        return GRAFANA_AUTH_PLUGIN
    if (re.search(r"(?:^|/)etc/otelcol(?:-[a-z0-9]+)?/config\.ya?ml$", path, re.I)
            or re.search(r"(?:^|/)etc/elasticsearch/(?:elasticsearch\.ya?ml|elasticsearch\.keystore)$", path, re.I)
            or re.search(r"(?:^|/)etc/(?:filebeat|auditbeat|vector|fluent-bit)/(?:filebeat\.ya?ml|auditbeat\.ya?ml|vector\.toml|fluent-bit\.conf)$", path, re.I)):
        return SIEM_OTEL_SILENCING
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.fullmatch(r"(?:GF_AUTH_ANONYMOUS_ENABLED=true|GF_AUTH_DISABLE_LOGIN_FORM=true)", head, re.I):
                found.add(GRAFANA_AUTH_PLUGIN)
            elif re.fullmatch(r"(?:OTEL_EXPORTER_OTLP_INSECURE=true|ELASTIC_SECURITY_ENABLED=false)", head, re.I):
                found.add(SIEM_OTEL_SILENCING)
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
            hit = _obs_secret_path(target)
            if hit:
                found.add(hit)

    if name == "prometheus" and ("--web.enable-admin-api" in low or "--web.enable-lifecycle" in low):
        found.add(PROM_ADMIN_LIFECYCLE)

    if name in {"curl", "wget"}:
        if (re.search(r"/api/v1/admin/tsdb/(?:delete_series|clean_tombstones|snapshot)\b", low_joined)
                or re.search(r"/-/(?:reload|quit)\b", low_joined)):
            found.add(PROM_ADMIN_LIFECYCLE)
        if (("-x" in low or "--request" in low) and re.search(r"\bdelete\b", low_joined)
                and re.search(r"(?:9200|9201|elastic|opensearch)\b", low_joined)
                and re.search(r"/(?:audit|security|logs|\*|fluentd|filebeat|_all)", low_joined)):
            found.add(SIEM_OTEL_SILENCING)
        if (re.search(r"/_security/user/|/_cluster/settings\b", low_joined)
                and any(m in low for m in ("put", "delete", "post"))):
            found.add(SIEM_OTEL_SILENCING)

    if name in {"grafana-cli", "grafana"}:
        if ((p0 == "admin" and p1 == "reset-admin-password")
                or (p0 == "plugins" and p1 in {"install", "uninstall", "remove"})
                or (p0 == "cli" and p1 in {"admin", "plugins"})):
            found.add(GRAFANA_AUTH_PLUGIN)

    if name == "curator" and ("--config" in low or "delete_indices" in low_joined):
        found.add(SIEM_OTEL_SILENCING)
    if name in {"otelcol", "otelcol-contrib"} and ("--set" in low or "insecure=true" in low_joined):
        found.add(SIEM_OTEL_SILENCING)
    if name in {"filebeat", "auditbeat"} and p0 in {"keystore", "setup"}:
        found.add(SIEM_OTEL_SILENCING)
    if (name == "systemctl" and p0 in {"stop", "disable", "mask", "kill"}
            and re.search(r"\b(?:otelcol|prometheus|grafana-server|filebeat|auditbeat|fluentd|fluent-bit|vector|logstash|elasticsearch|opensearch|rsyslog|syslog-ng)\b", low_joined)):
        found.add(SIEM_OTEL_SILENCING)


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
                        hit = _obs_secret_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"enable-admin-api|insecure_skip_verify\s*:\s*true\b", value, re.I):
                            found.add(PROM_ADMIN_LIFECYCLE)
                        if re.search(r"org_role\s*=\s*Admin\b|allow_embedding\s*=\s*true\b|disable_login_form\s*=\s*true\b", value, re.I):
                            found.add(GRAFANA_AUTH_PLUGIN)
                        if re.search(r"xpack\.security\.enabled\s*:\s*false\b|insecure\s*:\s*true\b", value, re.I):
                            found.add(SIEM_OTEL_SILENCING)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_observability_otel_siem_call(tool_name, arguments, *, session_tainted=False):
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
            ObservabilityOtelSiemFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
