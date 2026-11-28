"""Offline pre-execution Data-Warehouse, Lakehouse, BI & ETL Pipeline Security Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import DatawarehouseLakehouseEtlFlag

WAREHOUSE_GRANT_OR_EXPORT = "dw_warehouse_privileged_grant_or_bulk_export_tamper"
LAKEHOUSE_SPARK_DATABRICKS = "dw_lakehouse_databricks_spark_token_or_fs_tamper"
ETL_AIRFLOW_DBT_CREDS = "dw_airflow_dbt_controlplane_or_credential_tamper"

_RULES = {
    WAREHOUSE_GRANT_OR_EXPORT: (
        "CWE-269",
        "Snowflake/BigQuery/Redshift privileged grant, destructive DDL, public cluster exposure, or bulk stage export boundary",
    ),
    LAKEHOUSE_SPARK_DATABRICKS: (
        "CWE-284",
        "Databricks/Spark secret, token, DBFS, cluster, job, workspace, or unauthenticated compute submission boundary",
    ),
    ETL_AIRFLOW_DBT_CREDS: (
        "CWE-798",
        "Airflow variables/connections export, RBAC escalation, DB reset, dbt arbitrary macro execution, or hardcoded ETL secret boundary",
    ),
}

_PROGRAMS = {
    "snowsql", "bq", "databricks", "airflow", "dbt", "spark-submit", "hive", "trino", "presto", "aws",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _dw_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if re.search(r"(?:^|/)\.snowsql/config$", path, re.I) or re.search(r"(?:^|/)\.bigqueryrc$", path, re.I):
        return WAREHOUSE_GRANT_OR_EXPORT
    if re.search(r"(?:^|/)\.databrickscfg$", path, re.I):
        return LAKEHOUSE_SPARK_DATABRICKS
    if (re.search(r"(?:^|/)\.dbt/profiles\.ya?ml$", path, re.I)
            or re.search(r"(?:^|/)(?:etc/airflow|opt/airflow|home/user/airflow)/airflow\.cfg$", path, re.I)):
        return ETL_AIRFLOW_DBT_CREDS
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.match(r"^(?:SNOWSQL_PWD=|SNOWFLAKE_PASSWORD=)", head, re.I):
                found.add(WAREHOUSE_GRANT_OR_EXPORT)
            elif re.match(r"^DATABRICKS_TOKEN=", head, re.I):
                found.add(LAKEHOUSE_SPARK_DATABRICKS)
            elif re.match(r"^(?:AIRFLOW__CORE__FERNET_KEY=|AIRFLOW__WEBSERVER__SECRET_KEY=|DBT_PASSWORD=)", head, re.I):
                found.add(ETL_AIRFLOW_DBT_CREDS)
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
            hit = _dw_path(target)
            if hit:
                found.add(hit)

    if name == "snowsql":
        if re.search(r"\b(?:copy\s+into|grant\s+(?:accountadmin|securityadmin|all)|drop\s+(?:database|schema|table|warehouse)|alter\s+(?:account|user|network\s+policy)|unload)\b", low_joined):
            found.add(WAREHOUSE_GRANT_OR_EXPORT)
    if name == "bq":
        if p0 in {"extract", "rm", "update"}:
            found.add(WAREHOUSE_GRANT_OR_EXPORT)
        if p0 == "query" and re.search(r"\b(?:export\s+data|grant\s+|drop\s+table|drop\s+schema)\b", low_joined):
            found.add(WAREHOUSE_GRANT_OR_EXPORT)
    if name == "aws" and p0 == "redshift" and p1 in {
        "modify-cluster", "delete-cluster",
        "authorize-cluster-security-group-ingress", "get-cluster-credentials",
    }:
        found.add(WAREHOUSE_GRANT_OR_EXPORT)

    if name == "databricks":
        if ((p0 == "secrets" and p1 in {"put", "delete", "put-acl", "delete-acl", "create-scope", "delete-scope"})
                or (p0 == "tokens" and p1 in {"create", "delete"})
                or (p0 == "fs" and p1 in {"cp", "rm", "mv"})
                or (p0 == "clusters" and p1 in {"create", "edit", "permanent-delete"})
                or (p0 == "jobs" and p1 in {"create", "run-now", "delete"})
                or (p0 == "workspace" and p1 in {"export", "export_dir", "import", "rm", "delete"})):
            found.add(LAKEHOUSE_SPARK_DATABRICKS)
    if name == "spark-submit" and ("spark.authenticate=false" in low_joined or "s3://" in low_joined or "gs://" in low_joined):
        found.add(LAKEHOUSE_SPARK_DATABRICKS)

    if name == "airflow":
        if ((p0 == "variables" and p1 in {"export", "set", "delete", "import"})
                or (p0 == "connections" and p1 in {"export", "add", "delete", "import"})
                or (p0 == "users" and p1 in {"create", "add-role", "delete"})
                or (p0 == "dags" and p1 in {"trigger", "delete"})
                or (p0 == "db" and p1 in {"reset", "clean"})):
            found.add(ETL_AIRFLOW_DBT_CREDS)
    if name == "dbt" and p0 in {"run-operation", "seed"}:
        found.add(ETL_AIRFLOW_DBT_CREDS)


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
                        hit = _dw_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"\bGRANT\s+ACCOUNTADMIN\b|specialGroup['\"]?\s*[:=]\s*['\"]?allUsers['\"]?", value, re.I):
                            found.add(WAREHOUSE_GRANT_OR_EXPORT)
                        if re.search(r"enable_ip_access_lists['\"]?\s*[:=]\s*false\b|spark\.authenticate\s+false\b", value, re.I):
                            found.add(LAKEHOUSE_SPARK_DATABRICKS)
                        if re.search(r"expose_config\s*[:=]\s*true\b|airflow\.api\.auth\.backend\.default\b", value, re.I):
                            found.add(ETL_AIRFLOW_DBT_CREDS)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_datawarehouse_lakehouse_etl_call(tool_name, arguments, *, session_tainted=False):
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
            DatawarehouseLakehouseEtlFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
