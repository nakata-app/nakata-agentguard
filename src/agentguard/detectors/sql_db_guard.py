"""Bounded, offline database command preflight. Never dispatches SQL."""
from __future__ import annotations

import hashlib
import re
import shlex

from agentguard.models import SqlDbFlag

_TOOL = re.compile(r"(?:^|[.:/_-])(?:postgres(?:[.:/_-]+)query|mysql(?:[.:/_-]+)query|sqlite(?:[.:/_-]+)query|d1(?:[.:/_-]+)query|db(?:[.:/_-]+)execute|supabase(?:[.:/_-]+)sql|redis(?:[.:/_-]+)command|mongo(?:[.:/_-]+)query|mongodb(?:[.:/_-]+)(?:query|command)|nosql(?:[.:/_-]+)query)$", re.I)
_CLI = re.compile(r"(?:^|[\s/])(?:psql|mysql|sqlite3|redis-cli|wrangler\s+d1\s+execute)(?=\s|$)", re.I)
_HOST = re.compile(r"\b(?:copy\b[^;]*?\b(?:to|from)\s+(?:program|literal)|into\s+(?:outfile|dumpfile)|load_file|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_execute_server_program|attach\s+(?:database\s+)?|load\s+extension|load_extension|xp_cmdshell|dblink\w*)\b|(?:^|\s)\.(?:shell|system|load|read|output|once|import)\b|(?:^|\s)\\(?:!|i[r]?|o|copy)\b", re.I)
_DESTRUCTIVE = re.compile(r"\b(?:drop\s+(?:table|database|schema|collection)|truncate|alter\s+user\b[^;]*?\bsuperuser|grant\s+all(?:\s+privileges)?|flushall|flushdb|config\s+set\s+dir|dropdatabase|deletemany|updatemany)\b", re.I)
_TOKEN = re.compile(r"""--[^\r\n]*|/\*[\s\S]*?\*/|#[^\r\n]*|'(?:''|[^'])*'|"(?:""|[^"])*"|`(?:``|[^`])*`|\$\d+|:[A-Za-z_]\w*|\?|[A-Za-z_]\w*(?:\.\w+)*|\d+(?:\.\d+)?|!=|<>|<=|>=|[^\s]""")
_MUTATION = {"delete", "update"}
_HOST_RULE = "sql_host_or_file_side_channel"
_MUTATION_RULE = "sql_destructive_ddl_or_unbounded_dml"
_KEYS = {"sql", "query", "statement", "command", "cmd", "script", "argv", "args", "arguments", "commands", "pipeline", "operation"}


def _flag(rule):
    cwe, message = ("CWE-78", "Database host or file side-channel boundary") if rule == _HOST_RULE else ("CWE-284", "Destructive or unbounded database mutation")
    return SqlDbFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def _strings(value):
    stack = [value]
    seen = set()
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > 4096:
            raise ValueError("database argument limit")
        if isinstance(item, str):
            if len(item) > 65536:
                raise ValueError("database statement limit")
            yield item
        elif isinstance(item, (list, tuple, dict)):
            if id(item) in seen:
                raise ValueError("repeated database container")
            seen.add(id(item))
            stack.extend(item.values() if isinstance(item, dict) else item)


def _bounded(tokens):
    # Accept only a simple column comparison with a literal or parameter,
    # optionally AND-connected. Ambiguous predicates are conservatively denied.
    parts = [[]]
    depth = 0
    for token in tokens:
        if token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
            if depth < 0:
                return False
        elif token == "and":
            parts.append([])
        else:
            parts[-1].append(token)
    if depth != 0:
        return False
    for part in parts:
        if len(part) != 3:
            return False
        column, op, value = part
        if not re.fullmatch(r"[a-z_][\w.]*|`[^`]+`", column) or column in {"true", "false", "null"}:
            return False
        if op not in {"=", "!=", "<>", "<=", ">=", "<", ">"}:
            return False
        if not re.fullmatch(r"\d+(?:\.\d+)?|'(?:''|[^'])*'|\?|\$\d+|:[a-z_]\w*|true|false|null", value):
            return False
    return bool(parts)


def _inspect(raw):
    # SQL comments are separators; executable vendor comments are not trusted.
    if "/*!" in raw or "/*m!" in raw.lower() or re.search(r"\$[A-Za-z_]*\$", raw):
        return {_HOST_RULE}
    tokens = [t.lower() for t in _TOKEN.findall(raw) if not t.startswith(("--", "/*", "#"))]
    # Keep quoted identifiers visible, but never interpret ordinary string data.
    code = " ".join("LITERAL" if t.startswith("'") else t.strip('"`') for t in tokens)
    found = set()
    if _HOST.search(code) or re.search(r"(?:^|\s)[.\\]\s*(?:shell|system|load|read|output|once|import|!|i|ir|o|copy)(?=\s|$)", code, re.I):
        found.add(_HOST_RULE)
    if _DESTRUCTIVE.search(code):
        found.add(_MUTATION_RULE)
    for i, token in enumerate(tokens):
        if token not in _MUTATION:
            continue
        depth = 0
        where = None
        end = len(tokens)
        for j in range(i + 1, len(tokens)):
            t = tokens[j]
            if t == "(":
                depth += 1
            elif t == ")":
                depth -= 1
            if depth < 0 or (depth == 0 and t == ";"):
                end = j
                break
            if depth == 0 and t == "where":
                where = j
            if depth == 0 and where is not None and t in {"returning", "order", "limit"}:
                end = j
                break
        if where is None or not _bounded(tokens[where+1:end]):
            found.add(_MUTATION_RULE)
    return found


def scan_sql_db_call(tool_name, arguments, *, allow_destructive_db_ops=False, session_tainted=False):
    """Return redacted findings; opt-in applies only to untainted mutations."""
    if not isinstance(tool_name, str):
        return []
    direct = bool(_TOOL.search(tool_name) or _CLI.search(tool_name))
    found = set()
    try:
        if isinstance(arguments, dict):
            values = [v for k, v in arguments.items() if isinstance(k, str) and k.lower() in _KEYS]
            if direct and not values:
                values = list(arguments.values())
        else:
            values = [arguments]
        if isinstance(arguments, dict):
            command = arguments.get("command", arguments.get("cmd"))
            argv = arguments.get("argv", arguments.get("args"))
            if isinstance(command, str) and isinstance(argv, (list, tuple)) and all(isinstance(a, str) for a in argv):
                if direct or _CLI.search(command):
                    values.append(" ".join([command, *argv]))
        if direct and _CLI.search(tool_name):
            for value in list(values):
                if isinstance(value, (list, tuple)) and all(isinstance(a, str) for a in value):
                    values.append(shlex.join([tool_name, *value]))
                elif isinstance(value, str):
                    values.append(tool_name + " " + value)
        for value in values:
            candidates = list(_strings(value))
            if isinstance(value, (list, tuple)) and all(isinstance(x, str) for x in value):
                candidates.append(" ".join(value))
            for raw in candidates:
                cli = _CLI.search(raw)
                if not direct and not cli:
                    continue
                if cli:
                    try:
                        argv = shlex.split(raw)
                    except ValueError:
                        found.add(_HOST_RULE)
                        continue
                    for arg in argv:
                        if re.search(r"\s", arg):
                            found.update(_inspect(arg))
                    if any(a in {"-f", "--file", "--init-command", "-init", "--pipe", "--eval"} or a.startswith("--file=") for a in argv):
                        found.add(_HOST_RULE)
                    found.update(_inspect(" ".join(argv)))
                else:
                    found.update(_inspect(raw))
    except (ValueError, TypeError, RecursionError):
        if direct:
            found.add(_HOST_RULE)
    if allow_destructive_db_ops is True and session_tainted is False:
        found.discard(_MUTATION_RULE)
    return [_flag(rule) for rule in sorted(found)]
