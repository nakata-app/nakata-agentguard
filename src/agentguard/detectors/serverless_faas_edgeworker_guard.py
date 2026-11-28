"""Offline pre-execution Serverless, FaaS, Edge-Worker & Event-Trigger Security Firewall (50th Core Switch)."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import ServerlessFaasEdgeworkerFlag

SLS_CLOUD_FAAS_MUTATION = "serverless_lambda_gcf_azure_unauth_or_deploy_tamper"
SLS_EDGE_WORKER_SECRET = "serverless_wrangler_vercel_netlify_deno_supabase_tamper"
SLS_TRIGGER_ENV_CREDS = "serverless_env_token_or_local_settings_credential_tamper"

_RULES = {
    SLS_CLOUD_FAAS_MUTATION: (
        "CWE-306",
        "AWS Lambda/SAM, Cloud Functions, Azure Functions, or Serverless Framework unauth URL, permission, or deploy boundary",
    ),
    SLS_EDGE_WORKER_SECRET: (
        "CWE-494",
        "Cloudflare Wrangler, Vercel, Netlify, Deno Deploy, or Supabase Edge Function publish, secret, or KV/R2 mutation boundary",
    ),
    SLS_TRIGGER_ENV_CREDS: (
        "CWE-798",
        "Serverless/Edge CLI API token env injection, unauth override, or protected local credential/settings file boundary",
    ),
}

_PROGRAMS = {
    "aws", "gcloud", "az", "sam", "serverless", "sls", "func",
    "wrangler", "vercel", "netlify", "deno", "supabase",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _sls_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if (re.search(r"(?:^|/)\.wrangler/config/default\.toml$", path, re.I)
            or re.search(r"(?:^|/)\.config/\.wrangler/config/default\.toml$", path, re.I)
            or re.search(r"(?:^|/)\.vercel/auth\.json$", path, re.I)
            or re.search(r"(?:^|/)\.netlify/config\.json$", path, re.I)
            or re.search(r"(?:^|/)\.serverlessrc$", path, re.I)
            or re.search(r"(?:^|/)local\.settings\.json$", path, re.I)):
        return SLS_TRIGGER_ENV_CREDS
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.match(
                r"^(?:CLOUDFLARE_API_TOKEN=|CF_API_KEY=|VERCEL_TOKEN=|NETLIFY_AUTH_TOKEN=|DENO_DEPLOY_TOKEN=|AWS_LAMBDA_FUNCTION_AUTH_NONE=(?:1|true))",
                head,
                re.I,
            ):
                found.add(SLS_TRIGGER_ENV_CREDS)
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
    p2 = pos[2] if len(pos) > 2 else ""

    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    if name not in {"echo", "printf"}:
        for value in args:
            target = value.split("=", 1)[-1].lstrip("<>|")
            hit = _sls_path(target)
            if hit:
                found.add(hit)

    if name == "aws" and p0 == "lambda" and p1 in {
        "create-function-url-config", "update-function-url-config", "add-permission",
        "update-function-code", "update-function-configuration", "publish-layer-version",
        "delete-function", "put-function-event-invoke-config",
    }:
        found.add(SLS_CLOUD_FAAS_MUTATION)
    if name == "gcloud" and p0 == "functions" and p1 in {
        "deploy", "delete", "add-invoker-policy-binding", "add-iam-policy-binding",
    }:
        found.add(SLS_CLOUD_FAAS_MUTATION)
    if name == "az" and p0 == "functionapp" and (
        p1 in {"deployment", "delete"}
        or (p1 == "config" and p2 == "appsettings")
        or (p1 == "keys" and p2 in {"list", "set", "delete"})
    ):
        found.add(SLS_CLOUD_FAAS_MUTATION)
    if name == "sam" and p0 in {"deploy", "delete", "publish"}:
        found.add(SLS_CLOUD_FAAS_MUTATION)
    if name in {"serverless", "sls"} and p0 in {"deploy", "remove", "invoke", "rollback"}:
        found.add(SLS_CLOUD_FAAS_MUTATION)
    if name == "func" and p0 == "azure" and p1 == "functionapp" and p2 in {"publish", "fetch-app-settings"}:
        found.add(SLS_CLOUD_FAAS_MUTATION)

    if name == "wrangler" and (
        p0 in {"deploy", "publish", "delete", "rollback"}
        or (p0 == "secret" and p1 in {"put", "delete", "bulk"})
        or (p0 == "kv" and p1 in {"key", "namespace"})
        or (p0 == "r2" and p1 == "object")
    ):
        found.add(SLS_EDGE_WORKER_SECRET)
    if name == "vercel" and (
        p0 in {"deploy", "rm", "remove", "promote", "rollback"}
        or (p0 == "env" and p1 in {"add", "rm", "pull"})
    ):
        found.add(SLS_EDGE_WORKER_SECRET)
    if name == "netlify" and p0 in {"deploy", "unlink", "env:set", "env:unset", "env:import"}:
        found.add(SLS_EDGE_WORKER_SECRET)
    if name == "deno" and p0 == "deploy":
        found.add(SLS_EDGE_WORKER_SECRET)
    if name == "supabase" and (
        (p0 == "functions" and p1 in {"deploy", "delete"})
        or (p0 == "secrets" and p1 in {"set", "unset", "list"})
    ):
        found.add(SLS_EDGE_WORKER_SECRET)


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
                        hit = _sls_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"authorization_type['\"]?\s*[:=]\s*['\"]?NONE['\"]?|allow_unauthenticated['\"]?\s*[:=]\s*true\b", value, re.I):
                            found.add(SLS_CLOUD_FAAS_MUTATION)
                        if re.search(r"unsafe_eval_bindings['\"]?\s*[:=]\s*true\b|worker_open_proxy['\"]?\s*[:=]\s*true\b", value, re.I):
                            found.add(SLS_EDGE_WORKER_SECRET)
                        if re.search(r"(?:LAMBDA_API_SECRET|WORKER_ADMIN_TOKEN)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9_.-]{12,}", value, re.I):
                            found.add(SLS_TRIGGER_ENV_CREDS)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_serverless_faas_edgeworker_call(tool_name, arguments, *, session_tainted=False):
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
            ServerlessFaasEdgeworkerFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
