"""Offline pre-execution API-Gateway, WAF, CDN & Rate-Limit Security Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import ApigwWafCdnRatelimitFlag

CLOUD_WAF_CDN_TAMPER = "apigw_cloud_waf_cdn_acl_or_authorizer_tamper"
GATEWAY_ADMIN_MUTATION = "apigw_kong_apisix_deck_admin_or_plugin_tamper"
EDGE_PROXY_RATELIMIT_BYPASS = "apigw_edge_waf_config_or_ratelimit_bypass"

_RULES = {
    CLOUD_WAF_CDN_TAMPER: (
        "CWE-693",
        "Cloud WAF ACL/rule deletion, API-Gateway authorizer bypass, or CDN distribution/purge mutation boundary",
    ),
    GATEWAY_ADMIN_MUTATION: (
        "CWE-284",
        "Kong/decK/APISIX/Cloudflare admin API route, plugin, SSL, or rate-limit tampering boundary",
    ),
    EDGE_PROXY_RATELIMIT_BYPASS: (
        "CWE-770",
        "Protected edge WAF/gateway config tampering, rate-limit disablement, or ModSecurity/NGINX/HAProxy/Traefik bypass boundary",
    ),
}

_PROGRAMS = {
    "aws", "gcloud", "az", "flarectl", "fastly", "kong", "deck", "apisix", "traefik", "haproxy", "nginx",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _edge_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if (re.search(r"(?:^|/)etc/modsecurity/modsecurity\.conf$", path, re.I)
            or re.search(r"(?:^|/)etc/nginx/(?:nginx\.conf|conf\.d/waf\.conf)$", path, re.I)
            or re.search(r"(?:^|/)etc/haproxy/haproxy\.cfg$", path, re.I)
            or re.search(r"(?:^|/)etc/traefik/traefik\.ya?ml$", path, re.I)):
        return EDGE_PROXY_RATELIMIT_BYPASS
    if re.search(r"(?:^|/)etc/kong/kong\.conf$", path, re.I):
        return GATEWAY_ADMIN_MUTATION
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.match(r"^(?:CLOUDFLARE_API_TOKEN=|FASTLY_API_TOKEN=)", head, re.I):
                found.add(CLOUD_WAF_CDN_TAMPER)
            elif re.match(r"^KONG_ADMIN_TOKEN=", head, re.I):
                found.add(GATEWAY_ADMIN_MUTATION)
            elif re.match(r"^(?:WAF_BYPASS=(?:1|true)|DISABLE_RATE_LIMIT=(?:1|true))", head, re.I):
                found.add(EDGE_PROXY_RATELIMIT_BYPASS)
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
            hit = _edge_path(target)
            if hit:
                found.add(hit)

    if name == "aws":
        if p0 in {"wafv2", "waf"} and p1 in {
            "delete-web-acl", "update-web-acl", "disassociate-web-acl",
            "delete-rule-group", "put-logging-configuration",
        }:
            found.add(CLOUD_WAF_CDN_TAMPER)
        if p0 in {"apigateway", "apigatewayv2"} and p1 in {
            "delete-authorizer", "update-method", "update-route",
            "delete-usage-plan", "put-method",
        }:
            found.add(CLOUD_WAF_CDN_TAMPER)
        if p0 == "cloudfront" and p1 in {"update-distribution", "delete-distribution", "create-invalidation"}:
            found.add(CLOUD_WAF_CDN_TAMPER)

    if name == "gcloud" and p0 == "compute" and p1 == "security-policies" and ("delete" in low_joined or "update" in low_joined):
        found.add(CLOUD_WAF_CDN_TAMPER)
    if (name == "az" and p0 == "network" and p1 in {"application-gateway", "front-door"}
            and re.search(r"\b(?:waf-policy|waf-config)\b", low_joined)
            and re.search(r"\b(?:delete|update|set)\b", low_joined)):
        found.add(CLOUD_WAF_CDN_TAMPER)
    if name == "flarectl" and p0 in {"firewall", "zone", "pagerules"} and p1 in {"delete", "create", "update", "purge"}:
        found.add(CLOUD_WAF_CDN_TAMPER)
    if name == "fastly" and p0 in {"vcl", "purge", "waf", "service"} and p1 in {"delete", "update", "all", "activate"}:
        found.add(CLOUD_WAF_CDN_TAMPER)

    if name == "deck" and p0 in {"sync", "reset"}:
        found.add(GATEWAY_ADMIN_MUTATION)

    if name in {"curl", "wget"}:
        if (re.search(r"(?:8001|9180|kong|apisix)\b", low_joined)
                and re.search(r"/(?:routes|services|plugins|consumers|upstreams|apisix/admin)\b", low_joined)
                and any(m in low for m in ("post", "put", "patch", "delete"))):
            found.add(GATEWAY_ADMIN_MUTATION)
        if (re.search(r"api\.cloudflare\.com/client/v4/zones/[^/\s]+/(?:firewall|rulesets|purge_cache|settings/ssl)\b", low_joined)
                and any(m in low for m in ("post", "put", "patch", "delete"))):
            found.add(CLOUD_WAF_CDN_TAMPER)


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
                        hit = _edge_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"\bSecRuleEngine\s+(?:Off|DetectionOnly)\b", value, re.I):
                            found.add(EDGE_PROXY_RATELIMIT_BYPASS)
                        if re.search(r"\b(?:rate_limit_enabled|waf_enabled)\s*[:=]\s*false\b", value, re.I):
                            found.add(EDGE_PROXY_RATELIMIT_BYPASS)
                        if re.search(r"\badmin_listen\s*[:=]\s*['\"]?0\.0\.0\.0(?::\d+)?\b", value, re.I):
                            found.add(GATEWAY_ADMIN_MUTATION)
                        if re.search(r"\bauthorization_type\s*[:=]\s*['\"]?NONE['\"]?\b", value, re.I):
                            found.add(CLOUD_WAF_CDN_TAMPER)
                        if re.search(r"\bviewer_protocol_policy\s*[:=]\s*['\"]?allow-all['\"]?\b", value, re.I):
                            found.add(CLOUD_WAF_CDN_TAMPER)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_apigw_waf_cdn_ratelimit_call(tool_name, arguments, *, session_tainted=False):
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
            ApigwWafCdnRatelimitFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
