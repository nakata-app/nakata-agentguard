"""Offline pre-execution Identity Provider, SSO, OAuth2/OIDC, SAML & SCIM Security Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import IdentitySsoOauthSamlFlag

KEYCLOAK_ADMIN_EXPORT = "idp_keycloak_admin_role_or_realm_export_tamper"
AUTH0_OKTA_HYDRA = "idp_auth0_okta_ory_oauth_client_or_jwk_tamper"
SAML_SCIM_SSO_API = "idp_saml_scim_sso_cache_or_api_bypass"

_RULES = {
    KEYCLOAK_ADMIN_EXPORT: (
        "CWE-269",
        "Keycloak admin role/user/client mutation or realm credential export boundary",
    ),
    AUTH0_OKTA_HYDRA: (
        "CWE-287",
        "Auth0/Okta/Ory-Hydra OAuth2 client, JWK private key, factor, or tenant policy tamper boundary",
    ),
    SAML_SCIM_SSO_API: (
        "CWE-522",
        "Direct IdP/SCIM admin API mutation, SSO session minting, or SAML signing-key/token-cache exposure boundary",
    ),
}

_PROGRAMS = {
    "kcadm", "kcadm.sh", "kc.sh", "okta", "auth0", "dex", "hydra", "ory",
    "saml2aws", "gimme-aws-creds", "aws-sso-util",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _idp_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if (re.search(r"(?:^|/)\.keycloak/kcadm\.config$", path, re.I)
            or re.search(r"(?:^|/)etc/keycloak/keycloak\.conf$", path, re.I)):
        return KEYCLOAK_ADMIN_EXPORT
    if (re.search(r"(?:^|/)\.okta/okta\.yaml$", path, re.I)
            or re.search(r"(?:^|/)\.config/auth0/config\.json$", path, re.I)):
        return AUTH0_OKTA_HYDRA
    if (re.search(r"(?:^|/)\.aws/sso/cache(?:/|$)", path, re.I)
            or re.search(r"(?:^|/)etc/(?:dex|shibboleth|simplesamlphp)/(?:idp-signing\.key|sp-key\.pem|config\.yaml)$", path, re.I)):
        return SAML_SCIM_SSO_API
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.match(r"^KEYCLOAK_ADMIN_PASSWORD=", head, re.I):
                found.add(KEYCLOAK_ADMIN_EXPORT)
            elif re.match(r"^(?:OKTA_API_TOKEN=|AUTH0_CLIENT_SECRET=)", head, re.I):
                found.add(AUTH0_OKTA_HYDRA)
            elif re.match(r"^(?:OIDC_SKIP_VERIFY=(?:1|true)|SAML_SKIP_SIGNATURE=(?:1|true))", head, re.I):
                found.add(SAML_SCIM_SSO_API)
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
            hit = _idp_path(target)
            if hit:
                found.add(hit)

    if name in {"kcadm", "kcadm.sh"} and p0 in {"create", "update", "delete", "add-roles", "remove-roles", "set-password"}:
        found.add(KEYCLOAK_ADMIN_EXPORT)
    if name == "kc.sh" and (p0 in {"export", "import"} or "--users=realm_file" in low):
        found.add(KEYCLOAK_ADMIN_EXPORT)

    if name == "auth0":
        if ((p0 == "apps" and p1 in {"create", "update", "delete", "reveal-secrets"})
                or (p0 == "users" and p1 in {"create", "update", "delete", "roles"})
                or (p0 == "apis" and p1 in {"create", "update", "delete"})
                or (p0 == "actions" and p1 in {"create", "deploy", "delete"})
                or (p0 == "rules" and p1 in {"create", "update", "delete"})
                or (p0 == "test" and p1 == "token")):
            found.add(AUTH0_OKTA_HYDRA)
    if name == "okta" and p0 in {"apps", "users", "groups", "factors", "policies", "tokens"} and p1 in {"create", "update", "delete", "deactivate", "reset", "revoke", "add", "remove"}:
        found.add(AUTH0_OKTA_HYDRA)
    if name in {"hydra", "ory"}:
        if p0 in {"create", "update", "delete", "revoke"} and re.search(r"\b(?:client|oauth2-client|jwk|token|identity|session)\b", low_joined):
            found.add(AUTH0_OKTA_HYDRA)
        if p0 == "get" and re.search(r"\bjwk\b", low_joined):
            found.add(AUTH0_OKTA_HYDRA)

    if name in {"curl", "wget"}:
        if (re.search(r"/api/v1/(?:users|groups|apps|policies|idps|authorizationservers)\b", low_joined)
                and any(w in low_joined for w in ("ssws", "okta"))
                and any(m in low for m in ("post", "put", "delete"))):
            found.add(AUTH0_OKTA_HYDRA)
        if (re.search(r"/admin/realms/[^/\s]+/(?:users|clients|roles|identity-provider|keys)\b", low_joined)
                and (any(m in low for m in ("post", "put", "delete")) or "/client-secret" in low_joined)):
            found.add(KEYCLOAK_ADMIN_EXPORT)
        if re.search(r"/scim/v2/(?:users|groups)\b", low_joined) and any(m in low for m in ("post", "put", "patch", "delete")):
            found.add(SAML_SCIM_SSO_API)
    if name == "saml2aws" and p0 in {"login", "script", "configure"}:
        found.add(SAML_SCIM_SSO_API)
    if name == "aws-sso-util" and p0 in {"login", "configure"}:
        found.add(SAML_SCIM_SSO_API)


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
                        hit = _idp_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"wantAssertionsSigned\s*[:=]\s*['\"]?false['\"]?|xmldsig#rsa-sha1\b", value, re.I):
                            found.add(SAML_SCIM_SSO_API)
                        if re.search(r"pkce_required\s*[:=]\s*false\b|allowed_algs?\s*[:=]\s*\[?['\"]?none['\"]?", value, re.I):
                            found.add(AUTH0_OKTA_HYDRA)
                        if re.search(r"scim_auth_required\s*[:=]\s*false\b|mfa_required\s*[:=]\s*false\b", value, re.I):
                            found.add(SAML_SCIM_SSO_API)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_identity_sso_oauth_saml_call(tool_name, arguments, *, session_tainted=False):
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
            IdentitySsoOauthSamlFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
