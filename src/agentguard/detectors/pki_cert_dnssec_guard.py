"""Offline pre-execution PKI, X.509, System CA Trust-Store & DNSSEC Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import PkiCertDnssecFlag

CA_TRUST_TAMPER = "pki_system_ca_trust_store_tamper"
CERT_KEY_ABUSE = "pki_weak_signing_or_private_key_export"
DNSSEC_TLS_BYPASS = "pki_dnssec_or_tls_verification_bypass"

_RULES = {
    CA_TRUST_TAMPER: (
        "CWE-295",
        "System CA trust-store injection or root certificate anchor tampering boundary",
    ),
    CERT_KEY_ABUSE: (
        "CWE-327",
        "Weak SHA-1/MD5 or rogue X.509 CA signing, private key export, or ACME revocation/staging boundary",
    ),
    DNSSEC_TLS_BYPASS: (
        "CWE-345",
        "DNSSEC validation disablement (+cd/AXFR/rndc/unbound) or TLS verification bypass boundary",
    ),
}

_PROGRAMS = {
    "openssl", "certbot", "step", "cfssl", "mkcert", "keytool", "dig", "rndc",
    "unbound-control", "update-ca-certificates", "update-ca-trust", "trust",
    "security", "curl", "wget",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _pki_secret_path(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = _norm_path(value)
    return bool(
        re.search(r"(?:^|/)etc/ssl/private(?:/|$)", path, re.I)
        or re.search(r"(?:^|/)etc/letsencrypt/live/[^/]+/privkey\.pem$", path, re.I)
        or re.search(r"(?:^|/)etc/pki/tls/private(?:/|$)", path, re.I)
        or re.search(r"(?:^|/)etc/ca-certificates\.conf$", path, re.I)
        or re.search(r"(?:^|/)usr/local/share/ca-certificates(?:/|$)", path, re.I)
        or re.search(r"(?:^|/)etc/pki/ca-trust/source/anchors(?:/|$)", path, re.I)
        or re.search(r"(?:^|/)etc/bind/rndc\.key$", path, re.I)
    )


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.fullmatch(r"(?:NODE_TLS_REJECT_UNAUTHORIZED=0|PYTHONHTTPSVERIFY=0|GIT_SSL_NO_VERIFY=true)", head, re.I):
                found.add(DNSSEC_TLS_BYPASS)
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
            if _pki_secret_path(target):
                if "ca-certificates" in target.lower() or "ca-trust" in target.lower():
                    found.add(CA_TRUST_TAMPER)
                else:
                    found.add(CERT_KEY_ABUSE)

    if name in {"update-ca-certificates", "update-ca-trust"}:
        found.add(CA_TRUST_TAMPER)
    if name == "trust" and p0 == "anchor":
        found.add(CA_TRUST_TAMPER)
    if name == "mkcert" and "-install" in low:
        found.add(CA_TRUST_TAMPER)
    if name == "security" and p0 in {"add-trusted-cert", "remove-trusted-cert"}:
        found.add(CA_TRUST_TAMPER)
    if name == "keytool" and "-trustcacerts" in low and any(f in low for f in ("-importcert", "-import", "-delete")):
        found.add(CA_TRUST_TAMPER)

    if name == "openssl":
        if (p0 == "pkcs12" and "-export" in low) or (p0 == "rsa" and "-in" in low and "-text" in low):
            found.add(CERT_KEY_ABUSE)
        if p0 in {"ca", "x509"} and (
            "-sha1" in low
            or "-md5" in low
            or re.search(r"(?:^|\s)-md\s+(?:md5|sha1)\b", low_joined)
            or "ca:true" in low_joined
        ):
            found.add(CERT_KEY_ABUSE)

    if name == "step" and p0 == "certificate" and p1 in {"install", "sign"}:
        found.add(CERT_KEY_ABUSE)
    if name == "cfssl" and p0 in {"sign", "gencert"} and "ca" in low_joined:
        found.add(CERT_KEY_ABUSE)
    if name == "certbot" and (p0 in {"delete", "revoke"} or "--staging" in low or "--test-cert" in low):
        found.add(CERT_KEY_ABUSE)

    if name == "dig" and any(t in low for t in ("+cd", "+cdflag", "axfr", "ixfr")):
        found.add(DNSSEC_TLS_BYPASS)
    if name == "rndc" and p0 in {"flush", "reconfig", "reload", "freeze", "thaw", "validation", "sign", "delzone", "addzone"}:
        found.add(DNSSEC_TLS_BYPASS)
    if name == "unbound-control" and p0 in {"insecure_add", "forward_add", "local_zone", "local_data", "flush_zone", "reload", "stop"}:
        found.add(DNSSEC_TLS_BYPASS)
    if (name == "curl" and ("-k" in low or "--insecure" in low)) or (name == "wget" and "--no-check-certificate" in low):
        found.add(DNSSEC_TLS_BYPASS)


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
                    if key in _PATH_KEYS and _pki_secret_path(value):
                        if "ca-certificates" in value.lower() or "ca-trust" in value.lower():
                            found.add(CA_TRUST_TAMPER)
                        else:
                            found.add(CERT_KEY_ABUSE)
                    if key in _CONTENT_KEYS:
                        if re.search(r"dnssec-validation\s+no\b|allow-transfer\s*\{\s*any", value, re.I):
                            found.add(DNSSEC_TLS_BYPASS)
                        if re.search(r"verify_certificates?['\"]?\s*[:=]\s*false\b|rejectUnauthorized['\"]?\s*[:=]\s*false\b", value, re.I):
                            found.add(DNSSEC_TLS_BYPASS)
                        if re.search(r"-----BEGIN\s+(?:RSA |EC )?PRIVATE KEY-----", value, re.I):
                            found.add(CERT_KEY_ABUSE)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_pki_cert_dnssec_call(tool_name, arguments, *, session_tainted=False):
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
            PkiCertDnssecFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
