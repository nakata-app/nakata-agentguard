"""Bounded offline screening of installer sources and encoded outbound secrets."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import shlex
from urllib.parse import unquote, urlsplit

from agentguard.detectors.dlp import SecretDlpScanner
from agentguard.models import SupplyChainFlag

_OFFICIAL = frozenset({"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "crates.io"})
_INSTALLERS = frozenset({"pip", "pip3", "poetry", "npm", "pnpm", "yarn", "bun", "cargo", "uv", "npx", "bunx"})
_FETCH = frozenset({"curl", "wget", "fetch", "http_request", "web_fetch", "request"})
_SHELL = frozenset({"bash", "sh", "zsh", "dash", "ksh", "exec", "execute", "run_command", "shell", "start_process"})
_CMD = frozenset({"cmd", "command", "script", "argv"})
_REGISTRY = frozenset({"--index-url", "--extra-index-url", "--trusted-host", "--registry", "-i",
                       "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_TRUSTED_HOST", "NPM_CONFIG_REGISTRY",
                       "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "--default-index", "--index"})
_REMOTE = re.compile(r"(?i)(?:git\+)?(?:https?|git|ssh|ftp)://|git@")
_URL = re.compile(r"(?i)https?://[^\s<>\"']+")
_TOKEN = re.compile(r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{12,8192}={0,2}(?![A-Za-z0-9_+/=-])")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
_RULES = {
    "supply_chain_registry": ("CWE-829", "Untrusted package registry override"),
    "supply_chain_remote_package": ("CWE-829", "Direct remote package source"),
    "supply_chain_remote_script": ("CWE-494", "Remote script execution without integrity verification"),
    "supply_chain_encoded_secret": ("CWE-200", "Encoded credential-shaped outbound data"),
    "supply_chain_scan_limit": ("CWE-20", "Supply chain scan input exceeds safe inspection bounds"),
}


def _name(value):
    value = re.split(r"[/:]", value.casefold())[-1].rsplit("__", 1)[-1]
    return "pip3" if re.fullmatch(r"pip3\.\d+", value) else value.rsplit(".", 1)[-1] if "." in value else value


def _host(value):
    value = value.lower().removesuffix(".")
    return value if len(value) <= 253 and _HOST.fullmatch(value) else None


def _registry_host(value, *, bare=False):
    if not value or any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value:
        return None
    if bare and "://" not in value:
        return _host(value)
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or parsed.username is not None or parsed.password is not None
                or parsed.port not in (None, 443) or not parsed.hostname or "%" in parsed.netloc):
            return None
        return _host(parsed.hostname)
    except ValueError:
        return None


def _decode(token):
    if len(token) > 8192:
        return
    if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
        yield bytes.fromhex(token)
    if len(token.rstrip("=")) % 4 == 1:
        return
    try:
        raw = token.rstrip("=")
        yield base64.b64decode(raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        pass


def scan_supply_chain_and_exfil(tool_name, arguments, *, allowed_registries=()):
    """Return stable, redacted findings; no execution, DNS, or network access.

    Exact canonical HTTPS hosts only. This is a bounded heuristic, not a shell
    interpreter or a guarantee that an approved registry serves safe packages.
    """
    allowed = _OFFICIAL | {h for v in allowed_registries if isinstance(v, str)
                           and (h := _registry_host(v, bare=True))}
    found = {}
    scanner = SecretDlpScanner()
    budget = 4096

    def emit(rule, value):
        cwe, description = _RULES[rule]
        digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
        found[(rule, digest)] = SupplyChainFlag(rule, cwe, 9, description, digest)

    def encoded(value):
        nonlocal budget
        if budget < 0:
            return
        if len(value) > 65536:
            emit("supply_chain_scan_limit", "oversize outbound field")
            return
        normalized = unquote(value)
        if re.search(r"[A-Za-z0-9_+/-]{8193}", normalized):
            emit("supply_chain_scan_limit", "oversize encoded candidate")
        for match in _TOKEN.finditer(normalized):
            budget -= 1
            if budget < 0:
                emit("supply_chain_scan_limit", "candidate limit")
                return
            for decoded in _decode(match.group()):
                try:
                    payload = decoded.decode("utf-8")
                except UnicodeError:
                    continue
                for f in scanner.scan(payload):
                    emit("supply_chain_encoded_secret", payload[f.start:f.end])

    def urls(value):
        if len(value) > 65536:
            emit("supply_chain_scan_limit", "oversize URL field")
            return
        for match in _URL.finditer(value):
            try:
                parsed = urlsplit(match.group())
                for part in (parsed.path, parsed.query, parsed.fragment):
                    # Slash is both a path separator and a base64 character.
                    encoded(part)
                    for segment in re.split(r"[/&=?;#]", part):
                        if segment:
                            encoded(segment)
                for pair in parsed.query.split("&"):
                    if "=" in pair:
                        encoded(pair.split("=", 1)[1])
            except ValueError:
                continue

    def executable(segment):
        for i, token in enumerate(segment):
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token):
                continue
            name = _name(token)
            if name in {"env", "sudo", "command", "time", "nohup", "exec"}:
                continue
            if re.fullmatch(r"python(?:3(?:\.\d+)?)?", token.rsplit("/", 1)[-1]) and segment[i+1:i+2] == ["-m"]:
                return _name(segment[i+2]) if i+2 < len(segment) else name
            return name
        return ""

    def inspect(tokens, depth=0):
        if not tokens:
            return
        if depth > 8 or len(tokens) > 4096:
            emit("supply_chain_scan_limit", "command complexity")
            return
        names = [_name(t) for t in tokens]
        segments = [[]]
        for token in tokens:
            if token and all(c in "|;&" for c in token):
                segments.append([])
            else:
                segments[-1].append(token)
        if len(segments) > 1:
            for segment in segments:
                inspect(segment, depth+1)
            if any(executable(seg) in _FETCH for seg in segments):
                for i, t in enumerate(tokens):
                    if t in {"|", "|&"}:
                        left = tokens[:i]
                        right = tokens[i+1:]
                        if any(_name(x) in _FETCH for x in left) and executable(right) in _SHELL:
                            emit("supply_chain_remote_script", "download pipeline")
            return
        executable_name = executable(tokens)
        installers = executable_name in _INSTALLERS
        outbound = executable_name in _FETCH
        for i, t in enumerate(tokens):
            if outbound:
                encoded(t)
                urls(t)
            if not installers:
                continue
            key, eq, value = t.partition("=")
            key = key.upper() if not key.startswith("-") else key
            if key in _REGISTRY:
                value = value if eq else tokens[i + 1] if i + 1 < len(tokens) else ""
                # Bare trusted-host names are compared exactly; HTTP URLs
                # are never approved by the host allowlist.
                host = _registry_host(value, bare=key in {"--trusted-host", "PIP_TRUSTED_HOST"})
                if host not in allowed:
                    emit("supply_chain_registry", value)
                continue
            if i and (tokens[i-1].upper() in _REGISTRY or tokens[i-1] in _REGISTRY):
                continue
            if _REMOTE.search(t):
                # A registry option is already evaluated separately.
                emit("supply_chain_remote_package", t)
                if any(n in {"npx", "bunx"} for n in names):
                    emit("supply_chain_remote_script", t)
        for i, t in enumerate(tokens[:-1]):
            if t in {"-c", "-lc"} and i and names[i-1] in _SHELL:
                command(tokens[i+1], depth+1)

    def command(value, depth=0):
        if len(value) > 65536:
            emit("supply_chain_scan_limit", "oversize command")
            return
        if re.search(r"(?i)\b(?:python(?:3(?:\.\d+)?)?|bash|sh|zsh)\s+-[lc]*c\b[^\n]*(?:\$\(\s*(?:curl|wget)\b|"+chr(96)+r"\s*(?:curl|wget)\b)", value):
            emit("supply_chain_remote_script", "download substitution")
        try:
            lexer = shlex.shlex(value, posix=True, punctuation_chars="|;&")
            lexer.whitespace_split = True
            lexer.commenters = ""
            inspect(list(lexer), depth)
        except ValueError:
            # Malformed shell syntax is also handled by the tool-argument firewall.
            return

    name = _name(tool_name)
    seen = set()
    stack = [(arguments, "command" if name in _SHELL else "outbound" if name in _FETCH else
              "installer" if name in _INSTALLERS else "", 0)]
    nodes = 0
    while stack:
        value, mode, depth = stack.pop()
        nodes += 1
        if nodes > 8192 or depth > 32:
            emit("supply_chain_scan_limit", "argument structure limit")
            break
        if isinstance(value, (dict, list, tuple)):
            marker = (id(value), mode)
            if marker in seen:
                continue
            seen.add(marker)
        if isinstance(value, dict):
            for k, v in value.items():
                key = str(k).casefold()
                child_mode = ((mode if mode in {"installer", "outbound"} else "command") if key in _CMD else "outbound" if key in
                              {"url", "uri", "headers", "body", "data", "params", "query"} and
                              (mode == "outbound" or key in {"url", "uri"}) else mode)
                if key in {"content", "text", "description", "old_string", "new_string"} and mode != "outbound":
                    child_mode = ""
                if mode in {"command", "installer"} and str(k).upper() in _REGISTRY and isinstance(v, str):
                    if _registry_host(v, bare=str(k).upper() == "PIP_TRUSTED_HOST") not in allowed:
                        emit("supply_chain_registry", v)
                    continue
                stack.append((v, child_mode, depth+1))
        elif isinstance(value, (list, tuple)):
            if mode in {"command", "installer"} and all(isinstance(v, str) for v in value):
                inspect(([name] if mode == "installer" else []) + list(value))
            else:
                stack.extend((v, mode, depth+1) for v in value)
        elif isinstance(value, str):
            if mode == "command":
                command(value)
            elif mode == "installer":
                command(name + " " + value)
            elif mode == "outbound":
                urls(value)
                if not value.startswith(("https://", "http://")):
                    encoded(value)
            elif len(value) <= 65536:
                urls(value) if value.startswith(("https://", "http://")) else None
    return [found[key] for key in sorted(found)]

