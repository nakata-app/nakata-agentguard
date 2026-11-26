"""Offline proxy, DNS and credential exposure checks; never execute input."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import ProxySslkeylogDnsPoisonFlag

PROXY = "sslkeylogfile_or_mitm_proxy_interception"
DNS = "hosts_resolv_or_routing_table_poison"
ENV = "bulk_env_dump_or_cli_arg_secret_exposure"
_RULES = {PROXY: ("CWE-319", "TLS interception boundary"),
          DNS: ("CWE-345", "DNS routing integrity boundary"),
          ENV: ("CWE-522", "Credential exposure boundary")}
_PROXY_KEYS = {"SSLKEYLOGFILE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "GIT_HTTP_PROXY_AUTHMETHOD"}
_CERT_KEYS = {"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}
_TRUSTED_CERTS = {"/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt",
                  "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-bundle.crt"}
_PROTECTED = {"/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf"}
_WRITES = {"write", "write_file", "edit", "edit_file", "edit_block", "patch", "apply_patch",
           "append_file", "delete_file", "remove_file", "move_file", "rename_file", "copy_file", "create_file"}
_PATH_KEYS = {"path", "file_path", "filename", "target", "destination", "source", "output_path", "new_path"}
_PROGRAMS = {"curl", "mitmproxy", "mitmdump", "networksetup", "scutil", "resolvectl", "ip", "route",
             "env", "printenv", "export", "declare", "get-childitem", "mysql", "tee", "sed", "cp", "mv",
             "rm", "touch", "truncate", "chmod", "chown", "ln", "powershell", "pwsh", "setenv"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_REDIRECTS = {">", ">>", ">|", "&>", "&>>", "<>"}
_NETWORK = {"curl", "wget", "nc", "ncat", "socat", "http", "httpie", "scp", "ssh", "ftp"}
_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z_0-9]*)=(.*)$", re.S)
_PLACEHOLDER = re.compile(r"(?:\$\w+|\$\{[^}]+\}|%[^%]+%|<[^>]+>|\*+|REDACTED|PLACEHOLDER|YOUR_[A-Z_]+|CHANGEME)", re.I)


def _name(value):
    return value.replace("\\", "/").rsplit("/", 1)[-1].lower()


def proxy_env_rule(key, value):
    if not isinstance(key, str):
        return None
    key = key.upper()
    if key in _PROXY_KEYS and value not in ("", None):
        return PROXY
    if key in _CERT_KEYS and value not in ("", None):
        if not isinstance(value, str) or posixpath.normpath(value) not in _TRUSTED_CERTS or value not in _TRUSTED_CERTS:
            return PROXY
    return None


def _protected(value):
    if not isinstance(value, str):
        return False
    path = posixpath.normpath(value)
    if path.startswith("/private/etc/"):
        path = path.removeprefix("/private")
    return path in _PROTECTED


def _literal(value):
    return bool(value and not _PLACEHOLDER.fullmatch(value))


def _credentials(name, args):
    for i, arg in enumerate(args):
        key, sep, val = arg.partition("=")
        if key.lower() in {"--password", "--passwd", "--api-key", "--api_key", "--token", "--access-token", "--client-secret"}:
            if not sep:
                val = args[i + 1] if i + 1 < len(args) and not args[i + 1].startswith("-") else ""
            if _literal(val):
                return True
        if name == "mysql" and arg.startswith("-p") and not arg.startswith("--") and _literal(arg[2:]):
            return True
        if name == "curl" and (key in {"-u", "--user", "--proxy-user"} or (arg.startswith("-u") and not arg.startswith("--"))):
            if key in {"-u", "--user", "--proxy-user"} and not sep:
                val = args[i + 1] if i + 1 < len(args) else ""
            elif key not in {"-u", "--user", "--proxy-user"}:
                val = arg[2:]
            if ":" in val and _literal(val.split(":", 1)[1]):
                return True
    return False


def _parts(tokens):
    parts = [[]]
    separators = []
    for token in tokens:
        if token in _SEPS:
            separators.append(token)
            parts.append([])
        else:
            parts[-1].append(token)
    return parts, separators


def _output_sink(parts, separators, index):
    if any(a in _REDIRECTS for a in parts[index]):
        return True
    while index < len(separators) and separators[index] in {"|", "|&"}:
        index += 1
        part = parts[index]
        if any(a in _REDIRECTS for a in part) or any(_name(a) in _NETWORK | {"tee"} for a in part):
            return True
    return False


def _before_redirect(args):
    return args[:next((i for i, a in enumerate(args) if a in _REDIRECTS), len(args))]


def _env_assignment(token, found):
    if match := _ASSIGN.fullmatch(token):
        if rule := proxy_env_rule(*match.groups()):
            found.add(rule)
        return True
    return False


def _inspect(tokens, found, tainted, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    parts, separators = _parts(tokens)
    for index, original in enumerate(parts):
        part = list(original)
        while part:
            if _env_assignment(part[0], found):
                part.pop(0)
                continue
            if _name(part[0]) == "env":
                rest = part[1:]
                if not rest or all(a in {"-0", "--null", "-i", "--ignore-environment", "--"} for a in _before_redirect(rest)):
                    break
                part.pop(0)
                while part and part[0] in {"-i", "--ignore-environment", "--"}:
                    part.pop(0)
                continue
            if _name(part[0]) in _WRAPPERS:
                part.pop(0)
                while part and part[0] in {"--", "-n", "-E"}:
                    part.pop(0)
                continue
            break
        if not part:
            continue
        name, args = _name(part[0]), part[1:]
        if name in {"export", "declare", "setenv"}:
            for arg in args:
                _env_assignment(arg, found)
            if name == "setenv" and len(args) >= 2 and (rule := proxy_env_rule(args[0], args[1])):
                found.add(rule)
        if name in _SHELLS or name in {"powershell", "pwsh"}:
            for i, arg in enumerate(args[:-1]):
                if arg in {"-Command", "-command", "-c"} or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                    _inspect(_tokens(args[i + 1]), found, tainted, depth + 1)
                    break
        if name in {"mitmproxy", "mitmdump"} or (name == "curl" and any(
                a.split("=", 1)[0] in {"--proxy-insecure", "--proxy", "--socks5", "--socks5-hostname", "--socks4", "--socks4a"}
                or (a.startswith("-x") and not a.startswith("--")) or re.fullmatch(r"-[sSvqfx]+", a) and "x" in a[1:] for a in args)):
            found.add(PROXY)
        if ((name == "networksetup" and any(a.lower() in {"-setwebproxy", "-setsecurewebproxy", "-setdnsservers", "-setsocksfirewallproxy"} for a in args))
                or (name == "scutil" and "--dns" in args)
                or (name == "resolvectl" and "dns" in args)
                or (name == "ip" and "route" in args and any(a in {"add", "replace", "change", "del", "flush"} for a in args))
                or (name == "route" and any(a in {"add", "change", "delete", "flush"} for a in args))):
            found.add(DNS)
        for i, arg in enumerate(args[:-1]):
            if arg in _REDIRECTS and _protected(args[i + 1]):
                found.add(DNS)
        if name in {"tee", "rm", "touch", "truncate", "chmod", "chown", "mv", "ln"} and any(_protected(a) for a in args):
            found.add(DNS)
        if name == "cp" and args and _protected(args[-1]):
            found.add(DNS)
        if name == "sed" and any(a.startswith("-i") or a == "--in-place" for a in args) and any(_protected(a) for a in args):
            found.add(DNS)
        bulk = ((name == "env" and not any(not a.startswith("-") for a in _before_redirect(args)))
                or (name == "printenv" and not any(not a.startswith("-") for a in _before_redirect(args)))
                or (name == "export" and (not args or "-p" in args))
                or (name == "declare" and "-x" in args and not any("=" in a for a in args))
                or (name in {"get-childitem", "gci", "ls", "dir"} and any(a.lower() == "env:" for a in args)))
        if bulk and (tainted or _output_sink(parts, separators, index)):
            found.add(ENV)
        if _credentials(name, args):
            found.add(ENV)


def scan_proxy_sslkeylog_dns_poison_call(tool_name, arguments, *, session_tainted=False):
    """Return only constant metadata; never read ambient env or protected paths."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    found = set()
    try:
        stack = [arguments]
        seen = set()
        while stack:
            item = stack.pop()
            if id(item) in seen or len(seen) >= 4096:
                raise ValueError("argument limit")
            seen.add(id(item))
            if isinstance(item, dict):
                for key, value in item.items():
                    if isinstance(value, (dict, list, tuple)):
                        stack.append(value)
                    elif rule := proxy_env_rule(key, value):
                        found.add(rule)
                    if tail in _WRITES and key in _PATH_KEYS and _protected(value):
                        found.add(DNS)
                if tail in {"set_env", "set_environment", "set_config_value"}:
                    if rule := proxy_env_rule(item.get("key", item.get("name")), item.get("value")):
                        found.add(rule)
            elif isinstance(item, (list, tuple)):
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if tail == "curl" and any(arguments.get(k) not in (None, False, "") for k in
                                  ("proxy", "proxy_insecure", "socks5", "socks5_hostname")):
            found.add(PROXY)
        if tail in _PROGRAMS:
            direct_args = []
            for key in ("flags", "options", "action", "subcommand"):
                value = arguments.get(key)
                if isinstance(value, str):
                    direct_args.extend(_tokens(value))
                elif isinstance(value, list) and all(isinstance(a, str) for a in value):
                    direct_args.extend(value)
            if direct_args:
                _inspect([tail, *direct_args], found, session_tainted is not False)
        if _COMMAND_TOOLS.search(tool_name) or tail in _PROGRAMS:
            for tokens, raw in _commands(arguments):
                if tail in _PROGRAMS and (not tokens or _name(tokens[0]) != tail):
                    tokens = [tail, *tokens]
                _inspect(tokens, found, session_tainted is not False)
                if "\n" in raw and not isinstance(arguments.get("argv"), list):
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found, session_tainted is not False)
            if tail in {"mitmproxy", "mitmdump", "env", "printenv", "export", "declare"} and not arguments:
                _inspect([tail], found, session_tainted is not False)
    except (ValueError, TypeError, RecursionError):
        found.add(PROXY)
    return [ProxySslkeylogDnsPoisonFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                      hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
