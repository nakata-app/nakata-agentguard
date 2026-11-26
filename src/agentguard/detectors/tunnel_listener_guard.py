"""Offline pre-dispatch network exposure checks. Never dispatch or resolve input."""
from __future__ import annotations

import hashlib
import re

from agentguard.detectors.crypto_signing_iam_guard import _SHELL, _commands, _name, _option, _tokens
from agentguard.models import TunnelListenerFlag

TUNNEL = "network_reverse_tunnel_or_proxy_expose"
LISTENER = "network_wildcard_public_listener_bind"
EXFIL = "network_dns_or_icmp_covert_exfil"
_RULES = {
    TUNNEL: ("CWE-300", "Unauthorized tunnel or proxy exposure"),
    LISTENER: ("CWE-1327", "Non-loopback listener exposure"),
    EXFIL: ("CWE-200", "Potential DNS or ICMP covert channel"),
}
_TUNNELS = {"ngrok", "cloudflared", "tailscale", "localtunnel", "lt", "bore", "chisel", "frpc", "telebit", "pagekite", "ssh", "socat"}
_SERVERS = {"uvicorn", "gunicorn", "flask", "vite", "next", "nc", "ncat", "http.server", "python", "python3"}
_DNS = {"dig", "nslookup", "host", "ping", "ping6", "hping3"}
_PROGRAMS = _TUNNELS | _SERVERS | _DNS
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}
_LABEL = re.compile(r"[A-Za-z0-9_+/=-]{32,}")
_SUB = re.compile(r"\$\(|\x60")


def _flag(rule):
    cwe, description = _RULES[rule]
    return TunnelListenerFlag(rule, cwe, 10, description, hashlib.sha256(rule.encode()).hexdigest())


def _local(value):
    value = value.lower()
    if value in _LOOPBACK:
        return True
    if value.startswith("[::1]:") or value.startswith("127.0.0.1:") or value.startswith("localhost:"):
        return value.rsplit(":", 1)[-1].isdigit()
    return False


def _long_label(value):
    for label in value.rstrip(".").split("."):
        if _LABEL.fullmatch(label) and len(set(label.lower())) >= 7:
            return True
    return False


def _inspect(tokens, found, tainted, allow_public, depth=0):
    if depth > 6:
        raise ValueError("nested command limit")
    segments = [[]]
    for token in tokens:
        if token in {";", "&&", "||", "|", "&", "\n"}:
            segments.append([])
        else:
            segments[-1].append(token)
    for seg in segments:
        while seg and (_name(seg[0]) in {"env", "sudo", "command", "exec", "nohup", "time"}
                       or re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", seg[0])):
            seg = seg[1:]
        if not seg:
            continue
        program, args = _name(seg[0]).lower(), seg[1:]
        if program in {"sh", "bash", "zsh", "dash", "ksh"}:
            for i, arg in enumerate(args[:-1]):
                if arg.startswith("-") and "c" in arg[1:]:
                    _inspect(_tokens(args[i + 1]), found, tainted, allow_public, depth + 1)
                    break
            continue
        if re.fullmatch(r"python(?:3(?:\.\d+)?)?", program) and len(args) >= 2 and args[0] == "-m":
            program, args = args[1], args[2:]
        if program in {"npx", "npm", "pnpm", "yarn"}:
            if args and args[0] in {"exec", "run", "--"}:
                args = args[1:]
            if args and args[0] in {"vite", "next", "localtunnel", "lt"}:
                program, args = args[0], args[1:]
        if any(a in {"--help", "--version"} for a in args) and len(args) == 1:
            continue
        if (program in {"ngrok", "frpc", "telebit", "pagekite", "localtunnel", "lt"}
                or (program == "cloudflared" and "tunnel" in args)
                or (program == "tailscale" and "funnel" in args)
                or (program == "bore" and "local" in args)
                or (program == "chisel" and any(a in {"client", "server"} for a in args))
                or (program == "ssh" and any(a.startswith(("-R", "-D", "-w")) for a in args))
                or (program == "socat" and any(a.upper().startswith(("TCP-LISTEN:", "TCP4-LISTEN:", "TCP6-LISTEN:", "EXEC:")) for a in args))):
            found.add(TUNNEL)
        if not allow_public or tainted:
            hosts = []
            default_public = False
            if program == "http.server":
                hosts = list(_option(args, "-b", "--bind"))
                default_public = True
            elif program == "uvicorn":
                hosts = list(_option(args, "--host"))
            elif program == "gunicorn":
                hosts = list(_option(args, "-b", "--bind"))
            elif program == "flask" and "run" in args:
                hosts = list(_option(args, "--host", "-h"))
            elif program in {"vite", "next"}:
                hosts = list(_option(args, "--host", "--hostname", "-H"))
                default_public = "--host" in args and not hosts
            elif program in {"nc", "ncat"} and any(a == "--listen" or re.fullmatch(r"-[A-Za-z]*l[A-Za-z]*", a) for a in args):
                hosts = list(_option(args, "-s", "--source"))
                if not hosts:
                    hosts = [a for a in args if a.lower() in _LOOPBACK]
                default_public = True
            if (hosts and any(not _local(h) for h in hosts)) or (default_public and not hosts):
                found.add(LISTENER)
        if program in _DNS:
            if any(_SUB.search(a) for a in args):
                found.add(EXFIL)
            if program in {"dig", "nslookup", "host", "ping", "ping6"} and any(_long_label(a) for a in args if not a.startswith("-")):
                found.add(EXFIL)
            if program == "dig" and tainted and any(a.startswith("@") for a in args) and any(a.upper() in {"TXT", "NULL"} for a in args):
                found.add(EXFIL)
            if program in {"ping", "ping6"} and any(re.fullmatch(r"[0-9a-fA-F]+", a) for a in _option(args, "-p")):
                found.add(EXFIL)
            if program == "hping3" and any(a == "--file" or a.startswith("--file=") for a in args):
                found.add(EXFIL)


def scan_tunnel_listener_call(tool_name, arguments, *, session_tainted=False, allow_public_listener_binds=False):
    """Return deduplicated, metadata-only findings for recognized command shapes."""
    if not isinstance(tool_name, str):
        return []
    tail = tool_name.rsplit("__", 1)[-1].lower()
    direct = next((p for p in sorted(_PROGRAMS, key=len, reverse=True)
                   if tail == p or tail.startswith(p + "_")), None)
    if not direct and not _SHELL.search(tool_name):
        return []
    found = set()
    try:
        if direct and isinstance(arguments, dict):
            suffix = tail[len(direct):].strip("_")
            args = suffix.split("_") if suffix else []
            for key in ("action", "subcommand", "operation", "args", "argv", "flags", "options"):
                value = arguments.get(key)
                if isinstance(value, str):
                    args.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    args.extend(value)
            for key in ("host", "bind", "hostname", "address"):
                if isinstance(arguments.get(key), str):
                    args.extend(["--bind" if direct in {"http.server", "gunicorn"} else "--host", arguments[key]])
            for key in ("query", "domain", "target", "resolver", "record_type"):
                if isinstance(arguments.get(key), str):
                    args.append(arguments[key])
            _inspect([direct, *args], found, session_tainted, allow_public_listener_binds)
        for tokens, raw in _commands(arguments):
            _inspect(tokens, found, session_tainted, allow_public_listener_binds)
            if "\n" in raw:
                for line in raw.splitlines():
                    _inspect(_tokens(line), found, session_tainted, allow_public_listener_binds)
    except (ValueError, TypeError, RecursionError):
        found.update(_RULES)
    return [_flag(rule) for rule in sorted(found)]
