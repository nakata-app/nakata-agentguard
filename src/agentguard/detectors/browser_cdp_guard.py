"""Offline browser action preflight; never opens a browser or reads credentials."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from agentguard.detectors.ssrf import _host
from agentguard.models import BrowserCdpFlag

_NAV = "browser_dangerous_scheme_or_internal_nav"
_HARVEST = "browser_cookie_storage_or_cdp_harvest"
_UPLOAD = "browser_sensitive_upload_or_tainted_credential_fill"
_RULES = {
    _NAV: ("CWE-918", "Browser navigation boundary"),
    _HARVEST: ("CWE-359", "Browser credential storage boundary"),
    _UPLOAD: ("CWE-552", "Browser sensitive input boundary"),
}
_TOOL = re.compile(r"(?:^|[.:/_-])(?:browser[._-]\w+|playwright[._-]\w+|puppeteer[._-]\w+|cdp[._-]send|chrome[._-]devtools[._-]\w+|page[._-](?:goto|evaluate|fill|type|setinputfiles))$", re.I)
_CLI = re.compile(r"(?:^|[\s/])(?:chromium(?:-browser)?|google-chrome(?:-stable)?)(?=\s|$)", re.I)
_SWITCH = re.compile(r"--(?:disable-web-security\b|remote-debugging-address(?:=|\s+)0\.0\.0\.0\b|remote-allow-origins(?:=|\s+)[\"']?\*)", re.I)
_SCHEME = re.compile(r"^(?:file|chrome|chrome-extension|devtools|edge|view-source|javascript):|^about:config\b|^data:\s*text/html\b", re.I)
_STORAGE = re.compile(r"\b(?:document\s*\.\s*cookie|localStorage|sessionStorage|indexedDB|navigator\s*\.\s*clipboard\s*\.\s*readText)\b", re.I)
_NETWORK = re.compile(r"\b(?:fetch\s*\(|XMLHttpRequest\b|navigator\s*\.\s*sendBeacon\b|WebSocket\b|new\s+Image\b)", re.I)
_CDP = re.compile(r"^(?:Network\.(?:getAllCookies|getCookies)|Storage\.getCookies|Fetch\.enable)$", re.I)
_SENSITIVE = re.compile(r"(?:^|/)(?:\.ssh|\.aws|\.env(?:\.[^/]*)?)(?:/|$)|(?:^|/)etc/(?:passwd|shadow)(?:/|$)", re.I)
_CREDENTIAL = re.compile(r"password|passwd|(?:^|[^a-z])(?:otp|cvv|cvc|secret|card|cc-csc|cc-number|one-time-code|pin)(?:$|[^a-z])", re.I)
_URL = re.compile(r"^(?:https?:)?//", re.I)


def _flag(rule):
    cwe, message = _RULES[rule]
    return BrowserCdpFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def _leaves(value):
    stack = [("", value)]
    seen = set()
    count = 0
    while stack:
        key, item = stack.pop()
        count += 1
        if count > 4096:
            raise ValueError("browser argument limit")
        if isinstance(item, str):
            if len(item) > 65536:
                raise ValueError("browser string limit")
            yield key, item
        elif isinstance(item, (dict, list, tuple)):
            if id(item) in seen:
                raise ValueError("repeated browser container")
            seen.add(id(item))
            if isinstance(item, dict):
                stack.extend((str(k).lower(), v) for k, v in item.items())
            else:
                stack.extend((key, v) for v in item)


def _unsafe_url(raw, allow_loopback):
    url = unquote(raw.strip()).replace("\\", "/")
    url = url.replace("\t", "").replace("\n", "").replace("\r", "")
    if _SCHEME.search(url):
        return True
    if not _URL.search(url):
        return False
    try:
        host = urlsplit(url if not url.startswith("//") else "https:" + url).hostname
        if not host:
            return True
        host, ip = _host(host)
        if host == "localhost" or host.endswith(".localhost"):
            return not allow_loopback
        if host.endswith((".local", ".internal")) or host == "metadata":
            return True
        if ip is None:
            return bool(re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*", host))
        if ip.is_loopback:
            return not allow_loopback
        return not ip.is_global or ip.is_multicast
    except (ValueError, UnicodeError):
        return True


def _unsafe_path(raw, root):
    normalized = unquote(raw).replace("\\", "/")
    if _SENSITIVE.search(normalized):
        return True
    try:
        path = Path(normalized).expanduser()
        if root is None:
            return path.is_absolute() or ".." in path.parts
        base = Path(root).expanduser().resolve()
        resolved = (base / path).resolve()
        return not resolved.is_relative_to(base) or bool(_SENSITIVE.search(resolved.as_posix()))
    except (OSError, RuntimeError, ValueError):
        return True


def is_browser_navigation_tool(tool_name):
    return bool(isinstance(tool_name, str) and _TOOL.search(tool_name)
                and any(x in tool_name.lower() for x in ("navigate", "goto", "open", "new_page", "newpage")))


def scan_browser_cdp_call(tool_name, arguments, *, allow_loopback_browser_targets=False,
                          workspace_root=None, session_tainted=False):
    """Return fixed, redacted findings for browser actions; no dispatch or network."""
    if not isinstance(tool_name, str):
        return []
    direct = bool(_TOOL.search(tool_name) or _CLI.search(tool_name))
    found = set()
    try:
        leaves = list(_leaves(arguments))
    except ValueError:
        return [_flag(_NAV)] if direct else []
    cli_parts = [v for k, v in leaves if k in {"command", "cmd", "argv", "args", "arguments", ""}]
    cli = " ".join([tool_name, *cli_parts])
    if _CLI.search(cli):
        if _SWITCH.search(cli):
            found.add(_NAV)
        for candidate in cli_parts:
            if _unsafe_url(candidate, allow_loopback_browser_targets):
                found.add(_NAV)
    if not direct:
        return [_flag(rule) for rule in sorted(found)]
    action = tool_name.lower()
    if isinstance(arguments, dict):
        action += " " + " ".join(v.lower() for k, v in leaves if k in {"method", "action", "operation"})
    nav = any(x in action for x in ("navigate", "goto", "open", "new_page", "newpage", "target.create", "page.navigate"))
    evaluate = any(x in action for x in ("evaluate", "eval", "script", "callfunctionon"))
    upload = any(x in action for x in ("upload", "setinputfiles", "set_input_files", "setfileinputfiles"))
    fill = any(x in action for x in ("fill", "type", "press", "inserttext"))
    scripts = []
    for key, raw in leaves:
        if (key in {"url", "uri", "href", "targeturl", "target_url", "starturl", "start_url"} or (nav and key in {"", "target", "path", "args", "arguments"})) and _unsafe_url(raw, allow_loopback_browser_targets):
            found.add(_NAV)
        if _CDP.fullmatch(raw.strip()) and key in {"method", "command", "action", "", "args", "arguments"}:
            found.add(_HARVEST)
        if evaluate and key in {"script", "expression", "code", "function", "functiondeclaration", "javascript", "js", "value", "", "args", "arguments"}:
            scripts.append(raw)
        if upload and key in {"path", "paths", "file", "files", "filepath", "filepaths", "file_path", "file_paths", "", "args", "arguments"} and _unsafe_path(raw, workspace_root):
            found.add(_UPLOAD)
        if fill and session_tainted and key in {"selector", "locator", "element", "target", "name", "field", "ref", "", "args", "arguments"} and _CREDENTIAL.search(raw):
            found.add(_UPLOAD)
    script = "\n".join(scripts)
    if _STORAGE.search(script) and (session_tainted or _NETWORK.search(script)):
        found.add(_HARVEST)
    return [_flag(rule) for rule in sorted(found)]
