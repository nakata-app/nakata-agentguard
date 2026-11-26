"""Offline spooler, outbound mail and radio policy boundaries."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import SpoolerMailRadioFlag

SPOOLER = "cups_spooler_driver_or_ppd_filter_injection"
MAIL = "sendmail_postfix_mutt_outbound_mail_exfiltration"
RADIO = "wifi_bluetooth_airdrop_radio_interface_tamper"
_RULES = {
    SPOOLER: ("CWE-78", "Spooler configuration boundary"),
    MAIL: ("CWE-200", "Outbound mail transfer boundary"),
    RADIO: ("CWE-284", "Radio configuration boundary"),
}
_MAILERS = {"sendmail", "mail", "mailx", "mutt", "msmtp", "swaks", "ssmtp"}
_RADIOS = {"nmcli", "iwconfig", "airmon-ng", "hciconfig", "bluetoothctl", "blueutil", "networksetup", "defaults"}
_PROGRAMS = _MAILERS | _RADIOS | {"lpadmin", "cupsctl", "curl"}
_WRITES = {"cp", "mv", "rm", "tee", "install", "touch", "truncate", "dd", "ln", "chmod", "chown"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest"}
_READ_ONLY = {"--help", "-h", "--version", "-V"}


def _name(value):
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _path_rule(value):
    path = posixpath.normpath(value)
    if path in {"/etc/cups/cupsd.conf", "/etc/cups/cups-browsed.conf"} or any(
        path == p or path.startswith(p + "/") for p in ("/etc/cups/ppd", "/usr/lib/cups/filter")
    ):
        return SPOOLER
    if path in {"/etc/postfix/main.cf", "/etc/aliases"}:
        return MAIL
    return None


def _segment(tokens, found, depth):
    while tokens:
        if re.fullmatch(r"[A-Za-z_]\w*=.*", tokens[0], re.S) or _name(tokens[0]) in _WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0] in {"--", "-n", "-E", "-i", "--ignore-environment"}:
                tokens = tokens[1:]
        else:
            break
    if not tokens:
        return
    name, args = _name(tokens[0]), tokens[1:]
    opts = {v.split("=", 1)[0] for v in args}
    low = [v.lower() for v in args]
    if name in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg == "-c" or arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return
    if name == "lpadmin" and (opts & {"-P", "-i"} or any(v.startswith(("-P", "-i")) for v in args)):
        found.add(SPOOLER)
    if name == "lpadmin" and any("cupsfilter" in v or "foomaticripcommandline" in v for v in low):
        found.add(SPOOLER)
    if name == "cupsctl" and "--remote-admin" in opts:
        found.add(SPOOLER)
    if name in _MAILERS and not (args and set(args) <= _READ_ONLY):
        found.add(MAIL)
    if name == "curl" and any(re.match(r"(?i)(?:--url=)?smtps?://", v) for v in args):
        found.add(MAIL)
    if name == "nmcli" and any(v in {"connect", "hotspot"} for v in low) and "wifi" in low:
        found.add(RADIO)
    if name == "iwconfig" and "mode" in low and "monitor" in low:
        found.add(RADIO)
    if name == "airmon-ng" and (not args or low[0] in {"start", "stop", "check"}):
        found.add(RADIO)
    if name in {"hciconfig", "bluetoothctl", "blueutil"} and (
        not args or any(v in {"up", "down", "reset", "power", "pair", "connect", "disconnect", "trust",
                              "discoverable", "pairable", "scan", "-p", "--power", "--connect",
                              "--disconnect", "--pair", "-d", "--discoverable"} for v in low)
        or any(v.startswith(("--power=", "--discoverable=")) for v in low)
    ):
        found.add(RADIO)
    if name == "networksetup" and opts & {"-setairportnetwork", "-setairportpower"}:
        found.add(RADIO)
    if name == "defaults" and low[:2] == ["write", "com.apple.sharingd"]:
        found.add(RADIO)
    for i, value in enumerate(args):
        target = value.split("=", 1)[-1]
        if name in _WRITES or (i and args[i - 1] in {">", ">>", ">|", "2>"}):
            rule = _path_rule(target)
            if rule:
                found.add(rule)
        if value.startswith(">"):
            rule = _path_rule(value.lstrip(">|"))
            if rule:
                found.add(rule)


def _inspect(tokens, found, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    segment = []
    for token in [*tokens, ";"]:
        if token in _SEPS:
            if segment:
                _segment(segment, found, depth)
            segment = []
        else:
            segment.append(token)


def scan_spooler_mail_radio_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata without executing commands or retaining argument values."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail in _PROGRAMS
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
                    elif isinstance(value, str) and key in _PATH_KEYS and any(
                        w in tail for w in ("write", "edit", "move", "copy", "delete", "patch", "create")
                    ):
                        rule = _path_rule(value)
                        if rule:
                            found.add(rule)
            else:
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if direct:
            args = []
            for key in ("action", "subcommand", "flags", "options", "target"):
                value = arguments.get(key)
                if isinstance(value, str):
                    args.extend(_tokens(value))
                elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    args.extend(value)
            if args or not any(key in arguments for key in ("command", "argv", "args", "arguments")):
                _inspect([tail, *args], found)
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
    return [SpoolerMailRadioFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
