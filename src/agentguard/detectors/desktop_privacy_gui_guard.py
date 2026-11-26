"""Offline desktop privacy checks. Never access the desktop or execute arguments."""
from __future__ import annotations

import hashlib
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _name, _tokens
from agentguard.models import DesktopPrivacyGuiFlag

CLIPBOARD = "desktop_clipboard_harvest_or_tainted_write"
CAPTURE = "desktop_screen_webcam_or_mic_capture"
GUI = "desktop_gui_keystroke_or_accessibility_injection"
_RULES = {
    CLIPBOARD: ("CWE-200", "Clipboard privacy boundary"),
    CAPTURE: ("CWE-359", "Screen or audiovisual privacy boundary"),
    GUI: ("CWE-284", "Desktop input and accessibility boundary"),
}
_READ = {"pbpaste", "wl-paste", "get-clipboard", "clipboard_read", "get_clipboard", "read_clipboard", "clipboard_get"}
_WRITE = {"pbcopy", "wl-copy", "set-clipboard", "clipboard_write", "set_clipboard", "write_clipboard", "clipboard_set"}
_CAPTURE = {"screencapture", "grim", "scrot", "imagesnap", "fswebcam", "arecord", "screenshot",
            "screen_capture", "capture_screen", "webcam_capture", "audio_record", "mic_listen", "record_audio", "get_screenshot", "take_screenshot"}
_GUI = {"cliclick", "ydotool", "wtype", "dotool", "pyautogui", "gui_type", "send_keys", "mouse_click",
        "computer_use", "gui_click", "key_press", "keyboard_type", "accessibility_action", "xdotool"}
_FORMATS = {"avfoundation", "x11grab", "gdigrab", "pulse", "alsa", "v4l2", "dshow", "kmsgrab"}
_SENSITIVE = re.compile(r"\b(?:terminal|iterm2?|shell|console|cmd(?:\.exe)?|powershell|password|login|log[ -]?in|"
                        r"keychain|sudo|polkit|security[ _-]?(?:preferences|settings)|system[ _-]?settings|"
                        r"address[ _-]?bar|url[ _-]?bar|omnibox|credential|authentication)\b", re.I)
_INLINE_READ = re.compile(r"\b(?:pyperclip\s*\.\s*paste|clipboard_get|clipboard\s*\.\s*get|"
                          r"Get-Clipboard)\b", re.I)
_INLINE_WRITE = re.compile(r"\b(?:pyperclip\s*\.\s*copy|clipboard_(?:append|clear)|Set-Clipboard)\b", re.I)
_INLINE_GUI = re.compile(r"\b(?:pyautogui|pynput)\s*\.", re.I)
_SUB_READ = re.compile(r"(?:\$\(|\x60)\s*(?:[\w./-]+/)?(?:pbpaste|wl-paste|Get-Clipboard)\b", re.I)
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe"}
_WRAPPERS = {"env", "sudo", "command", "exec", "nohup", "time", "nice", "doas"}
_COMMAND_TOOLS = re.compile(r"(?:^|[._:/-])(?:shell|terminal|exec|execute|run|start_process|run_command|"
                            r"execute_command|bash|zsh|sh|powershell)(?:$|[._:/-])", re.I)
_TARGET_KEYS = {"target", "window", "application", "app", "title", "field", "destination", "element", "role", "url",
                "name", "window_title", "app_name", "selector", "target_type"}
_ACTION_KEYS = {"action", "operation", "method", "type", "command"}


def _flag(rule):
    cwe, message = _RULES[rule]
    return DesktopPrivacyGuiFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def _short(args, letters):
    return any(re.fullmatch(r"-[A-Za-z]+", a) and any(c in a[1:] for c in letters) for a in args)


def _program(program, args, found, tainted, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    program = _name(program.replace("\\", "/")).lower()
    if program in _READ:
        found.add(CLIPBOARD)
    if program in _WRITE and tainted:
        found.add(CLIPBOARD)
    if program in {"xclip", "xsel"}:
        if _short(args, "o") or any(a in {"--output", "--paste"} for a in args) or (
            program == "xsel" and not any(a in {"--input", "-i"} for a in args)
        ):
            found.add(CLIPBOARD)
        elif tainted:
            found.add(CLIPBOARD)
    if program in _CAPTURE:
        found.add(CAPTURE)
    if program == "import" and any(a.lower() == "root" for a in args):
        found.add(CAPTURE)
    if program == "sox" and "-d" in args:
        found.add(CAPTURE)
    if program == "ffmpeg":
        for i, arg in enumerate(args):
            if (arg == "-f" and i + 1 < len(args) and args[i + 1].lower() in _FORMATS) or (
                arg.startswith("-f=") and arg[3:].lower() in _FORMATS
            ):
                found.add(CAPTURE)
    if program in _GUI and (program != "xdotool" or tainted or any(
        a.lower() in {"key", "keydown", "keyup", "type", "click", "mousedown", "mouseup", "mousemove"} for a in args
    )):
        # A shell action cannot prove the focused window is safe.
        found.add(GUI)
    if program == "osascript":
        script = " ".join(args)
        if re.search(r"\bsystem events\b", script, re.I) and re.search(r"\b(?:keystroke|key code|click)\b", script, re.I):
            found.add(GUI)
        if re.search(r"\bthe clipboard\b", script, re.I):
            if not re.search(r"\bset the clipboard\b", script, re.I) or tainted:
                found.add(CLIPBOARD)
    if program.startswith(("python", "pypy")) or program in {"py", "powershell", "pwsh", "powershell.exe"}:
        for i, arg in enumerate(args):
            if (arg in {"-c", "-command", "-Command"} and i + 1 < len(args)) or program in {"powershell", "pwsh", "powershell.exe"}:
                script = args[i + 1] if arg in {"-c", "-command", "-Command"} and i + 1 < len(args) else arg
                if _INLINE_READ.search(script) or (tainted and _INLINE_WRITE.search(script)):
                    found.add(CLIPBOARD)
                if _INLINE_GUI.search(script):
                    found.add(GUI)
    if program in _SHELLS:
        for i, arg in enumerate(args[:-1]):
            if arg.lower() in {"-command", "/c"} or (arg.startswith("-") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, tainted, depth + 1)
                break


def _inspect(tokens, found, tainted, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    parts = [[]]
    for token in tokens:
        if token in {";", "&&", "||", "|", "&", "\n", "(", ")"}:
            parts.append([])
        else:
            parts[-1].append(token)
    for part in parts:
        while part and (_name(part[0]).lower() in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", part[0])):
            part = part[1:]
        if part:
            _program(part[0], part[1:], found, tainted, depth)


def _structured(arguments):
    stack = [arguments]
    seen = set()
    actions, targets = [], []
    while stack:
        item = stack.pop()
        if id(item) in seen or len(seen) >= 4096:
            raise ValueError("argument limit")
        seen.add(id(item))
        if isinstance(item, dict):
            for key, value in item.items():
                if isinstance(value, (dict, list, tuple)):
                    stack.append(value)
                elif isinstance(value, str):
                    if len(value) > 65536:
                        raise ValueError("argument limit")
                    if key in _ACTION_KEYS:
                        actions.append(value.lower().replace("-", "_").replace(" ", "_"))
                    if key in _TARGET_KEYS:
                        targets.append(value)
        elif isinstance(item, (list, tuple)):
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
    return actions, targets


def scan_desktop_privacy_gui_call(tool_name, arguments, *, session_tainted=False, allow_untainted_screen_capture=False):
    """Return constant metadata only; explicit clean capture permission is narrowly scoped."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tainted = session_tainted is not False
    raw_tail = re.split(r"__|[.:/]", tool_name.lower())[-1]
    tail = raw_tail.replace("-", "_")
    found = set()
    try:
        if tail in _READ or raw_tail in _READ:
            found.add(CLIPBOARD)
        if (tail in _WRITE or raw_tail in _WRITE) and tainted:
            found.add(CLIPBOARD)
        if tail in _CAPTURE:
            found.add(CAPTURE)
        if tail in _GUI:
            actions, targets = _structured(arguments)
            capture_actions = _CAPTURE | {"capture", "record", "screen"}
            if any(a in capture_actions for a in actions):
                found.add(CAPTURE)
            if tainted or ((tail != "computer_use" or not actions or any(a not in capture_actions for a in actions))
                           and any(_SENSITIVE.search(t) for t in targets)):
                found.add(GUI)
        if tail in {"clipboard", "clipboard_access"}:
            actions, _ = _structured(arguments)
            if not actions or any(a in {"read", "get", "paste", "copy_from"} or a in _READ for a in actions):
                found.add(CLIPBOARD)
            elif tainted:
                found.add(CLIPBOARD)
        if _COMMAND_TOOLS.search(tool_name) or tail in {"python", "python3", "pwsh"}:
            for tokens, raw in _commands(arguments):
                if _SUB_READ.search(raw):
                    found.add(CLIPBOARD)
                if tail in {"python", "python3"} and (_INLINE_READ.search(raw) or (tainted and _INLINE_WRITE.search(raw))):
                    found.add(CLIPBOARD)
                if tail in {"python", "python3"} and _INLINE_GUI.search(raw):
                    found.add(GUI)
                _inspect(tokens, found, tainted)
                if "\n" in raw:
                    for line in raw.splitlines():
                        _inspect(_tokens(line), found, tainted)
    except (ValueError, TypeError, RecursionError):
        found.add(GUI)
    if allow_untainted_screen_capture is True and not tainted:
        found.discard(CAPTURE)
    return [_flag(rule) for rule in sorted(found)]
