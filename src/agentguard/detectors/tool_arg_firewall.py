"""Offline, conservative pre-execution screening; not a shell sandbox."""
from __future__ import annotations

import hashlib
import os
import re
import shlex
from urllib.parse import unquote, urlsplit

from agentguard.models import ToolArgFlag

_EXEC = frozenset({"bash", "sh", "zsh", "exec", "execute", "run_command", "shell", "start_process"})
_FILES = frozenset({"read_file", "write_file", "edit_file", "delete_file", "move_file"})
_CMD = frozenset({"cmd", "command", "script", "argv"})
_PATH = frozenset({"path", "file_path", "filepath", "target", "source", "destination", "filename", "cwd"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_CREDENTIAL_DIRS = {".ssh", ".aws", ".gnupg"}
_CREDENTIAL_NAMES = {".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519"}
_ENV_EXAMPLES = {".env.example", ".env.sample", ".env.template"}
_MESSAGES = {
    "tool_arg_sensitive_path": ("CWE-552", "Sensitive credential path"),
    "tool_arg_path_escape": ("CWE-22", "Path outside workspace or invalid path"),
    "tool_arg_shell_operator": ("CWE-78", "Shell operator requires explicit permission"),
    "tool_arg_substitution": ("CWE-78", "Shell substitution is not permitted"),
    "tool_arg_destructive": ("CWE-78", "Destructive root or home operation"),
    "tool_arg_credential_pipeline": ("CWE-78", "Sensitive path in shell pipeline"),
    "tool_arg_invalid_command": ("CWE-78", "Invalid or ambiguous shell command"),
}


def _absolute(value, root=None):
    if value == "$HOME" or value.startswith("$HOME/"):
        value = "~" + value[5:]
    elif value == "${HOME}" or value.startswith("${HOME}/"):
        value = "~" + value[7:]
    value = os.path.expanduser(value)
    if not os.path.isabs(value):
        value = os.path.join(root or os.getcwd(), value)
    return value


def _normalized(value, root=None):
    return os.path.normpath(_absolute(value, root))


def _inside(path, root):
    try:
        return os.path.commonpath((path, root)) == root
    except ValueError:
        return False


def _sensitive(path):
    parts = path.replace("\\", "/").casefold().split("/")
    name = parts[-1]
    pairs = set(zip(parts, parts[1:]))
    return (
        bool(_CREDENTIAL_DIRS.intersection(parts))
        or bool({(".kube", "config"), (".config", "gcloud"), (".git", "config"),
                 (".git", "hooks"), ("etc", "shadow"), ("etc", "sudoers")} & pairs)
        or name in _CREDENTIAL_NAMES
        or name.endswith(".pem")
        or (name == ".env" or name.startswith(".env.")) and name not in _ENV_EXAMPLES
    )


def _shell_shape(value):
    """Recognize active operators without evaluating the command."""
    quote = None
    escaped = False
    operator = substitution = pipe = False
    for i, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote != "'":
            escaped = True
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char == "'" and quote is None:
            quote = "'"
            continue
        if char == '"':
            quote = None if quote == '"' else '"'
            continue
        nxt = value[i + 1:i + 2]
        if char == chr(96) or (char == "$" and nxt == "("):
            substitution = True
        if quote is None:
            if char in "<>" and nxt == "(":
                substitution = True
            if char in ";&|\n\r<>":
                operator = True
                pipe |= char == "|"
    return operator, substitution, pipe, quote is not None or escaped


def _pathlike(value):
    return (
        value.casefold().startswith(("/", "~", ".", "file:", "$home", "${home}"))
        or "/" in value and "://" not in value
        or "\\" in value
        or _sensitive(value)
    )


def scan_tool_arguments(tool_name, arguments, *, workspace_root=None, allowed_paths=(),
                        allow_shell_operators=False):
    """Return deterministic redacted flags; never execute input or read file contents.

    Policy settings are trusted caller configuration. Exact path exceptions do
    not waive containment or shell rules. Symlink checks are point-in-time only.
    """
    name = re.split(r"[:./]", tool_name.casefold())[-1]
    if "__" in name:
        name = name.rsplit("__", 1)[-1]
    root = _normalized(os.fspath(workspace_root)) if workspace_root is not None else None
    real_root = os.path.realpath(root) if root and os.path.isdir(root) else None
    allowed = {_normalized(os.fspath(p), root) for p in allowed_paths}
    real_allowed = {os.path.realpath(p) for p in allowed} if real_root else allowed
    found = {}

    def emit(rule, value):
        cwe, description = _MESSAGES[rule]
        digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
        found[(rule, digest)] = ToolArgFlag(rule, cwe, 9, description, digest)

    def path_check(value):
        original = value
        if value.casefold().startswith("file:"):
            try:
                parsed = urlsplit(value)
                if parsed.netloc or parsed.query or parsed.fragment or not parsed.path.startswith("/"):
                    emit("tool_arg_path_escape", original)
                    return False
                value = unquote(parsed.path)
            except ValueError:
                emit("tool_arg_path_escape", original)
                return False
        if _CONTROL.search(value) or _CONTROL.search(original):
            emit("tool_arg_path_escape", original)
            return False
        normalized = _normalized(value, root)
        # Resolve the original spelling, not its lexical normalization: a symlink
        # followed by '..' can have different kernel-level semantics.
        real = os.path.realpath(_absolute(value, root)) if real_root else normalized
        if root and (not _inside(normalized, root) or real_root and not _inside(real, real_root)):
            emit("tool_arg_path_escape", original)
        sensitive = _sensitive(normalized) or _sensitive(real)
        if sensitive and not (normalized in allowed and real in real_allowed):
            emit("tool_arg_sensitive_path", original)
            return True
        return False

    def command_check(value, depth=0):
        if depth > 16:
            emit("tool_arg_invalid_command", value)
            return
        operator, substitution, pipe, malformed = _shell_shape(value)
        if substitution:
            emit("tool_arg_substitution", value)
        if operator and not allow_shell_operators:
            emit("tool_arg_shell_operator", value)
        if malformed or "\x00" in value:
            emit("tool_arg_invalid_command", value)
        try:
            lexer = shlex.shlex(value, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            tokens = list(lexer)
        except ValueError:
            return
        inspect_tokens(tokens, value, pipe)
        for i, token in enumerate(tokens[:-2]):
            if os.path.basename(token) in {"sh", "bash", "zsh", "dash", "ksh"} and tokens[i + 1] in {"-c", "-lc"}:
                command_check(tokens[i + 2], depth + 1)

    def inspect_tokens(tokens, value, pipe=False):
        destructive = any(os.path.basename(t) in {"rm", "rmdir", "wipe", "shred"} for t in tokens)
        sensitive = False
        for token in tokens:
            if token.startswith("-") and "=" in token:
                token = token.split("=", 1)[1]
            elif token.startswith("-"):
                continue
            if destructive and _pathlike(token):
                cleaned = token.rstrip("*").rstrip("/") or "/"
                if _normalized(cleaned, root) in {"/", os.path.expanduser("~")}:
                    emit("tool_arg_destructive", value)
            if _pathlike(token):
                # Absolute executable names are not exempt from sensitive-path policy.
                sensitive |= path_check(token)
        if pipe and sensitive:
            emit("tool_arg_credential_pipeline", value)

    def walk(node, mode=None, ancestors=frozenset()):
        if isinstance(node, (list, dict)):
            if id(node) in ancestors:
                emit("tool_arg_invalid_command", "cyclic arguments")
                return
            ancestors = ancestors | {id(node)}
        if isinstance(node, dict):
            for key, child in node.items():
                k = str(key).casefold()
                if k in _CMD:
                    walk(child, "command", ancestors)
                elif k in _PATH:
                    walk(child, "path", ancestors)
                elif k in {"content", "text", "data", "description", "replacement", "old_string", "new_string"}:
                    if isinstance(child, (dict, list)):
                        walk(child, None, ancestors)
                elif mode or name in _EXEC or name in _FILES:
                    walk(child, mode or ("command" if name in _EXEC else "candidate"), ancestors)
                elif isinstance(child, (dict, list)):
                    walk(child, None, ancestors)
        elif isinstance(node, list):
            if mode == "command" and all(isinstance(x, str) for x in node):
                inspect_tokens(node, "\x00".join(node))
                for x in node:
                    if _CONTROL.search(x):
                        emit("tool_arg_invalid_command", x)
                # Shell interpreters with -c consume a command string.
                for i, x in enumerate(node[:-1]):
                    if x in {"-c", "-lc"} and any(os.path.basename(t) in {"sh", "bash", "zsh", "dash", "ksh"} for t in node[:i]):
                        command_check(node[i + 1])
                return
            for child in node:
                walk(child, mode, ancestors)
        elif isinstance(node, str):
            if mode == "command":
                command_check(node)
            elif mode == "path" or mode == "candidate" and _pathlike(node):
                path_check(node)

    try:
        walk(arguments, "command" if name in _EXEC else "candidate" if name in _FILES else None)
    except (RecursionError, OSError, ValueError):
        emit("tool_arg_invalid_command", "invalid argument structure")
    return [found[key] for key in sorted(found)]
