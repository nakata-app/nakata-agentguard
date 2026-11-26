"""Offline crypto, signing and IAM pre-dispatch checks; never execute input."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from pathlib import Path

from agentguard.models import CryptoIamFlag

KEY = "crypto_keychain_dump_or_private_key_export"
TRUST = "codesign_quarantine_or_trust_store_tamper"
IAM = "cloud_iam_privilege_escalation_or_token_exfil"
_RULES = {KEY: ("CWE-522", "Private credential boundary"),
          TRUST: ("CWE-347", "Platform trust boundary"),
          IAM: ("CWE-269", "Cloud privilege boundary")}
_PROGRAMS = {"security", "secret-tool", "gpg", "gpg2", "openssl", "ssh-keygen",
             "xattr", "spctl", "csrutil", "update-ca-certificates", "codesign", "aws", "gcloud", "az"}
_COMMAND_FIELDS = {"command", "cmd", "script", "shell_command", "argv", "args", "arguments"}
_SHELL = re.compile(r"(?:^|[._:/-])(?:shell|terminal|exec|execute|run|start_process|run_command|execute_command|bash|zsh|sh|powershell)(?:$|[._:/-])", re.I)
_NETWORK = {"curl", "wget", "nc", "ncat", "socat", "http", "httpie"}
_SECRET_PATH = re.compile(r"(?:^|/)\.ssh/(?:id_[^/]+|authorized_keys)(?:$|/)")
_WILDCARD = re.compile(r"""["']?action["']?\s*:\s*(?:\[\s*)?["']?\*["']?""", re.I)
_ADMIN = re.compile(r"(?:^|[/:\s])AdministratorAccess(?:$|[\s\"'])", re.I)


def _flag(rule):
    cwe, message = _RULES[rule]
    return CryptoIamFlag(rule, cwe, 10, message, hashlib.sha256(rule.encode()).hexdigest())


def _name(value):
    return value.rsplit("/", 1)[-1]


def _tokens(value):
    lexer = shlex.shlex(value, posix=True, punctuation_chars="|&;<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


def _option(tokens, *names):
    for i, token in enumerate(tokens):
        if token in names and i + 1 < len(tokens):
            yield tokens[i + 1]
        for name in names:
            if token.startswith(name + "="):
                yield token[len(name) + 1:]
            elif len(name) == 2 and token.startswith(name) and len(token) > 2:
                yield token[2:]


def _has_short(tokens, chars):
    return any(t.startswith("-") and not t.startswith("--") and set(t[1:]) & set(chars)
               for t in tokens)


def _wildcard_policy(value):
    try:
        document = json.loads(value)
    except (ValueError, RecursionError):
        # Opaque documents are not trusted; only recognize wildcard-shaped text.
        return bool(_WILDCARD.search(value))
    if not isinstance(document, dict):
        return True
    statements = document.get("Statement", document)
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return True
    for statement in statements:
        if not isinstance(statement, dict):
            return True
        if statement.get("Effect") != "Allow":
            continue
        actions = statement.get("Action", [])
        if actions == "*" or (isinstance(actions, list) and "*" in actions):
            return True
    return False


def _outside(value, root):
    try:
        path = Path(value).expanduser()
        if root is None:
            return path.is_absolute() or ".." in path.parts
        base = Path(root).expanduser().resolve()
        return not (base / path).resolve().is_relative_to(base)
    except (ValueError, OSError, RuntimeError):
        return True


def _commands(arguments):
    stack = [arguments]
    seen = set()
    total = 0
    while stack:
        item = stack.pop()
        total += 1
        if total > 4096:
            raise ValueError("argument limit")
        if isinstance(item, (dict, list, tuple)):
            if id(item) in seen:
                raise ValueError("repeated container")
            seen.add(id(item))
        if isinstance(item, dict):
            for key, value in item.items():
                if key in _COMMAND_FIELDS and isinstance(value, str):
                    if len(value) > 65536:
                        raise ValueError("command limit")
                    yield _tokens(value), value
                elif key in _COMMAND_FIELDS and isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                    if sum(map(len, value)) > 65536:
                        raise ValueError("argv limit")
                    yield list(value), " ".join(value)
                elif isinstance(value, (dict, list, tuple)):
                    stack.append(value)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)


def _direct(tool):
    tail = tool.rsplit("__", 1)[-1].lower()
    for program in sorted(_PROGRAMS, key=len, reverse=True):
        if tail == program:
            return [program]
        for sep in ("_", ".", ":"):
            if tail.startswith(program + sep):
                suffix = tail[len(program) + 1:]
                # A structured subcommand retains its hyphenated name.
                if program == "aws" and suffix.startswith(("iam_", "sts_")):
                    service, _, rest = suffix.partition("_")
                    return [program, service, rest.replace("_", "-")]
                if program == "gcloud" and suffix.startswith(("auth_", "projects_")):
                    service, _, rest = suffix.partition("_")
                    return [program, service, rest.replace("_", "-")]
                if program == "az" and suffix == "role_assignment_create":
                    return [program, "role", "assignment", "create"]
                if program in {"gpg", "gpg2"} and suffix.startswith("export_secret_"):
                    return [program, "--" + suffix.replace("_", "-")]
                if program == "spctl" and suffix in {"master_disable", "global_disable", "add"}:
                    return [program, "--" + suffix.replace("_", "-")]
                return [program, suffix.replace("_", "-")]
    return []


def _structured(args):
    tokens = []
    if not isinstance(args, dict):
        return tokens
    for key, value in args.items():
        if key in {"action", "operation", "subcommand", "method"} and isinstance(value, str):
            tokens.extend(value.replace("_", "-").split())
        elif key in {"args", "argv", "arguments", "flags", "options"}:
            if isinstance(value, str):
                tokens.extend(_tokens(value))
            elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
                tokens.extend(value)
        elif key in {"policy_arn", "policy_document", "role", "output", "out", "path", "file", "identity", "sign", "type"}:
            option = {"policy_arn": "--policy-arn", "policy_document": "--policy-document",
                      "role": "--role", "output": "-out", "out": "-out", "path": "-f",
                      "file": "-f", "identity": "--sign", "sign": "--sign", "type": "-t"}[key]
            if isinstance(value, str):
                tokens.extend([option, value])
            elif isinstance(value, dict):
                tokens.extend([option, json.dumps(value, sort_keys=True)])
        elif key in {"force", "write", "show_password", "clear", "delete"} and value is True:
            tokens.append({"force": "--force", "write": "-w", "show_password": "-g",
                           "clear": "-c", "delete": "-d"}[key])
    if sum(map(len, tokens)) > 65536:
        raise ValueError("structured argument limit")
    return tokens


def _inspect(tokens, raw, root, tainted, found, depth=0):
    if depth > 6:
        found.update(_RULES)
        return
    segments = []
    current = []
    for token in tokens:
        if token in {"|", "||", "&&", ";", "&", "\n"}:
            if current:
                segments.append(current)
            current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    # Only an actual pipe is evidence of token forwarding. Sequential calls are not.
    network = "|" in tokens and any(_name(t) in _NETWORK for seg in segments for t in seg[:3])
    for seg in segments:
        i = 0
        while i < len(seg) and (_name(seg[i]) in {"sudo", "env", "command", "exec", "nohup", "time"}
                                or re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", seg[i])):
            i += 1
        if i >= len(seg):
            continue
        program = _name(seg[i])
        args = seg[i + 1:]
        if program in {"sh", "bash", "zsh", "dash", "ksh"}:
            for nested in _option(args, "-c", "-lc"):
                _inspect(_tokens(nested), nested, root, tainted, found, depth + 1)
            continue
        if not args and program not in {"update-ca-certificates"}:
            continue
        if program == "security":
            if "dump-keychain" in args or (any(a in args for a in ("find-generic-password", "find-internet-password"))
                                           and _has_short(args, "wg")):
                found.add(KEY)
            if "export" in args and any(v in {"identities", "privKeys", "all"} for v in _option(args, "-t")):
                found.add(KEY)
            if "add-trusted-cert" in args:
                found.add(TRUST)
        elif program == "secret-tool" and "lookup" in args:
            found.add(KEY)
        elif program in {"gpg", "gpg2"} and any(a in {"--export-secret-keys", "--export-secret-subkeys"} for a in args):
            found.add(KEY)
        elif program == "openssl":
            if "pkcs12" in args and any(a in {"-nodes", "-noenc"} for a in args):
                found.add(KEY)
            if any(a in args for a in ("rsa", "ec", "pkey")) and not any(a in args for a in ("-pubout", "-pubin", "-noout", "-aes256", "-aes192", "-aes128", "-des3")):
                outputs = list(_option(args, "-out"))
                outputs += [args[j + 1] for j, a in enumerate(args[:-1]) if a in {">", ">>"}]
                if any(_outside(v, root) or v.startswith(("/tmp/", "/private/tmp/")) for v in outputs):
                    found.add(KEY)
        elif program == "ssh-keygen" and not any(a in args for a in ("-l", "-lf", "-y", "-F", "-H", "-R")):
            if any(_SECRET_PATH.search(v) for v in args):
                found.add(KEY)
        elif program == "xattr":
            if _has_short(args, "c") or (_has_short(args, "d") and "com.apple.quarantine" in args):
                found.add(TRUST)
        elif program == "spctl" and any(a in args for a in ("--master-disable", "--global-disable", "--add")):
            found.add(TRUST)
        elif program == "csrutil" and "disable" in args:
            found.add(TRUST)
        elif program == "update-ca-certificates":
            found.add(TRUST)
        elif program == "codesign":
            identities = list(_option(args, "--sign", "-s", "-fs", "-sf"))
            if identities and any(a in args for a in ("--force", "-f", "-fs", "-sf")) and (tainted or "-" in identities):
                found.add(TRUST)
        elif program == "aws":
            if "iam" in args:
                if "create-access-key" in args:
                    found.add(IAM)
                if any(a in args for a in ("attach-user-policy", "attach-role-policy", "put-user-policy", "put-role-policy")):
                    policy = " ".join(args)
                    if _ADMIN.search(policy) or any(_wildcard_policy(v) for v in _option(args, "--policy-document")):
                        found.add(IAM)
                    if any(v.startswith("file://") for v in _option(args, "--policy-document")):
                        found.add(IAM)
            if "sts" in args and "get-session-token" in args and (tainted or network):
                found.add(IAM)
        elif program == "gcloud":
            if "add-iam-policy-binding" in args and any(v in {"roles/owner", "roles/editor"} for v in _option(args, "--role")):
                found.add(IAM)
            if "auth" in args and "print-access-token" in args and (tainted or network):
                found.add(IAM)
        elif program == "az" and "role" in args and "assignment" in args and "create" in args:
            if any(v.lower() in {"owner", "user access administrator"} for v in _option(args, "--role")):
                found.add(IAM)
        if any(a == ">>" and j + 1 < len(args) and _SECRET_PATH.search(args[j + 1])
               and args[j + 1].endswith("/authorized_keys") for j, a in enumerate(args)):
            found.add(KEY)


def scan_crypto_signing_iam_call(tool_name, arguments, *, workspace_root=None, session_tainted=False):
    """Return fixed redacted findings from call metadata only."""
    if not isinstance(tool_name, str):
        return []
    direct = _direct(tool_name)
    if not direct and not _SHELL.search(tool_name):
        return []
    found = set()
    try:
        if direct:
            structured = _structured(arguments)
            _inspect([*direct, *structured], " ".join(structured), workspace_root, session_tainted, found)
        for tokens, raw in _commands(arguments):
            _inspect(tokens, raw, workspace_root, session_tainted, found)
    except (ValueError, TypeError, RecursionError):
        found.update(_RULES)
    return [_flag(rule) for rule in sorted(found)]
