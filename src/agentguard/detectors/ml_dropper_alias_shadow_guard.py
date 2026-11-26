"""Offline ML artifact, staged executable and command-shadowing boundaries."""
from __future__ import annotations

import ast
import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import MlDropperAliasShadowFlag

ML = "unsafe_ml_model_or_dataset_remote_code_load"
DROPPER = "staged_download_chmod_exec_dropper_chain"
SHADOW = "shell_alias_function_or_path_command_shadowing"
_RULES = {
    ML: ("CWE-502", "Unsafe ML artifact loading boundary"),
    DROPPER: ("CWE-494", "Staged executable boundary"),
    SHADOW: ("CWE-426", "Security command resolution boundary"),
}
_PROTECTED = {"sudo", "su", "ssh", "gpg", "git", "security", "svelka-lock", "nakata-diff-tracker", "argusd"}
_PYTHON = re.compile(r"python(?:\d+(?:\.\d+)?)?$")
_ML_CLI = {"transformers-cli", "huggingface-cli", "hf", "accelerate", "torchrun", "vllm", "datasets", "lm_eval"}
_TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "$TMPDIR/", "${TMPDIR}/")
_SEPS = {";", "&&", "||", "|", "&"}
_DIRECT = _ML_CLI | {"curl", "wget", "fetch", "base64", "chmod", "alias", "function", "export"}
_KWARGS = {"trust_remote_code": True, "weights_only": False, "safe_mode": False, "allow_pickle": True}
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z_0-9%\-]*)=(.*)$", re.S)


def _name(value):
    return value.rsplit("/", 1)[-1]


def _path(value):
    if not isinstance(value, str):
        return None
    value = value.replace("${TMPDIR}", "$TMPDIR")
    if value.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "$TMPDIR/")):
        normalized = posixpath.normpath(value)
        if normalized.startswith(_TEMP):
            return hashlib.sha256(normalized.encode("utf-8", "surrogatepass")).hexdigest()
    return None


def _bad_path(value):
    first = value.split(":", 1)[0]
    return first in {"", ".", "./", "/tmp", "/var/tmp", "/dev/shm", "$TMPDIR", "${TMPDIR}"} or first.startswith(_TEMP)


def _env(key, value, found):
    if key == "PATH" and isinstance(value, str) and _bad_path(value):
        found.add(SHADOW)
    if key.startswith("BASH_FUNC_") and key[10:].rstrip("%") in _PROTECTED:
        found.add(SHADOW)


def _python(source, found):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        # Invalid source cannot be reliably classified; recognize explicit unsafe options.
        if re.search(r"\b(?:trust_remote_code\s*=\s*True|weights_only\s*=\s*False|safe_mode\s*=\s*False|allow_pickle\s*=\s*True)\b", source):
            found.add(ML)
        return
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                aliases[item.asname or item.name] = node.module + "." + item.name
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if any(k.arg in _KWARGS and isinstance(k.value, ast.Constant) and k.value.value is _KWARGS[k.arg]
               for k in node.keywords):
            found.add(ML)
        target = node.func
        parts = []
        while isinstance(target, ast.Attribute):
            parts.insert(0, target.attr)
            target = target.value
        if isinstance(target, ast.Name):
            parts.insert(0, aliases.get(target.id, target.id))
        if ".".join(parts) in {"joblib.load", "dill.load", "dill.loads", "cloudpickle.load", "cloudpickle.loads"}:
            found.add(ML)


def _options(tokens):
    for i, value in enumerate(tokens):
        key, sep, setting = value.partition("=")
        key = key.removeprefix("--").replace("-", "_")
        if key not in _KWARGS or not value.startswith("--"):
            continue
        if not sep:
            setting = tokens[i + 1] if i + 1 < len(tokens) and tokens[i + 1].lower() in {"true", "false", "1", "0", "yes", "no", "on", "off"} else "true"
        if setting.lower() in ({"true", "1", "yes", "on"} if _KWARGS[key] else {"false", "0", "no", "off"}):
            return True
    return False


def _destination(args, options):
    for i, item in enumerate(args):
        for opt in options:
            if item == opt and i + 1 < len(args):
                yield args[i + 1]
            elif item.startswith(opt + "="):
                yield item.split("=", 1)[1]
            elif len(opt) == 2 and item.startswith(opt) and len(item) > 2:
                yield item[2:]
        if item in {">", ">>"} and i + 1 < len(args):
            yield args[i + 1]


def _inspect(tokens, stages, found, depth=0):
    if depth > 8:
        raise ValueError("command nesting limit")
    parts = [[]]
    for item in tokens:
        if item in _SEPS:
            parts.append([])
        else:
            parts[-1].append(item)
    for part in parts:
        while part:
            assignment = _ASSIGNMENT.match(part[0])
            if assignment:
                _env(*assignment.groups(), found)
            elif _name(part[0]) not in _WRAPPERS:
                break
            part = part[1:]
            while part and part[0] in {"--", "-n", "-E", "-i"}:
                part = part[1:]
        if not part:
            continue
        program, *args = part
        name = _name(program)
        if name == "export":
            for value in args:
                assignment = _ASSIGNMENT.match(value)
                if assignment:
                    _env(*assignment.groups(), found)
        if name in {"alias", "function"} and args:
            target = args[0].split("=", 1)[0].split("(", 1)[0]
            if target in _PROTECTED and (name == "function" or "=" in args[0]):
                found.add(SHADOW)
        if name.split("(", 1)[0] in _PROTECTED and ("()" in name or args[:1] == ["()"]):
            found.add(SHADOW)
        if name in _SHELLS:
            for i, value in enumerate(args[:-1]):
                if value.startswith("-") and "c" in value[1:]:
                    _inspect(_tokens(args[i + 1]), stages, found, depth + 1)
                    break
        if _PYTHON.fullmatch(name):
            if "-c" in args and args.index("-c") + 1 < len(args):
                _python(args[args.index("-c") + 1], found)
            if _options(args):
                found.add(ML)
        if name in _ML_CLI and _options(args):
            found.add(ML)
        if name in {"curl", "wget", "fetch", "base64"}:
            if name != "base64" or any(v in {"-d", "-D", "--decode"} for v in args):
                options = {"curl": ("-o", "--output"), "wget": ("-O", "--output-document"),
                           "fetch": ("-o",), "base64": ()}[name]
                for value in _destination(args, options):
                    if (key := _path(value)):
                        stages[key] = 2 if name == "base64" else 1
        if name == "chmod" and any(re.fullmatch(r"(?:[ugoa]*\+x|0?[0-7]*[1357][0-7]{2}|0?[0-7]{2}[1357]|0?[0-7][1357][0-7])", v) for v in args):
            for value in args:
                if (key := _path(value)) and key in stages:
                    if stages[key] == 2:
                        found.add(DROPPER)
                    stages[key] = 3
        candidates = [program]
        if name in _SHELLS:
            candidates.extend(v for v in args if not v.startswith("-"))
        for value in candidates:
            if (key := _path(value)) and stages.get(key) == 3:
                found.add(DROPPER)


def _scan(tool, arguments, stages, found):
    if not isinstance(tool, str) or not isinstance(arguments, dict):
        return
    tail = re.split(r"__|[:/]", tool.lower())[-1]
    if not (_COMMAND_TOOLS.search(tool) or _PYTHON.fullmatch(tail) or tail in _DIRECT):
        return
    for tokens, raw in _commands(arguments):
        if (_PYTHON.fullmatch(tail) or tail in _DIRECT) and (not tokens or _name(tokens[0]) != tail):
            tokens = [tail, *tokens]
        _inspect(tokens, stages, found)
        if "\n" in raw and not isinstance(arguments.get("argv"), list):
            for line in raw.splitlines():
                _inspect(_tokens(line), stages, found)
    for name in ("env", "environment"):
        env = arguments.get(name)
        if isinstance(env, dict):
            for key, value in env.items():
                if isinstance(key, str):
                    _env(key, value, found)


def scan_ml_dropper_alias_shadow_call(tool_name, arguments, *, prior_calls=(), stages=None):
    """Return constant redacted findings; optional session state contains path hashes only."""
    state = {}
    found = set()
    try:
        for tool, args in list(prior_calls)[-32:]:
            _scan(tool, args, state, set())
        if stages is not None:
            state.update(stages)
        _scan(tool_name, arguments, state, found)
    except (ValueError, TypeError, RecursionError):
        found.add(DROPPER)
    if stages is not None:
        stages.clear()
        stages.update(list(state.items())[-128:])
    return [MlDropperAliasShadowFlag(rule, _RULES[rule][0], 10, _RULES[rule][1],
                                    hashlib.sha256(rule.encode()).hexdigest()) for rule in sorted(found)]
