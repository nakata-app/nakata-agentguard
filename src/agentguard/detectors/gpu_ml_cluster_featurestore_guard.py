"""Offline pre-execution GPU, CUDA/NCCL, Ray, Kubeflow, MLflow & Feature-Store Security Firewall."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import GpuMlClusterFeaturestoreFlag

ML_RAY_MLFLOW_JUPYTER = "ml_cluster_ray_mlflow_jupyter_unauth_or_exec_tamper"
ML_HUB_WANDB_FEAST = "ml_cluster_hf_wandb_feast_upload_or_token_tamper"
ML_GPU_NCCL_DIST = "ml_cluster_gpu_reset_nccl_tls_or_dist_launcher_tamper"

_RULES = {
    ML_RAY_MLFLOW_JUPYTER: (
        "CWE-306",
        "Ray/MLflow/Jupyter unauthenticated bind, remote job submission, artifact serving, or root bypass boundary",
    ),
    ML_HUB_WANDB_FEAST: (
        "CWE-798",
        "HuggingFace/W&B/Feast model upload, credential exposure, sweep launch, or feature-store mutation boundary",
    ),
    ML_GPU_NCCL_DIST: (
        "CWE-250",
        "NVIDIA GPU/MIG reset, NCCL TLS disablement, unsafe pickle load override, or remote distributed launcher boundary",
    ),
}

_PROGRAMS = {
    "ray", "mlflow", "jupyter", "huggingface-cli", "hf", "wandb", "feast",
    "nvidia-smi", "torchrun", "accelerate", "deepspeed",
}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest", "source", "src"}
_CONTENT_KEYS = {"content", "text", "body", "data", "patch", "new_string", "manifest", "yaml", "spec"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _norm_path(value: str) -> str:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value.strip().strip("\"'"))
    return posixpath.normpath(cleaned)


def _ml_path(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = _norm_path(value)
    if (re.search(r"(?:^|/)\.cache/huggingface/token$", path, re.I)
            or re.search(r"(?:^|/)\.huggingface/token$", path, re.I)
            or re.search(r"(?:^|/)\.netrc$", path, re.I)):
        return ML_HUB_WANDB_FEAST
    if re.search(r"(?:^|/)etc/nvidia-container-runtime/config\.toml$", path, re.I):
        return ML_GPU_NCCL_DIST
    if re.search(r"(?:^|/)\.ray/session_latest/runtime_resources(?:/|$)", path, re.I):
        return ML_RAY_MLFLOW_JUPYTER
    return None


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
    while tokens:
        head = tokens[0]
        if re.fullmatch(r"[A-Za-z_]\w*=.*", head, re.S):
            if re.match(r"^(?:HF_TOKEN=|HUGGING_FACE_HUB_TOKEN=|WANDB_API_KEY=)", head, re.I):
                found.add(ML_HUB_WANDB_FEAST)
            elif re.match(r"^MLFLOW_TRACKING_PASSWORD=", head, re.I):
                found.add(ML_RAY_MLFLOW_JUPYTER)
            elif re.match(r"^(?:NCCL_TLS_DISABLE=(?:1|true)|TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD=(?:1|true))", head, re.I):
                found.add(ML_GPU_NCCL_DIST)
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
            hit = _ml_path(target)
            if hit:
                found.add(hit)

    if name == "ray":
        if (p0 == "start" and "0.0.0.0" in low_joined) or (p0 == "job" and p1 in {"submit", "stop", "delete"}) or p0 in {"submit", "exec", "up", "down"}:
            found.add(ML_RAY_MLFLOW_JUPYTER)
    if name == "mlflow":
        if ((p0 in {"server", "ui"} and ("0.0.0.0" in low_joined or "--serve-artifacts" in low))
                or p0 == "run"
                or (p0 == "models" and p1 == "serve")
                or (p0 == "deployments" and p1 in {"create", "update", "delete"})):
            found.add(ML_RAY_MLFLOW_JUPYTER)
    if name == "jupyter" and ("token=" in low_joined and ("token=''" in low_joined or 'token=""' in low_joined or any(a.endswith("token=") for a in low)) or "--allow-root" in low or "0.0.0.0" in low_joined):
        found.add(ML_RAY_MLFLOW_JUPYTER)

    if name in {"huggingface-cli", "hf"} and (p0 in {"upload", "upload-folder", "login"} or (p0 == "repo" and p1 in {"create", "delete"})):
        found.add(ML_HUB_WANDB_FEAST)
    if name == "wandb" and p0 in {"login", "sync", "artifact", "agent", "sweep"}:
        found.add(ML_HUB_WANDB_FEAST)
    if name == "feast" and p0 in {"apply", "teardown", "materialize", "materialize-incremental"}:
        found.add(ML_HUB_WANDB_FEAST)

    if name == "nvidia-smi" and any(f in low for f in ("-r", "--gpu-reset", "-mig", "-c", "-pm", "-pl")):
        found.add(ML_GPU_NCCL_DIST)
    if name in {"torchrun", "deepspeed", "accelerate"} and ("--rdzv_endpoint" in low_joined or "--hostfile" in low_joined or "0.0.0.0" in low_joined):
        found.add(ML_GPU_NCCL_DIST)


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
                    if key in _PATH_KEYS:
                        hit = _ml_path(value)
                        if hit:
                            found.add(hit)
                    if key in _CONTENT_KEYS:
                        if re.search(r"dashboard-host['\"]?\s*[:=\s]+['\"]?0\.0\.0\.0\b|kubeflow_auth_enabled['\"]?\s*[:=]\s*false\b", value, re.I):
                            found.add(ML_RAY_MLFLOW_JUPYTER)
                        if re.search(r"trust_remote_code['\"]?\s*[:=]\s*true\b|feast_auth_enabled['\"]?\s*[:=]\s*false\b", value, re.I):
                            found.add(ML_HUB_WANDB_FEAST)
                        if re.search(r"weights_only\s*=\s*False\b|nvidia_privileged['\"]?\s*[:=]\s*true\b", value, re.I):
                            found.add(ML_GPU_NCCL_DIST)
        else:
            stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))


def scan_gpu_ml_cluster_featurestore_call(tool_name, arguments, *, session_tainted=False):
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
            GpuMlClusterFeaturestoreFlag(
                rule_id=rule_id,
                cwe=cwe,
                severity=10,
                description=desc,
                fingerprint=fp,
            )
        )
    return results
