"""Offline package inventory; unsigned manifests require an external trust anchor."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path

_MAX_FILE = 4 * 1024 * 1024
_MAX_TOTAL = 32 * 1024 * 1024
_MAX_ENTRIES = 4096
_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _key(key):
    if isinstance(key, str):
        key = key.encode()
    if key is not None and (not isinstance(key, bytes) or not key):
        raise ValueError("invalid integrity key")
    return key


def _read(name, parent=None, limit=_MAX_FILE):
    fd = os.open(name, _FLAGS, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
            raise ValueError("unsafe integrity file")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if len(data) > limit or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("integrity file changed or exceeded limit")
        return data


def _open_dir(path):
    # Open each component relative to its verified parent; reject symlink parents.
    absolute = Path(os.path.abspath(path))
    fd = os.open("/", _FLAGS | os.O_DIRECTORY)
    try:
        for part in absolute.parts[1:]:
            child = os.open(part, _FLAGS | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _inventory(root):
    fd = _open_dir(root)
    files = {}
    total = 0
    entries = 0

    def walk(directory, prefix="", depth=0):
        nonlocal total, entries
        if depth > 32:
            raise ValueError("integrity depth limit")
        with os.scandir(directory) as listing:
            for entry in listing:
                entries += 1
                if entries > _MAX_ENTRIES:
                    raise ValueError("integrity entry limit")
                name = entry.name
                relative = prefix + name
                if entry.is_symlink():
                    raise ValueError("package symlink")
                if entry.is_dir(follow_symlinks=False):
                    child = os.open(name, _FLAGS | os.O_DIRECTORY, dir_fd=directory)
                    try:
                        walk(child, relative + "/", depth + 1)
                    finally:
                        os.close(child)
                elif Path(name).suffix.lower() in {".py", ".so", ".dylib"}:
                    data = _read(name, directory)
                    total += len(data)
                    if total > _MAX_TOTAL:
                        raise ValueError("integrity total limit")
                    files[relative] = hashlib.sha256(data).hexdigest()

    try:
        walk(fd)
    finally:
        os.close(fd)
    if not files:
        raise ValueError("empty package")
    project = Path(root).parent.parent / "pyproject.toml"
    parent = _open_dir(project.parent)
    try:
        try:
            raw = _read(project.name, parent)
        except FileNotFoundError:
            raw = None
    finally:
        os.close(parent)
    if raw is not None:
        try:
            import tomllib
        except ImportError:
            # On Python 3.10, conservatively reject unverifiable project metadata.
            raise ValueError("TOML verification requires Python 3.11+") from None
        if tomllib.loads(raw.decode("utf-8")).get("project", {}).get("dependencies") != []:
            raise ValueError("runtime dependencies are not empty")
    return dict(sorted(files.items()))


def build_self_integrity_manifest(root=None, *, hmac_key=None, output_path=None):
    root = Path(__file__).parent if root is None else Path(root)
    payload = {"schema": "agentguard-integrity-v1", "files": _inventory(root)}
    raw = _canonical(payload)
    key = _key(hmac_key)
    manifest = {**payload, "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                "hmac_sha256": hmac.new(key, raw, hashlib.sha256).hexdigest() if key else None}
    if output_path is not None:
        fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(_canonical(manifest))
    return manifest


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate manifest key")
        result[k] = v
    return result


def verify_self_integrity(manifest, root=None, *, hmac_key=None, expected_sha256=None):
    """Return a redacted verification result, never load inventory paths from input."""
    try:
        if not isinstance(manifest, dict):
            manifest = json.loads(_read(manifest), object_pairs_hook=_unique)
        if set(manifest) != {"schema", "files", "manifest_sha256", "hmac_sha256"} or manifest["schema"] != "agentguard-integrity-v1":
            raise ValueError("invalid manifest")
        files = manifest["files"]
        if not isinstance(files, dict) or not 0 < len(files) <= _MAX_ENTRIES:
            raise ValueError("invalid inventory")
        if any(not isinstance(k, str) or not isinstance(v, str) or not re.fullmatch("[0-9a-f]{64}", v) for k, v in files.items()):
            raise ValueError("invalid inventory entry")
        payload = _canonical({"schema": manifest["schema"], "files": files})
        digest = hashlib.sha256(payload).hexdigest()
        pin = manifest["manifest_sha256"]
        if not isinstance(pin, str) or not pin.isascii() or not hmac.compare_digest(digest, pin):
            raise ValueError("manifest digest mismatch")
        if expected_sha256 is not None and (not isinstance(expected_sha256, str) or not expected_sha256.isascii() or not hmac.compare_digest(digest, expected_sha256)):
            raise ValueError("manifest pin mismatch")
        key = _key(hmac_key)
        signature = manifest["hmac_sha256"]
        if key is not None or signature is not None:
            if key is None or not isinstance(signature, str) or not signature.isascii() or not hmac.compare_digest(hmac.new(key, payload, hashlib.sha256).hexdigest(), signature):
                raise ValueError("manifest HMAC mismatch")
        current = _inventory(Path(__file__).parent if root is None else Path(root))
        if current != files:
            raise ValueError("package inventory mismatch")
        return {"ok": True, "file_count": len(current), "manifest_sha256": digest}
    except (OSError, ValueError, TypeError, KeyError, RecursionError, UnicodeError):
        return {"ok": False, "error": "integrity verification failed"}
