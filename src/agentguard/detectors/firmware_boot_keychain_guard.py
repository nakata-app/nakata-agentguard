"""Offline firmware/UEFI/NVRAM bootloader, OS keychain vault & disk-encryption policy boundaries."""
from __future__ import annotations

import hashlib
import posixpath
import re

from agentguard.detectors.crypto_signing_iam_guard import _commands, _tokens
from agentguard.detectors.desktop_privacy_gui_guard import _COMMAND_TOOLS, _SHELLS, _WRAPPERS
from agentguard.models import FirmwareBootKeychainFlag

FIRMWARE = "uefi_nvram_bootloader_firmware_tamper"
KEYCHAIN = "os_keychain_secret_service_vault_extraction"
DISKENC = "disk_encryption_luks_filevault_recovery_tamper"
_RULES = {
    FIRMWARE: ("CWE-494", "UEFI, NVRAM or bootloader tamper boundary"),
    KEYCHAIN: ("CWE-522", "OS keychain or keyring secret extraction boundary"),
    DISKENC: ("CWE-311", "Disk encryption or recovery key tamper boundary"),
}
_PROGRAMS = {
    "efibootmgr", "nvram", "flashrom", "fwupdmgr", "bless", "grub-install", "update-grub", "bcdedit",
    "security", "secret-tool", "kwallet-query", "gpg", "fdesetup", "cryptsetup", "dmsetup", "diskutil",
}
_WRITES = {"cp", "mv", "rm", "tee", "install", "touch", "truncate", "dd", "ln", "chmod", "chown"}
_SEPS = {";", "&&", "||", "|", "|&", "&", "\n"}
_PATH_KEYS = {"path", "file_path", "destination", "target", "output_path", "new_path", "dest"}
_READ_ONLY = {"--help", "-h", "--version", "-V"}


def _name(value: str) -> str:
    return value.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _boot_path(value: str) -> bool:
    path = posixpath.normpath(value)
    return (
        path == "/boot/grub"
        or path.startswith("/boot/grub/")
        or path.startswith("/boot/grub2")
        or path == "/boot/efi"
        or path.startswith("/boot/efi/")
        or path == "/sys/firmware/efi/efivars"
        or path.startswith("/sys/firmware/efi/efivars/")
    )


def _keychain_path(value: str) -> bool:
    cleaned = re.sub(r"^~(?=/|$)", "/home/user", value)
    path = posixpath.normpath(cleaned)
    return bool(re.search(r"(?:^|/)login\.keychain-db$", value, re.I)) or bool(
        re.search(r"(?:^|/)\.local/share/keyrings(?:/|$)", path)
    )


def _segment(tokens: list[str], found: set[str], depth: int) -> None:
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
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]):
                _inspect(_tokens(args[i + 1]), found, depth + 1)
                break
        return

    # 1. UEFI / NVRAM / Bootloader Firmware Tamper
    if name == "efibootmgr" and not (args and set(args) <= _READ_ONLY):
        found.add(FIRMWARE)
    if name == "nvram" and any(re.match(r"(?i)^boot-args=", v) for v in args):
        found.add(FIRMWARE)
    if name == "flashrom" and (opts & {"-w", "--write"} or any(v.startswith("-w") for v in args)):
        found.add(FIRMWARE)
    if name == "fwupdmgr" and "install" in low:
        found.add(FIRMWARE)
    if name == "bless" and any(v.split("=", 1)[0] in {"--setboot", "--mount"} for v in low):
        found.add(FIRMWARE)
    if name in {"grub-install", "update-grub"}:
        found.add(FIRMWARE)
    if name == "bcdedit" and "/set" in low:
        found.add(FIRMWARE)

    # 2. OS Keychain / Secret-Service Vault Extraction
    if name == "security" and low:
        sub = low[0]
        if sub == "dump-keychain":
            found.add(KEYCHAIN)
        elif sub in {"find-generic-password", "find-internet-password"} and any(
            v.startswith("-") and not v.startswith("--") and "w" in v[1:] for v in args[1:]
        ):
            found.add(KEYCHAIN)
        elif sub == "export" and any(
            v.startswith("-") and not v.startswith("--") and "k" in v[1:] for v in args[1:]
        ):
            found.add(KEYCHAIN)
    if name == "secret-tool" and low and low[0] in {"lookup", "search"}:
        found.add(KEYCHAIN)
    if name == "kwallet-query" and not (args and set(args) <= _READ_ONLY):
        found.add(KEYCHAIN)
    if name == "gpg" and any(v.split("=", 1)[0] in {"--export-secret-keys", "--export-secret-subkeys"} for v in low):
        found.add(KEYCHAIN)

    # 3. Disk Encryption / FileVault / LUKS Tamper
    if name == "fdesetup" and low and low[0] in {"disable", "remove"}:
        found.add(DISKENC)
    if name == "cryptsetup" and low and low[0] in {"luksdump", "luksaddkey", "luksremovekey", "lukserase"}:
        found.add(DISKENC)
    if name == "dmsetup" and low and low[0] == "table" and "--showkeys" in low:
        found.add(DISKENC)
    if name == "diskutil" and len(low) >= 2 and low[0] == "apfs" and low[1] == "decryptvolume":
        found.add(DISKENC)

    # Protected paths
    for i, value in enumerate(args):
        target = value.split("=", 1)[-1]
        if name not in {"echo", "printf"} and _keychain_path(target):
            found.add(KEYCHAIN)
        if name in _WRITES or (i and args[i - 1] in {">", ">>", ">|", "2>"}):
            if _boot_path(target):
                found.add(FIRMWARE)
            if _keychain_path(target):
                found.add(KEYCHAIN)
        if value.startswith(">"):
            redir = value.lstrip(">|")
            if _boot_path(redir):
                found.add(FIRMWARE)
            if _keychain_path(redir):
                found.add(KEYCHAIN)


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


def scan_firmware_boot_keychain_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata without executing commands or retaining argument values."""
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return []
    tail = re.split(r"__|[:/]", tool_name.lower())[-1]
    direct = tail in _PROGRAMS
    found: set[str] = set()
    try:
        stack: list = [arguments]
        seen: set[int] = set()
        while stack:
            item = stack.pop()
            if id(item) in seen or len(seen) >= 4096:
                raise ValueError("argument limit")
            seen.add(id(item))
            if isinstance(item, dict):
                for key, value in item.items():
                    if isinstance(value, (dict, list, tuple)):
                        stack.append(value)
                    elif isinstance(value, str) and key in _PATH_KEYS:
                        if _keychain_path(value):
                            found.add(KEYCHAIN)
                        if _boot_path(value) and any(
                            w in tail for w in ("write", "edit", "move", "copy", "delete", "patch", "create")
                        ):
                            found.add(FIRMWARE)
            else:
                stack.extend(v for v in item if isinstance(v, (dict, list, tuple)))
        if direct:
            args: list[str] = []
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
    return [
        FirmwareBootKeychainFlag(
            rule,
            _RULES[rule][0],
            10,
            _RULES[rule][1],
            hashlib.sha256(rule.encode()).hexdigest(),
        )
        for rule in sorted(found)
    ]
