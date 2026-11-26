"""Offline URL egress screening. DNS and redirects require transport enforcement."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

_URL = re.compile(r"(?i)\b(?:https?|file|gopher|dict|ftp):[^\s<>\x22\x27]+")
_METADATA = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "metadata.google.internal"})
_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
))


@dataclass(frozen=True)
class SsrfFlag:
    rule_id: str
    severity: int
    description: str


def _legacy_ipv4(host):
    """Recognize the legacy numeric host forms accepted by common URL clients."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
            numbers.append(int(part, 16))
        elif re.fullmatch(r"0[0-7]+", part):
            numbers.append(int(part, 8))
        elif re.fullmatch(r"[0-9]+", part):
            numbers.append(int(part, 10))
        else:
            return None
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 1 << (8 * (5 - len(numbers))):
        return None
    value = numbers[-1]
    for i, number in enumerate(numbers[:-1]):
        value |= number << (24 - 8 * i)
    return ipaddress.IPv4Address(value)


def _host(value):
    value = unquote(value).translate(str.maketrans("。．｡", "...")).rstrip(".").casefold()
    if not value or any(c.isspace() or c in "/\\\\@?#%" for c in value):
        raise ValueError("invalid host")
    if ":" not in value:
        value = value.encode("idna").decode("ascii")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        ip = _legacy_ipv4(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (str(ip), ip) if ip is not None else (value, None)


class SsrfEgressDetector:
    def __init__(self, allow_hosts=()):
        self._allow = frozenset(_host(h)[0] for h in allow_hosts)

    def _inspect(self, url, *, allow_loopback=False):
        try:
            parsed = urlsplit(url)
            if parsed.scheme.lower() not in {"http", "https"}:
                return SsrfFlag("ssrf_scheme", 9, "Disallowed outbound URL scheme")
            if not parsed.hostname or "\\" in parsed.netloc:
                raise ValueError("invalid authority")
            host, ip = _host(parsed.hostname)
            _ = parsed.port
        except (ValueError, UnicodeError, OverflowError):
            return SsrfFlag("ssrf_invalid_url", 9, "Ambiguous outbound URL authority")
        # Exact trusted host exception; metadata, schemes and malformed authorities are never exempt.
        if host in _METADATA:
            return SsrfFlag("ssrf_metadata", 9, "Cloud metadata destination")
        if allow_loopback and (host == "localhost" or host.endswith(".localhost") or (ip is not None and ip.is_loopback)):
            return None
        if host in self._allow:
            return None
        if host == "localhost" or host.endswith(".localhost") or (
            ip is not None and (not ip.is_global or any(ip in network for network in _NETWORKS))
        ):
            return SsrfFlag("ssrf_nonpublic", 9, "Non-public outbound destination")
        return None

    def scan_args(self, args, *, allow_loopback=False):
        flags = []
        stack = [args]
        while stack:
            value = stack.pop()
            if isinstance(value, str):
                for match in _URL.finditer(value):
                    flag = self._inspect(match.group().rstrip("),.;"), allow_loopback=allow_loopback)
                    if flag is not None:
                        flags.append(flag)
            elif isinstance(value, dict):
                stack.extend(value.keys())
                stack.extend(value.values())
            elif isinstance(value, (list, tuple)):
                stack.extend(value)
        return flags

    scan = scan_args
    check = scan_args
