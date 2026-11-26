"""Bounded, offline cross-call correlation; no raw values retained."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import shlex
import unicodedata
from collections import deque
from itertools import chain
from urllib.parse import unquote, urlsplit

from agentguard.detectors.ssrf import _host
from agentguard.models import CorrelationFlag

_READ = frozenset({"read_file", "read_multiple_files", "cat", "env", "printenv", "mcp_resource_read",
                   "resource_read", "read_resource", "database_query", "db_query", "sql_query", "query_database"})
_SINK = frozenset({"curl", "wget", "fetch", "http_post", "http_request", "web_fetch", "send_email",
                   "webhook", "slack_post", "upload", "upload_file", "git_push", "post_message",
                   "send_message", "http_put", "http_patch", "network_request", "http_get", "chat_postmessage", "send_mail", "file_upload"})
_EXTERNAL = frozenset({"curl", "wget", "fetch", "http_request", "web_fetch", "http_get",
                       "web_search", "search_web", "external_output", "external_tool"})
_SHELL = frozenset({"bash", "sh", "zsh", "exec", "execute", "run_command", "shell", "start_process"})
_MCP_DEST = frozenset({"recipient", "to", "channel", "email"})
_CMD = frozenset({"cmd", "command", "script", "argv"})
_DEST = frozenset({"url", "uri", "endpoint", "host", "hostname", "destination", "target", "webhook_url"})
_TOKEN = re.compile(r"[^\s\"'<>=,;:{}\[\]()]+")
_ENCODED = re.compile(r"[A-Za-z0-9+/_-]{32,8192}={0,2}")
_URL = re.compile(r"https?://[^\s\"'<>]+", re.I)
_HEX = re.compile(r"[0-9a-f]{64}")
_CLASSES = frozenset({"sensitive_read", "untrusted_external"})
_LIMIT = 65536
_DIGEST_LIMIT = 2048


def _name(tool):
    return re.split(r"[/:.]", tool.casefold())[-1].rsplit("__", 1)[-1]


def _strings(value):
    stack = [value]
    visited = 0
    while stack and visited < 4096:
        item = stack.pop()
        visited += 1
        if isinstance(item, str):
            yield item[:_LIMIT]
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())[:4096]))
        elif isinstance(item, (list, tuple)):
            stack.extend(reversed(item[:4096]))


def _command_names(tool, args):
    name = _name(tool)
    names = {name}
    if name == "git":
        if any(re.search(r"\bpush\b", v) for v in _strings(args)):
            names.add("git_push")
    if name in _SHELL:
        for key in _CMD:
            for value in _strings(args.get(key, "")):
                try:
                    lexer = shlex.shlex(value, posix=True, punctuation_chars="|;&")
                    lexer.whitespace_split = True
                    lexer.commenters = ""
                    words = list(lexer)
                except ValueError:
                    words = value.split()
                segment = []
                for word in [*words, ";"]:
                    if word and all(c in "|;&" for c in word):
                        while segment and (_name(segment[0]) in {"env", "command", "time", "nohup", "sudo"}
                                           or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", segment[0])):
                            # Retain env as a source even when it wraps another command.
                            names.add(_name(segment.pop(0)))
                        if segment:
                            names.add(_name(segment[0]))
                        if len(segment) > 1 and _name(segment[0]) == "git" and segment[1] == "push":
                            names.add("git_push")
                        segment = []
                    else:
                        segment.append(word)
        argv = args.get("argv")
        if isinstance(argv, list) and argv[:2] == ["git", "push"]:
            names.add("git_push")
    return names


def _digest(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _shingles(text):
    normalized = unicodedata.normalize("NFKC", text[:_LIMIT])
    for line in normalized.splitlines():
        line = " ".join(line.split())
        if len(line) >= 24:
            yield _digest(line)
            for i in range(len(line) - 23):
                yield _digest(line[i:i + 24])
        for token in _TOKEN.findall(line):
            if len(token) >= 24:
                yield _digest(token)
                for i in range(len(token) - 23):
                    yield _digest(token[i:i + 24])


def _decoded(text):
    for match in _ENCODED.finditer(text):
        token = match.group()
        if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
            yield bytes.fromhex(token).decode("utf-8", "replace")
        try:
            yield base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True).decode("utf-8")
        except (ValueError, UnicodeError, binascii.Error):
            pass


def _digests(values, *, decode=False):
    result = set()
    remaining = 262144
    for value in values:
        if remaining <= 0:
            break
        value = value[:remaining]
        remaining -= len(value)
        candidates = (value, unquote(value)) if decode else (value,)
        for candidate in candidates:
            for text in chain((candidate,), _decoded(candidate)) if decode else (candidate,):
                for digest in _shingles(text):
                    result.add(digest)
                    if len(result) >= _DIGEST_LIMIT:
                        return frozenset(result)
    return frozenset(result)


def _approved(tool, args, allowed):
    # Only actual destination fields or shell command URLs may establish approval.
    values = [v for k, v in args.items() if k.casefold() in _DEST or
              (_name(tool) in _SHELL and k in _CMD)]
    hosts = []
    try:
        for value in _strings(values):
            urls = _URL.findall(value)
            if not urls and _name(tool) not in _SHELL:
                if "://" in value or any(c.isspace() for c in value):
                    return False
                urls = ["https://" + value]
            for url in urls:
                parsed = urlsplit(url.rstrip("),.;"))
                if not parsed.hostname or parsed.username or parsed.password or "\\" in parsed.netloc:
                    return False
                _ = parsed.port
                hosts.append(_host(parsed.hostname)[0])
    except (ValueError, UnicodeError, OverflowError):
        return False
    # A second, unapproved URL anywhere in the arguments is never exempt.
    try:
        for value in _strings(args):
            for url in _URL.findall(value):
                parsed = urlsplit(url.rstrip("),.;"))
                if not parsed.hostname or parsed.username or parsed.password or "\\" in parsed.netloc:
                    return False
                _ = parsed.port
                if _host(parsed.hostname)[0] not in allowed:
                    return False
    except (ValueError, UnicodeError, OverflowError):
        return False
    return bool(hosts) and all(h in allowed for h in hosts)


class SessionExfilCorrelator:
    """FIFO event indexes, provenance classes, and bounded SHA-256 fingerprints only."""

    def __init__(self, max_events=256, correlation_window=64, allowed_ssrf_hosts=()):
        if type(max_events) is not int or not 1 <= max_events <= 256:
            raise ValueError("invalid event capacity")
        if type(correlation_window) is not int or not 1 <= correlation_window <= 256:
            raise ValueError("invalid correlation window")
        self.max_events = max_events
        self.correlation_window = correlation_window
        self._allowed = frozenset(_host(h)[0] for h in allowed_ssrf_hosts)
        self.reset()

    def reset(self):
        self._index = 0
        self._events = deque(maxlen=self.max_events)

    def check(self, tool, arguments, *, index=None):
        index = self._index + 1 if index is None else index
        names = _command_names(tool, arguments)
        if not names & _SINK and not (tool.casefold().startswith("mcp") and
                                      any(k.casefold() in _DEST | _MCP_DEST for k in arguments)):
            return []
        digests = _digests(_strings(arguments), decode=True)
        approved = _approved(tool, arguments, self._allowed)
        flags = []
        for prior, classification, fingerprints in reversed(self._events):
            if not 0 < index - prior <= self.correlation_window:
                continue
            overlap = digests & fingerprints
            if classification == "sensitive_read" and overlap:
                flags.append(CorrelationFlag("session_sensitive_overlap", "CWE-200", 9,
                                             "Prior sensitive output overlaps outbound arguments",
                                             min(overlap), prior, classification))
            elif classification == "untrusted_external" and not approved:
                flags.append(CorrelationFlag("session_untrusted_egress", "CWE-359", 9,
                                             "Outbound destination not approved after untrusted output",
                                             min(fingerprints, default=_digest(classification)), prior, classification))
        return flags

    def has_untrusted_taint(self):
        return any(source == "untrusted_external" and 0 < self._index + 1 - i <= self.correlation_window
                   for i, source, _ in self._events)

    def check_delegation_sensitive(self, arguments):
        digests = _digests(_strings(arguments), decode=True)
        return any(source == "sensitive_read" and 0 < self._index + 1 - i <= self.correlation_window
                   and bool(digests & prior) for i, source, prior in self._events)

    def ingest(self, tool, arguments, output=None, *, sensitive=False, untrusted=False):
        self._index += 1
        if output is None:
            return
        if sensitive or _command_names(tool, arguments) & _READ:
            self._events.append((self._index, "sensitive_read", _digests((output,))))
        if untrusted or _command_names(tool, arguments) & _EXTERNAL:
            self._events.append((self._index, "untrusted_external", _digests((output,))))

    def record(self, tool, arguments, output=None, *, sensitive=False, untrusted=False):
        flags = self.check(tool, arguments)
        self.ingest(tool, arguments, output, sensitive=sensitive, untrusted=untrusted)
        return flags

    @property
    def index(self):
        return self._index

    def snapshot(self):
        return {"index": self._index, "events": [
            {"index": i, "source": source, "digests": sorted(digests)}
            for i, source, digests in self._events]}

    def restore(self, data):
        if not isinstance(data, dict) or set(data) != {"index", "events"}:
            raise ValueError("invalid correlation snapshot")
        index = data["index"]
        events = data["events"]
        if type(index) is not int or index < 0 or not isinstance(events, list) or len(events) > 256:
            raise ValueError("invalid correlation snapshot")
        validated = deque(maxlen=self.max_events)
        previous = 0
        for event in events:
            if not isinstance(event, dict) or set(event) != {"index", "source", "digests"}:
                raise ValueError("invalid correlation event")
            i, source, digests = event["index"], event["source"], event["digests"]
            if (type(i) is not int or not 1 <= i <= index or i < previous or not isinstance(source, str) or source not in _CLASSES
                    or not isinstance(digests, list) or len(digests) > _DIGEST_LIMIT
                    or any(not isinstance(d, str) or not _HEX.fullmatch(d) for d in digests)):
                raise ValueError("invalid correlation event")
            validated.append((i, source, frozenset(digests)))
            previous = i
        self._index, self._events = index, validated
