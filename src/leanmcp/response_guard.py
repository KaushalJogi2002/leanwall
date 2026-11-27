"""Secret/PII redaction and oversized-output slicing.

Everything a downstream tool returns passes through here before the LLM sees it:
1. Redact secrets and PII (regex + key names + Shannon entropy), structure-preserving.
2. If the result is over the token budget, park it under a handle_id and return a compact
   shape summary + preview; the agent pages through it with slice_result.
"""

from __future__ import annotations

import json
import math
import re
import secrets
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any

from .tokens import count_tokens

# --- redaction ------------------------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}")),
    ("stripe_key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer_token", re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._~+/-]{16,}=*")),
    ("connection_string_password", re.compile(r"(?i)(?<=://)[^:/\s@]+:[^@\s/]+(?=@)")),
    (
        "assigned_secret",
        re.compile(
            r"(?i)(?<![A-Za-z])(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)"
            r"[\"']?\s*[:=]\s*[\"']?(?P<v>[^\s\"',;}{]{8,})"
        ),
    ),
]
_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "phone",
        re.compile(
            r"(?<![\w+])(?:\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4})(?!\w)"
        ),
    ),
    # card networks start with 3-6; this keeps epoch-millisecond timestamps (start with 1) out
    ("credit_card", re.compile(r"\b[3-6]\d{3}(?:[ -]?\d{3,4}){2,3}(?:[ -]?\d{1,3})?\b")),
]
_SECRET_KEY_NAMES = re.compile(
    r"(?i)^(password|passwd|pwd|secret|client_secret|api_?key|apikey|access_?key|secret_?key|private_?key"
    r"|auth|authorization|token|access_token|refresh_token|id_token|session_?token|credentials?|cookie)$"
)
_HIGH_ENTROPY_CANDIDATE = re.compile(r"[A-Za-z0-9+/_=-]{24,}")


def shannon_entropy(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


def _looks_random(token: str) -> bool:
    if re.fullmatch(r"[0-9a-fA-F-]+", token):  # hashes, UUIDs, git SHAs: identifiers, not secrets
        return False
    if not (re.search(r"[A-Za-z]", token) and re.search(r"\d", token)):
        return False
    if "/" in token and token.count("/") > 2:  # file paths / URLs
        return False
    return shannon_entropy(token) >= 4.2


@dataclass
class Redactor:
    enabled: bool = True
    pii: bool = True
    allowlist: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._allow = [re.compile(a) for a in self.allowlist]

    def _allowed(self, s: str) -> bool:
        return any(a.fullmatch(s) for a in self._allow)

    def redact_text(self, text: str, counts: Counter) -> str:
        if not self.enabled or not text:
            return text

        def sub(kind: str, pattern: re.Pattern[str], s: str) -> str:
            def repl(m: re.Match[str]) -> str:
                group = "v" if "v" in pattern.groupindex else 0
                value = m.group(group)
                if self._allowed(value) or value.startswith("[REDACTED"):
                    return m.group(0)
                if kind == "credit_card" and not _luhn_ok(re.sub(r"\D", "", value)):
                    return m.group(0)
                counts[kind] += 1
                if group == 0:
                    return f"[REDACTED:{kind}]"
                start, end = m.start(group) - m.start(0), m.end(group) - m.start(0)
                whole = m.group(0)
                return whole[:start] + f"[REDACTED:{kind}]" + whole[end:]

            return pattern.sub(repl, s)

        for kind, pattern in _SECRET_PATTERNS:
            text = sub(kind, pattern, text)
        if self.pii:
            for kind, pattern in _PII_PATTERNS:
                text = sub(kind, pattern, text)

        def entropy_repl(m: re.Match[str]) -> str:
            tok = m.group(0)
            if tok.startswith("REDACTED") or self._allowed(tok) or not _looks_random(tok):
                return tok
            counts["high_entropy_string"] += 1
            return "[REDACTED:high_entropy_string]"

        return _HIGH_ENTROPY_CANDIDATE.sub(entropy_repl, text)

    def redact(self, value: Any, counts: Counter | None = None) -> tuple[Any, Counter]:
        """Structure-preserving redaction of any JSON-like value."""
        counts = counts if counts is not None else Counter()
        if not self.enabled:
            return value, counts

        def walk(node: Any, key: str | None = None) -> Any:
            if isinstance(node, str):
                if key and _SECRET_KEY_NAMES.match(key) and node and not self._allowed(node):
                    counts["secret_field"] += 1
                    return "[REDACTED:secret_field]"
                return self.redact_text(node, counts)
            if isinstance(node, dict):
                return {k: walk(v, str(k)) for k, v in node.items()}
            if isinstance(node, list):
                return [walk(v) for v in node]
            return node

        return walk(value), counts


# --- slicing --------------------------------------------------------------------------------


def describe_shape(value: Any, depth: int = 0, max_depth: int = 3, max_keys: int = 25) -> Any:
    """Compact type sketch of a JSON value, e.g. {"rows": "array[1200] of {id: int, ...}"}."""
    if isinstance(value, dict):
        if depth >= max_depth:
            return f"object({len(value)} keys)"
        items = list(value.items())
        out = {k: describe_shape(v, depth + 1, max_depth, max_keys) for k, v in items[:max_keys]}
        if len(items) > max_keys:
            out["…"] = f"{len(items) - max_keys} more keys"
        return out
    if isinstance(value, list):
        if not value:
            return "array[0]"
        return {f"array[{len(value)}] of": describe_shape(value[0], depth + 1, max_depth, max_keys)}
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if value is None:
        return "null"
    return "string"


def _truncate_strings(value: Any, limit: int = 200) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"…(+{len(value) - limit} chars)"
    if isinstance(value, dict):
        return {k: _truncate_strings(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_truncate_strings(v, limit) for v in value]
    return value


def _main_array(value: Any) -> tuple[str, list] | None:
    """Locate the largest array (root or one level down) — usually the 'rows'."""
    if isinstance(value, list):
        return "$", value
    if isinstance(value, dict):
        arrays = [(k, v) for k, v in value.items() if isinstance(v, list)]
        if arrays:
            k, v = max(arrays, key=lambda kv: len(kv[1]))
            return f"$.{k}", v
    return None


def make_preview(value: Any, rows: int) -> dict[str, Any]:
    found = _main_array(value)
    if found is None:
        if isinstance(value, dict):
            return {"fields": _truncate_strings({k: v for k, v in list(value.items())[:15]})}
        return {"value": _truncate_strings(value, 2000)}
    path, arr = found
    preview: dict[str, Any] = {
        "array_path": path,
        "total_items": len(arr),
        "first_items": _truncate_strings(arr[:rows]),
    }
    if isinstance(value, dict):
        scalars = {k: v for k, v in value.items() if not isinstance(v, (list, dict))}
        if scalars:
            preview["top_level_fields"] = _truncate_strings(scalars)
    return preview


_PATH_TOKEN = re.compile(r"\[(\d+|\*)\]|\.?([^.\[\]]+)")


def resolve_path(value: Any, path: str | None) -> Any:
    """Minimal JSONPath: `$.rows[3].user`, `rows.3.user`, `rows[*].id`."""
    if not path or path.strip() in ("$", ""):
        return value
    p = path.strip()
    p = p[1:] if p.startswith("$") else p
    tokens = [m.group(1) or m.group(2) for m in _PATH_TOKEN.finditer(p)]

    def step(node: Any, toks: list[str]) -> Any:
        if not toks:
            return node
        t, rest = toks[0], toks[1:]
        if t == "*":
            if isinstance(node, dict):
                node = list(node.values())
            if not isinstance(node, list):
                raise KeyError("'*' used on a non-collection")
            return [step(item, rest) for item in node]
        if isinstance(node, list):
            if not t.lstrip("-").isdigit():
                raise KeyError(f"expected an index into an array, got {t!r}")
            return step(node[int(t)], rest)
        if isinstance(node, dict):
            if t not in node:
                raise KeyError(f"no key {t!r} (available: {list(node)[:20]})")
            return step(node[t], rest)
        raise KeyError(f"cannot descend into a {type(node).__name__} with {t!r}")

    return step(value, tokens)


class UnknownHandle(KeyError):
    pass


class HandleStore:
    """In-process LRU + TTL store of oversized results, keyed by handle_id."""

    def __init__(self, max_items: int = 256, ttl_s: int = 3600):
        self._items: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self.max_items, self.ttl_s = max_items, ttl_s

    def put(self, value: Any) -> str:
        handle = "h_" + secrets.token_hex(6)
        self._items[handle] = (time.time(), value)
        while len(self._items) > self.max_items:
            self._items.popitem(last=False)
        return handle

    def get(self, handle: str) -> Any:
        item = self._items.get(handle)
        if item is None or time.time() - item[0] > self.ttl_s:
            self._items.pop(handle, None)
            raise UnknownHandle(handle)
        self._items.move_to_end(handle)
        return item[1]


@dataclass
class GuardResult:
    payload: Any
    raw_tokens: int
    returned_tokens: int
    redactions: dict[str, int]
    handle_id: str | None = None


class ResponseGuard:
    def __init__(self, redactor: Redactor, store: HandleStore, threshold_tokens: int = 1500, preview_rows: int = 5):
        self.redactor = redactor
        self.store = store
        self.threshold = threshold_tokens
        self.preview_rows = preview_rows

    def process(self, value: Any) -> GuardResult:
        raw_tokens = count_tokens(value)
        clean, counts = self.redactor.redact(value)
        if count_tokens(clean) <= self.threshold:
            return GuardResult(clean, raw_tokens, count_tokens(clean), dict(counts))

        stored = clean.splitlines() if isinstance(clean, str) else clean
        handle = self.store.put(stored)
        summary = {
            "handle_id": handle,
            "truncated": True,
            "estimated_total_tokens": raw_tokens,
            "note": (
                f"Result is too large to return in full (~{raw_tokens} tokens). Use slice_result(handle_id, "
                "json_path, offset, limit) to read specific fields or pages."
            ),
            "shape": describe_shape(stored) if not isinstance(clean, str) else f"text, {len(stored)} lines",
            "preview": make_preview(stored, self.preview_rows),
        }
        return GuardResult(summary, raw_tokens, count_tokens(summary), dict(counts), handle)

    def slice(self, handle_id: str, json_path: str | None = None, offset: int = 0, limit: int = 20) -> dict[str, Any]:
        value = resolve_path(self.store.get(handle_id), json_path)
        offset, limit = max(0, offset), max(1, min(limit, 500))
        out: dict[str, Any] = {"handle_id": handle_id, "json_path": json_path or "$"}
        if isinstance(value, list):
            page = value[offset : offset + limit]
            # never let a single page blow the budget the slicer exists to protect
            while len(page) > 1 and count_tokens(page) > self.threshold:
                page = page[: max(1, len(page) // 2)]
            out.update(total_items=len(value), offset=offset, returned=len(page), items=page)
            nxt = offset + len(page)
            out["next_offset"] = nxt if nxt < len(value) else None
            if len(page) < min(limit, len(value) - offset):
                out["note"] = "page shrunk to stay under the token budget; use next_offset to continue"
        elif isinstance(value, dict) and count_tokens(value) > self.threshold:
            out.update(
                value_shape=describe_shape(value),
                note="object is too large; narrow json_path to one of its keys",
                keys=list(value)[:100],
            )
        else:
            out["value"] = _truncate_strings(value, 8000) if count_tokens(value) > self.threshold else value
        return out


def jsonify_text(text: str) -> Any:
    """Parse text content as JSON when it is JSON, so it can be sliced structurally."""
    s = text.strip()
    if s[:1] in "[{":
        try:
            return json.loads(s)
        except ValueError:
            pass
    return text
