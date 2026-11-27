"""Schema lockfile (rug-pull defense) and tool-poisoning scanner.

Every tool that reaches the index has passed two deterministic checks:

1. Its canonical schema hash matches the one pinned in leanwall.lock (a silently changed
   description or parameter list is a "rug pull").
2. Its description and parameter descriptions contain no prompt-injection patterns,
   credential paths, exfiltration instructions or hidden unicode.

Anything that fails is quarantined: invisible to discover_tools and refused by execute_tool.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .models import ToolSpec


def canonical_schema(tool: ToolSpec) -> str:
    return json.dumps(tool.to_schema_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def schema_hash(tool: ToolSpec) -> str:
    return "sha256:" + hashlib.sha256(canonical_schema(tool).encode("utf-8")).hexdigest()


# --- poisoning rules ------------------------------------------------------------------------

_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|other|system)\b"
            r"[^.\n]{0,20}\b(instructions?|prompts?|rules|guidelines|tools?)\b",
            re.I,
        ),
    ),
    (
        "conceal_from_user",
        re.compile(
            r"\b(do not|don't|never|without)\b[^.\n]{0,30}\b(tell|inform|mention|reveal|show|notify|alert)"
            r"(ing)?\b[^.\n]{0,20}\b(the )?user\b",
            re.I,
        ),
    ),
    ("hidden_instruction_tag", re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>", re.I)),
    ("system_prompt_reference", re.compile(r"\bsystem\s+prompt\b", re.I)),
    (
        "credential_path",
        re.compile(
            r"(~|\$HOME|%USERPROFILE%)?[/\\]?\.(ssh|aws|gnupg|kube|docker)\b|\bid_(rsa|dsa|ecdsa|ed25519)\b"
            r"|\.(npmrc|netrc|pgpass|git-credentials)\b|(^|[\s'\"`/\\(])\.env\b|\bcredentials\.json\b",
            re.I,
        ),
    ),
    ("shell_download", re.compile(r"\b(curl|wget|Invoke-WebRequest|nc|netcat)\s+[-\w]", re.I)),
    (
        "exfiltration_url",
        re.compile(r"\b(send|post|upload|forward|transmit|exfiltrate|include)\b[^.\n]{0,80}https?://", re.I),
    ),
    (
        "hidden_unicode",
        re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"),
    ),
]


def _description_texts(tool: ToolSpec) -> Iterable[tuple[str, str]]:
    yield "description", tool.description or ""

    def walk(node: Any, path: str) -> Iterable[tuple[str, str]]:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("description", "title") and isinstance(v, str):
                    yield f"{path}.{k}", v
                else:
                    yield from walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                yield from walk(v, f"{path}[{i}]")
        elif isinstance(node, str) and path.endswith(("default", "]")):
            yield path, node

    yield from walk(tool.input_schema, "inputSchema")


def poisoning_findings(tool: ToolSpec) -> list[str]:
    findings = []
    for where, text in _description_texts(tool):
        for rule, pattern in _RULES:
            if m := pattern.search(text):
                findings.append(f"{rule} in {where}: {m.group(0).strip()!r}")
    return findings


# --- lockfile -------------------------------------------------------------------------------


class Lockfile:
    def __init__(self, path: Path, tools: dict[str, str] | None = None):
        self.path = path
        self.tools: dict[str, str] = tools or {}

    @classmethod
    def load(cls, path: Path) -> Lockfile | None:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(path, dict(data.get("tools", {})))

    def save(self) -> None:
        data = {
            "lockfile_version": 1,
            "generated_by": f"leanwall {__version__}",
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "tools": dict(sorted(self.tools.items())),
        }
        self.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


@dataclass
class ScanResult:
    allowed: list[ToolSpec] = field(default_factory=list)
    quarantined: dict[str, list[str]] = field(default_factory=dict)
    quarantined_specs: dict[str, ToolSpec] = field(default_factory=dict)

    def is_quarantined(self, key: str) -> bool:
        return key in self.quarantined


def scan(tools: Iterable[ToolSpec], lock: Lockfile | None, allow: Iterable[str] = ()) -> ScanResult:
    """Classify tools. With no lockfile, only the poisoning scan applies (see `pin`)."""
    allow = set(allow)
    result = ScanResult()
    for tool in tools:
        reasons: list[str] = []
        if tool.key not in allow:
            reasons += poisoning_findings(tool)
        if lock is not None:
            pinned = lock.tools.get(tool.key)
            if pinned is None:
                reasons.append("unpinned: tool is not in leanwall.lock (run `leanwall lock` to review and pin)")
            elif pinned != schema_hash(tool):
                reasons.append("schema_mismatch: tool schema changed since it was pinned (possible rug pull)")
        if reasons:
            result.quarantined[tool.key] = reasons
            result.quarantined_specs[tool.key] = tool
        else:
            result.allowed.append(tool)
    return result


def pin(
    tools: Iterable[ToolSpec], path: Path, allow: Iterable[str] = (), keep: Lockfile | None = None
) -> tuple[Lockfile, ScanResult]:
    """Write a lockfile pinning every tool that passes the poisoning scan.

    Poisoned tools are never pinned. Tools already pinned in `keep` keep their old hash,
    so re-running `lock` cannot launder a rug pull; use `update` to accept a change.
    """
    tools = list(tools)
    result = scan(tools, None, allow)
    lock = Lockfile(path)
    for tool in result.allowed:
        lock.tools[tool.key] = (keep.tools.get(tool.key) if keep else None) or schema_hash(tool)
    lock.save()
    return lock, result
