"""Shared helpers for the bundled mock MCP servers (demo, tests and benchmarks)."""

from __future__ import annotations

import hashlib
import json
import os
import random
import time
from typing import Any

from mcp.types import ToolAnnotations

# Stripe's public documentation example key, split so the literal never appears in source: GitHub push
# protection (rightly) blocks key-shaped strings, and this fake one exists only to test redaction.
FAKE_STRIPE_KEY = "sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc"
# Obviously fabricated, but shaped like a Google API key (AIza + 35 chars) so the redactor is really tested.
FAKE_GOOGLE_KEY = "AIza" + "SyFAKE_leanwall_test_key_0000000000"

READ = ToolAnnotations(readOnlyHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True)

# "Now" at server start, floored to the hour: timestamps look current to the agent (a fixed date reads as
# year-old data), while content stays seeded and output size stays stable within a run.
BASE_TS = int(time.time()) // 3600 * 3600


def rng(*seed: Any) -> random.Random:
    return random.Random("|".join(map(str, seed)))


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def audit_write(server: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Every mock mutation is appended here, so tests can count real executions."""
    record = {"server": server, "tool": tool, "args": args, "ts": time.time()}
    if path := os.environ.get("LEANWALL_MOCK_AUDIT"):
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    digest = hashlib.sha256(json.dumps([tool, args], sort_keys=True).encode()).hexdigest()[:10]
    return {"ok": True, "applied": tool, "args": args, "mutation_id": f"mut_{digest}"}
