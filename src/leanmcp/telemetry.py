"""Local token-savings and security telemetry (JSONL; nothing leaves the machine).

Schema savings are booked per proxied call: every meta-tool call happens in an LLM turn in which
a direct connection would have carried every downstream schema in context.
"""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any


class Telemetry:
    def __init__(self, path: Path, price_per_mtok: float = 3.0):
        self.path = path
        self.price_per_mtok = price_per_mtok
        self._lock = threading.Lock()

    def record(self, event: str, **fields: Any) -> None:
        row = {"ts": round(time.time(), 3), "event": event, **fields}
        line = json.dumps(row, default=str)
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    def read(self, since: float = 0.0) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows = []
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("ts", 0) >= since:
                    rows.append(row)
        return rows

    def summary(self, since: float = 0.0) -> dict[str, Any]:
        rows = self.read(since)
        schema_saved = sum(r.get("schema_tokens_saved", 0) for r in rows)
        output_saved = sum(r.get("output_tokens_saved", 0) for r in rows)
        redactions: Counter = Counter()
        decisions: Counter = Counter()
        for r in rows:
            redactions.update(r.get("redactions") or {})
            if r["event"] == "execute":
                decisions[r.get("decision", "?")] += 1
        latencies = sorted(r["latency_ms"] for r in rows if "latency_ms" in r)
        total = schema_saved + output_saved
        return {
            "calls": len(rows),
            "by_event": dict(Counter(r["event"] for r in rows)),
            "schema_tokens_saved_est": schema_saved,
            "output_tokens_saved_est": output_saved,
            "tokens_saved_est": total,
            "usd_saved_est": round(total / 1_000_000 * self.price_per_mtok, 4),
            "redactions": dict(redactions),
            "gate_decisions": dict(decisions),
            "p50_latency_ms": latencies[len(latencies) // 2] if latencies else None,
            "p95_latency_ms": latencies[max(0, int(len(latencies) * 0.95) - 1)] if latencies else None,
        }
