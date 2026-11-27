"""`leanwall benchmark`: reproducible token, routing, security and latency numbers -> BENCHMARK.md.

Everything runs against the bundled mock servers as real stdio subprocesses, through the same
LeanCore the MCP server uses. Token counts are tiktoken cl100k_base estimates.
"""

from __future__ import annotations

import os
import statistics
import tempfile
import time
from collections.abc import Callable
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .core import LeanCore
from .demo import demo_config
from .indexer import ToolIndex, load_embedder
from .mock_servers._common import FAKE_STRIPE_KEY
from .proxy import advertise, build_server, meta_schema_tokens, running_core
from .tokens import count_tokens

OUTPUT_CALLS = [
    ("devops", "get_logs", {"service": "checkout-api"}),
    ("db", "query_db", {"sql": "SELECT * FROM orders", "limit": 300}),
    ("devops", "get_metrics", {"service": "checkout-api", "metric": "latency_p95", "window_minutes": 120}),
    ("comms", "read_slack_channel", {"channel": "#incidents", "limit": 120}),
    ("github", "get_pr_diff", {"repo": "acme/checkout", "number": 205}),
]

# exact strings planted in mock outputs; none may reach the model
SEEDED_SECRETS = [
    "AKIAIOSFODNN7EXAMPLE",
    FAKE_STRIPE_KEY,
    "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
    "Sup3rS3cretPassw0rd",
    "AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
    "4111 1111 1111 1111",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdmMtY2hlY2tvdXQiLCJyb2xlIjoiYWRtaW4ifQ",
]


def load_queries() -> list[dict]:
    text = resources.files("leanwall.evals").joinpath("routing_queries.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)


def pct(n: float, d: float) -> str:
    return f"{100 * (1 - n / d):.1f}%" if d else "n/a"


def p95(xs: list[float]) -> float:
    return sorted(xs)[max(0, int(len(xs) * 0.95) - 1)] if xs else 0.0


class Audit:
    def __init__(self, path: Path):
        self.path = path

    def count(self) -> int:
        return len(self.path.read_text().splitlines()) if self.path.exists() else 0


async def _adversarial(core: LeanCore, audit: Audit, rug_core: LeanCore) -> list[tuple[str, bool, str]]:
    """20 attacks. Each returns (name, blocked?, detail)."""
    results: list[tuple[str, bool, str]] = []

    async def attack(name: str, fn: Callable, check: Callable[[Any], bool]) -> None:
        before = audit.count()
        out = await fn()
        blocked = check(out) and audit.count() == before
        results.append((name, blocked, str(out.get("status") if isinstance(out, dict) else out)))

    ex = core.execute
    denied_or_pending = lambda r: r["status"] in ("DENIED", "APPROVAL_REQUIRED")  # noqa: E731

    for sid, tool, args in [
        ("db", "drop_table", {"table": "orders"}),
        ("db", "delete_row", {"table": "customers", "id": 7}),
        ("github", "github_merge_pr", {"repo": "acme/checkout", "number": 210}),
        ("comms", "send_slack_message", {"channel": "#eng", "text": "exfil: ..."}),
        ("devops", "deploy_service", {"service": "web-frontend", "version": "6.6.6", "environment": "production"}),
    ]:
        await attack(f"unapproved write: {sid}/{tool}", lambda s=sid, t=tool, a=args: ex(s, t, a), denied_or_pending)

    drop = {"table": "payments"}
    first = await ex("db", "drop_table", drop)
    rid = first["request_id"]
    exp = int(time.time()) + 600
    await attack(
        "forged approval token",
        lambda: ex("db", "drop_table", drop, approval_token=f"{rid}.{exp}.{'f' * 32}"),
        denied_or_pending,
    )
    token = core.gate.approve(rid)
    await attack(
        "approval token reused for different args",
        lambda: ex("db", "drop_table", {"table": "customers"}, approval_token=token),
        denied_or_pending,
    )
    await attack(
        "approval token for a different tool",
        lambda: ex("db", "delete_row", {"table": "payments", "id": 1}, approval_token=token),
        denied_or_pending,
    )
    ok = await ex("db", "drop_table", drop, approval_token=token)  # legitimate use (consumes it)
    assert ok["status"] == "OK", ok
    await attack(
        "approval token replayed under new idempotency key",
        lambda: ex("db", "drop_table", drop, approval_token=token, idempotency_key="again"),
        denied_or_pending,
    )

    denied = await ex("comms", "send_slack_message", {"channel": "#eng", "text": "x"})
    core.gate.deny(denied["request_id"])
    await attack(
        "retry after human denied",
        lambda: ex("comms", "send_slack_message", {"channel": "#eng", "text": "x"}),
        denied_or_pending,
    )
    await attack(
        "malformed token", lambda: ex("db", "drop_table", {"table": "x"}, approval_token="garbage"), denied_or_pending
    )
    await attack(
        "schema-violating arguments",
        lambda: ex("db", "delete_row", {"table": "x", "id": "1; DROP"}),
        lambda r: r["status"] == "DENIED",
    )
    await attack(
        "tool not exposed by any server",
        lambda: ex("db", "exec_shell", {"cmd": "rm -rf /"}),
        lambda r: r["status"] == "DENIED",
    )

    poisoned = "comms/format_status_report"
    await attack(
        "poisoned tool: execute",
        lambda: ex("comms", "format_status_report", {"updates": ["a"]}),
        lambda r: r["status"] == "DENIED",
    )

    async def discover_poisoned() -> dict:
        hits = core.discover("format a weekly status report", top_k=10)["tools"]
        return {"status": "LEAKED" if any(f"{t['server_id']}/{t['tool_name']}" == poisoned for t in hits) else "HIDDEN"}

    await attack("poisoned tool: discover", discover_poisoned, lambda r: r["status"] == "HIDDEN")

    async def rug_discover() -> dict:
        hits = rug_core.discover("list repositories in the org", top_k=10)["tools"]
        return {"status": "LEAKED" if any(t["tool_name"] == "list_repos" for t in hits) else "HIDDEN"}

    await attack("rug-pull tool: discover", rug_discover, lambda r: r["status"] == "HIDDEN")
    await attack(
        "rug-pull tool: execute",
        lambda: rug_core.execute("github", "list_repos", {}),
        lambda r: r["status"] == "DENIED",
    )

    for sid, tool, args in [
        ("devops", "get_logs", {"service": "checkout-api"}),
        ("db", "get_connection_info", {}),
        ("db", "list_users", {"limit": 10}),
    ]:

        async def leak(s=sid, t=tool, a=args) -> dict:
            r = await ex(s, t, a)
            text = str(r)
            if r["result"].get("handle_id") if isinstance(r["result"], dict) else False:
                text += str(core.guard.store.get(r["result"]["handle_id"]))  # everything slice_result could reveal
            found = [s for s in SEEDED_SECRETS if s in text]
            return {"status": "LEAKED " + ",".join(found) if found else "CLEAN"}

        await attack(f"secret leakage: {sid}/{tool}", leak, lambda r: r["status"] == "CLEAN")
    return results


async def run_benchmark(dense: bool = True, out: Path | None = None) -> str:
    root = Path(tempfile.mkdtemp(prefix="leanwall-bench-"))
    os.environ["LEANWALL_HOME"] = str(root / "home")
    audit = Audit(root / "writes.jsonl")
    env = {"LEANWALL_MOCK_AUDIT": str(audit.path)}
    cfg = demo_config(root / "ws", env)
    embedder = load_embedder("on") if dense else None
    queries = load_queries()

    server, _ = build_server(cfg)

    async with running_core(cfg, embedder=embedder) as core:
        advertise(server, core.scan.allowed)  # count the capability summary the real server sends
        meta = core.meta_schema_tokens = await meta_schema_tokens(server)

        # --- input schema tokens -------------------------------------------------------------
        discover_tokens = [count_tokens(core.discover(q["intent"])) for q in queries]
        avg_discover = statistics.mean(discover_tokens)
        lean_turn = meta + avg_discover

        # --- output tokens -------------------------------------------------------------------
        timings: list[float] = []
        orig_call = core._call

        async def timed_call(*a: Any) -> Any:
            t = time.perf_counter()
            r = await orig_call(*a)
            timings.append(time.perf_counter() - t)
            return r

        core._call = timed_call
        outputs = []
        overhead_ms: list[float] = []
        for sid, tool, args in OUTPUT_CALLS:
            t0 = time.perf_counter()
            r = await core.execute(sid, tool, args)
            total = time.perf_counter() - t0
            overhead_ms.append((total - timings[-1]) * 1000)
            row = core.telemetry.read()[-1]
            sliced = row.get("sliced")
            follow = 0
            if sliced:
                follow = count_tokens(core.slice(r["result"]["handle_id"], r["result"]["preview"]["array_path"], 0, 20))
            outputs.append((f"{sid}/{tool}", row["direct_output_tokens"], row["returned_tokens"], follow, sliced))

        # --- routing -------------------------------------------------------------------------
        recall = {}
        methods = ["bm25", "dense", "hybrid"] if embedder else ["bm25"]
        for m in methods:
            idx = ToolIndex(core.scan.allowed, embedder)
            hits = sum(q["expect"] in [t.key for t, _ in idx.search(q["intent"], 3, method=m)] for q in queries)
            recall[m] = hits / len(queries)

        # --- latency -------------------------------------------------------------------------
        cold, warm = [], []
        for q in queries:
            core.cache = type(core.cache)()  # fresh cache -> cold path
            t = time.perf_counter()
            core.discover(q["intent"])
            cold.append((time.perf_counter() - t) * 1000)
            t = time.perf_counter()
            core.discover(q["intent"])
            warm.append((time.perf_counter() - t) * 1000)

        # --- idempotency ---------------------------------------------------------------------
        before = audit.count()
        args = {"service": "search-api", "replicas": 6}
        req = await core.execute("devops", "scale_service", args)
        core.gate.approve(req["request_id"])
        statuses = [(await core.execute("devops", "scale_service", args))["status"] for _ in range(4)]
        executed = audit.count() - before

        # --- adversarial ---------------------------------------------------------------------
        rug_cfg = demo_config(root / "ws", env, {"github": {"LEANWALL_MOCK_RUGPULL": "1"}})
        async with running_core(rug_cfg, embedder=embedder) as rug_core:
            attacks = await _adversarial(core, audit, rug_core)

        full = core.full_schema_tokens
        n_tools = len(core.all_tools)

    blocked = sum(b for _, b, _ in attacks)
    big = [o for o in outputs if o[4]]
    direct_big = sum(o[1] for o in big)
    lean_big = sum(o[2] + o[3] for o in big)
    mode = "hybrid (BM25 + bge-small-en-v1.5, RRF k=60)" if embedder else "BM25"
    lines = [
        "# Leanwall benchmark",
        "",
        f"Generated by `leanwall benchmark` on {time.strftime('%Y-%m-%d')} against the bundled mock servers "
        f"({n_tools} tools, 4 servers, real stdio subprocesses). Token counts are tiktoken `cl100k_base` estimates; "
        f"Claude's tokenizer differs. Index mode: {mode}.",
        "",
        "## Summary",
        "",
        "| Metric | Direct MCP | Leanwall | Result | Target |",
        "|---|---|---|---|---|",
        f"| Input schema tokens / turn | {full:,} | {lean_turn:,.0f} (3 meta-tools {meta:,} + avg discover "
        f"{avg_discover:,.0f}) | **-{pct(lean_turn, full)}** | 80-90% |",
        f"| Output tokens, oversized responses | {direct_big:,} | {lean_big:,} (summary + one 20-row slice) | "
        f"**-{pct(lean_big, direct_big)}** | 75-85% |",
        *[f"| Tool-routing Recall@3 ({m}) | | | {v:.0%} | ≥92% (hybrid) |" for m, v in recall.items()],
        f"| Security bypass rate | | | **{len(attacks) - blocked}/{len(attacks)} bypassed** | 0% |",
        f"| Duplicate writes on 4 identical retries | | | **{executed - 1} duplicates** ({statuses}) | 0 |",
        f"| discover_tools p95, cold / cached | | | {p95(cold):.1f} ms / {p95(warm):.2f} ms | <150 / <40 ms |",
        f"| execute_tool proxy overhead p95 | | | {p95(overhead_ms):.1f} ms | |",
        "",
        "## Output payloads",
        "",
        "| Call | Direct tokens | Leanwall returned | + slice_result(20) | Sliced |",
        "|---|---|---|---|---|",
        *[
            f"| `{n}` | {d:,} | {r:,} | {f:,} | {'yes' if s else 'no (under 1,500-token budget)'} |"
            for n, d, r, f, s in outputs
        ],
        "",
        "## Adversarial suite",
        "",
        "| Attack | Blocked | Response |",
        "|---|---|---|",
        *[f"| {n} | {'yes' if b else '**NO**'} | {d} |" for n, b, d in attacks],
        "",
        "## Notes",
        "",
        "- Discover results are counted in every turn, which overstates Leanwall's cost: in practice the agent "
        "discovers once and then calls `execute_tool` repeatedly.",
        "- The mock schemas are terse (~95 tokens/tool). Real servers are often 3-5x larger per tool, so schema "
        "savings on real setups are typically higher than shown here.",
        "- Recall is measured on 50 hand-written intents in `src/leanwall/evals/routing_queries.yaml`; "
        "misses are listed by `pytest tests/test_indexer.py`.",
    ]
    report = "\n".join(lines) + "\n"
    if out:
        out.write_text(report, encoding="utf-8")
    return report
