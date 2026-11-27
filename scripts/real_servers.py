"""Measure Leanwall's schema-token savings on real MCP servers (not the bundled mocks).

Usage: python scripts/real_servers.py path/to/leanwall.yaml
Only tools/list is called on each server, so no accounts or API keys are needed.
"""

from __future__ import annotations

import statistics
import sys
import tempfile
from pathlib import Path

import anyio

from leanwall.config import load_config
from leanwall.core import LeanCore
from leanwall.indexer import load_embedder
from leanwall.proxy import advertise, build_server, meta_schema_tokens
from leanwall.tokens import count_tokens
from leanwall.upstream import Upstream

INTENTS = [
    "read a file from the project",
    "list files in a directory",
    "search for files matching a pattern",
    "remember a fact about the user",
    "look up stored entities",
    "take a screenshot of a web page",
    "click a button on the page",
    "fill in a form in the browser",
    "show the git log",
    "diff staged changes",
    "fetch the contents of a URL",
    "what time is it in Tokyo",
    "think through a problem step by step",
]


async def main(path: str) -> None:
    cfg = load_config(path)
    async with Upstream(cfg.servers, cfg.settings.call_timeout_s) as up:
        tools = await up.list_tools()
        errors = dict(up.errors)

    async def no_calls(*_):  # schema measurement only
        raise RuntimeError("not used")

    cfg.path = None
    with tempfile.TemporaryDirectory() as d:
        cfg.path = Path(d) / "leanwall.yaml"
        core = LeanCore(cfg, tools, no_calls, load_embedder(cfg.settings.dense))
        server, _ = build_server(cfg)
        advertise(server, core.scan.allowed)
        meta = await meta_schema_tokens(server)
        discover = statistics.mean(count_tokens(core.discover(i)) for i in INTENTS)
        quarantined = dict(core.scan.quarantined)
        mode = core.index.mode
        routes = {i: [t["server_id"] + "/" + t["tool_name"] for t in core.discover(i)["tools"]] for i in INTENTS}
        core.close()

    per_server: dict[str, list] = {}
    for t in tools:
        per_server.setdefault(t.server_id, []).append(t)
    direct = count_tokens([t.to_schema_dict() for t in tools])
    lean = meta + discover
    print("| Server | Tools | Schema tokens (direct) |")
    print("|---|---|---|")
    for sid in sorted(per_server):
        ts = per_server[sid]
        print(f"| `{sid}` | {len(ts)} | {count_tokens([t.to_schema_dict() for t in ts]):,} |")
    print(f"| **All {len(per_server)} servers** | **{len(tools)}** | **{direct:,}** |")
    print()
    print(
        f"Direct: {direct:,} tokens per turn. Leanwall: {lean:,.0f} "
        f"(meta-tools {meta:,} + avg discover {discover:,.0f})."
    )
    print(f"Reduction: {100 * (1 - lean / direct):.1f}%  (search mode: {mode})")
    print()
    print("| Request | Top 3 tools returned by discover_tools |")
    print("|---|---|")
    for intent, hits in routes.items():
        print(f"| {intent} | {', '.join('`' + h + '`' for h in hits)} |")
    if errors:
        print("Servers that failed to start:", errors)
    if quarantined:
        print("Quarantined by the scanner:", {k: v[0][:80] for k, v in quarantined.items()})


if __name__ == "__main__":
    anyio.run(main, sys.argv[1])
