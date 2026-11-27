"""Phase 1 gate: measure what a direct (un-proxied) MCP connection to the mock servers costs."""

from __future__ import annotations

import tempfile
from pathlib import Path

import anyio

from leanwall.demo import demo_config
from leanwall.tokens import count_tokens
from leanwall.upstream import Upstream, result_text_for_llm


async def main() -> None:
    cfg = demo_config(Path(tempfile.mkdtemp(prefix="leanwall-baseline-")))
    async with Upstream(cfg.servers) as up:
        tools = await up.list_tools()
        per_server: dict[str, int] = {}
        for t in tools:
            per_server[t.server_id] = per_server.get(t.server_id, 0) + 1
        schema_tokens = count_tokens([t.to_schema_dict() for t in tools])
        logs = await up.call("devops", "get_logs", {"service": "checkout-api"})
        print(f"servers: {per_server}  errors: {up.errors or 'none'}")
        print(f"tools: {len(tools)}")
        print(f"schema tokens injected per turn (direct): {schema_tokens:,}")
        print(f"raw get_logs output tokens (direct):      {count_tokens(result_text_for_llm(logs)):,}")


if __name__ == "__main__":
    anyio.run(main)
