"""The Leanwall MCP server: three meta-tools in front of every downstream server."""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.mcpserver import MCPServer

from .config import Config
from .core import LeanCore
from .indexer import load_embedder
from .models import ToolSpec
from .policy_gate import _READ_VERBS, _WRITE_VERBS, _words
from .tokens import count_tokens
from .upstream import Upstream, result_text_for_llm, result_to_value

log = logging.getLogger(__name__)

INSTRUCTIONS = (
    "This server proxies many tools. Call discover_tools with what you want to do, then execute_tool with a "
    "returned server_id/tool_name. Writes may need human approval. Large results come back as a handle_id "
    "for slice_result."
)


DISCOVER_DESCRIPTION = (
    "Find the downstream tools for a task (plain-language intent). Returns server_id, tool_name, access_tier and "
    "input_schema for the top_k matches. Call before execute_tool."
)
_SUMMARY_WORDS_PER_SERVER = 8
_FILLER = {"db", "pg", "info", "by", "to", "for", "of", "the", "a", "all", "my", "on"}


def _stem(word: str) -> str:
    return word[:-3] + "y" if word.endswith("ies") else word[:-1] if word.endswith("s") and len(word) > 3 else word


def capability_summary(tools: list[ToolSpec]) -> str:
    """One line per server naming what its tools are about, e.g. `devops (service, logs, deployment)`.

    Leanwall hides the real tool schemas, so without this the client sees only three generic meta-tools.
    Clients that pick tools by relevance (Claude Desktop's tool search) then never select them for
    "check the logs" or "drop that table". Built from tool names (verbs removed), so it costs ~100 tokens.
    """
    per_server: dict[str, Counter] = {}
    first_form: dict[str, str] = {}
    for t in tools:
        words = [w for w in _words(t.name) if w not in _WRITE_VERBS | _READ_VERBS | _FILLER and w != t.server_id]
        for w in words:
            first_form.setdefault(_stem(w), w)
        per_server.setdefault(t.server_id, Counter()).update(_stem(w) for w in words)
    parts = []
    for sid in sorted(per_server):
        top = [first_form[s] for s, _ in per_server[sid].most_common(_SUMMARY_WORDS_PER_SERVER)]
        parts.append(f"{sid} ({', '.join(top)})" if top else sid)
    return "; ".join(parts)


def advertise(server: MCPServer, tools: list[ToolSpec]) -> str:
    """Put the connected-capability summary into the discover_tools description and server instructions."""
    summary = capability_summary(tools)
    if not summary:
        return ""
    tool = server._tool_manager.get_tool("discover_tools")  # SDK keeps descriptions on mutable models
    tool.description = f"{DISCOVER_DESCRIPTION} Connected servers: {summary}."
    server._lowlevel_server.instructions = f"{INSTRUCTIONS} Connected servers: {summary}."
    return summary


def _dump(value: Any) -> str:
    # compact JSON: the SDK's default pretty-printing costs ~30% more tokens
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)


async def meta_schema_tokens(server: MCPServer) -> int:
    return count_tokens([t.model_dump(by_alias=True, exclude_none=True) for t in await server.list_tools()])


@asynccontextmanager
async def running_core(config: Config, embedder: Any = "auto") -> AsyncIterator[LeanCore]:
    """Connect every downstream server and build a LeanCore over them."""
    async with Upstream(config.servers, config.settings.call_timeout_s) as upstream:
        tools = await upstream.list_tools()

        async def call(server_id: str, tool: str, args: dict[str, Any]) -> tuple[Any, str, bool]:
            r = await upstream.call(server_id, tool, args)
            return result_to_value(r), result_text_for_llm(r), bool(r.is_error)

        if embedder == "auto":
            embedder = load_embedder(config.settings.dense)
        core = LeanCore(config, tools, call, embedder)
        core.upstream_errors = dict(upstream.errors)
        try:
            yield core
        finally:
            core.close()


def build_server(config: Config) -> tuple[MCPServer, dict[str, LeanCore]]:
    holder: dict[str, LeanCore] = {}

    @asynccontextmanager
    async def lifespan(app: MCPServer) -> AsyncIterator[dict]:
        async with running_core(config) as core:
            advertise(app, core.scan.allowed)  # before any client lists tools
            core.meta_schema_tokens = await meta_schema_tokens(app)
            for sid, err in core.upstream_errors.items():
                log.warning("server %s unavailable: %s", sid, err)
            log.warning(
                "Leanwall ready: %d tools (%d quarantined), index=%s, schema tokens/turn ~%d -> ~%d",
                len(core.scan.allowed),
                len(core.scan.quarantined),
                core.index.mode,
                core.full_schema_tokens,
                core.meta_schema_tokens,
            )
            holder["core"] = core
            yield {}

    server = MCPServer("leanwall", instructions=INSTRUCTIONS, lifespan=lifespan, log_level="WARNING")

    @server.tool(structured_output=False, description=DISCOVER_DESCRIPTION)
    async def discover_tools(intent: str, top_k: int = 3, server_filter: str | None = None) -> str:
        return _dump(holder["core"].discover(intent, top_k, server_filter))

    @server.tool(structured_output=False)
    async def execute_tool(
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        approval_token: str | None = None,
    ) -> str:
        """Run a tool returned by discover_tools. write_restricted tools return APPROVAL_REQUIRED until a human
        approves; then retry with identical arguments. Large results return a handle_id for slice_result."""
        core = holder["core"]
        return _dump(await core.execute(server_id, tool_name, arguments, idempotency_key, approval_token))

    @server.tool(structured_output=False)
    async def slice_result(handle_id: str, json_path: str | None = None, offset: int = 0, limit: int = 20) -> str:
        """Read part of a large result. json_path like $.rows, $.rows[0].name or $.rows[*].id; offset/limit page
        through arrays."""
        return _dump(holder["core"].slice(handle_id, json_path, offset, limit))

    return server, holder
