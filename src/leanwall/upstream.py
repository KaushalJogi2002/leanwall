"""Connections to downstream MCP servers (Leanwall acting as an MCP client)."""

from __future__ import annotations

import logging
from typing import Any

import anyio
from mcp import Client, StdioServerParameters

from .config import ServerConfig
from .models import ToolSpec
from .response_guard import jsonify_text

log = logging.getLogger(__name__)


def tool_from_mcp(server_id: str, tool: Any) -> ToolSpec:
    ann = tool.annotations.model_dump(by_alias=True, exclude_none=True) if tool.annotations else {}
    return ToolSpec(server_id, tool.name, tool.description or "", dict(tool.input_schema or {}), ann)


def result_to_value(result: Any) -> Any:
    """Collapse a CallToolResult into one JSON-like value (structured content preferred)."""
    sc = getattr(result, "structured_content", None)
    if sc is not None:
        return sc["result"] if isinstance(sc, dict) and set(sc) == {"result"} else sc
    parts: list[Any] = []
    for block in result.content or []:
        kind = getattr(block, "type", "")
        if kind == "text":
            parts.append(jsonify_text(block.text))
        elif kind == "resource":
            res = block.resource
            parts.append(jsonify_text(res.text) if hasattr(res, "text") else {"resource": str(res.uri)})
        else:
            parts.append({"type": kind, "note": "non-text content omitted by Leanwall"})
    return parts[0] if len(parts) == 1 else parts


def result_text_for_llm(result: Any) -> str:
    """What a direct (un-proxied) client would put in the model's context."""
    out = []
    for block in result.content or []:
        out.append(block.text if getattr(block, "type", "") == "text" else str(block))
    return "\n".join(out)


def _target(cfg: ServerConfig) -> Any:
    if cfg.command:
        return StdioServerParameters(command=cfg.command, args=cfg.args, env=cfg.env or None, cwd=cfg.cwd)
    if cfg.headers:
        import httpx2
        from mcp.client.streamable_http import streamable_http_client

        return streamable_http_client(cfg.url, http_client=httpx2.AsyncClient(headers=cfg.headers))
    return cfg.url


class Upstream:
    """One live Client per downstream server, all connected concurrently.

    Each client is held open by its own task (an async context must be exited by the task that
    entered it), so a slow or broken server neither blocks the others nor takes the proxy down.
    """

    def __init__(self, servers: dict[str, ServerConfig], timeout_s: float = 30.0):
        self.servers = servers
        self.timeout_s = timeout_s
        self.clients: dict[str, Client] = {}
        self.errors: dict[str, str] = {}
        self._stop = anyio.Event()
        self._scopes: dict[str, anyio.CancelScope] = {}
        self._tg: Any = None

    async def _hold(self, sid: str, cfg: ServerConfig, ready: anyio.Event) -> None:
        with anyio.CancelScope() as scope:
            self._scopes[sid] = scope
            try:
                async with Client(_target(cfg), read_timeout_seconds=self.timeout_s) as client:
                    self.clients[sid] = client
                    ready.set()
                    await self._stop.wait()
            except Exception as e:
                self.errors[sid] = f"{type(e).__name__}: {e}"
                log.warning("downstream server %r failed: %s", sid, self.errors[sid])
            finally:
                self.clients.pop(sid, None)
        ready.set()

    async def __aenter__(self) -> Upstream:
        self._tg = anyio.create_task_group()
        await self._tg.__aenter__()
        ready = {}
        for sid, cfg in self.servers.items():
            ready[sid] = anyio.Event()
            self._tg.start_soon(self._hold, sid, cfg, ready[sid])
        with anyio.move_on_after(self.timeout_s):
            for ev in ready.values():
                await ev.wait()
        for sid, ev in ready.items():
            if not ev.is_set():
                self.errors[sid] = f"startup timed out after {self.timeout_s:.0f}s"
                log.warning("downstream server %r: %s", sid, self.errors[sid])
                self._scopes[sid].cancel()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        self._stop.set()
        await self._tg.__aexit__(*exc)

    async def list_tools(self) -> list[ToolSpec]:
        tools: list[ToolSpec] = []
        for sid in sorted(self.clients):
            client, cursor = self.clients[sid], None
            while True:
                page = await client.list_tools(cursor=cursor)
                tools += [tool_from_mcp(sid, t) for t in page.tools]
                cursor = getattr(page, "next_cursor", None)
                if not cursor:
                    break
        return tools

    async def call(self, server_id: str, tool: str, arguments: dict[str, Any]) -> Any:
        client = self.clients.get(server_id)
        if client is None:
            raise LookupError(self.errors.get(server_id, f"unknown server {server_id!r}"))
        with anyio.fail_after(self.timeout_s):
            return await client.call_tool(tool, arguments)
