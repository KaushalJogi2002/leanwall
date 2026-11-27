from __future__ import annotations

import anyio
import pytest
from mcp import Client

from leanwall.benchmark import load_queries
from leanwall.mock_servers import comms, db, devops, github
from leanwall.models import ToolSpec
from leanwall.upstream import tool_from_mcp


async def _mock_tools() -> list[ToolSpec]:
    tools: list[ToolSpec] = []
    for sid, mod in (("devops", devops), ("db", db), ("github", github), ("comms", comms)):
        async with Client(mod.server) as c:
            tools += [tool_from_mcp(sid, t) for t in (await c.list_tools()).tools]
    return tools


@pytest.fixture(scope="session")
def mock_tools() -> list[ToolSpec]:
    """All 49 mock tools, listed in-process (no subprocesses)."""
    return anyio.run(_mock_tools)


@pytest.fixture(scope="session")
def routing_queries() -> list[dict]:
    return load_queries()


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("LEANWALL_HOME", str(tmp_path / "home"))
    return tmp_path
