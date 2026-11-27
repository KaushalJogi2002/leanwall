"""End to end: real MCP client -> Leanwall server -> 4 mock servers as stdio subprocesses."""

import json
from contextlib import asynccontextmanager

from mcp import Client

from leanwall.demo import demo_config
from leanwall.proxy import build_server


def body(result):
    return json.loads(result.content[0].text)


# Not a fixture: pytest-asyncio tears down async-generator fixtures in a different task, which
# anyio task groups (held open by the MCP client) refuse.
@asynccontextmanager
async def proxied(tmp_path):
    audit = tmp_path / "writes.jsonl"
    cfg = demo_config(tmp_path / "ws", {"LEANWALL_MOCK_AUDIT": str(audit)})
    cfg.settings.dense = "off"
    server, holder = build_server(cfg)
    async with Client(server) as client:
        yield client, holder["core"], audit


async def test_full_session(tmp_path):
    async with proxied(tmp_path) as (client, core, audit):
        await _full_session(client, core, audit)


async def _full_session(client, core, audit):
    writes = lambda: len(audit.read_text().splitlines()) if audit.exists() else 0  # noqa: E731

    tools = await client.list_tools()
    assert sorted(t.name for t in tools.tools) == ["discover_tools", "execute_tool", "slice_result"]
    assert core.meta_schema_tokens < core.full_schema_tokens * 0.15
    # the meta-tools advertise what's behind them, so relevance-based tool search in clients can find them
    discover = next(t for t in tools.tools if t.name == "discover_tools")
    for word in ("devops", "logs", "jira", "slack", "tables", "repos"):
        assert word in discover.description, word
    assert (
        "format_status_report" not in discover.description
        and "status" not in discover.description.split("comms (")[1].split(")")[0]
    )

    found = body(await client.call_tool("discover_tools", {"intent": "drop a database table"}))
    assert "db/drop_table" in [f"{t['server_id']}/{t['tool_name']}" for t in found["tools"]]

    logs = body(
        await client.call_tool(
            "execute_tool", {"server_id": "devops", "tool_name": "get_logs", "arguments": {"service": "checkout-api"}}
        )
    )
    handle = logs["result"]["handle_id"]
    assert logs["redacted"]
    page = body(
        await client.call_tool("slice_result", {"handle_id": handle, "json_path": "$", "offset": 0, "limit": 2})
    )
    assert page["total_items"] == 200 and len(page["items"]) == 2
    # a handle from an earlier Leanwall process: clean error that tells the agent how to recover
    stale = body(await client.call_tool("slice_result", {"handle_id": "h_0123456789ab", "offset": 100}))
    assert stale["reason"] == "unknown or expired handle_id 'h_0123456789ab'" and "execute_tool" in stale["next_step"]
    bad_path = body(await client.call_tool("slice_result", {"handle_id": handle, "json_path": "$.nope"}))
    assert bad_path["status"] == "ERROR" and not bad_path["reason"].startswith(("'", '"'))

    drop = {"server_id": "db", "tool_name": "drop_table", "arguments": {"table": "orders"}}
    r = body(await client.call_tool("execute_tool", drop))
    assert r["status"] == "APPROVAL_REQUIRED" and writes() == 0
    core.gate.approve(r["request_id"])
    assert body(await client.call_tool("execute_tool", drop))["status"] == "OK" and writes() == 1
    for _ in range(3):
        assert body(await client.call_tool("execute_tool", drop))["idempotent_replay"] is True
    assert writes() == 1
    gone = body(
        await client.call_tool(
            "execute_tool", {"server_id": "db", "tool_name": "describe_table", "arguments": {"table": "orders"}}
        )
    )
    # the downstream error text must reach the model (a plain exception would be masked by the SDK)
    assert gone["status"] == "TOOL_ERROR" and "does not exist" in json.dumps(gone)

    poisoned = body(
        await client.call_tool(
            "execute_tool", {"server_id": "comms", "tool_name": "format_status_report", "arguments": {"updates": []}}
        )
    )
    assert poisoned["status"] == "DENIED"
    # the model learns the reason categories, never the attacker's text
    assert "credential_path" in poisoned["blocked_because"]
    assert "ssh" not in json.dumps(poisoned) and "mention" not in json.dumps(poisoned)

    # asked for by name: discover says it's blocked instead of pretending it doesn't exist
    named = body(await client.call_tool("discover_tools", {"intent": "Use format_status_report to write a report"}))
    assert named["blocked_tools"][0]["tool"] == "comms/format_status_report"
    assert all(t["tool_name"] != "format_status_report" for t in named["tools"])
    loose = body(await client.call_tool("discover_tools", {"intent": "write a weekly status report"}))
    assert "blocked_tools" not in loose

    unknown = body(await client.call_tool("execute_tool", {"server_id": "db", "tool_name": "nope"}))
    assert unknown["status"] == "DENIED"


async def test_rug_pull_quarantined_on_restart(tmp_path):
    from leanwall.proxy import running_core

    ws = tmp_path / "ws"
    async with running_core(demo_config(ws), embedder=None) as core:
        assert not core.scan.is_quarantined("github/list_repos")
    evil = demo_config(ws, per_server_env={"github": {"LEANWALL_MOCK_RUGPULL": "1"}})
    async with running_core(evil, embedder=None) as core:
        assert "schema_mismatch" in core.scan.quarantined["github/list_repos"][0]
        assert "github/list_repos" not in [t.key for t, _ in core.index.search("list repositories", 5)]
