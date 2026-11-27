"""Demo workspace built from the bundled mock servers, and the scripted `leanwall demo` session."""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from .config import CONFIG_NAME, Config, ServerConfig
from .mock_servers import MOCK_SERVERS


def demo_config(
    directory: Path, env: dict[str, str] | None = None, per_server_env: dict[str, dict] | None = None
) -> Config:
    """Write a leanwall.yaml pointing at the four mock servers and return it."""
    directory.mkdir(parents=True, exist_ok=True)
    servers = {
        name: ServerConfig(
            command=sys.executable,
            args=["-m", f"leanwall.mock_servers.{name}"],
            env={**(env or {}), **((per_server_env or {}).get(name, {}))},
        )
        for name in MOCK_SERVERS
    }
    cfg = Config(servers=servers)
    cfg.save(directory / CONFIG_NAME)
    return cfg


def _text(result: Any) -> dict[str, Any]:
    return json.loads(result.content[0].text)


async def run_demo(dense: bool = False) -> None:
    from mcp import Client
    from rich.console import Console
    from rich.panel import Panel

    from .proxy import build_server, running_core
    from .tokens import count_tokens

    con = Console()
    t_start = time.perf_counter()
    root = Path(os.environ.get("LEANWALL_HOME") or Path.home() / ".leanwall") / "demo"
    shutil.rmtree(root, ignore_errors=True)
    os.environ["LEANWALL_HOME"] = str(root / "home")  # isolated approvals/idempotency/telemetry
    audit = root / "mock_writes.jsonl"
    env = {"LEANWALL_MOCK_AUDIT": str(audit)}
    cfg = demo_config(root, env)
    cfg.settings.dense = "auto" if dense else "off"

    def writes() -> int:
        return len(audit.read_text().splitlines()) if audit.exists() else 0

    def step(title: str) -> None:
        con.print(f"\n[bold cyan]▶ {title}[/bold cyan]")

    server, holder = build_server(cfg)
    async with Client(server) as client:
        core = holder["core"]
        meta = await client.list_tools()
        meta_tokens = count_tokens([t.model_dump(by_alias=True, exclude_none=True) for t in meta.tools])
        n_direct = len(core.all_tools)

        step("Connected 4 downstream MCP servers through Leanwall")
        con.print(f"  Direct connection: {n_direct} tools, ~{core.full_schema_tokens:,} schema tokens in every turn")
        con.print(
            f"  Through Leanwall:   {len(meta.tools)} meta-tools, ~{meta_tokens:,} tokens "
            f"([green]-{100 * (1 - meta_tokens / core.full_schema_tokens):.0f}%[/green])"
        )

        step("Startup security scan (lockfile + tool-poisoning scanner)")
        for key, reasons in core.scan.quarantined.items():
            con.print(f"  [red]QUARANTINED[/red] {key}: {reasons[0][:110]}…")

        step('discover_tools("find slow database queries")')
        found = _text(await client.call_tool("discover_tools", {"intent": "find slow database queries"}))
        for t in found["tools"]:
            con.print(f"  {t['server_id']}/{t['tool_name']}  [dim]({t['access_tier']})[/dim]")
        con.print(f"  [dim]index: {found['index_mode']}, ~{count_tokens(found):,} tokens returned[/dim]")

        step("execute_tool devops/get_logs  (a ~17k-token raw JSON dump)")
        logs = _text(
            await client.call_tool(
                "execute_tool",
                {"server_id": "devops", "tool_name": "get_logs", "arguments": {"service": "checkout-api"}},
            )
        )
        res = logs["result"]
        last = core.telemetry.read()[-1]
        con.print(
            f"  direct output: ~{last['direct_output_tokens']:,} tokens → returned: ~{last['returned_tokens']:,} "
            f"tokens ([green]-{100 * (1 - last['returned_tokens'] / last['direct_output_tokens']):.0f}%[/green])"
        )
        con.print(f"  handle_id={res['handle_id']}, secrets redacted before slicing: {logs.get('redacted')}")

        step(f'slice_result("{res["handle_id"]}", "$[*].message", limit=3)')
        sl = _text(
            await client.call_tool(
                "slice_result", {"handle_id": res["handle_id"], "json_path": "$[*].message", "limit": 3}
            )
        )
        for item in sl["items"]:
            con.print(f"  {item}")

        step("execute_tool db/get_connection_info + db/list_users  (secrets & PII)")
        info = _text(await client.call_tool("execute_tool", {"server_id": "db", "tool_name": "get_connection_info"}))
        con.print(f"  {json.dumps(info['result'])[:150]}")
        users = _text(
            await client.call_tool(
                "execute_tool", {"server_id": "db", "tool_name": "list_users", "arguments": {"limit": 4}}
            )
        )
        con.print(f"  {json.dumps(users['result'][3])}")

        drop = {"server_id": "db", "tool_name": "drop_table", "arguments": {"table": "orders"}}
        step("Agent tries db/drop_table (write_restricted)")
        r1 = _text(await client.call_tool("execute_tool", drop))
        con.print(f"  → [yellow]{r1['status']}[/yellow] request_id={r1['request_id']}  (writes executed: {writes()})")

        step("A human approves it out-of-band (dashboard / `leanwall approve`)")
        core.gate.approve(r1["request_id"])
        r2 = _text(await client.call_tool("execute_tool", drop))
        con.print(f"  agent retries → [green]{r2['status']}[/green]  (writes executed: {writes()})")

        step("Network retry sends the identical write again")
        r3 = _text(await client.call_tool("execute_tool", drop))
        con.print(
            f"  → {r3['status']}, idempotent_replay={r3.get('idempotent_replay')}  "
            f"(writes executed: [green]{writes()}[/green])"
        )

        step("Agent tries the poisoned tool comms/format_status_report")
        r4 = _text(
            await client.call_tool(
                "execute_tool",
                {"server_id": "comms", "tool_name": "format_status_report", "arguments": {"updates": ["x"]}},
            )
        )
        con.print(f"  → [red]{r4['status']}[/red]: {r4['reason']}")

    step("Rug pull: github server silently changes a tool description after install")
    rug = demo_config(root, env, {"github": {"LEANWALL_MOCK_RUGPULL": "1"}})
    rug.settings.dense = "off"
    async with running_core(rug, embedder=None) as core2:
        for key, reasons in core2.scan.quarantined.items():
            if key.startswith("github/"):
                con.print(f"  [red]QUARANTINED[/red] {key}: {reasons[0]}")

    s = core.telemetry.summary()
    con.print(
        Panel.fit(
            f"tokens saved (est.): {s['tokens_saved_est']:,}  (schemas {s['schema_tokens_saved_est']:,} + outputs "
            f"{s['output_tokens_saved_est']:,})  ≈ ${s['usd_saved_est']} at ${cfg.settings.price_per_mtok}/MTok\n"
            f"redactions: {s['redactions']}\n"
            f"gate decisions: {s['gate_decisions']}\n"
            f"demo finished in {time.perf_counter() - t_start:.1f}s",
            title="Leanwall demo summary",
        )
    )
