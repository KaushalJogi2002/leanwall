"""leanwall command-line interface."""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path
from typing import Any

import anyio
import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import Config, leanwall_home, load_config

app = typer.Typer(
    add_completion=False, no_args_is_help=True, help="Local-first MCP firewall and token-compression proxy."
)
console = Console()
err = Console(stderr=True)

ConfigOpt = typer.Option(
    None, "--config", "-c", help="Path to leanwall.yaml (default: ./leanwall.yaml or ~/.leanwall/)."
)


def _setup_logging(level: int = logging.WARNING) -> None:
    # stderr only: in stdio mode, stdout belongs to the MCP protocol
    logging.basicConfig(level=level, stream=sys.stderr, format="leanwall %(levelname)s %(message)s")


def _load(config: Path | None) -> Config:
    try:
        return load_config(config)
    except FileNotFoundError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from None


@app.command()
def version() -> None:
    """Print the Leanwall version."""
    console.print(__version__)


@app.command()
def serve(
    config: Path | None = ConfigOpt,
    transport: str = typer.Option("stdio", help="stdio | http"),
    port: int | None = typer.Option(None, help="HTTP port (default: settings.http_port, 8788)."),
    dashboard: bool = typer.Option(True, help="Also host the approval dashboard if its port is free."),
) -> None:
    """Run the Leanwall MCP server in front of every configured downstream server."""
    _setup_logging()
    from .proxy import build_server

    cfg = _load(config)
    if transport not in ("stdio", "http"):
        err.print("[red]--transport must be stdio or http[/red]")
        raise typer.Exit(2)
    if dashboard:
        from .dashboard import start_in_background

        s = cfg.settings
        if start_in_background(s.dashboard_port, s.approval_ttl_s):
            logging.getLogger("leanwall").warning("dashboard: http://127.0.0.1:%d", s.dashboard_port)
    server, _ = build_server(cfg)
    if transport == "stdio":
        server.run("stdio")
    else:
        server.run("streamable-http", host="127.0.0.1", port=port or cfg.settings.http_port)


@app.command(name="dashboard")
def dashboard_cmd(port: int = typer.Option(8787, help="Port to listen on (127.0.0.1 only).")) -> None:
    """Run the local token-savings and write-approval dashboard."""
    from .dashboard import run_dashboard

    console.print(f"Leanwall dashboard: http://127.0.0.1:{port}")
    run_dashboard(port)


async def _list_tools(cfg: Config):
    from .upstream import Upstream

    async with Upstream(cfg.servers, cfg.settings.call_timeout_s) as up:
        return await up.list_tools(), dict(up.errors)


def _print_scan(result: Any, title: str) -> None:
    table = Table(title=title, show_lines=False)
    table.add_column("tool")
    table.add_column("status")
    table.add_column("reason", overflow="fold")
    for t in result.allowed:
        table.add_row(t.key, "[green]ok[/green]", "")
    for key, reasons in result.quarantined.items():
        table.add_row(key, "[red]quarantined[/red]", "\n".join(reasons))
    console.print(table)


@app.command()
def scan(config: Path | None = ConfigOpt) -> None:
    """Check live downstream tools against leanwall.lock and the poisoning scanner (read-only)."""
    _setup_logging()
    from .scanner import Lockfile
    from .scanner import scan as run_scan

    cfg = _load(config)
    tools, errors = anyio.run(_list_tools, cfg)
    lock = Lockfile.load(cfg.lock_path)
    if lock is None:
        console.print("[yellow]No leanwall.lock yet; showing the poisoning scan only. Run `leanwall lock`.[/yellow]")
    result = run_scan(tools, lock, cfg.scanner.allow)
    _print_scan(result, f"{len(result.allowed)} ok, {len(result.quarantined)} quarantined")
    for sid, e in errors.items():
        console.print(f"[red]server {sid} unavailable:[/red] {e}")
    if result.quarantined:
        raise typer.Exit(1) from None


@app.command()
def lock(
    config: Path | None = ConfigOpt,
    accept: list[str] = typer.Option([], "--accept", help="Re-pin a changed tool (server/tool) after reviewing it."),
) -> None:
    """Pin the SHA-256 of every clean tool schema into leanwall.lock; write policies.yaml if missing."""
    _setup_logging()
    _do_lock(_load(config), accept)


def _do_lock(cfg: Config, accept: list[str]) -> list:
    from .policy_gate import Policies
    from .scanner import Lockfile, pin, schema_hash

    tools, errors = anyio.run(_list_tools, cfg)
    for sid, e in errors.items():
        console.print(f"[red]server {sid} unavailable, its tools were not pinned:[/red] {e}")
    old = Lockfile.load(cfg.lock_path)
    if old:
        for key in accept:
            old.tools.pop(key, None)
    new, result = pin(tools, cfg.lock_path, cfg.scanner.allow, keep=old)
    changed = [t.key for t in result.allowed if new.tools.get(t.key) != schema_hash(t)]
    _print_scan(result, f"leanwall.lock: {len(new.tools)} pinned, {len(result.quarantined)} refused")
    if changed:
        console.print(
            f"[yellow]{len(changed)} pinned tool(s) changed since they were locked and stay quarantined:[/yellow] "
            + ", ".join(changed)
            + "\nReview them, then: leanwall lock "
            + " ".join(f"--accept {k}" for k in changed)
        )
    policies_new = not cfg.policies_path.exists()
    existing = None if policies_new else Policies.load(cfg.policies_path)
    Policies.generate(tools, cfg.policies_path, existing)
    console.print(f"wrote {cfg.lock_path}")
    console.print(f"{'wrote' if policies_new else 'updated'} {cfg.policies_path} (review the '# review' lines)")
    return tools


@app.command()
def wrap(
    client: str = typer.Option(..., "--from", help="claude | cursor | claude-code | path to an mcpServers JSON file"),
    config: Path | None = typer.Option(None, "--config", "-c", help="Where to write leanwall.yaml."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show the plan without changing anything."),
) -> None:
    """Move a client's MCP servers behind Leanwall (backs up the original config)."""
    _setup_logging()
    from .proxy import advertise, build_server, meta_schema_tokens
    from .tokens import count_tokens
    from .wrap import apply_wrap, client_config_path, default_lean_config, plan_wrap

    client_file = client_config_path(client)
    lean_path = (config or default_lean_config()).expanduser().resolve()
    try:
        plan = plan_wrap(client_file, lean_path)
    except (FileNotFoundError, ValueError) as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from None

    table = Table(title=f"Wrapping {client_file}")
    table.add_column("server")
    table.add_column("action")
    for sid, sc in plan["converted"].items():
        table.add_row(sid, f"[green]move behind Leanwall[/green] ({'stdio' if sc.command else 'http'})")
    for name, why in plan["skipped"].items():
        table.add_row(name, f"[yellow]left as is[/yellow]: {why}")
    console.print(table)
    if dry_run:
        console.print("[dim]--dry-run: nothing changed. New client config would be:[/dim]")
        console.print_json(data=plan["new_client"])
        return

    backup = apply_wrap(client_file, plan, lean_path)
    console.print(f"backed up original config to {backup}")
    console.print(f"wrote {lean_path}")
    cfg = _load(lean_path)
    tools = _do_lock(cfg, [])
    server, _ = build_server(cfg)
    advertise(server, tools)
    before = count_tokens([t.to_schema_dict() for t in tools])
    after = anyio.run(meta_schema_tokens, server)
    if before:
        console.print(
            f"\n[bold]Schema tokens per turn: ~{before:,} → ~{after:,} "
            f"([green]-{100 * (1 - after / before):.0f}%[/green])[/bold] across {len(tools)} tools (estimate)"
        )
    console.print(f"Restart your client to load Leanwall. Undo any time with: leanwall unwrap --from {client}")


@app.command()
def unwrap(client: str = typer.Option(..., "--from", help="claude | cursor | claude-code | path")) -> None:
    """Restore the client config that `leanwall wrap` backed up."""
    from .wrap import client_config_path
    from .wrap import unwrap as do_unwrap

    client_file = client_config_path(client)
    try:
        backup = do_unwrap(client_file)
    except FileNotFoundError as e:
        err.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from None
    console.print(f"restored {client_file} from {backup}. Restart your client.")


def _gate():
    from .policy_gate import Policies, PolicyGate, load_or_create_secret
    from .state import StateDB

    home = leanwall_home()
    return PolicyGate(Policies({}), StateDB(home / "state.db"), load_or_create_secret(home / "secret"))


@app.command()
def pending() -> None:
    """List write requests waiting for human approval."""
    gate = _gate()
    rows = [a for a in gate.state.list_approvals("pending") if not a.expired]
    if not rows:
        console.print("No pending approvals.")
        return
    table = Table(title="Pending approvals")
    for col in ("request_id", "tool", "arguments", "age"):
        table.add_column(col, overflow="fold")
    for a in rows:
        table.add_row(
            a.request_id, f"{a.server_id}/{a.tool}", json.dumps(a.args), f"{int(time.time() - a.created_at)}s"
        )
    console.print(table)


@app.command()
def approve(request_id: str) -> None:
    """Approve a pending write (you are the human in the loop)."""
    gate = _gate()
    a = gate.state.get_approval(request_id)
    if a is None:
        err.print(f"[red]No such request {request_id}[/red]")
        raise typer.Exit(1) from None
    console.print(f"Approving [bold]{a.server_id}/{a.tool}[/bold] with arguments:\n{json.dumps(a.args, indent=2)}")
    token = gate.approve(request_id)
    if token is None:
        err.print(f"[red]{request_id} is not pending (status: {a.status}{', expired' if a.expired else ''})[/red]")
        raise typer.Exit(1) from None
    console.print("[green]Approved.[/green] Tell the agent to retry; it will run once, with exactly these arguments.")
    console.print(f"approval_token (optional, for clients that pass it explicitly): {token}")


@app.command()
def deny(request_id: str) -> None:
    """Deny a pending write."""
    if not _gate().deny(request_id):
        err.print(f"[red]{request_id} is not pending[/red]")
        raise typer.Exit(1) from None
    console.print("[yellow]Denied.[/yellow]")


@app.command()
def stats(hours: float = typer.Option(24 * 30, help="Look-back window in hours.")) -> None:
    """Show estimated token savings, redactions and gate decisions."""
    from .telemetry import Telemetry

    s = Telemetry(leanwall_home() / "telemetry.jsonl").summary(time.time() - hours * 3600)
    console.print_json(data=s)


@app.command()
def benchmark(
    out: Path = typer.Option(Path("BENCHMARK.md"), "--out", "-o", help="Where to write the Markdown report."),
    dense: bool = typer.Option(True, help="Include dense and hybrid retrieval (needs leanwall[dense])."),
) -> None:
    """Measure token savings, routing recall, security bypasses and latency on the mock servers."""
    _setup_logging(logging.ERROR)
    from .benchmark import run_benchmark

    if dense:
        try:
            import fastembed  # noqa: F401
        except ImportError:
            err.print("[yellow]fastembed not installed; running BM25 only (pip install 'leanwall[dense]')[/yellow]")
            dense = False
    report = anyio.run(run_benchmark, dense, out)
    console.print(report)
    console.print(f"wrote {out}")


@app.command()
def demo(
    dense: bool = typer.Option(False, help="Also load the dense embedding model (needs leanwall[dense])."),
) -> None:
    """Run a scripted agent session against the bundled mock servers."""
    _setup_logging(logging.ERROR)
    from .demo import run_demo

    anyio.run(run_demo, dense)


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
