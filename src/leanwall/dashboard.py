"""Local dashboard on 127.0.0.1:8787: token savings and human write approvals.

Threat model: the approval page is the only thing standing between a prompt-injected agent and a
destructive write, so it must not be drivable by anything except the human at this machine.

- Bound to 127.0.0.1 only.
- Host header must be localhost/127.0.0.1 (blocks DNS rebinding).
- State-changing POSTs need a per-process CSRF token and a same-origin Origin/Referer (blocks a
  malicious web page from auto-submitting an approval).
- Every value shown is HTML-escaped: tool arguments are attacker-controlled (they come from the LLM).
"""

from __future__ import annotations

import html
import json
import secrets
import socket
import threading
import time
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from .config import leanwall_home
from .policy_gate import Policies, PolicyGate, load_or_create_secret
from .state import Approval, StateDB
from .telemetry import Telemetry

_CSS = """
:root{--bg:#f7f7f5;--fg:#1d1d1b;--muted:#6b6b66;--card:#fff;--line:#e4e4df;--ok:#1f7a4d;--warn:#a15c00;--bad:#b42318;--link:#1f5fbf}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--fg:#ececea;--muted:#9a9a94;--card:#1f1f1d;--line:#33332f;
--ok:#4cc38a;--warn:#f0a43a;--bad:#ff7a6b;--link:#8ab4f8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:960px;margin:0 auto;padding:24px 16px}h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 8px}
a{color:var(--link)}.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.big{font-size:24px;font-weight:600;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
td,th{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{font-size:13px;color:var(--muted)}
pre{margin:0;white-space:pre-wrap;word-break:break-word;font:13px/1.4 ui-monospace,monospace;max-height:220px;overflow:auto}
button{font:inherit;border-radius:8px;padding:6px 14px;border:1px solid var(--line);cursor:pointer;background:var(--card);color:var(--fg)}
.approve{background:var(--ok);border-color:var(--ok);color:#fff}.deny{color:var(--bad)}
form{display:inline}.tag{font-size:12px;padding:2px 8px;border-radius:99px;border:1px solid var(--line)}
.pending{color:var(--warn)}.approved,.consumed{color:var(--ok)}.denied{color:var(--bad)}
"""


def _page(title: str, body: str, refresh: bool = False) -> HTMLResponse:
    meta = '<meta http-equiv="refresh" content="5">' if refresh else ""
    return HTMLResponse(
        f"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
        f"{meta}<title>{html.escape(title)}</title><style>{_CSS}</style></head><body><main>{body}</main></body></html>",
        headers={
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
            "form-action 'self'; frame-ancestors 'none'",
        },
    )


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


class Dashboard:
    def __init__(self, port: int = 8787, approval_ttl_s: int = 900):
        home = leanwall_home()
        self.port = port
        self.state = StateDB(home / "state.db")
        self.gate = PolicyGate(Policies({}), self.state, load_or_create_secret(home / "secret"), approval_ttl_s)
        self.telemetry = Telemetry(home / "telemetry.jsonl")
        self.csrf = secrets.token_urlsafe(24)
        self.app = Starlette(
            routes=[
                Route("/", self.index),
                Route("/approvals/{rid}", self.approval_page),
                Route("/approvals/{rid}/{action}", self.decide, methods=["POST"]),
                Route("/api/stats", self.api_stats),
                Route("/api/pending", self.api_pending),
            ],
            middleware=[Middleware(_HostGuard, port=port)],
        )

    # --- views -------------------------------------------------------------------------------

    def _approval_rows(self, approvals: list[Approval], actions: bool) -> str:
        if not approvals:
            return "<p class=muted>Nothing here.</p>"
        rows = []
        for a in approvals:
            status = "expired" if a.status == "pending" and a.expired else a.status
            buttons = ""
            if actions and status == "pending":
                buttons = (
                    f"<form method=post action='/approvals/{_e(a.request_id)}/approve'>"
                    f"<input type=hidden name=csrf value='{self.csrf}'><button class=approve>Approve</button></form> "
                    f"<form method=post action='/approvals/{_e(a.request_id)}/deny'>"
                    f"<input type=hidden name=csrf value='{self.csrf}'><button class=deny>Deny</button></form>"
                )
            rows.append(
                f"<tr><td><a href='/approvals/{_e(a.request_id)}'>{_e(a.request_id)}</a><br>"
                f"<span class=muted>{int(time.time() - a.created_at)}s ago</span></td>"
                f"<td><b>{_e(a.server_id)}/{_e(a.tool)}</b><pre>{_e(json.dumps(a.args, indent=2))}</pre></td>"
                f"<td><span class='tag {_e(status)}'>{_e(status)}</span></td><td>{buttons}</td></tr>"
            )
        return "<table><tr><th>request</th><th>write</th><th>status</th><th></th></tr>" + "".join(rows) + "</table>"

    async def index(self, request: Request) -> Response:
        s = self.telemetry.summary()
        pending = [a for a in self.state.list_approvals("pending") if not a.expired]
        recent = [a for a in self.state.list_approvals(limit=15) if a.status != "pending"]
        cards = [
            ("Tokens saved (est.)", f"{s['tokens_saved_est']:,}"),
            ("≈ USD saved", f"${s['usd_saved_est']}"),
            ("Schema tokens saved", f"{s['schema_tokens_saved_est']:,}"),
            ("Output tokens saved", f"{s['output_tokens_saved_est']:,}"),
            ("Redactions", f"{sum(s['redactions'].values()):,}"),
            ("Proxied calls", f"{s['calls']:,}"),
        ]
        body = (
            "<h1>Leanwall</h1><p class=muted>Local MCP firewall · refreshes every 5s · token counts are estimates</p>"
            "<div class=grid>"
            + "".join(
                f"<div class=card><div class=muted>{_e(k)}</div><div class=big>{_e(v)}</div></div>" for k, v in cards
            )
            + "</div>"
            f"<h2>Pending approvals ({len(pending)})</h2>{self._approval_rows(pending, True)}"
            f"<h2>Recent decisions</h2>{self._approval_rows(recent, False)}"
            f"<h2>Gate decisions</h2><pre class=card>{_e(json.dumps(s['gate_decisions'], indent=2))}</pre>"
            f"<h2>Redactions by type</h2><pre class=card>{_e(json.dumps(s['redactions'], indent=2))}</pre>"
        )
        return _page("Leanwall", body, refresh=True)

    async def approval_page(self, request: Request) -> Response:
        a = self.state.get_approval(request.path_params["rid"])
        if a is None:
            return _page("Not found", "<h1>Unknown request</h1><p><a href='/'>Back</a></p>")
        body = (
            f"<p><a href='/'>← all approvals</a></p><h1>Approve this write?</h1>"
            f"<p class=muted>Check the arguments carefully: they were chosen by the AI agent. Approval covers exactly "
            f"these arguments, once, for {self.gate.approval_ttl_s // 60} minutes.</p>" + self._approval_rows([a], True)
        )
        return _page(f"Approve {a.tool}?", body)

    async def decide(self, request: Request) -> Response:
        form = await request.form()
        if not secrets.compare_digest(str(form.get("csrf", "")), self.csrf):
            return PlainTextResponse("bad csrf token", status_code=403)
        if not _same_origin(request, self.port):
            return PlainTextResponse("cross-origin request refused", status_code=403)
        rid, action = request.path_params["rid"], request.path_params["action"]
        if action == "approve":
            self.gate.approve(rid)
        elif action == "deny":
            self.gate.deny(rid)
        else:
            return PlainTextResponse("unknown action", status_code=400)
        return RedirectResponse(f"/approvals/{rid}", status_code=303)

    async def api_stats(self, request: Request) -> Response:
        return JSONResponse(self.telemetry.summary())

    async def api_pending(self, request: Request) -> Response:
        rows = [a for a in self.state.list_approvals("pending") if not a.expired]
        return JSONResponse(
            [{"request_id": a.request_id, "tool": f"{a.server_id}/{a.tool}", "args": a.args} for a in rows]
        )


_LOCAL_HOSTS = ("127.0.0.1", "localhost")


def _same_origin(request: Request, port: int) -> bool:
    origin = request.headers.get("origin") or request.headers.get("referer") or ""
    return any(origin.startswith(f"http://{h}:{port}") for h in _LOCAL_HOSTS)


class _HostGuard:
    def __init__(self, app: Any, port: int):
        self.app, self.port = app, port

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            host = dict(scope["headers"]).get(b"host", b"").decode()
            if host not in {f"{h}:{self.port}" for h in _LOCAL_HOSTS}:
                await PlainTextResponse("host not allowed", status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def port_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex((host, port)) != 0


def run_dashboard(port: int = 8787, approval_ttl_s: int = 900) -> None:
    import uvicorn

    uvicorn.run(Dashboard(port, approval_ttl_s).app, host="127.0.0.1", port=port, log_level="warning")


def start_in_background(port: int = 8787, approval_ttl_s: int = 900) -> bool:
    """Start the dashboard in a daemon thread unless something already serves that port.

    When several `leanwall serve` processes run (e.g. Claude Desktop and Cursor), the first one hosts
    the dashboard; all of them share approvals through the SQLite state file.
    """
    if not port_free(port):
        return False
    threading.Thread(target=run_dashboard, args=(port, approval_ttl_s), daemon=True, name="leanwall-dashboard").start()
    return True
