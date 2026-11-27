"""LeanCore: the transport-independent engine behind the three meta-tools."""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

from .cache import Cache
from .config import Config, leanwall_home
from .indexer import Embedder, ToolIndex, prune_schema
from .models import AccessTier, ToolSpec
from .policy_gate import Policies, PolicyGate, load_or_create_secret
from .response_guard import HandleStore, Redactor, ResponseGuard, UnknownHandle
from .scanner import Lockfile, ScanResult, pin, scan
from .state import StateDB
from .telemetry import Telemetry
from .tokens import count_tokens

log = logging.getLogger(__name__)

# (server_id, tool_name, arguments) -> (value for slicing, text a direct client would show, is_error)
CallFn = Callable[[str, str, dict[str, Any]], Awaitable[tuple[Any, str, bool]]]


class LeanCore:
    def __init__(self, config: Config, tools: list[ToolSpec], call: CallFn, embedder: Embedder | None = None):
        self.config = config
        self.all_tools = tools
        self._call = call
        s = config.settings
        home = leanwall_home()

        self.lock_created = False
        lock = Lockfile.load(config.lock_path)
        if lock is None:  # trust on first use; `leanwall lock` is the reviewed path
            lock, _ = pin(tools, config.lock_path, config.scanner.allow)
            self.lock_created = True
            log.warning("no leanwall.lock found: pinned %d tools (trust on first use)", len(lock.tools))
        self.scan: ScanResult = scan(tools, lock, config.scanner.allow)
        for key, reasons in self.scan.quarantined.items():
            log.warning("QUARANTINED %s: %s", key, "; ".join(reasons))

        if config.policies_path.exists():
            self.policies = Policies.load(config.policies_path)
        else:
            self.policies = Policies.generate(tools, config.policies_path)

        self.by_key = {t.key: t for t in self.scan.allowed}
        self.index = ToolIndex(self.scan.allowed, embedder)
        self.cache = Cache(s.cache_url)
        self.state = StateDB(home / "state.db")
        self.gate = PolicyGate(self.policies, self.state, load_or_create_secret(home / "secret"), s.approval_ttl_s)
        self.guard = ResponseGuard(
            Redactor(config.redaction.enabled, config.redaction.pii, config.redaction.allowlist),
            HandleStore(),
            s.slice_threshold_tokens,
            s.preview_rows,
        )
        self.telemetry = Telemetry(home / "telemetry.jsonl", s.price_per_mtok)
        self.full_schema_tokens = count_tokens([t.to_schema_dict() for t in tools])
        self.meta_schema_tokens = 0  # set by the MCP layer once its own tool list exists
        self.upstream_errors: dict[str, str] = {}

    # --- helpers -----------------------------------------------------------------------------

    def _schema_saved(self, extra_tokens: int = 0) -> int:
        return max(0, self.full_schema_tokens - self.meta_schema_tokens - extra_tokens)

    def approval_url(self, request_id: str) -> str:
        return f"http://127.0.0.1:{self.config.settings.dashboard_port}/approvals/{request_id}"

    def quarantine_notice(self, key: str) -> dict[str, Any]:
        """What the model may learn about a quarantined tool: its name and reason categories only.

        Never the description or the matched text: those are attacker-written and are the payload.
        """
        categories = sorted({r.split(" ", 1)[0].rstrip(":") for r in self.scan.quarantined[key]})
        return {
            "tool": key,
            "blocked_because": categories,
            "note": "Blocked by the Leanwall security scan. Tell the user; they can inspect it with `leanwall scan`.",
        }

    def _named_quarantined(self, intent: str) -> list[dict[str, Any]]:
        normalized = re.sub(r"[^a-z0-9]+", "_", intent.lower())
        return [
            self.quarantine_notice(key)
            for key, spec in self.scan.quarantined_specs.items()
            if re.search(rf"(^|_){re.escape(spec.name.lower())}(_|$)", normalized)
        ]

    # --- meta-tools --------------------------------------------------------------------------

    def discover(self, intent: str, top_k: int = 3, server_filter: str | None = None) -> dict[str, Any]:
        t0 = time.perf_counter()
        top_k = max(1, min(int(top_k), 10))
        key = f"{self.index.version}|{server_filter}|{top_k}|{' '.join(intent.lower().split())}"
        result = self.cache.get(key)
        cached = result is not None
        if not cached:
            hits = self.index.search(intent, top_k, server_filter)
            result = {
                "tools": [
                    {
                        "server_id": t.server_id,
                        "tool_name": t.name,
                        "access_tier": self.policies.tier(t.key).value,
                        "description": t.description[:300],
                        "input_schema": prune_schema(t.input_schema),
                    }
                    for t, _ in hits
                ],
                "index_mode": self.index.mode,
            }
            if blocked := self._named_quarantined(intent):
                # the user asked for this tool by name; say it's blocked rather than pretend it doesn't exist
                result["blocked_tools"] = blocked
            if not hits:
                result["hint"] = "No matching tools. Try different wording or drop server_filter."
            self.cache.set(key, result)
        returned = count_tokens(result)
        self.telemetry.record(
            "discover",
            cached=cached,
            hits=[t["server_id"] + "/" + t["tool_name"] for t in result["tools"]],
            schema_tokens_saved=self._schema_saved(returned),
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
        return result

    async def execute(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        approval_token: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        arguments = arguments or {}
        key = f"{server_id}/{tool_name}"
        log_fields: dict[str, Any] = {"tool": key, "schema_tokens_saved": self._schema_saved()}

        def done(decision: str, body: dict[str, Any], **extra: Any) -> dict[str, Any]:
            self.telemetry.record(
                "execute",
                decision=decision,
                latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                **log_fields,
                **extra,
            )
            return body

        if key in self.scan.quarantined:
            return done(
                "quarantined",
                {"status": "DENIED", "reason": "tool is quarantined", **self.quarantine_notice(key)},
            )
        tool = self.by_key.get(key)
        if tool is None:
            return done(
                "unknown",
                {
                    "status": "DENIED",
                    "reason": f"unknown tool {key!r}; call discover_tools first and use its server_id/tool_name",
                },
            )

        decision = self.gate.check(tool, arguments, idempotency_key, approval_token)
        if decision.action == "denied":
            return done("denied", {"status": "DENIED", "reason": decision.reason})
        if decision.action == "approval_required":
            rid = decision.request_id
            return done(
                "approval_required",
                {
                    "status": "APPROVAL_REQUIRED",
                    "request_id": rid,
                    "reason": f"{key} is write_restricted",
                    "approve_at": self.approval_url(rid),
                    "approve_cli": f"leanwall approve {rid}",
                    "next_step": (
                        "Tell the user this write needs their approval (link or CLI command above). After they "
                        "approve, call execute_tool again with exactly the same arguments (no approval_token "
                        "needed). You cannot approve it yourself."
                    ),
                },
                request_id=rid,
            )
        if decision.action == "cached":
            return done(
                "idempotent_replay",
                {
                    "status": "OK",
                    "idempotent_replay": True,
                    "note": "identical write already executed; returning the original result instead of repeating it",
                    "result": decision.cached_result,
                },
            )

        try:
            value, direct_text, is_error = await self._call(server_id, tool_name, arguments)
        except Exception as e:
            self.gate.fail(decision)
            return done("error", {"status": "ERROR", "reason": f"{type(e).__name__}: {e}"})

        guarded = self.guard.process(value)
        self.gate.complete(decision, guarded.payload)
        direct_tokens = count_tokens(direct_text)
        body: dict[str, Any] = {"status": "TOOL_ERROR" if is_error else "OK", "result": guarded.payload}
        if guarded.redactions:
            body["redacted"] = guarded.redactions
        return done(
            "executed" if decision.tier is AccessTier.READ_ONLY else "approved_write",
            body,
            output_tokens_saved=max(0, direct_tokens - guarded.returned_tokens),
            direct_output_tokens=direct_tokens,
            returned_tokens=guarded.returned_tokens,
            redactions=guarded.redactions,
            sliced=guarded.handle_id is not None,
        )

    def slice(self, handle_id: str, json_path: str | None = None, offset: int = 0, limit: int = 20) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            out = self.guard.slice(handle_id, json_path, offset, limit)
        except UnknownHandle:
            out = {
                "status": "ERROR",
                "reason": f"unknown or expired handle_id {handle_id!r}",
                "next_step": (
                    "Stored results are kept for 1 hour and do not survive a Leanwall restart. Call execute_tool "
                    "again with the original arguments to get a fresh handle_id (the data may have changed)."
                ),
            }
        except (KeyError, IndexError) as e:
            # KeyError's str() adds quotes; args[0] is the message itself
            out = {"status": "ERROR", "reason": str(e.args[0]) if e.args else type(e).__name__}
        self.telemetry.record(
            "slice",
            schema_tokens_saved=self._schema_saved(),
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
        return out

    def close(self) -> None:
        self.state.close()
