"""Deterministic write policy gate with human approvals and idempotency.

The LLM never holds anything that can approve a write. Approvals are created here, decided
by a human out-of-band (dashboard or `leanwall approve`), bound by HMAC to the exact tool and
arguments, expire, and can be spent exactly once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from jsonschema import validators
from jsonschema.exceptions import SchemaError

from .models import AccessTier, ToolSpec
from .state import Approval, StateDB


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def args_hash(server_id: str, tool: str, args: dict[str, Any]) -> str:
    return hashlib.sha256(f"{server_id}/{tool}|{canonical_json(args)}".encode()).hexdigest()


def load_or_create_secret(path: Path) -> bytes:
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.hex())
    return key


# --- policies.yaml --------------------------------------------------------------------------

_WRITE_VERBS = {
    "ack", "acknowledge", "add", "approve", "assign", "cancel", "close", "create", "delete", "deploy", "drop", "edit",
    "exec", "execute", "grant", "insert", "kill", "merge", "modify", "move", "patch", "post",
    "publish", "push", "put", "remove", "rename", "restart", "revoke", "rollback", "run", "scale",
    "send", "set", "submit", "terminate", "transition", "trigger", "truncate", "update", "upload",
    "upsert", "write", "comment", "reply", "archive", "invite", "rotate",
}  # fmt: skip
_READ_VERBS = {
    "check", "count", "describe", "diff", "download", "explain", "fetch", "find", "get", "inspect",
    "list", "lookup", "query", "read", "search", "show", "stat", "status", "summarize", "tail", "view",
}  # fmt: skip
_AMBIGUOUS = {"query"}  # read verbs that can still mutate (e.g. raw SQL); flagged for review


def _words(name: str) -> list[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [w for w in re.split(r"[^a-zA-Z0-9]+", name.lower()) if w]


def classify(tool: ToolSpec) -> tuple[AccessTier, str]:
    """Best-effort tier for a tool, plus a review note. Unknown defaults to write_restricted."""
    ann = tool.annotations or {}
    if ann.get("destructiveHint") is True:
        return AccessTier.WRITE_RESTRICTED, "annotation: destructiveHint"
    words = set(_words(tool.name))
    if hit := words & _WRITE_VERBS:
        return AccessTier.WRITE_RESTRICTED, f"verb: {sorted(hit)[0]}"
    if hit := words & _READ_VERBS:
        note = "review: may write" if hit & _AMBIGUOUS else ""
        return AccessTier.READ_ONLY, note
    if ann.get("readOnlyHint") is True:
        return AccessTier.READ_ONLY, "annotation: readOnlyHint"
    return AccessTier.WRITE_RESTRICTED, "review: no recognised verb, defaulted to write_restricted"


class Policies:
    def __init__(self, tools: dict[str, AccessTier], default: AccessTier = AccessTier.BLOCKED):
        self.tools = tools
        self.default = default

    def tier(self, key: str) -> AccessTier:
        return self.tools.get(key, self.default)

    @classmethod
    def load(cls, path: Path) -> Policies:
        if not path.exists():
            return cls({})
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls(
            {k: AccessTier(v) for k, v in (data.get("tools") or {}).items()},
            AccessTier(data.get("default", AccessTier.BLOCKED.value)),
        )

    @staticmethod
    def generate(tools: Iterable[ToolSpec], path: Path, existing: Policies | None = None) -> Policies:
        """Write policies.yaml. Entries already in `existing` are kept (human edits win)."""
        lines = [
            "# Leanwall write policy. Tiers: read_only | write_restricted | blocked",
            "# write_restricted tools need a human approval (dashboard or `leanwall approve`).",
            "# Tools not listed here get `default`.",
            "default: blocked",
            "tools:",
        ]
        result: dict[str, AccessTier] = {}
        for tool in sorted(tools, key=lambda t: t.key):
            if existing and tool.key in existing.tools:
                tier, note = existing.tools[tool.key], ""
            else:
                tier, note = classify(tool)
            result[tool.key] = tier
            lines.append(f"  {tool.key}: {tier.value}" + (f"  # {note}" if note.startswith("review") else ""))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return Policies(result)


# --- gate -----------------------------------------------------------------------------------

_REQUEST_ID = re.compile(r"req_[0-9a-f]{12}")


@dataclass
class Decision:
    action: Literal["execute", "approval_required", "denied", "cached"]
    tier: AccessTier
    reason: str = ""
    request_id: str | None = None
    idem_key: str | None = None
    cached_result: Any = None


class PolicyGate:
    def __init__(self, policies: Policies, state: StateDB, secret: bytes, approval_ttl_s: int = 900):
        self.policies = policies
        self.state = state
        self.secret = secret
        self.approval_ttl_s = approval_ttl_s

    # tokens are minted only by the human-facing side (dashboard / CLI), never by a meta-tool
    def mint_token(self, approval: Approval) -> str:
        exp = int(approval.expires_at)
        return f"{approval.request_id}.{exp}.{self._sign(approval.request_id, approval.args_hash, exp)}"

    def _sign(self, request_id: str, ahash: str, exp: int) -> str:
        msg = f"{request_id}|{ahash}|{exp}".encode()
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:32]

    def approve(self, request_id: str) -> str | None:
        approval = self.state.decide(request_id, True, self.approval_ttl_s)
        return self.mint_token(approval) if approval else None

    def deny(self, request_id: str) -> bool:
        return self.state.decide(request_id, False, self.approval_ttl_s) is not None

    def _verify_token(self, token: str, ahash: str) -> str | None:
        try:
            rid, exp_s, sig = token.split(".")
            exp = int(exp_s)
        except ValueError:
            return None
        if exp < time.time() or not hmac.compare_digest(sig, self._sign(rid, ahash, exp)):
            return None
        return rid

    def check(
        self,
        tool: ToolSpec,
        arguments: dict[str, Any],
        idempotency_key: str | None = None,
        approval_token: str | None = None,
    ) -> Decision:
        tier = self.policies.tier(tool.key)
        if tier is AccessTier.BLOCKED:
            known = tool.key in self.policies.tools
            why = "blocked by policies.yaml" if known else "not listed in policies.yaml (default-deny)"
            return Decision("denied", tier, why)

        if error := validate_arguments(tool.input_schema, arguments):
            return Decision("denied", tier, f"invalid arguments: {error}")

        if tier is AccessTier.READ_ONLY:
            return Decision("execute", tier)

        ahash = args_hash(tool.server_id, tool.name, arguments)
        idem_key = f"{tool.key}:{idempotency_key}" if idempotency_key else ahash
        status, cached = self.state.idem_peek(idem_key)
        if status == "done":
            return Decision(
                "cached", tier, "duplicate write suppressed (idempotency)", idem_key=idem_key, cached_result=cached
            )
        if status == "in_progress":
            return Decision("denied", tier, "an identical write is already in progress", idem_key=idem_key)

        if approval_token and _REQUEST_ID.fullmatch(approval_token):
            # Agents often pass the request_id here. Knowing it proves nothing, so it is accepted only as a
            # reference to a request a human already approved for these exact arguments: the same check
            # the plain retry path makes.
            req = self.state.get_approval(approval_token)
            if req is None or req.args_hash != ahash:
                return Decision("denied", tier, "no approval request with that id for these exact arguments")
            if req.status == "pending" and not req.expired:
                return Decision("approval_required", tier, "still waiting for the human", request_id=req.request_id)
            rid = req.request_id
        elif approval_token:
            rid = self._verify_token(approval_token, ahash)
            if rid is None:
                return Decision(
                    "denied",
                    tier,
                    "approval_token is invalid, expired, or for different arguments. After a human approves, you "
                    "can simply retry with the identical arguments and no approval_token.",
                )
        else:
            approved = self.state.find_approved(ahash)
            rid = approved.request_id if approved else None

        if rid is None:
            req = self.state.create_approval(tool.server_id, tool.name, arguments, ahash, self.approval_ttl_s)
            return Decision("approval_required", tier, "write requires human approval", request_id=req.request_id)

        if not self.state.consume(rid, ahash):
            return Decision("denied", tier, "approval was already used, denied, or has expired", request_id=rid)

        status, cached = self.state.idem_begin(idem_key)
        if status == "done":
            return Decision(
                "cached", tier, "duplicate write suppressed (idempotency)", idem_key=idem_key, cached_result=cached
            )
        if status == "in_progress":
            return Decision("denied", tier, "an identical write is already in progress", idem_key=idem_key)
        return Decision("execute", tier, "approved", request_id=rid, idem_key=idem_key)

    def complete(self, decision: Decision, result: Any) -> None:
        if decision.idem_key and decision.action == "execute":
            self.state.idem_finish(decision.idem_key, result)

    def fail(self, decision: Decision) -> None:
        """The call raised before producing a result. The approval is already spent, so a retry
        needs a fresh human approval: no silent duplicate."""
        if decision.idem_key and decision.action == "execute":
            self.state.idem_release(decision.idem_key)


def validate_arguments(schema: dict[str, Any], arguments: dict[str, Any]) -> str | None:
    if not schema:
        return None
    try:
        cls = validators.validator_for(schema)
        cls.check_schema(schema)
    except SchemaError:
        return None  # a broken downstream schema is the downstream server's problem
    errors = sorted(cls(schema).iter_errors(arguments), key=lambda e: list(e.path))
    if not errors:
        return None
    e = errors[0]
    where = "/".join(str(p) for p in e.path) or "(root)"
    return f"{where}: {e.message}"
