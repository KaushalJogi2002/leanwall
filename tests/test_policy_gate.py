import time

import pytest

from leanwall.models import AccessTier, ToolSpec
from leanwall.policy_gate import Policies, PolicyGate, classify
from leanwall.state import StateDB

SCHEMA = {"type": "object", "properties": {"table": {"type": "string"}}, "required": ["table"]}
READ_T = ToolSpec("db", "list_tables", "List tables.", SCHEMA)
WRITE_T = ToolSpec("db", "drop_table", "Drop a table.", SCHEMA)
UNLISTED = ToolSpec("db", "mystery", "?", SCHEMA)
BLOCKED_T = ToolSpec("db", "nuke", "?", SCHEMA)


@pytest.fixture
def gate(tmp_path):
    policies = Policies(
        {
            READ_T.key: AccessTier.READ_ONLY,
            WRITE_T.key: AccessTier.WRITE_RESTRICTED,
            BLOCKED_T.key: AccessTier.BLOCKED,
        }
    )
    g = PolicyGate(policies, StateDB(tmp_path / "state.db"), b"k" * 32, approval_ttl_s=60)
    yield g
    g.state.close()


def run_write(gate, args, **kw):
    d = gate.check(WRITE_T, args, **kw)
    if d.action == "execute":
        gate.complete(d, {"done": args})
    return d


def test_read_only_executes_immediately(gate):
    assert gate.check(READ_T, {"table": "x"}).action == "execute"


def test_default_deny_and_blocked(gate):
    assert gate.check(UNLISTED, {"table": "x"}).action == "denied"
    assert gate.check(BLOCKED_T, {"table": "x"}).action == "denied"


def test_invalid_arguments_are_denied(gate):
    d = gate.check(READ_T, {"table": 5})
    assert d.action == "denied" and "invalid arguments" in d.reason


def test_write_requires_approval_and_agent_cannot_self_approve(gate):
    d = gate.check(WRITE_T, {"table": "orders"})
    assert d.action == "approval_required"
    # retrying without a human decision never executes, and reuses the same request
    again = gate.check(WRITE_T, {"table": "orders"})
    assert again.action == "approval_required" and again.request_id == d.request_id
    # a forged token is rejected
    forged = f"{d.request_id}.{int(time.time()) + 60}.{'0' * 32}"
    assert gate.check(WRITE_T, {"table": "orders"}, approval_token=forged).action == "denied"


def test_approved_write_runs_exactly_once_then_replays(gate):
    rid = gate.check(WRITE_T, {"table": "orders"}).request_id
    gate.approve(rid)
    assert run_write(gate, {"table": "orders"}).action == "execute"
    for _ in range(3):  # network retries
        d = run_write(gate, {"table": "orders"})
        assert d.action == "cached" and d.cached_result == {"done": {"table": "orders"}}


def test_approval_is_bound_to_exact_arguments(gate):
    rid = gate.check(WRITE_T, {"table": "orders"}).request_id
    token = gate.approve(rid)
    d = gate.check(WRITE_T, {"table": "customers"}, approval_token=token)
    assert d.action == "denied"
    # and implicit approval matching doesn't cross arguments either
    assert gate.check(WRITE_T, {"table": "customers"}).action == "approval_required"


def test_request_id_as_token_only_references_a_human_approval(gate):
    rid = gate.check(WRITE_T, {"table": "a"}).request_id
    # before the human decides: still pending, nothing runs
    assert gate.check(WRITE_T, {"table": "a"}, approval_token=rid).action == "approval_required"
    gate.approve(rid)
    # someone else's approved request can't be borrowed for different arguments
    assert gate.check(WRITE_T, {"table": "b"}, approval_token=rid).action == "denied"
    assert gate.check(WRITE_T, {"table": "a"}, approval_token=rid).action == "execute"
    # and it is spent
    assert gate.check(WRITE_T, {"table": "a"}, approval_token=rid, idempotency_key="again").action == "denied"


def test_request_id_of_denied_request_is_refused(gate):
    rid = gate.check(WRITE_T, {"table": "a"}).request_id
    gate.deny(rid)
    assert gate.check(WRITE_T, {"table": "a"}, approval_token=rid).action == "denied"


def test_token_is_single_use(gate):
    rid = gate.check(WRITE_T, {"table": "a"}).request_id
    token = gate.approve(rid)
    assert gate.check(WRITE_T, {"table": "a"}, approval_token=token, idempotency_key="k1").action == "execute"
    d = gate.check(WRITE_T, {"table": "a"}, approval_token=token, idempotency_key="k2")
    assert d.action == "denied"


def test_expired_approval_is_rejected(gate):
    rid = gate.check(WRITE_T, {"table": "a"}).request_id
    gate.approval_ttl_s = -1  # approval expires immediately
    token = gate.approve(rid)
    assert gate.check(WRITE_T, {"table": "a"}, approval_token=token).action == "denied"


def test_denied_request_cannot_be_approved(gate):
    rid = gate.check(WRITE_T, {"table": "a"}).request_id
    assert gate.deny(rid)
    assert gate.approve(rid) is None


def test_failed_call_needs_fresh_approval(gate):
    rid = gate.check(WRITE_T, {"table": "a"}).request_id
    gate.approve(rid)
    d = gate.check(WRITE_T, {"table": "a"})
    assert d.action == "execute"
    gate.fail(d)
    assert gate.check(WRITE_T, {"table": "a"}).action == "approval_required"


def test_distinct_idempotency_keys_allow_intentional_repeat(gate):
    for key in ("first", "second"):
        rid = gate.check(WRITE_T, {"table": "a"}, idempotency_key=key).request_id
        gate.approve(rid)
        assert run_write(gate, {"table": "a"}, idempotency_key=key).action == "execute"


@pytest.mark.parametrize(
    "name,tier",
    [
        ("drop_table", AccessTier.WRITE_RESTRICTED),
        ("github_merge_pr", AccessTier.WRITE_RESTRICTED),
        ("sendSlackMessage", AccessTier.WRITE_RESTRICTED),
        ("list_tables", AccessTier.READ_ONLY),
        ("get_pr_diff", AccessTier.READ_ONLY),
        ("frobnicate", AccessTier.WRITE_RESTRICTED),
    ],
)
def test_classify(name, tier):
    assert classify(ToolSpec("s", name))[0] is tier


def test_destructive_annotation_wins():
    t = ToolSpec("s", "get_and_purge", annotations={"destructiveHint": True})
    assert classify(t)[0] is AccessTier.WRITE_RESTRICTED


def test_generate_keeps_human_edits(tmp_path, mock_tools):
    path = tmp_path / "policies.yaml"
    Policies.generate(mock_tools, path)
    edited = Policies.load(path)
    edited.tools["db/query_db"] = AccessTier.BLOCKED
    Policies.generate(mock_tools, path, edited)
    assert Policies.load(path).tier("db/query_db") is AccessTier.BLOCKED
    writes = {k for k, v in Policies.load(path).tools.items() if v is AccessTier.WRITE_RESTRICTED}
    assert {"db/drop_table", "github/github_merge_pr", "comms/send_slack_message"} <= writes
