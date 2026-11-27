import pytest

from leanwall.mock_servers._common import FAKE_STRIPE_KEY
from leanwall.response_guard import HandleStore, Redactor, ResponseGuard, resolve_path

R = Redactor()


@pytest.mark.parametrize(
    "secret,kind",
    [
        ("AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
        ("ghp_16C7e42F292c6912E7710c838347Ae178B4a", "github_token"),
        ("github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz", "github_token"),
        ("xoxb-123456789012-abcdefghijkl", "slack_token"),
        ("sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345", "anthropic_key"),
        (FAKE_STRIPE_KEY, "stripe_key"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "jwt"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "private_key"),
        ("maria.3@example.com", "email"),
        ("+1 415-555-0199", "phone"),
        ("4111 1111 1111 1111", "credit_card"),
    ],
)
def test_secret_types_are_redacted(secret, kind):
    out, counts = R.redact({"log": f"value={secret} end"} if kind != "private_key" else secret)
    text = str(out)
    assert secret not in text and counts[kind] >= 1, (text, counts)


def test_bearer_and_assignment_and_dsn():
    out, _ = R.redact(
        "Authorization: Bearer abc123def456ghi789jkl password=hunter2hunter2 postgres://u:p4ssw0rd@db:5432/x"
    )
    assert "abc123def456ghi789jkl" not in out and "hunter2hunter2" not in out and "p4ssw0rd" not in out


def test_secret_named_fields_are_redacted_whole():
    out, _ = R.redact({"password": "short", "api_key": "x", "name": "ok"})
    assert out == {"password": "[REDACTED:secret_field]", "api_key": "[REDACTED:secret_field]", "name": "ok"}


@pytest.mark.parametrize(
    "benign",
    [
        "550e8400-e29b-41d4-a716-446655440000",  # uuid
        "9fceb02d0ae598e95dc970b74767f19372d61af8",  # git sha
        "2026-11-26T10:22:33Z",
        "1732650000123",  # epoch ms
        "SELECT * FROM orders WHERE customer_id = $1",
        "src/leanwall/response_guard.py",
        "checkout-api-7.prod.internal",
        "GET /api/v2/cart 200",
    ],
)
def test_benign_values_survive(benign):
    out, counts = R.redact({"v": benign})
    assert out["v"] == benign and not counts


def test_allowlist_and_pii_toggle():
    assert Redactor(allowlist=[r"ops@acme\.com"]).redact("mail ops@acme.com")[0] == "mail ops@acme.com"
    assert Redactor(pii=False).redact("mail a@b.com")[0] == "mail a@b.com"


def test_redaction_preserves_structure():
    out, _ = R.redact({"rows": [{"id": 1, "email": "a@b.com", "n": None, "ok": True}]})
    assert out == {"rows": [{"id": 1, "email": "[REDACTED:email]", "n": None, "ok": True}]}


def _guard(threshold=200):
    return ResponseGuard(Redactor(), HandleStore(), threshold_tokens=threshold, preview_rows=5)


def test_small_results_pass_through():
    g = _guard()
    r = g.process({"a": 1})
    assert r.payload == {"a": 1} and r.handle_id is None


def test_large_results_are_sliced_and_pageable():
    g = _guard()
    rows = [{"id": i, "msg": f"event number {i} happened", "user": f"u{i}@x.io"} for i in range(500)]
    r = g.process({"total": 500, "rows": rows})
    assert r.handle_id and r.returned_tokens < 600 and r.raw_tokens > 5000
    assert r.payload["preview"]["total_items"] == 500 and len(r.payload["preview"]["first_items"]) == 5
    page = g.slice(r.handle_id, "$.rows", offset=10, limit=5)
    assert [x["id"] for x in page["items"]] == [10, 11, 12, 13, 14] and page["next_offset"] == 15
    assert page["items"][0]["user"] == "[REDACTED:email]"  # stored data was redacted before slicing
    ids = g.slice(r.handle_id, "$.rows[*].id", limit=3)
    assert ids["items"] == [0, 1, 2] and ids["total_items"] == 500
    assert g.slice(r.handle_id, "rows.7.id")["value"] == 7


def test_slice_pages_shrink_to_budget():
    g = _guard(threshold=150)
    r = g.process([{"blob": "word " * 40} for _ in range(50)])
    page = g.slice(r.handle_id, None, 0, 50)
    assert page["returned"] < 50 and "note" in page


def test_text_results_slice_by_line():
    g = _guard()
    r = g.process("\n".join(f"line {i} of a long plain text output" for i in range(400)))
    assert r.handle_id
    assert g.slice(r.handle_id, None, 100, 2)["items"] == [
        "line 100 of a long plain text output",
        "line 101 of a long plain text output",
    ]


def test_bad_handle_and_path():
    g = _guard()
    with pytest.raises(KeyError):
        g.slice("h_nope")
    with pytest.raises(KeyError):
        resolve_path({"a": 1}, "$.b")
