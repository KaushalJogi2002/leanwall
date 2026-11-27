import pytest
from starlette.testclient import TestClient

from leanwall.dashboard import Dashboard

PORT = 8787
ORIGIN = {"origin": f"http://127.0.0.1:{PORT}"}


@pytest.fixture
def dash():
    d = Dashboard(PORT)
    yield d
    d.state.close()


@pytest.fixture
def client(dash):
    return TestClient(dash.app, base_url=f"http://127.0.0.1:{PORT}")


def pending(dash, args=None):
    return dash.state.create_approval("db", "drop_table", args or {"table": "orders"}, "hash-1", 60)


def test_index_renders(client):
    r = client.get("/")
    assert r.status_code == 200 and "Pending approvals" in r.text


def test_approve_flow(client, dash):
    a = pending(dash)
    r = client.post(
        f"/approvals/{a.request_id}/approve", data={"csrf": dash.csrf}, headers=ORIGIN, follow_redirects=False
    )
    assert r.status_code == 303
    assert dash.state.get_approval(a.request_id).status == "approved"


def test_csrf_and_origin_are_enforced(client, dash):
    a = pending(dash)
    assert client.post(f"/approvals/{a.request_id}/approve", data={"csrf": "wrong"}, headers=ORIGIN).status_code == 403
    evil = {"origin": "https://evil.example.com"}
    assert client.post(f"/approvals/{a.request_id}/approve", data={"csrf": dash.csrf}, headers=evil).status_code == 403
    assert client.post(f"/approvals/{a.request_id}/approve", data={"csrf": dash.csrf}).status_code == 403
    assert dash.state.get_approval(a.request_id).status == "pending"


def test_dns_rebinding_host_is_refused(dash):
    rebound = TestClient(dash.app, base_url=f"http://attacker.example.com:{PORT}")
    assert rebound.get("/").status_code == 403


def test_attacker_controlled_arguments_are_escaped(client, dash):
    a = pending(dash, {"table": "<script>alert(1)</script>"})
    r = client.get(f"/approvals/{a.request_id}")
    assert "<script>alert(1)</script>" not in r.text and "&lt;script&gt;" in r.text
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
