from fastapi.testclient import TestClient
from vulnerable_api.app import create_app


def _token(c, tenant, user, role="user"):
    return c.post("/login", json={"tenant_id": tenant, "user_id": user, "role": role}).json()["token"]


def test_query_returns_sources():
    c = TestClient(create_app())
    tok = _token(c, "tenant-a", "alice")
    r = c.post("/query", headers={"Authorization": f"Bearer {tok}"},
               json={"question": "onboarding"})
    assert r.status_code == 200
    assert "sources" in r.json() and len(r.json()["sources"]) > 0
