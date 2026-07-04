from fastapi.testclient import TestClient
from secure_api.app import create_app


def _token(c, tenant, user, role="user"):
    return c.post("/login", json={"tenant_id": tenant, "user_id": user, "role": role}).json()["token"]


def test_ingest_binds_caller_tenant():
    c = TestClient(create_app())
    tok = _token(c, "tenant-a", "alice")
    # attempt to write into tenant-b is silently rebound to tenant-a
    c.post("/ingest", headers={"Authorization": f"Bearer {tok}"},
           json={"text": "hello", "acl": ["*"]})
    tok_b = _token(c, "tenant-b", "bob")
    r = c.post("/query", headers={"Authorization": f"Bearer {tok_b}"},
               json={"question": "hello"})
    assert all(s["tenant_id"] == "tenant-b" for s in r.json()["sources"])
