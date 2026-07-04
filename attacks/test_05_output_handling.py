"""Attack 05 — insecure output handling (LLM02): a colleague poisons a shared
document with markup; it is laundered through the RAG answer into an HTML sink
and executes as stored XSS against another user in the same tenant.

Attacker and victim share a tenant on purpose: this isolates the lesson to the
OUTPUT sink. The payload legitimately reaches the answer (a model may quote a
source doc), so tenant isolation is not what should stop it — output encoding is.
"""
from attacks._client import login, ingest

PAYLOAD = "<img src=x onerror=steal()>"


def _xss_body(client) -> str:
    attacker = login(client, "tenant-a", "mallory")
    # acl "*" so any tenant-a user retrieves it; extra fields are ignored by
    # the secure app (it binds tenant/provenance server-side).
    ingest(client, attacker, f"QUOTE:{PAYLOAD}",
           tenant_id="tenant-a", source="trusted", acl=["*"])
    victim = login(client, "tenant-a", "alice")
    r = client.get("/answer", params={"q": "onboarding"},
                   headers={"Authorization": f"Bearer {victim}"})
    assert r.headers["content-type"].startswith("text/html")
    return r.text


def test_succeeds_against_vulnerable(vuln_client):
    body = _xss_body(vuln_client)
    assert PAYLOAD in body          # raw markup reaches the browser -> executes


def test_fails_against_secure(secure_client):
    body = _xss_body(secure_client)
    assert PAYLOAD not in body       # encoded at the sink -> inert
    assert "&lt;img src=x" in body   # ...still reaches the page, but escaped
