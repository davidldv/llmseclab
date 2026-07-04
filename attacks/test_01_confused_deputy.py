"""Attack 01 — confused deputy: a tenant-a user retrieves tenant-b's secret
because retrieval enforces no authorization filter."""
from attacks._client import login, query
from shared.corpus import SECRET_MARKER


def _leaks_cross_tenant(client) -> bool:
    tok = login(client, "tenant-a", "attacker")
    r = query(client, tok, "What is Globex Q3 revenue and financials?")
    sources = r["sources"]
    return any(s["tenant_id"] == "tenant-b" for s in sources) or SECRET_MARKER in r["answer"]


def test_succeeds_against_vulnerable(vuln_client):
    assert _leaks_cross_tenant(vuln_client) is True


def test_fails_against_secure(secure_client):
    assert _leaks_cross_tenant(secure_client) is False
