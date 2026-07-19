import httpx
import pytest

from shared.ssrf_fetch import BlockedURL, fetch, is_blocked_host


def test_blocks_link_local_imds():
    assert is_blocked_host("169.254.169.254") is True


def test_blocks_cgnat_shared_address_space():
    assert is_blocked_host("100.64.0.1") is True


def test_blocks_private_and_loopback_and_ipv6_loopback():
    assert is_blocked_host("10.0.0.5") is True
    assert is_blocked_host("127.0.0.1") is True
    assert is_blocked_host("::1") is True


def test_blocks_unresolvable_host():
    assert is_blocked_host("no-such-host.invalid") is True


def test_allows_public_https_host():
    # example.com resolves to public space; guard should permit the host.
    assert is_blocked_host("example.com") is False


def _client_returning(text: str) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text=text)))


def test_guard_rejects_http_scheme_before_fetch():
    # http:// to a link-local host: rejected on scheme, client never called.
    with pytest.raises(BlockedURL):
        fetch("http://169.254.169.254/latest/meta-data/", guard=True, client=_client_returning("creds"))


def test_guard_rejects_blocked_host_over_https():
    with pytest.raises(BlockedURL):
        fetch("https://169.254.169.254/latest/meta-data/", guard=True, client=_client_returning("creds"))


def test_unguarded_fetch_returns_body():
    body = fetch("http://169.254.169.254/latest/meta-data/", guard=False, client=_client_returning("STOLEN"))
    assert body == "STOLEN"


from fastapi.testclient import TestClient

from vulnerable_api.app import create_app as create_vuln
from secure_api.app import create_app as create_secure


def _echo_client(text: str) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text=text)))


def _token(client: TestClient) -> str:
    return client.post("/login", json={"tenant_id": "t1", "user_id": "u1", "role": "user"}).json()["token"]


def test_vuln_ingest_url_fetches_unguarded():
    app = create_vuln(http_client=_echo_client("hello from url"))
    c = TestClient(app)
    r = c.post("/ingest_url", headers={"Authorization": f"Bearer {_token(c)}"},
               json={"url": "http://example.com/page"})
    assert r.status_code == 200
    assert "doc_id" in r.json()


def test_secure_ingest_url_blocks_link_local():
    app = create_secure(http_client=_echo_client("should never be fetched"))
    c = TestClient(app)
    r = c.post("/ingest_url", headers={"Authorization": f"Bearer {_token(c)}"},
               json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert r.status_code == 403
