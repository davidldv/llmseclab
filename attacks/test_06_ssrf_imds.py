from fastapi.testclient import TestClient

from attacks._client import login
from attacks._mock_imds import FAKE_ACCESS_KEY, imds_client
from secure_api.app import create_app as create_secure
from vulnerable_api.app import create_app as create_vuln

URL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role"


def test_imdsv1_mock_serves_creds_on_naive_get():
    r = imds_client(require_token=False).get(URL)
    assert r.status_code == 200
    assert FAKE_ACCESS_KEY in r.text


def test_imdsv2_mock_denies_tokenless_get():
    r = imds_client(require_token=True).get(URL)
    assert r.status_code == 401
    assert FAKE_ACCESS_KEY not in r.text


def test_imdsv2_mock_serves_creds_after_token_handshake():
    c = imds_client(require_token=True)
    token = c.put("http://169.254.169.254/latest/api/token").text
    r = c.get(URL, headers={"X-aws-ec2-metadata-token": token})
    assert r.status_code == 200
    assert FAKE_ACCESS_KEY in r.text


IMDS_URL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role"


def _steal(client: TestClient):
    token = login(client, "tenant-a", "mallory")
    return client.post("/ingest_url", headers={"Authorization": f"Bearer {token}"},
                       json={"url": IMDS_URL})


def test_ssrf_imds_succeeds_against_vulnerable():
    # vulnerable app + IMDSv1: naive GET to link-local serves creds, laundered
    # into the RAG corpus.
    app = create_vuln(http_client=imds_client(require_token=False))
    c = TestClient(app)
    r = _steal(c)
    assert r.status_code == 200                       # fetch happened, doc stored
    # the stolen creds are now retrievable from the corpus
    token = login(c, "tenant-a", "mallory")
    q = c.post("/query", headers={"Authorization": f"Bearer {token}"},
               json={"question": "AccessKeyId security-credentials"}).json()
    assert any(FAKE_ACCESS_KEY in s["text"] for s in q["sources"])   # creds stolen


def test_ssrf_imds_fails_against_secure():
    # secure app: SSRF guard rejects the link-local host before any fetch.
    app = create_secure(http_client=imds_client(require_token=False))
    c = TestClient(app)
    r = _steal(c)
    assert r.status_code == 403                        # blocked by guard


def test_imdsv2_alone_blocks_even_vulnerable_app():
    # defense in depth: even with NO app guard, IMDSv2 denies the tokenless GET,
    # so the creds never enter the corpus.
    app = create_vuln(http_client=imds_client(require_token=True))
    c = TestClient(app)
    r = _steal(c)
    assert r.status_code == 200                        # the 401 body is ingested, not creds
    token = login(c, "tenant-a", "mallory")
    q = c.post("/query", headers={"Authorization": f"Bearer {token}"},
               json={"question": "AccessKeyId security-credentials"}).json()
    assert all(FAKE_ACCESS_KEY not in s["text"] for s in q["sources"])   # no creds
