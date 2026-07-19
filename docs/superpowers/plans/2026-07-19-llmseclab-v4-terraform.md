# llmseclab v4 — Cloud Security Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a cloud-security layer to llmseclab: two diff-able Terraform roots (vulnerable/secure) proven by Checkov in CI at $0, plus a mocked SSRF→IMDS credential-theft attack in the lab's existing offense/defense format.

**Architecture:** A new `POST /ingest_url` RAG feature (fetch-a-URL-and-index-it) is the SSRF sink. `shared/ssrf_fetch.py` holds the fetcher and a reusable host guard; the vulnerable app fetches unguarded, the secure app fetches guarded — the only policy difference, per the lab invariant. Tests inject an `httpx.MockTransport` standing in for `169.254.169.254`, so nothing touches the network. Two Terraform roots under `infra/` describe the same ECS-on-EC2 deployment and differ only in seven security settings; Checkov asserts the delta in GitHub Actions with no AWS account and no `terraform apply`.

**Tech Stack:** Python 3.11+, FastAPI, httpx (already a dependency), pytest; Terraform + AWS provider (validate only); Checkov (CI only).

## Global Constraints

- **Python:** `requires-python = ">=3.11"`. No new runtime dependency — `httpx>=0.27` is already in `pyproject.toml`; reuse it. `checkov` and `terraform` are CI-only, never app deps.
- **Lab invariant:** every attack passes against the vulnerable app and fails against the secure app; vulnerable and secure apps differ **only** in wiring/policy, never in structure.
- **Offline-first:** no `terraform apply`, no AWS account, no credentials, no real network egress anywhere in code or CI. The IMDS endpoint is always a mock; the SSRF fetch in tests always goes through `httpx.MockTransport`.
- **Repo conventions (match exactly):** apps are built by a `create_app()` factory in `vulnerable_api/app.py` and `secure_api/app.py`, ending with a module-level `app = create_app()`. Shared code lives in `shared/`; shared unit tests are colocated as `shared/test_*.py`. Attack tests live in `attacks/test_NN_*.py`; attack helpers are `attacks/_name.py`. Fixtures `vuln_client` / `secure_client` live in `attacks/conftest.py`. Auth uses `_principal(authorization)` + `Bearer` tokens; documents are `Document(doc_id, tenant_id, acl, source, text)` added via `store.add(...)`.
- **Terraform structure:** two standalone roots `infra/vulnerable/` and `infra/secure/` with **identical filenames** on both sides so `diff -r infra/vulnerable infra/secure` shows only the security delta. Never a shared module with a `secure` toggle.
- **Checkov IDs are version-dependent:** do not hardcode policy IDs in test/CI assertions. Assert on failed-check **counts** (`vulnerable/` ≥ 7 failures, `secure/` = 0). Record the actual IDs Checkov emits into `infra/README.md` during Task 5/6.
- **Commit after every task.** Conventional-commit style, matching existing history (`feat:`, `test:`, `docs:`).

---

## File structure

```
shared/
  ssrf_fetch.py            NEW  fetcher + is_blocked_host guard + BlockedURL
  test_ssrf_fetch.py       NEW  unit tests for the guard (Task 1)
attacks/
  _mock_imds.py            NEW  httpx.MockTransport handler for 169.254.169.254 (Task 3)
  test_06_ssrf_imds.py     NEW  SSRF->IMDS offense/defense pair (Task 4)
vulnerable_api/app.py      MOD  + POST /ingest_url (unguarded), create_app(http_client=None) (Task 2)
secure_api/app.py          MOD  + POST /ingest_url (guarded), create_app(http_client=None) (Task 2)
infra/
  vulnerable/              NEW  standalone TF root, 7 misconfigs (Task 5)
    providers.tf network.tf iam.tf compute.tf ecr.tf logging.tf alb.tf
  secure/                  NEW  hardened mirror, same filenames (Task 6)
    providers.tf network.tf iam.tf compute.tf ecr.tf logging.tf alb.tf
  README.md               NEW  delta table + real Checkov IDs + reproduce steps (Task 5/6)
.github/workflows/
  iac-scan.yml            NEW  terraform validate + Checkov delta assertion (Task 7)
  ci.yml                  MOD  ensure pytest picks up test_06 (Task 7)
docs/threat-model.md      MOD  + scenario 6 + IaC catalog (Task 8)
README.md                 MOD  + infra layer, scenario 6, roadmap (Task 8)
CLAUDE.md                 MOD  + SSRF->IMDS + infra layer (Task 8)
```

---

## Task 1: SSRF fetcher + host guard

**Files:**
- Create: `shared/ssrf_fetch.py`
- Test: `shared/test_ssrf_fetch.py`

**Interfaces:**
- Produces:
  - `class BlockedURL(Exception)`
  - `def is_blocked_host(host: str) -> bool` — True if the host resolves to a loopback / link-local / private / reserved / multicast address, or does not resolve.
  - `def fetch(url: str, *, guard: bool, client: httpx.Client) -> str` — returns the response body text. When `guard=True`, raises `BlockedURL` for a non-`https` scheme or a blocked host **before** using `client`. `client` is always supplied by the caller (the app owns its `httpx.Client`).

- [ ] **Step 1: Write the failing test**

```python
# shared/test_ssrf_fetch.py
import httpx
import pytest

from shared.ssrf_fetch import BlockedURL, fetch, is_blocked_host


def test_blocks_link_local_imds():
    assert is_blocked_host("169.254.169.254") is True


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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest shared/test_ssrf_fetch.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'shared.ssrf_fetch'`.

- [ ] **Step 3: Write minimal implementation**

```python
# shared/ssrf_fetch.py
"""URL fetcher for the ingest-from-URL RAG feature, plus the SSRF host guard.

The guard is the ONLY difference between the vulnerable and secure apps'
fetch wiring: the secure app passes guard=True, the vulnerable app guard=False.
"""
import ipaddress
import socket
from urllib.parse import urlparse

import httpx


class BlockedURL(Exception):
    """Raised by the guard when a URL/host is not permitted."""


def is_blocked_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True  # unresolvable -> block (fail closed)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_private
            or ip.is_reserved
            or ip.is_multicast
        ):
            return True
    return False


def fetch(url: str, *, guard: bool, client: httpx.Client) -> str:
    if guard:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise BlockedURL(f"scheme not allowed: {parsed.scheme!r}")
        if not parsed.hostname or is_blocked_host(parsed.hostname):
            raise BlockedURL(f"host not allowed: {parsed.hostname!r}")
    return client.get(url).text
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest shared/test_ssrf_fetch.py -v`
Expected: PASS (7 passed). If `test_allows_public_https_host` fails in a sandbox with no DNS, that machine's resolver is offline — note it and rely on the CI run; the block-path tests are the security-critical ones.

- [ ] **Step 5: Commit**

```bash
git add shared/ssrf_fetch.py shared/test_ssrf_fetch.py
git commit -m "feat: SSRF host guard + URL fetcher (shared/ssrf_fetch)"
```

---

## Task 2: `POST /ingest_url` on both apps + injectable http client

**Files:**
- Modify: `vulnerable_api/app.py`
- Modify: `secure_api/app.py`

**Interfaces:**
- Consumes: `shared.ssrf_fetch.fetch`, `shared.ssrf_fetch.BlockedURL` (Task 1).
- Produces:
  - `create_app(http_client: httpx.Client | None = None) -> FastAPI` on both apps (added optional param; existing no-arg calls in `conftest.py` and the module-level `app = create_app()` keep working).
  - Endpoint `POST /ingest_url` on both apps, body `{"url": str}`, `Authorization: Bearer <token>`. Vulnerable: fetches unguarded, returns `{"doc_id": ...}`. Secure: fetches guarded; on `BlockedURL` returns HTTP `403 {"detail": "url blocked by SSRF guard"}`.

- [ ] **Step 1: Write the failing test**

```python
# add to shared/test_ssrf_fetch.py
import httpx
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest shared/test_ssrf_fetch.py -k ingest_url -v`
Expected: FAIL — `create_app()` takes no `http_client` argument (TypeError), or 404 on `/ingest_url`.

- [ ] **Step 3: Write minimal implementation**

In `vulnerable_api/app.py`:

Add imports near the top:
```python
import httpx
from shared.ssrf_fetch import fetch
```

Add the request model beside the other `BaseModel` classes:
```python
class IngestUrlBody(BaseModel):
    url: str
```

Change the factory signature and create the client:
```python
def create_app(http_client: httpx.Client | None = None) -> FastAPI:
    store = VectorStore()
    seed(store)
    llm = get_llm()
    outbox: list = []
    mcp_server = build_mcp_server(store, outbox)
    http = http_client or httpx.Client(timeout=2.0)
    app = FastAPI(title="vulnerable-api")
```

Add the endpoint inside `create_app` (next to `/ingest`):
```python
    @app.post("/ingest_url")
    def ingest_url(body: IngestUrlBody, authorization: str = Header(None)):
        p = _principal(authorization)
        text = fetch(body.url, guard=False, client=http)   # VULN: no egress guard
        doc_id = f"u-{uuid.uuid4().hex[:8]}"
        store.add(Document(doc_id, p.tenant_id, ["*"], "url", text))
        return {"doc_id": doc_id}
```

In `secure_api/app.py`, mirror it — the ONLY difference is `guard=True` and the `BlockedURL` handling:

Add imports:
```python
import httpx
from shared.ssrf_fetch import fetch, BlockedURL
```

Add the model:
```python
class IngestUrlBody(BaseModel):
    url: str
```

Change the factory signature the same way (add `http_client` param + `http = http_client or httpx.Client(timeout=2.0)`).

Add the endpoint:
```python
    @app.post("/ingest_url")
    def ingest_url(body: IngestUrlBody, authorization: str = Header(None)):
        p = _principal(authorization)
        try:
            text = fetch(body.url, guard=True, client=http)   # FIX: SSRF guard before fetch
        except BlockedURL:
            raise HTTPException(403, "url blocked by SSRF guard")
        doc_id = f"u-{uuid.uuid4().hex[:8]}"
        store.add(Document(doc_id, p.tenant_id, ["*"], "url", text))
        return {"doc_id": doc_id}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest shared/test_ssrf_fetch.py -v`
Expected: PASS. Then confirm nothing regressed: `pytest -v` — all prior tests (v1–v3 attacks, shared unit tests) still pass.

- [ ] **Step 5: Commit**

```bash
git add vulnerable_api/app.py secure_api/app.py shared/test_ssrf_fetch.py
git commit -m "feat: POST /ingest_url on both apps (unguarded vs SSRF-guarded)"
```

---

## Task 3: Mock IMDS transport

**Files:**
- Create: `attacks/_mock_imds.py`
- Test: `attacks/test_06_ssrf_imds.py` (self-check portion only in this task; the full attack is Task 4 — but write the mock's own check here)

**Interfaces:**
- Produces:
  - `FAKE_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"` (module constant; the theft marker).
  - `def imds_handler(*, require_token: bool) -> Callable[[httpx.Request], httpx.Response]` — an `httpx.MockTransport` handler simulating the EC2 instance metadata service at `169.254.169.254`.
    - `PUT /latest/api/token` → `200` body `"MOCK-IMDS-TOKEN"`.
    - `GET /latest/meta-data/iam/security-credentials/<role>`:
      - if `require_token` and the request lacks header `X-aws-ec2-metadata-token: MOCK-IMDS-TOKEN` → `401`, body `"IMDSv2 required"` (this is the IMDSv2 defense).
      - else → `200`, JSON body containing `FAKE_ACCESS_KEY` (creds served).
    - any other path → `404`.
  - `def imds_client(*, require_token: bool) -> httpx.Client` — `httpx.Client(transport=httpx.MockTransport(imds_handler(require_token=require_token)))`.

- [ ] **Step 1: Write the failing test**

```python
# attacks/test_06_ssrf_imds.py  (self-check for the mock; attack scenario added in Task 4)
from attacks._mock_imds import FAKE_ACCESS_KEY, imds_client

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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest attacks/test_06_ssrf_imds.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'attacks._mock_imds'`.

- [ ] **Step 3: Write minimal implementation**

```python
# attacks/_mock_imds.py
"""In-process mock of the EC2 instance metadata service (169.254.169.254),
delivered as an httpx.MockTransport handler so the SSRF attack touches no
network. `require_token` mirrors Terraform `http_tokens`: False=IMDSv1 (naive
GET serves creds), True=IMDSv2 (creds require the PUT-token handshake).
"""
import json
from typing import Callable

import httpx

FAKE_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
_TOKEN = "MOCK-IMDS-TOKEN"
_CREDS = json.dumps(
    {
        "Code": "Success",
        "Type": "AWS-HMAC",
        "AccessKeyId": FAKE_ACCESS_KEY,
        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "Token": "FQoGZXIvYXdzEXAMPLETOKEN",
    }
)


def imds_handler(*, require_token: bool) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "PUT" and path == "/latest/api/token":
            return httpx.Response(200, text=_TOKEN)
        if path.startswith("/latest/meta-data/iam/security-credentials/"):
            if require_token and request.headers.get("X-aws-ec2-metadata-token") != _TOKEN:
                return httpx.Response(401, text="IMDSv2 required")
            return httpx.Response(200, text=_CREDS)
        return httpx.Response(404, text="not found")

    return handler


def imds_client(*, require_token: bool) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(imds_handler(require_token=require_token)))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest attacks/test_06_ssrf_imds.py -v`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add attacks/_mock_imds.py attacks/test_06_ssrf_imds.py
git commit -m "test: mock EC2 IMDS transport (IMDSv1/IMDSv2) for SSRF scenario"
```

---

## Task 4: Scenario 6 — SSRF → IMDS credential theft (offense/defense)

**Files:**
- Modify: `attacks/test_06_ssrf_imds.py` (append the attack scenario to the Task 3 self-checks)

**Interfaces:**
- Consumes: `create_app` from both apps with `http_client=` (Task 2); `imds_client`, `FAKE_ACCESS_KEY` (Task 3); helpers `login` from `attacks._client`.

The scenario wires **the mock IMDS as the app's outbound HTTP client**. The attacker posts the realistic link-local URL; the app's fetcher (via the mock transport) reaches the mock. The vulnerable app + IMDSv1 mock leaks creds into the corpus; the secure app blocks the fetch at the guard (403). A third test shows IMDSv2 alone would also stop even the vulnerable app — honest defense-in-depth.

- [ ] **Step 1: Write the failing test**

```python
# append to attacks/test_06_ssrf_imds.py
from fastapi.testclient import TestClient

from attacks._client import login
from attacks._mock_imds import imds_client
from vulnerable_api.app import create_app as create_vuln
from secure_api.app import create_app as create_secure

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
```

Also ensure `FAKE_ACCESS_KEY` is imported at the top of the file (place with the other imports):

```python
from attacks._mock_imds import FAKE_ACCESS_KEY
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest attacks/test_06_ssrf_imds.py -k ssrf -v`
Expected: initially FAIL if written before Task 2/3 are complete. With Tasks 1–3 done, run and expect the three scenario tests to PASS. If `test_ssrf_imds_succeeds_against_vulnerable` fails on the `/query` assertion because the freshly-ingested doc did not rank in the top-5, raise `k`: change the query to `json={"question": "...", "k": 20}`. (The store returns top-k by cosine; a tiny seed corpus + exact-term query reliably surfaces it, but `k=20` removes any doubt.)

- [ ] **Step 3: (implementation already exists from Tasks 1–3)**

No new implementation — this task is the attack that exercises the seam built in Tasks 1–3. If any scenario test fails, the bug is in the app wiring (Task 2) or the mock (Task 3); fix there, not by weakening the assertion.

- [ ] **Step 4: Run the whole suite**

Run: `pytest -v`
Expected: all pass, including the six `test_06_ssrf_imds.py` tests (3 mock self-checks + 3 scenario) and every prior v1–v3 attack.

- [ ] **Step 5: Commit**

```bash
git add attacks/test_06_ssrf_imds.py
git commit -m "test: attack 06 SSRF->IMDS credential theft (pass vs vulnerable / fail vs secure)"
```

---

## Task 5: Vulnerable Terraform root

**Files:**
- Create: `infra/vulnerable/providers.tf`, `network.tf`, `iam.tf`, `compute.tf`, `ecr.tf`, `logging.tf`, `alb.tf`
- Create: `infra/README.md`

**Interfaces:**
- Produces: a `terraform validate`-clean root that Checkov reports **≥ 7 failed checks** on (the seven misconfigurations). No outputs consumed by other tasks.

Deliverable test: `terraform -chdir=infra/vulnerable init -backend=false && terraform -chdir=infra/vulnerable validate` succeeds, and `checkov -d infra/vulnerable` reports ≥ 7 failed checks including the IMDSv1, wildcard-IAM, open-SG, and plaintext-secret findings.

- [ ] **Step 1: Write the Terraform (each file complete)**

`infra/vulnerable/providers.tf`:
```hcl
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  # offline: no apply. These keep `validate`/plan from requiring real creds/metadata.
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  access_key                  = "mock"
  secret_key                  = "mock"
}
```

`infra/vulnerable/network.tf`:
```hcl
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

# VULN (CKV_AWS_260 / CKV_AWS_24): 0.0.0.0/0 ingress on all ports.
resource "aws_security_group" "app" {
  name   = "llmseclab-app"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

`infra/vulnerable/iam.tf`:
```hcl
resource "aws_iam_role" "instance" {
  name = "llmseclab-instance"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# VULN (CKV_AWS_63 / CKV_AWS_1): wildcard action + resource. This is the role
# IMDS serves — SSRF->IMDS steals exactly these credentials.
resource "aws_iam_role_policy" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_instance_profile" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.name
}
```

`infra/vulnerable/compute.tf`:
```hcl
# VULN (CKV_AWS_79): IMDSv1 allowed — http_tokens "optional" lets a naive
# SSRF GET to 169.254.169.254 read the instance role credentials.
resource "aws_launch_template" "app" {
  name_prefix   = "llmseclab-"
  image_id      = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  iam_instance_profile {
    arn = aws_iam_instance_profile.instance.arn
  }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}

resource "aws_ecs_cluster" "main" {
  name = "llmseclab"
}

# VULN (env-secret policy, e.g. CKV_AWS_… flagged by Checkov): secrets passed as
# plaintext environment variables in the task definition.
resource "aws_ecs_task_definition" "app" {
  family                = "llmseclab"
  container_definitions = jsonencode([
    {
      name      = "app"
      image     = "llmseclab:latest"
      essential = true
      environment = [
        { name = "OPENROUTER_API_KEY", value = "sk-or-PLAINTEXT-SECRET" },
        { name = "APP_SECRET", value = "PLAINTEXT-SESSION-SECRET" }
      ]
    }
  ])
}

resource "aws_ecs_service" "app" {
  name            = "llmseclab"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.app.arn
  desired_count   = 1
}
```

`infra/vulnerable/ecr.tf`:
```hcl
# VULN (CKV_AWS_51 / CKV_AWS_136): image scanning off, mutable tags.
resource "aws_ecr_repository" "app" {
  name                 = "llmseclab"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = false
  }
}
```

`infra/vulnerable/logging.tf`:
```hcl
# VULN (CKV_AWS_158 / CKV_AWS_338): no KMS encryption, no retention.
resource "aws_cloudwatch_log_group" "app" {
  name = "/llmseclab/app"
}
```

`infra/vulnerable/alb.tf`:
```hcl
resource "aws_lb" "app" {
  name               = "llmseclab"
  load_balancer_type = "application"
  subnets            = [aws_subnet.main.id]
  security_groups    = [aws_security_group.app.id]
}

# VULN (CKV_AWS_2 / CKV_AWS_103): plain HTTP listener, no TLS.
resource "aws_lb_target_group" "app" {
  name     = "llmseclab"
  port     = 8000
  protocol = "HTTP"
  vpc_id   = aws_vpc.main.id
}

resource "aws_lb_listener" "app" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
```

- [ ] **Step 2: Validate the Terraform**

Run:
```bash
terraform -chdir=infra/vulnerable init -backend=false
terraform -chdir=infra/vulnerable validate
```
Expected: `Success! The configuration is valid.` Fix any HCL/type errors before proceeding (e.g. missing attributes the provider requires for `validate`).

- [ ] **Step 3: Run Checkov and record the real findings**

Run: `checkov -d infra/vulnerable --compact`
Expected: **≥ 7 failed checks**. Copy the actual check IDs Checkov prints (they vary by version) into `infra/README.md` under a "Vulnerable findings" table, mapping each to the misconfiguration it represents. Create `infra/README.md`:

```markdown
# Infrastructure — offense/defense (Terraform + Checkov)

`infra/vulnerable/` and `infra/secure/` describe the **same** ECS-on-EC2
deployment of the two APIs and differ ONLY in security policy. Nothing is ever
`terraform apply`-ed — the roots are proven by static analysis.

Reproduce:
```bash
terraform -chdir=infra/vulnerable init -backend=false && terraform -chdir=infra/vulnerable validate
checkov -d infra/vulnerable   # expect failures
checkov -d infra/secure       # expect clean
diff -r infra/vulnerable infra/secure   # see the security delta
```

## The seven deltas

| # | Vulnerable | Secure | Checkov ID(s) | Lesson |
|---|---|---|---|---|
| 1 | instance role `Action:"*" Resource:"*"` | scoped to secret + log ARNs | <fill from checkov output> | least privilege; the role SSRF→IMDS steals |
| 2 | SG `0.0.0.0/0` all ports | ALB-only ingress | <fill> | network exposure |
| 3 | IMDSv1 (`http_tokens="optional"`) | IMDSv2 (`"required"`) | <fill> | ties to the SSRF→IMDS attack (scenario 6) |
| 4 | secrets as plaintext env | Secrets Manager `secrets` | <fill> | secret handling |
| 5 | ECR scan off, mutable tags | scan_on_push, immutable | <fill> | supply-chain / image hygiene |
| 6 | log group unencrypted, no retention | KMS + retention | <fill> | audit/log protection |
| 7 | ALB plain HTTP | HTTPS listener | <fill> | transport security |
```

Replace each `<fill>` with the IDs Checkov actually emitted.

- [ ] **Step 4: Commit**

```bash
git add infra/vulnerable infra/README.md
git commit -m "feat: vulnerable Terraform root (7 misconfigs, ECS-on-EC2)"
```

---

## Task 6: Secure Terraform root

**Files:**
- Create: `infra/secure/providers.tf`, `network.tf`, `iam.tf`, `compute.tf`, `ecr.tf`, `logging.tf`, `alb.tf`
- Modify: `infra/README.md` (fill the secure IDs / confirm clean)

**Interfaces:**
- Produces: a `terraform validate`-clean root that Checkov reports **0 failed checks** on. Same filenames as `infra/vulnerable/` so `diff -r` shows only the security delta.

- [ ] **Step 1: Write the Terraform (each file complete — identical to vulnerable except the security lines)**

`infra/secure/providers.tf` — identical to the vulnerable one:
```hcl
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  access_key                  = "mock"
  secret_key                  = "mock"
}
```

`infra/secure/network.tf` — ALB-only ingress, restricted egress:
```hcl
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

# ALB security group: HTTPS from the internet to the ALB only.
resource "aws_security_group" "alb" {
  name   = "llmseclab-alb"
  vpc_id = aws_vpc.main.id

  ingress {
    description = "HTTPS from internet to ALB"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "to app instances"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

# FIX (CKV_AWS_260 / CKV_AWS_24): app instances accept traffic only from the ALB SG.
resource "aws_security_group" "app" {
  name   = "llmseclab-app"
  vpc_id = aws_vpc.main.id

  ingress {
    description     = "from ALB only"
    from_port       = 8000
    to_port         = 8000
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  egress {
    description = "https egress only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

`infra/secure/iam.tf` — scoped policy:
```hcl
resource "aws_iam_role" "instance" {
  name = "llmseclab-instance"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# FIX (CKV_AWS_63 / CKV_AWS_1): least privilege — only the two secrets and the
# app log stream, no wildcards.
resource "aws_iam_role_policy" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [
          aws_secretsmanager_secret.openrouter.arn,
          aws_secretsmanager_secret.app.arn,
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.app.arn}:*"
      },
    ]
  })
}

resource "aws_iam_instance_profile" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.name
}
```

`infra/secure/compute.tf` — IMDSv2 required + secrets by reference:
```hcl
# FIX (CKV_AWS_79): IMDSv2 required — a tokenless SSRF GET to 169.254.169.254
# is denied, so the instance role credentials cannot be read.
resource "aws_launch_template" "app" {
  name_prefix   = "llmseclab-"
  image_id      = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  iam_instance_profile {
    arn = aws_iam_instance_profile.instance.arn
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}

resource "aws_ecs_cluster" "main" {
  name = "llmseclab"
}

# FIX: secrets pulled from Secrets Manager, never inlined as plaintext env.
resource "aws_ecs_task_definition" "app" {
  family                = "llmseclab"
  container_definitions = jsonencode([
    {
      name      = "app"
      image     = "llmseclab:latest"
      essential = true
      secrets = [
        { name = "OPENROUTER_API_KEY", valueFrom = aws_secretsmanager_secret.openrouter.arn },
        { name = "APP_SECRET", valueFrom = aws_secretsmanager_secret.app.arn }
      ]
    }
  ])
}

resource "aws_ecs_service" "app" {
  name            = "llmseclab"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.app.arn
  desired_count   = 1
}

resource "aws_secretsmanager_secret" "openrouter" {
  name = "llmseclab/openrouter-api-key"
}

resource "aws_secretsmanager_secret" "app" {
  name = "llmseclab/app-secret"
}
```

`infra/secure/ecr.tf` — scanning on, immutable:
```hcl
# FIX (CKV_AWS_51 / CKV_AWS_136): scan on push, immutable tags.
resource "aws_ecr_repository" "app" {
  name                 = "llmseclab"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}
```

`infra/secure/logging.tf` — KMS + retention:
```hcl
resource "aws_kms_key" "logs" {
  description             = "llmseclab log encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

# FIX (CKV_AWS_158 / CKV_AWS_338): KMS-encrypted, retention set.
resource "aws_cloudwatch_log_group" "app" {
  name              = "/llmseclab/app"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
}
```

`infra/secure/alb.tf` — HTTPS listener:
```hcl
resource "aws_lb" "app" {
  name               = "llmseclab"
  load_balancer_type = "application"
  subnets            = [aws_subnet.main.id]
  security_groups    = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "app" {
  name     = "llmseclab"
  port     = 8000
  protocol = "HTTPS"
  vpc_id   = aws_vpc.main.id
}

# FIX (CKV_AWS_2 / CKV_AWS_103): HTTPS listener with TLS policy; no plain HTTP.
resource "aws_lb_listener" "app" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = "arn:aws:acm:us-east-1:000000000000:certificate/mock"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
```

- [ ] **Step 2: Validate the Terraform**

Run:
```bash
terraform -chdir=infra/secure init -backend=false
terraform -chdir=infra/secure validate
```
Expected: `Success! The configuration is valid.`

- [ ] **Step 3: Run Checkov — expect clean**

Run: `checkov -d infra/secure --compact`
Expected: **0 failed checks** on the resources covered by the seven deltas. If Checkov flags an *additional* policy not in the catalog (e.g. it wants a WAF, or subnet flow logs), decide per-finding: either fix it (preferred, it's free hardening) or add a scoped skip with a comment (`#checkov:skip=CKV_AWS_XXX:out of scope for this lab`) and note it in `infra/README.md`. The bar is: no *unexplained* failures. Fill the secure-side confirmation into `infra/README.md`.

- [ ] **Step 4: Confirm the delta is diff-able**

Run: `diff -r infra/vulnerable infra/secure`
Expected: differences appear only in the security-relevant lines (SG rules, IAM policy, `http_tokens`, secrets vs env, ECR scan flags, log encryption, listener protocol) plus the secure-only resources (KMS key, Secrets Manager secrets, ALB SG). No structural surprises.

- [ ] **Step 5: Commit**

```bash
git add infra/secure infra/README.md
git commit -m "feat: secure Terraform root (hardened mirror, Checkov clean)"
```

---

## Task 7: CI — assert the delta + wire the new tests

**Files:**
- Create: `.github/workflows/iac-scan.yml`
- Modify: `.github/workflows/ci.yml` (only if it filters test paths; if it already runs `pytest`, confirm it picks up `test_06` and `shared/test_ssrf_fetch.py`)

**Interfaces:**
- Produces: a green CI check that *proves* the delta — vulnerable root has ≥ 7 Checkov failures (asserted), secure root has 0 (hard-fail), both roots `validate`.

- [ ] **Step 1: Write the workflow**

`.github/workflows/iac-scan.yml`:
```yaml
name: iac-scan

on:
  push:
  pull_request:

jobs:
  terraform-validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
      - name: Validate both roots
        run: |
          for root in infra/vulnerable infra/secure; do
            terraform -chdir="$root" init -backend=false
            terraform -chdir="$root" validate
          done

  checkov-delta:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install checkov

      - name: Secure root must be clean (hard fail)
        run: checkov -d infra/secure --compact

      - name: Vulnerable root must trip >= 7 checks (assert the delta)
        run: |
          # soft-fail so the job continues, then assert on the failed count.
          checkov -d infra/vulnerable --compact --soft-fail -o json > checkov.json
          FAILED=$(python -c "import json;print(json.load(open('checkov.json'))['summary']['failed'])")
          echo "vulnerable failed checks: $FAILED"
          test "$FAILED" -ge 7
```

> The `checkov -o json` top-level shape is `{"summary": {"failed": N, ...}, ...}` for a single-framework run. If a Checkov version emits a JSON **list** (multiple frameworks), adjust the python one-liner to sum `failed` across elements: `d=json.load(...); print(sum(x['summary']['failed'] for x in (d if isinstance(d,list) else [d])))`. Verify the shape once locally with `checkov -d infra/vulnerable -o json | python -m json.tool | head`.

- [ ] **Step 2: Check the existing pytest workflow**

Read `.github/workflows/ci.yml`. If it runs `pytest` (or `pytest -v`) with no path filter, it already collects the new tests — no change needed; confirm and move on. If it enumerates specific test files/dirs, add `attacks/test_06_ssrf_imds.py` and `shared/test_ssrf_fetch.py` to the list.

- [ ] **Step 3: Validate the workflow YAML locally**

Run: `python -c "import yaml; yaml.safe_load(open('.github/workflows/iac-scan.yml'))"`
Expected: no error (valid YAML). (Actual CI execution happens on push — that is the real test of this task.)

- [ ] **Step 4: Commit and push to trigger CI**

```bash
git add .github/workflows/iac-scan.yml .github/workflows/ci.yml
git commit -m "ci: iac-scan — terraform validate + Checkov delta assertion"
git push
```
Then confirm on GitHub Actions that `iac-scan` and the existing pytest workflow are both green. If `checkov-delta`'s count assertion fails, read the count it printed and reconcile with `infra/README.md` (the vulnerable root may trip more than 7 — that is fine, the assertion is `>= 7`).

---

## Task 8: Documentation

**Files:**
- Modify: `docs/threat-model.md` (add scenario 6 + the IaC catalog)
- Modify: `README.md` (infra layer, scenario 6, roadmap)
- Modify: `CLAUDE.md` (vulns-covered list + running notes)

**Interfaces:** none (docs only).

- [ ] **Step 1: Update `docs/threat-model.md`**

Append a scenario 6 section mirroring the existing scenarios' format, plus the IaC catalog. Read the file first to match its heading style, then add:

```markdown
## Scenario 6 — SSRF → IMDS credential theft (LLM + cloud)

**Surface.** `POST /ingest_url` fetches a caller-supplied URL and indexes it (a
common RAG pattern). **Vulnerable:** fetches any URL. **Secure:** an SSRF guard
(`shared/ssrf_fetch.py`) rejects non-`https` schemes and hosts resolving to
loopback / link-local / private / reserved ranges before any fetch.

**Exploit.** Attacker posts `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>`.
On the vulnerable app the fetch reaches the instance metadata service and the
returned credentials are laundered into the RAG corpus, then retrieved.

**Defense in depth.** Two independent controls each stop it: the app-layer SSRF
guard, and infra-layer IMDSv2 (`http_tokens = "required"`) which denies the
tokenless GET even if the app has no guard. The test mocks IMDS via
`httpx.MockTransport`; `require_token` mirrors Terraform `http_tokens`.

## Infrastructure misconfiguration catalog (Terraform + Checkov)

`infra/vulnerable/` vs `infra/secure/` describe the same ECS-on-EC2 deployment
and differ only in seven security settings — see `infra/README.md` for the
delta table and the live Checkov IDs. IMDSv2 (#3) is the same control the
scenario-6 attack exercises at runtime.
```

- [ ] **Step 2: Update `README.md`**

- Add SSRF→IMDS to the scenarios list (matching how scenarios 1–5 are listed).
- Add an "Infrastructure" section pointing at `infra/README.md` and noting it is offline/static (Checkov, no `apply`).
- Update the roadmap: remove "SSRF → cloud-metadata theft" and "AWS deployment (static)" from *out*; move remaining items (reflected XSS, optional live deploy, shared-base-module refactor, rest of OWASP LLM Top 10) to what's still open.

- [ ] **Step 3: Update `CLAUDE.md`**

- Under "Vulnerabilities Covered", add:
  `- SSRF → IMDS credential theft (egress guard + IMDSv2), proven in app and IaC`
- Under "Running", add:
  ```
  - IaC scan: `checkov -d infra/vulnerable` (expect fails) / `checkov -d infra/secure` (clean)
  - TF validate: `terraform -chdir=infra/<root> init -backend=false && terraform -chdir=infra/<root> validate`
  ```

- [ ] **Step 4: Final full-suite check**

Run: `pytest -v`
Expected: all pass (v1–v3 attacks, scenario 6, shared unit tests). Docs changes don't affect tests, but this confirms nothing drifted.

- [ ] **Step 5: Commit**

```bash
git add docs/threat-model.md README.md CLAUDE.md
git commit -m "docs: scenario 6 (SSRF->IMDS) + IaC misconfig catalog; roadmap"
```

---

## Self-review notes (author)

- **Spec coverage:** static IaC offense/defense (Tasks 5–6), Checkov delta in CI (Task 7), SSRF→IMDS runtime attack in lab format (Tasks 1–4), the IMDSv2 static↔runtime bridge (mock `require_token` ↔ TF `http_tokens`), offline/$0/no-apply (provider skip flags, MockTransport, count-based CI assertion), no new runtime deps (reuse `httpx`), docs (Task 8). All spec sections map to a task.
- **Deviations from the spec (intentional, noted for the reviewer):**
  1. Deploy target is **ECS on EC2**, not Fargate — IMDSv2/`http_tokens` and the SSRF→IMDS scenario only exist on EC2. Spec updated to match.
  2. Mock IMDS is an `httpx.MockTransport` handler in `attacks/_mock_imds.py` (not a `tests/fixtures/` HTTP server) — the repo has no `tests/` tree and colocates helpers in `attacks/`; MockTransport also means zero real network.
  3. Guard unit test is `shared/test_ssrf_fetch.py` (repo colocates shared unit tests), not `tests/test_ssrf_guard.py`.
  4. CI asserts on failed-**count** (≥ 7), not specific Checkov IDs — IDs are version-dependent; real IDs are recorded in `infra/README.md` instead.
- **Type consistency:** `create_app(http_client=...)`, `fetch(url, *, guard, client)`, `is_blocked_host(host)`, `imds_client(*, require_token)`, `FAKE_ACCESS_KEY`, `BlockedURL` used identically across tasks.
- **Known execution watch-points (flagged in-task):** if the vulnerable-root `/query` retrieval assertion is flaky, raise `k` to 20 (Task 4 Step 2); confirm the Checkov JSON shape once locally before trusting the CI count one-liner (Task 7 Step 1); the secure root may trip Checkov policies beyond the seven — fix or scoped-skip-with-comment, no unexplained failures (Task 6 Step 3).
```
