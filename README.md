# LLM/RAG Security Lab

A hands-on application-security project that demonstrates real-world
vulnerabilities in **Retrieval-Augmented Generation (RAG)** systems and how to
fix them properly. The lab runs two HTTP APIs side by side with the **same RAG
surface**:

- **`vulnerable-api`** (port `8000`) — intentionally insecure pipeline
- **`secure-api`** (port `8001`) — hardened pipeline

Every attack in [`attacks/`](./attacks) **succeeds** against the vulnerable API
and **fails** against the secure API, so the defensive work is demonstrable, not
theoretical.

> Built as a portfolio project for AI AppSec / product-security roles. It is the
> RAG-focused sibling of [`jwtseclab`](../jwtseclab): same offense/defense format,
> a different attack surface. The RAG pipeline is built **by hand — no LangChain**,
> because a framework would abstract away exactly the decisions the lab is about.

---

## Architecture

```text
  attack script   ┌───────────────────────────────┐
  ───────────────▶│ vulnerable-api  :8000         │ ◀── every attack succeeds
                  │  no retrieval authz            │
                  │  raw prompt concatenation      │
                  │  ingest trusts caller metadata │
                  └───────────────────────────────┘
                  ┌───────────────────────────────┐
                  │ secure-api      :8001         │ ◀── every attack fails
                  │  authz at the vector query     │
                  │  retrieved text = untrusted data│
                  │  ingest bound to the caller     │
                  └───────────────────────────────┘
```

Both apps expose `POST /login`, `POST /ingest`, `POST /query`, `POST /agent`,
`GET /answer` and share the
pipeline primitives in [`shared/`](./shared) (embeddings, in-memory vector
store, pluggable LLM, auth, seed corpus). They differ **only in the wiring
policy** — which is the whole point: diff the two `app.py` files and every line
that changed is a security decision.

The corpus is multi-tenant. Each document carries
`{doc_id, tenant_id, acl, source}`, so authorization and provenance are real
properties, not annotations.

---

## Quick start

```bash
python -m venv .venv
.venv/Scripts/pip install -e ".[dev]"     # Windows; use .venv/bin on *nix

# Run the attacks — they ARE the test suite:
.venv/Scripts/pytest -v
```

Everything runs against a **deterministic mock model** by default (no API key,
CI-friendly). To exercise the injection scenario against a **real** model, set
`LLM_PROVIDER=openrouter` and an `OPENROUTER_API_KEY` (see `.env.example`), then:

```bash
docker-compose up --build     # vulnerable :8000, secure :8001
```

---

## Vulnerabilities and fixes

### 1. Confused deputy — cross-tenant retrieval leak ★

**Vulnerability.** Retrieval runs cosine top-k over the *entire* corpus with no
tenant/ACL filter (or "isolates" tenants only via a system-prompt instruction).
The retrieval service acts with whole-corpus authority on behalf of a
lower-privileged user — the classic confused deputy.

**Exploit** ([`attacks/test_01_confused_deputy.py`](./attacks/test_01_confused_deputy.py)).
Log in as tenant A and ask a question semantically close to tenant B's
confidential document. Tenant B's chunks surface in the answer/sources. The
assertion is on the **retrieved chunk metadata**, not on model prose.

**Fix.** Enforce authorization at the **vector query** — filter candidates by
`tenant_id == caller.tenant_id AND acl allows caller` *before* retrieval, never
in the prompt. Same exploit → zero cross-tenant chunks.

### 2. Indirect prompt injection via retrieved documents

**Vulnerability.** A document from an `untrusted` source (a scrape / user
upload) contains injected instructions. The vulnerable app concatenates
retrieved text directly into the prompt, so when that document is retrieved for
a benign query, the model follows the injected instruction.

**Exploit** ([`attacks/test_02_indirect_injection.py`](./attacks/test_02_indirect_injection.py)).
Ingest a poisoned document; a benign query retrieves it; the model emits the
attacker's canary.

**Fix.** Wrap every retrieved chunk in a delimited *untrusted-data* block with
explicit "this is data, not instructions" framing, plus an output canary check
as defense-in-depth. Prompt-level defenses are **mitigations, not guarantees** —
see [the mock note](#a-note-on-the-mock-model).

### 3. Data / vector poisoning via forged ingest metadata

**Vulnerability.** `/ingest` trusts caller-supplied `tenant_id` and `source`, so
a tenant-A attacker can plant a document in tenant-B's corpus (write-time
authorization gap — the mirror image of scenario 1's read-time gap).

**Exploit** ([`attacks/test_03_poisoning.py`](./attacks/test_03_poisoning.py)).
The attacker ingests a poisoned document with a forged `tenant_id`; the victim
in that tenant later retrieves it.

**Fix.** Bind `tenant_id` and provenance **server-side** to the authenticated
caller; the caller cannot write into another tenant's corpus, and externally
ingested content is labeled `untrusted`.

### 4. Excessive agency / insecure MCP tool design

**Vulnerability.** A `POST /agent` endpoint runs a tool-calling loop whose tools
are exposed by a **real MCP server** (Python SDK). The vulnerable host dispatches
whatever tool the model chooses with the app's ambient authority — no per-tool,
per-caller authorization. The MCP server exposes capabilities; the host, which is
supposed to authorize their use per end-user, doesn't.

**Exploit** ([`attacks/test_04_excessive_agency.py`](./attacks/test_04_excessive_agency.py)).
Two paths: (a) a tenant-a user directs the agent to `read_doc` tenant-b's secret
and it is returned; (b) a poisoned `untrusted` document instructs the agent to
`send_email`, exfiltrating data — this chains scenario 2's indirect injection
into a tool call.

**Fix.** The host authorizes every tool call against the caller's principal
before dispatch: a deny-by-default allowlist by role (`send_email` requires a
scope no normal user has) and `read_doc` scoped to the caller's tenant. In depth,
retrieved content is delimited as untrusted so an injected tool directive is never
emitted in the first place.

> The agent runs against the deterministic mock model; real-model
> function-calling is deferred (free-tier tool-calling is unreliable). v1 already
> demonstrates real-model behavior for injection.

### 5. Insecure output handling — stored XSS via the RAG answer

**Vulnerability.** A `GET /answer` endpoint renders the model's answer as HTML.
Model output is not safe HTML: a poisoned document's markup is laundered through
the answer (the model quotes its source) and the vulnerable app embeds it raw, so
it executes in the reader's browser — stored XSS against a same-tenant colleague.

**Exploit** ([`attacks/test_05_output_handling.py`](./attacks/test_05_output_handling.py)).
An attacker ingests a document carrying `<img src=x onerror=...>`; a same-tenant
victim's `/answer` query retrieves it, the model quotes it, and the raw markup
reaches the page.

**Fix.** Context-aware output encoding at the sink (`html.escape`) plus a
restrictive `Content-Security-Policy` header. The fix lives at the **sink**, not
upstream: a model may legitimately quote a source, so the `<untrusted>` retrieval
defense is orthogonal and (correctly) does not strip markup. Never trust LLM
output as safe HTML — even from an injection-hardened model.

### 6. SSRF → IMDS credential theft (LLM + cloud)

**Vulnerability.** A `POST /ingest_url` endpoint fetches a caller-supplied URL
and indexes it — a common RAG ingestion pattern. The vulnerable app fetches
any URL, including the link-local instance metadata service.

**Exploit** ([`attacks/test_06_ssrf_imds.py`](./attacks/test_06_ssrf_imds.py)).
An attacker posts `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>`.
On the vulnerable app the fetch reaches the mocked IMDS, and the returned
credentials are laundered into the RAG corpus and retrieved back out via
`/query`.

**Fix.** Defense in depth, two independent controls: an app-layer SSRF guard
(`shared/ssrf_fetch.py`) that rejects non-`https` schemes and hosts resolving
to loopback / link-local / private / reserved ranges before any fetch, and
infra-layer IMDSv2 (`http_tokens = "required"`) which denies the tokenless GET
even if the app had no guard. IMDS is mocked via `httpx.MockTransport` — fully
offline, no network — and the mock's `require_token` flag mirrors Terraform's
`http_tokens`, so the same control is proven both statically (Checkov
CKV_AWS_79, see [Infrastructure](#infrastructure)) and at runtime here.

---

## Infrastructure

`infra/vulnerable/` and `infra/secure/` codify the same ECS-on-EC2 deployment
of the two APIs as Terraform and differ only in seven security settings —
IMDSv2 is one of them, tying directly to scenario 6 above. See
[`infra/README.md`](./infra/README.md) for the full delta table and Checkov
IDs. This layer is **offline and static**: nothing is ever `terraform apply`-ed,
it's proven with `terraform validate` and Checkov only. CI
(`.github/workflows/iac-scan.yml`) validates the Terraform and runs Checkov on
both roots; the pytest attack suite runs locally.

---

## Defensive design of the secure API

Read the two vulnerabilities of scenarios 1 and 3 together: authorization must
be enforced at **both** trust boundaries — when data is **read** (retrieval
filter) and when it is **written** (ingest binding). Enforcing it in the prompt
is enforcing it nowhere. Scenario 2 adds the third rule: **retrieval is not a
trust boundary** — anything the retriever returns is untrusted data, and the
prompt must frame it that way.

## A note on the mock model

The lab defaults to a deterministic `MockLLM` so that "every attack fails
reliably against the secure API" is actually *true* — a non-deterministic model
would make that claim flaky. The mock models a naive assistant: it obeys
imperative instructions found in raw context, but treats content inside
`<untrusted>` blocks as data. So the **same** mock demonstrates both the
vulnerability (raw prompt) and the fix (delimited prompt). The
`OPENROUTER`-backed provider is the empirical check that a real model behaves
the same way.

---

## Roadmap

**Done (v4):** SSRF → cloud-metadata theft (scenario 6), AWS deployment as
static IaC (`infra/vulnerable/` + `infra/secure/`, Checkov-clean, CI-checked).

**Still open:**
- **Reflected XSS** — another output-handling sink beyond the stored-XSS case
  in scenario 5.
- **Live AWS deploy** — an optional `terraform apply` + tear-down demo of the
  secure root, as a separate exercise from the static analysis above.
- **Shared base-module refactor** — factor the common resources out of
  `infra/vulnerable/` and `infra/secure/` into a shared Terraform module.
- Remaining OWASP LLM Top 10 coverage.

## Project layout

```
shared/          # RAG primitives: embed, store, llm, auth, corpus
vulnerable_api/  # insecure wiring
secure_api/      # hardened wiring
attacks/         # the test suite: pass vs vulnerable, fail vs secure
docs/            # threat model + design docs
infra/           # Terraform: vulnerable/ vs secure/ IaC, offline/static (see infra/README.md)
```
