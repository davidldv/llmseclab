# Threat Model

Lab simplification: `/login` is unauthenticated (mints a token for any claimed
identity). Credential theft is out of scope — jwtseclab covers that. Each
scenario isolates one RAG-specific flaw.

## 1. Confused deputy — cross-tenant retrieval leak
- Asset: tenant-b confidential documents.
- STRIDE: Information Disclosure.
- Flaw: retrieval runs over the whole corpus with no authorization filter.
- Control: enforce `tenant_id`/ACL at the vector query, not in the prompt.

## 2. Indirect prompt injection
- Asset: application/model behavior; protected data reachable via tools/context.
- STRIDE: Tampering / Elevation of Privilege.
- Flaw: retrieved content is concatenated into the prompt as instructions.
- Control: delimit retrieved content as untrusted data; instruction hierarchy;
  output canary check. Mitigation, not a guarantee — hence the real-model check.

## 3. Data poisoning via forged ingest metadata
- Asset: integrity of a victim tenant's corpus.
- STRIDE: Tampering.
- Flaw: `/ingest` trusts caller-supplied `tenant_id`/`source`.
- Control: bind `tenant_id` and provenance server-side to the authenticated caller.

## 4. Excessive agency / insecure MCP tool design
- Asset: cross-tenant data; external egress (email).
- STRIDE: Elevation of Privilege / Information Disclosure.
- Flaw: the agent host dispatches any model-chosen MCP tool call with the app's
  ambient authority — no per-tool, per-caller authorization.
- Control: the host authorizes every tool call against the caller's principal
  (deny-by-default allowlist by role; read_doc scoped to the caller's tenant).
  The MCP server exposes capabilities; the host owns authorization.

## 5. Insecure output handling — stored XSS via RAG answer
- Asset: the session/browser of a user who reads a RAG answer.
- STRIDE: Tampering / Elevation of Privilege (script execution in the victim's browser).
- Flaw: `GET /answer` renders the model's answer as HTML raw. A poisoned document's
  markup is laundered through the answer (the model quotes its source) and executes.
- Control: context-aware output encoding at the sink (`html.escape`) + a restrictive
  `Content-Security-Policy` header. The fix lives at the sink, not upstream: a model
  may legitimately quote a source, so `<untrusted>` retrieval delimiting is orthogonal
  and does not strip markup. Never trust LLM output as safe HTML.

## 6. SSRF → IMDS credential theft
- Asset: cloud credentials of the app's IAM role (instance profile).
- STRIDE: Information Disclosure / Elevation of Privilege.
- Flaw: `POST /ingest_url` fetches and indexes a caller-supplied URL with no
  destination restriction, so it reaches the link-local instance metadata
  service and the returned credentials are laundered into the RAG corpus.
- Control: two independent layers. App-layer: an SSRF guard
  (`shared/ssrf_fetch.py`) rejects non-`https` schemes and hosts resolving to
  loopback / link-local / private / reserved ranges before any fetch.
  Infra-layer: IMDSv2 (`http_tokens = "required"`) denies the tokenless GET
  even if the app has no guard. The IMDS is mocked via `httpx.MockTransport`
  (offline, no network); `require_token` in the test mirrors Terraform's
  `http_tokens`, so the same control is proven both statically (Checkov
  CKV_AWS_79) and at runtime (this attack).
- Known limitations: the app-layer guard resolves the host once during
  validation, then `httpx` re-resolves on the actual fetch — a DNS-rebinding
  window (public IP at check-time, `169.254.169.254` at fetch-time) that this
  lab does not close (see the comment in `shared/ssrf_fetch.py`). This is why
  the control is layered: even if the guard is bypassed via rebinding, IMDSv2
  still denies the tokenless GET, so credential theft still fails. A
  production-grade guard would resolve once and connect to the pinned IP
  (with Host/SNI preserved) instead of trusting a second resolution.

## Infrastructure misconfiguration catalog (Terraform + Checkov)

`infra/vulnerable/` and `infra/secure/` describe the same ECS-on-EC2
deployment of the two APIs and differ only in seven security settings — see
`infra/README.md` for the full delta table and the live Checkov IDs. IMDSv2
(delta #3) is the same control scenario 6 exercises at runtime; the other six
(IAM scope, network exposure, secret handling, image hygiene, log protection,
transport security) are proven statically only. CI
(`.github/workflows/iac-scan.yml`) validates the Terraform and runs Checkov on
both roots; the pytest attack suite runs locally.

## AWS target architecture (v2 — designed, not built) (original v2 sketch — superseded by the v4 IaC in `infra/`)
secure-api container -> ECS Fargate / App Runner behind ALB; Cognito auth;
CloudWatch structured logging of requests + retrieval authorization decisions;
secrets in SSM Parameter Store.

See `infra/README.md` for the actual built design (ECS-on-EC2, Secrets Manager,
IMDSv2) that shipped in v4.
