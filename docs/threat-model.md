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

## AWS target architecture (v2 — designed, not built)
secure-api container -> ECS Fargate / App Runner behind ALB; Cognito auth;
CloudWatch structured logging of requests + retrieval authorization decisions;
secrets in SSM Parameter Store.
