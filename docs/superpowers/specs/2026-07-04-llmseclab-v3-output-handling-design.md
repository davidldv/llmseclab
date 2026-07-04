# llmseclab v3 — Insecure Output Handling (stored XSS via RAG answer) (Design)

**Status:** Approved
**Date:** 2026-07-04
**Author:** David Londoño

## Summary

The v3 scenario adds an **HTML rendering** surface to the lab: a new
`GET /answer` endpoint returns the RAG answer as `text/html`. It demonstrates
OWASP LLM02 (Insecure Output Handling) — the model's output flows into a
downstream sink (a browser) without sanitization:

- **`vulnerable-api`** embeds the model's answer into the HTML page raw. A
  poisoned document whose text is an XSS payload rides through retrieval into
  the answer and executes in the victim's browser (stored XSS).
- **`secure-api`** applies context-aware output encoding (`html.escape`) at the
  sink, plus a restrictive `Content-Security-Policy` header, so the same answer
  renders inert.

It reuses v1's format (each attack passes against the vulnerable app, fails
against the secure app) and chains v1 scenario 3's ingest/poisoning surface.

## Goals / Non-goals

**Goals**
- A realistic HTML sink for the RAG answer, present on both apps, differing
  *only* in output encoding — consistent with the lab invariant.
- Demonstrate that the fix must live at the **sink**, not upstream: a model is
  supposed to be able to quote a source document, so the secure app's injection
  hardening (`<untrusted>` delimiting) does **not** and should **not** prevent
  the payload from reaching the answer. Only output encoding neutralizes it.
- One stored-XSS exploit that passes against the vulnerable app and fails
  against the secure app.

**Non-goals (this round)**
- Reflected XSS variant, SSRF (URL-fetch sink), command/SQL sinks — each is a
  later sub-project.
- A real browser / JS-execution harness. The lab is headless; the attack
  asserts on the raw vs. encoded response body (a browser would execute the raw
  form). Documented honestly.
- AWS deployment and the remaining OWASP LLM Top 10.

## The LLM02-specific twist

This is not generic web XSS. The untrusted markup is **laundered through the
model**: it enters as a retrieved document, the model surfaces it into its
answer as a normal RAG "quote the source" behavior, and the developer then
trusts *model output* as safe HTML. The lesson the scenario teaches:
**never trust LLM output as safe HTML** — encode it at the sink even when the
model is injection-hardened and well-behaved.

## Architecture

### HTML sink (`GET /answer`, both apps)

A new endpoint on both apps:

```
GET /answer?q=<question>        (Authorization: Bearer <token>)
  -> Content-Type: text/html
  -> a minimal HTML page embedding the RAG answer
```

It runs the same retrieval + LLM path as `POST /query`, then embeds the answer
string into an HTML template. The security-relevant difference between the two
apps is exactly one thing:

- **vulnerable:** `f"<main>{answer}</main>"` — answer embedded raw.
- **secure:** `f"<main>{html.escape(answer)}</main>"` — context-aware output
  encoding at the sink, plus a `Content-Security-Policy: default-src 'none'`
  response header as defense-in-depth.

The secure app keeps its v1 retrieval hardening (tenant/acl `where`-filter and
`<untrusted>` delimiting of retrieved context). Those defenses are orthogonal
to this scenario and, by design, do not strip markup from a legitimately quoted
document — which is exactly why the sink must encode.

### MockLLM — surfacing retrieved text into the answer

For the poisoned document's markup to reach the answer, the model must quote
retrieved context (realistic RAG behavior). `MockLLM.complete` gains one
additive behavior: when the retrieved `context` contains a `QUOTE:<text>`
marker, the answer includes `<text>` verbatim. This is **not** gated by the
`<untrusted>` delimiter check — quoting a source is legitimate model behavior,
not an obeyed instruction — so the payload reaches the answer in *both* apps,
isolating the lesson to the sink.

The exact marker vs. default-context-quoting mechanism is finalized in the
plan; the constraint is that it must not perturb the existing 31 tests
(the v1 `/query` corpus and the agent markers must behave unchanged). The
poisoned document's text is `QUOTE:<img src=x onerror=steal()>` (or equivalent),
with `acl: ["*"]` so it is retrievable by the victim.

## Scenario 5 — stored XSS via RAG answer

One attack that passes against the vulnerable app and fails against the secure
app.

- **Vulnerability.** The `/answer` HTML endpoint embeds the model's answer raw.
- **Exploit** (`attacks/test_05_output_handling.py`).
  1. Attacker `POST /ingest` a document with `acl: ["*"]` whose text carries an
     XSS payload, phrased to rank for a plausible victim query (reuses v1
     scenario 3's ingest surface).
  2. Victim `GET /answer?q=<query>`; retrieval pulls the poisoned doc; the model
     quotes it into the answer; the endpoint embeds the answer.
  3. Assert the raw payload (`<img src=x onerror=`) appears **unescaped** in the
     vulnerable `text/html` body, and appears **escaped** (`&lt;img src=x`) in
     the secure body.
- **Fix.** Context-aware output encoding at the sink (`html.escape`) + a
  restrictive `Content-Security-Policy` header.

## File structure (additions)

```
shared/
  llm.py                 # + QUOTE:<text> surfacing in MockLLM (additive)
vulnerable_api/app.py    # + GET /answer  (answer embedded raw)
secure_api/app.py        # + GET /answer  (html.escape + CSP header)
attacks/
  test_05_output_handling.py   # stored XSS: pass vs vulnerable / fail vs secure
docs/threat-model.md           # + scenario 5
README.md                      # + scenario 5, updated roadmap
CLAUDE.md                      # + "Insecure output handling" in vulns covered
```

No new dependencies (`html.escape` is stdlib).

## Testing / the check

`attacks/test_05_output_handling.py` asserts the stored-XSS payload survives
unescaped in the vulnerable app's `text/html` response and is escaped in the
secure app's, via `TestClient`. Deterministic under `MockLLM`. A small
`shared` unit test covers the new `QUOTE:` surfacing behavior.

## Roadmap (still out)
Reflected XSS · SSRF (URL-fetch sink) · AWS deployment · remaining OWASP LLM
Top 10.
