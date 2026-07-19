# llmseclab v4 — Cloud Security Layer (Terraform IaC offense/defense + SSRF→IMDS) (Design)

**Status:** Approved
**Date:** 2026-07-19
**Author:** David Londoño

## Summary

v4 adds an **infrastructure layer** to the lab. It carries the same invariant as
every prior scenario — *the attack passes against the vulnerable side, fails
against the secure side, and the two differ only in policy* — and expresses it
at two levels:

- **Static (IaC).** Two Terraform roots describe the *same* ECS-on-EC2
  deployment of the two APIs. `infra/vulnerable/` carries seven realistic
  misconfigurations; `infra/secure/` is the hardened mirror. Checkov, run in
  GitHub Actions, fails on the vulnerable root (expected) and is clean on the
  secure root. Runs at **$0, offline, with no AWS account** — nothing is ever
  `terraform apply`-ed.
- **Runtime (mocked).** A new attack script demonstrates SSRF → IMDS credential
  theft: an application SSRF reaches a mocked `169.254.169.254`, steals
  credentials against the vulnerable app (IMDSv1), and is blocked against the
  secure app (app-layer SSRF guard + IMDSv2). Deterministic, offline.

The SSRF scenario is the **bridge** between the two levels: the same IMDSv2
requirement appears once as a Checkov finding on the Terraform (`CKV_AWS_79`)
and once as the mock IMDS server's runtime behavior. One control, proven both
statically and dynamically.

This targets the "AWS + Terraform" expectation that AppSec job descriptions
increasingly list — framed as cloud *security posture* (IAM least privilege,
network exposure, IMDSv2, secrets, IaC scanning in CI), not generic DevOps.

## Goals / Non-goals

**Goals**
- Two `terraform validate`-clean roots describing the same ECS Fargate stack,
  differing only in security policy, diff-able side by side.
- Seven named misconfigurations in the vulnerable root, each mapped to a
  specific Checkov policy ID that fails on vulnerable/ and is absent on secure/.
- A GitHub Actions job that **asserts the security delta**: green means
  vulnerable/ tripped the expected policies AND secure/ is clean — not a red X
  that reads as a broken repo.
- One runtime SSRF→IMDS attack (`test_06_ssrf_imds.py`) in the lab's existing
  format: pass vs vulnerable, fail vs secure.
- Everything reproducible by any reviewer with `git clone` + `checkov` + `pytest`.
  No AWS account, no spend, no credentials.

**Non-goals (this round)**
- Any `terraform apply` / live AWS deployment. Offline-first by decision. The
  Terraform is an artifact proven by static analysis, not a running system.
- A real link-local IMDS endpoint or a real browser/JS harness. The IMDS server
  is an in-process mock; the fetcher is pointed at it via dependency injection.
  Documented honestly, the same way v3 documents asserting on response bodies
  rather than executing JS.
- A production-grade reference VPC (NAT gateways, multi-AZ, WAF rules engine).
  The roots contain the minimum realistic resources needed to make each finding
  land — the lab teaches deltas, not a reference architecture.
- App Runner / Lambda targets, tfsec/Trivy as primary scanner, remaining OWASP
  LLM Top 10 items. Noted as alternatives / future work.

## Decisions (locked during brainstorming)

- **Offline-first, IaC + scan only.** No `apply`, $0, always-green CI.
- **Scope includes the mocked SSRF→IMDS runtime scenario**, keeping the lab's
  attack-script DNA rather than shipping pure static analysis.
- **Deploy target described by the Terraform: ECS on EC2** (launch template +
  instance role + capacity provider) — chosen over Fargate specifically because
  IMDSv2 (`metadata_options { http_tokens }`) is an EC2 construct: Fargate tasks
  do not expose the instance metadata service, so the classic SSRF→IMDS
  credential-theft scenario and the `CKV_AWS_79` finding only exist on EC2.
  Still a rich misconfiguration surface (instance-role IAM, security groups,
  secrets, ECR, CloudWatch, ALB).
- **Primary scanner: Checkov** — per-policy pass/fail maps cleanly onto the
  offense/defense invariant. Trivy (already in the author's toolset) / tfsec are
  drop-in alternatives, noted, not used.
- **Structure: two full standalone Terraform roots** (`infra/vulnerable/`,
  `infra/secure/`), not a shared module with a `secure` toggle. Duplication that
  makes the security delta `diff`-able and `grep`-able is a feature here — the
  same reasoning that keeps `vulnerable_api`/`secure_api` as separate packages.
  A shared-base-module refactor is noted as future work if the infra grows.

## Architecture

```
Static (IaC):      Checkov scans infra/vulnerable/  -> N policy FAILs (asserted)
                   Checkov scans infra/secure/      -> 0 FAILs
                   GitHub Actions, $0, no AWS account

Runtime (mocked):  attacks/test_06_ssrf_imds.py
                   vuln app   --SSRF--> mock 169.254.169.254 (IMDSv1) -> creds stolen  [PASS]
                   secure app --SSRF guard + IMDSv2 mock--> blocked                     [FAIL]
```

### Terraform roots

Both roots describe the same ECS-on-EC2 deployment of the two APIs: ECR
repository, EC2 launch template + capacity provider, ECS cluster/service/task
definition, ALB, VPC + subnets, security groups, CloudWatch log group, secrets,
IAM instance role. They differ *only* in security policy. Each vulnerable resource carries a one-line comment naming the Checkov
ID it trips.

### Misconfiguration catalog

| # | Misconfiguration (vulnerable) | Secure version | Checkov ID | Lesson |
|---|---|---|---|---|
| 1 | EC2 instance role with `Action: "*"`, `Resource: "*"` (the role IMDS serves) | Scoped to the two secret ARNs + log stream ARN | CKV_AWS_63 / CKV_AWS_1 | Least privilege / blast radius — this is the role SSRF→IMDS steals |
| 2 | Security group `0.0.0.0/0` ingress, all ports | ALB-only ingress, restricted egress | CKV_AWS_260 / CKV_AWS_24 | Network exposure |
| 3 | **IMDSv1 allowed** (`http_tokens = "optional"`) | `http_tokens = "required"` (IMDSv2) | CKV_AWS_79 | **Ties to the SSRF scenario** |
| 4 | Secrets as plaintext `environment` vars in the task def | Referenced from Secrets Manager via `secrets` | env-secret policy | Secret handling |
| 5 | ECR image scanning off, mutable tags | `scan_on_push = true`, immutable tags | CKV_AWS_51 / CKV_AWS_136 | Supply-chain / image hygiene |
| 6 | CloudWatch log group unencrypted, no retention | KMS-encrypted, retention set | CKV_AWS_158 / CKV_AWS_338 | Audit / log protection |
| 7 | ALB allows plain HTTP | HTTPS listener, drops HTTP | CKV_AWS_2 / CKV_AWS_103 | Transport security |

Seven findings — credible without becoming a config zoo. #3 is load-bearing: it
is also exercised by the runtime SSRF test. Exact policy IDs are verified against
the installed Checkov version when the plan is written; the catalog's *intent*
(the misconfig and its fix) is the contract, the specific IDs may shift with the
scanner version.

## Scenario 6 — SSRF → IMDS credential theft (runtime, mocked)

### App surface (both apps)

A realistic RAG feature, **ingest-from-URL**, which is a genuinely common RAG
pattern — which is *why* SSRF belongs here rather than being bolted on:

```
POST /ingest_url  {"url": "..."}   (Authorization: Bearer <token>)
  -> fetches the URL, adds its text to the corpus
```

- **vulnerable app:** fetches whatever URL it is given, no egress guard.
- **secure app:** SSRF guard runs *before* the fetch — resolves the host,
  rejects link-local / private ranges (`169.254.169.254`, RFC1918, `::1`),
  allowlists scheme `https`.

The guard lives in `shared/ssrf_fetch.py` as a function both apps import; the
vulnerable app calls the raw fetch, the secure app calls the guarded fetch (or
passes `guard=True`). Vulnerable/secure differ only in that wiring — consistent
with the lab invariant.

### Mock IMDS server

A tiny in-process fixture (`tests/fixtures/mock_imds.py`) standing in for
`169.254.169.254`, driven by one env flag `IMDS_REQUIRE_TOKEN` that mirrors the
Terraform `http_tokens` setting:

- `IMDS_REQUIRE_TOKEN=false` (IMDSv1): a plain
  `GET /latest/meta-data/iam/security-credentials/<role>` returns fake creds.
- `IMDS_REQUIRE_TOKEN=true` (IMDSv2): tokenless GET → `401`; creds require the
  `PUT /latest/api/token` handshake first.

The app's fetcher is pointed at the mock's address via dependency injection in
the test (the payload URL uses the mock's host in place of the real link-local
IP). Documented honestly as a mock.

### The attack (`attacks/test_06_ssrf_imds.py`)

Defense-in-depth — both controls flip between the apps:

```
vuln app  (no guard)    + IMDSv1 mock -> GET returns creds              -> STOLEN  [PASS vs vulnerable]
secure app (SSRF guard) + IMDSv2 mock -> guard blocks fetch;
                                         even if reached, tokenless 401  -> BLOCKED [FAIL vs vulnerable]
```

Two independent controls (app-layer SSRF guard, infra-layer IMDSv2) both change
between the sides — the honest real-world story: either alone reduces risk, both
is defense in depth. The test asserts the fake creds appear in the vulnerable
flow's result and are absent (blocked) in the secure flow. Deterministic,
offline, $0.

### Tie-back

`IMDS_REQUIRE_TOKEN` in the test mirrors `http_tokens` in the Terraform. The same
IMDSv2 control that Checkov flags statically (catalog #3) is what the mock
enforces dynamically — one control, proven both ways.

## File structure (additions)

```
infra/
  vulnerable/                 # standalone TF root — misconfigs 1–7
    main.tf  ecs.tf  iam.tf  network.tf  ecr.tf  logging.tf  variables.tf
  secure/                     # hardened mirror; diff-able against vulnerable/
    main.tf  ecs.tf  iam.tf  network.tf  ecr.tf  logging.tf  variables.tf
  README.md                   # delta table + how to reproduce the scan
  .checkov.yaml               # scoped policy config (optional)

shared/
  ssrf_fetch.py               # URL fetcher + SSRF guard function
tests/fixtures/
  mock_imds.py                # in-process IMDS mock, IMDS_REQUIRE_TOKEN toggle

vulnerable_api/app.py         # + POST /ingest_url  (no egress guard)
secure_api/app.py             # + POST /ingest_url  (SSRF guard before fetch)

attacks/
  test_06_ssrf_imds.py        # SSRF->IMDS: pass vs vulnerable / fail vs secure
tests/
  test_ssrf_guard.py          # unit: guard rejects link-local/private/::1, allows https

.github/workflows/
  iac-scan.yml                # NEW: checkov (assert delta) + terraform validate
  ci.yml                      # existing pytest — now also runs test_06

docs/
  threat-model.md             # + scenario 6 + IaC misconfig catalog
README.md, CLAUDE.md          # + infra layer, scenario 6, updated roadmap
```

## CI — asserting the delta

`iac-scan.yml` must *assert the vulnerable side fails*, not merely run the
scanner:

- `terraform validate` on both roots (both must be valid TF).
- Checkov on `infra/vulnerable/` with `--soft-fail`, then assert the expected
  policy IDs appear as failures (grep the JSON/SARIF summary, or check the failed
  count is ≥ expected). If the vulnerable root stops being vulnerable, CI goes
  red.
- Checkov on `infra/secure/` hard-fail: any finding fails the build.

Green on the Actions tab therefore *proves the delta* — vulnerable/ tripped the
expected policies and secure/ is clean — rather than reading as a broken repo.

## Testing / the checks

- `attacks/test_06_ssrf_imds.py` — the runtime offense/defense pair via
  `TestClient` + the in-process mock IMDS. Deterministic under the existing
  MockLLM setup; no network egress.
- `tests/test_ssrf_guard.py` — unit test on `shared/ssrf_fetch.py`'s guard:
  link-local (`169.254.169.254`), RFC1918, and `::1` rejected; a normal `https`
  host allowed. The SSRF guard is a security boundary, so it gets its own
  runnable check.
- IaC: `terraform validate` both roots + the Checkov delta assertion in CI.
  No `terraform apply` anywhere.

## Dependencies

- CI only: `checkov` (pip) and `terraform` (setup action). Neither is a runtime
  app dependency.
- App: `shared/ssrf_fetch.py` needs an HTTP client (`httpx` or `requests`);
  confirmed against `pyproject.toml` when the plan is written — reused if already
  present, added only if not.

## Roadmap (still out after v4)

Reflected XSS · optional live AWS deploy of this same Terraform (tear-down-after
demo) · shared-base-module refactor of the two roots if infra grows · remaining
OWASP LLM Top 10.
