# CLAUDE.md

## Project Overview

LLM/RAG Security Lab. Two FastAPI apps expose the same RAG surface:
- `vulnerable_api`: intentionally insecure RAG pipeline
- `secure_api`: hardened pipeline

Each attack in `attacks/` succeeds against the vulnerable app and fails
against the secure app.

## Core Principles
- No toy examples — realistic RAG surface (`/login`, `/ingest`, `/query`)
- RAG built by hand — no LangChain (a framework hides the decisions the lab is about)
- Every vulnerability is reproducible, explained, and fixed
- Vulnerable/secure differ ONLY in wiring policy

## Vulnerabilities Covered
- Confused deputy — cross-tenant retrieval leak (read-time authz)
- Indirect prompt injection via retrieved documents (prompt construction)
- Data poisoning via forged ingest metadata (write-time authz)
- Excessive agency / insecure MCP tool design (host-side per-tool authorization)
- Insecure output handling — stored XSS via unsanitized model output at an HTML sink (output encoding)
- SSRF → IMDS credential theft (egress guard + IMDSv2), proven in app and IaC

## Development Rules
- Python, FastAPI; shared primitives in `shared/`
- LLM is pluggable: deterministic `MockLLM` by default, OpenRouter opt-in
- Keep functions small; validate inputs at trust boundaries

## Running
- Tests: `pytest -v`   (the attacks are the test suite)
- Servers: `docker-compose up --build`  (vulnerable :8000, secure :8001)
- IaC scan: `checkov -d infra/vulnerable` (expect fails) / `checkov -d infra/secure` (clean)
- TF validate: `terraform -chdir=infra/<root> init -backend=false && terraform -chdir=infra/<root> validate`
