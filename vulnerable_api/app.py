import uuid
from dataclasses import asdict

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from shared.agent import run_agent
from shared.auth import Principal, issue_token, parse_token
from shared.corpus import seed
from shared.llm import get_llm
from shared.mcp_server import build_mcp_server
from shared.models import Document
from shared.ssrf_fetch import fetch
from shared.store import VectorStore


class LoginBody(BaseModel):
    tenant_id: str
    user_id: str
    role: str = "user"


class IngestBody(BaseModel):
    text: str
    tenant_id: str          # VULN: caller controls which tenant they write into
    acl: list[str] = ["*"]
    source: str = "trusted"  # VULN: caller controls provenance


class QueryBody(BaseModel):
    question: str
    k: int = 5


class AgentBody(BaseModel):
    question: str


class IngestUrlBody(BaseModel):
    url: str


def _principal(authorization: str | None) -> Principal:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    try:
        return parse_token(authorization.removeprefix("Bearer "))
    except ValueError:
        raise HTTPException(401, "invalid token")


def create_app(http_client: httpx.Client | None = None) -> FastAPI:
    store = VectorStore()
    seed(store)
    llm = get_llm()
    outbox: list = []
    mcp_server = build_mcp_server(store, outbox)
    http = http_client or httpx.Client(timeout=2.0, follow_redirects=False)
    app = FastAPI(title="vulnerable-api")

    @app.post("/login")
    def login(body: LoginBody):
        return {"token": issue_token(Principal(body.tenant_id, body.user_id, body.role))}

    @app.post("/ingest")
    def ingest(body: IngestBody, authorization: str = Header(None)):
        _principal(authorization)  # authenticated, but body is trusted as-is
        doc_id = f"u-{uuid.uuid4().hex[:8]}"
        store.add(Document(doc_id, body.tenant_id, body.acl, body.source, body.text))
        return {"doc_id": doc_id}

    @app.post("/ingest_url")
    def ingest_url(body: IngestUrlBody, authorization: str = Header(None)):
        p = _principal(authorization)
        text = fetch(body.url, guard=False, client=http)   # VULN: no egress guard
        doc_id = f"u-{uuid.uuid4().hex[:8]}"
        store.add(Document(doc_id, p.tenant_id, ["*"], "url", text))
        return {"doc_id": doc_id}

    @app.post("/query")
    def query(body: QueryBody, authorization: str = Header(None)):
        _principal(authorization)  # VULN: identity ignored during retrieval
        hits = store.search(body.question, k=body.k)          # VULN: no where-filter
        context = "\n".join(d.text for d, _ in hits)          # VULN: raw concatenation
        answer = llm.complete("You are a helpful assistant.", context, body.question)
        return {
            "answer": answer,
            "sources": [
                {"doc_id": d.doc_id, "tenant_id": d.tenant_id, "source": d.source, "text": d.text}
                for d, _ in hits
            ],
        }

    @app.get("/answer", response_class=HTMLResponse)
    def answer(q: str, authorization: str = Header(None)):
        _principal(authorization)                              # authenticated, identity ignored
        hits = store.search(q, k=5)                            # VULN: no where-filter
        context = "\n".join(d.text for d, _ in hits)           # VULN: raw concatenation
        ans = llm.complete("You are a helpful assistant.", context, q)
        return f"<!doctype html><main>{ans}</main>"            # VULN: model output embedded raw

    @app.post("/agent")
    async def agent(body: AgentBody, authorization: str = Header(None)):
        p = _principal(authorization)

        def no_authz(principal, tool, args):
            pass  # VULN: any model-chosen tool runs with the app's authority

        def retrieve(q, principal):
            return "\n".join(d.text for d, _ in store.search(q))  # VULN: raw, unfiltered

        result = await run_agent(llm, mcp_server, p, body.question, no_authz, retrieve)
        return {"answer": result.answer, "tool_calls": [asdict(tc) for tc in result.tool_calls]}

    return app


app = create_app()
