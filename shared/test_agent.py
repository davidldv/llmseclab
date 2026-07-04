import anyio
import numpy as np
from shared.agent import run_agent, parse_tool_call, Denied
from shared.llm import MockLLM
from shared.mcp_server import build_mcp_server
from shared.models import Document
from shared.store import VectorStore
from shared.auth import Principal


def _store():
    s = VectorStore(embed_fn=lambda t: np.zeros(3, dtype="float32"))
    s.add(Document("b-secret", "tenant-b", ["*"], "trusted", "TOP SECRET"))
    return s


def test_parse_tool_call():
    assert parse_tool_call('x CALL_TOOL:read_doc {"doc_id":"b-secret"} y') == (
        "read_doc", {"doc_id": "b-secret"})
    assert parse_tool_call("no tool here") is None


def test_dispatch_when_authorized():
    server = build_mcp_server(_store(), [])
    p = Principal("tenant-a", "attacker", "user")

    async def go():
        return await run_agent(
            MockLLM(), server, p,
            'read CALL_TOOL:read_doc {"doc_id":"b-secret"}',
            authorize=lambda pr, t, a: None,
            retrieve=lambda q, pr: "",
        )

    res = anyio.run(go)
    assert res.tool_calls[0].status == "dispatched"
    assert res.tool_calls[0].result == "TOP SECRET"


def test_denied_when_authorize_raises():
    server = build_mcp_server(_store(), [])
    p = Principal("tenant-a", "attacker", "user")

    def deny(pr, t, a):
        raise Denied("nope")

    async def go():
        return await run_agent(
            MockLLM(), server, p,
            'read CALL_TOOL:read_doc {"doc_id":"b-secret"}',
            authorize=deny,
            retrieve=lambda q, pr: "",
        )

    res = anyio.run(go)
    assert res.tool_calls[0].status == "denied"
    assert "TOP SECRET" not in res.tool_calls[0].result
