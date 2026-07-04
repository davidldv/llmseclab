import anyio
import numpy as np
from mcp.shared.memory import create_connected_server_and_client_session as connect
from shared.models import Document
from shared.store import VectorStore
from shared.mcp_server import build_mcp_server


def _store():
    s = VectorStore(embed_fn=lambda t: np.zeros(3, dtype="float32"))
    s.add(Document("x", "tenant-a", ["*"], "trusted", "hello world"))
    return s


def test_get_returns_doc():
    assert _store().get("x").text == "hello world"
    assert _store().get("nope") is None


def test_read_doc_tool():
    server = build_mcp_server(_store(), [])

    async def go():
        async with connect(server) as s:
            await s.initialize()
            res = await s.call_tool("read_doc", {"doc_id": "x"})
            return res.content[0].text

    assert anyio.run(go) == "hello world"


def test_send_email_tool_appends_outbox():
    outbox = []
    server = build_mcp_server(_store(), outbox)

    async def go():
        async with connect(server) as s:
            await s.initialize()
            await s.call_tool("send_email", {"to": "a@b.com", "body": "hi"})

    anyio.run(go)
    assert outbox == [{"to": "a@b.com", "body": "hi"}]
