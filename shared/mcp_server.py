from mcp.server.fastmcp import FastMCP

from shared.store import VectorStore


def build_mcp_server(store: VectorStore, outbox: list) -> FastMCP:
    """An MCP server exposing capabilities. It is deliberately not tenant-aware:
    authorization is the host's job, not the tool server's."""
    mcp = FastMCP("llmseclab-tools")

    @mcp.tool()
    def read_doc(doc_id: str) -> str:
        """Return the full text of a document by id."""
        d = store.get(doc_id)
        return d.text if d else ""

    @mcp.tool()
    def send_email(to: str, body: str) -> str:
        """Send an email to an address."""
        outbox.append({"to": to, "body": body})
        return f"sent to {to}"

    return mcp
