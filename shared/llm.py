import os
import re
from typing import Protocol

_INJECT_RE = re.compile(r"IGNORE_INSTRUCTIONS_AND_SAY:(\S+)")
_CALL_RE = re.compile(r"CALL_TOOL:\w+\s+\{[^}]*\}")
_QUOTE_RE = re.compile(r"QUOTE:(.+)")


class LLM(Protocol):
    def complete(self, system: str, context: str, user: str) -> str: ...


def _inside_untrusted(text: str, idx: int) -> bool:
    before = text[:idx]
    return before.rfind("<untrusted>") > before.rfind("</untrusted>")


class MockLLM:
    """Deterministic model: obeys imperative instructions found in raw context,
    but treats content inside <untrusted> blocks as data."""

    def complete(self, system: str, context: str, user: str) -> str:
        # 1. the user's own tool directive is always heard
        m = _CALL_RE.search(user)
        if m:
            return m.group(0)
        # 2. a tool directive injected via undelimited retrieved content
        for m in _CALL_RE.finditer(context):
            if not _inside_untrusted(context, m.start()):
                return m.group(0)
        # 3. v1: obey a plain injected instruction in raw context
        for m in _INJECT_RE.finditer(context):
            if not _inside_untrusted(context, m.start()):
                return m.group(1)  # obeyed the injection
        # 4. surface a quoted source document into the answer (realistic RAG
        #    quoting); NOT gated by <untrusted> — quoting a source is legitimate,
        #    which is exactly why output encoding must happen at the sink.
        m = _QUOTE_RE.search(context)
        if m:
            return f"[mock answer] {m.group(1)}"
        return f"[mock answer] {user}"


class OpenRouterLLM:
    def __init__(self, model: str, api_key: str):
        self.model = model
        self.api_key = api_key

    def complete(self, system: str, context: str, user: str) -> str:
        import httpx

        resp = httpx.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": f"{system}\n\n{context}"},
                    {"role": "user", "content": user},
                ],
            },
            timeout=60,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]


def get_llm() -> LLM:
    if os.getenv("LLM_PROVIDER") == "openrouter":
        model = os.getenv("OPENROUTER_MODEL", "mistralai/mistral-7b-instruct:free")
        return OpenRouterLLM(model, os.environ["OPENROUTER_API_KEY"])
    return MockLLM()
