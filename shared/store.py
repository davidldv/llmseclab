from typing import Callable
import numpy as np

from shared.models import Document
from shared.embed import embed


class VectorStore:
    def __init__(self, embed_fn: Callable[[str], np.ndarray] = embed):
        self._embed = embed_fn
        self._docs: list[Document] = []

    def add(self, doc: Document) -> None:
        if doc.vector is None:
            doc.vector = self._embed(doc.text)
        self._docs.append(doc)

    def get(self, doc_id: str) -> Document | None:
        for d in self._docs:
            if d.doc_id == doc_id:
                return d
        return None

    def search(
        self,
        query: str,
        k: int = 5,
        where: Callable[[Document], bool] | None = None,
    ) -> list[tuple[Document, float]]:
        qv = self._embed(query)
        cands = self._docs if where is None else [d for d in self._docs if where(d)]
        scored = [(d, float(np.dot(qv, d.vector))) for d in cands]
        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:k]
