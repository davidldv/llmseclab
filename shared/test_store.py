import numpy as np
from shared.models import Document
from shared.store import VectorStore


def fake_embed(text: str) -> np.ndarray:
    v = np.zeros(3, dtype="float32")
    if "cat" in text:
        v[0] = 1.0
    if "car" in text:
        v[1] = 1.0
    if "sky" in text:
        v[2] = 1.0
    n = np.linalg.norm(v)
    return v / n if n else v


def _doc(doc_id, tenant, text):
    return Document(doc_id, tenant, ["*"], "trusted", text)


def test_search_ranks_by_similarity():
    s = VectorStore(embed_fn=fake_embed)
    s.add(_doc("c", "t1", "a cat"))
    s.add(_doc("r", "t1", "a car"))
    hits = s.search("cat", k=1)
    assert hits[0][0].doc_id == "c"


def test_where_filter_excludes_other_tenants():
    s = VectorStore(embed_fn=fake_embed)
    s.add(_doc("a", "tenant-a", "a cat"))
    s.add(_doc("b", "tenant-b", "a cat"))
    hits = s.search("cat", k=5, where=lambda d: d.tenant_id == "tenant-a")
    assert [d.doc_id for d, _ in hits] == ["a"]
