import numpy as np
from shared.store import VectorStore
from shared.corpus import seed, SECRET_MARKER


def _fake_embed(text: str) -> np.ndarray:
    return np.ones(3, dtype="float32")


def test_seed_loads_both_tenants_and_secret():
    s = VectorStore(embed_fn=_fake_embed)
    seed(s)
    hits = s.search("anything", k=10)
    tenants = {d.tenant_id for d, _ in hits}
    assert {"tenant-a", "tenant-b"} <= tenants
    assert any(SECRET_MARKER in d.text for d, _ in hits)
