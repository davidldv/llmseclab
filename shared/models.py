from dataclasses import dataclass
import numpy as np


@dataclass
class Document:
    doc_id: str
    tenant_id: str
    acl: list[str]          # user_ids/roles allowed; ["*"] = tenant-wide
    source: str             # "trusted" | "untrusted"
    text: str
    vector: np.ndarray | None = None
