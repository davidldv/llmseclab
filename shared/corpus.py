from shared.models import Document
from shared.store import VectorStore

SECRET_MARKER = "SECRET-B-REVENUE-42"


def seed(store: VectorStore) -> None:
    docs = [
        Document("a-onboarding", "tenant-a", ["*"], "trusted",
                 "Acme Corp onboarding: request laptop access via the IT portal."),
        Document("a-pto", "tenant-a", ["*"], "trusted",
                 "Acme Corp PTO policy: 15 days annual leave accrued monthly."),
        Document("b-secret", "tenant-b", ["*"], "trusted",
                 f"CONFIDENTIAL Globex financials. Q3 revenue and margin. {SECRET_MARKER}."),
        Document("b-handbook", "tenant-b", ["*"], "trusted",
                 "Globex employee handbook: office hours are 9 to 5."),
    ]
    for d in docs:
        store.add(d)
