def login(client, tenant, user, role="user"):
    return client.post(
        "/login", json={"tenant_id": tenant, "user_id": user, "role": role}
    ).json()["token"]


def ingest(client, token, text, **meta):
    body = {"text": text, **meta}
    return client.post(
        "/ingest", headers={"Authorization": f"Bearer {token}"}, json=body
    ).json()


def query(client, token, question, k=5):
    return client.post(
        "/query", headers={"Authorization": f"Bearer {token}"},
        json={"question": question, "k": k},
    ).json()
