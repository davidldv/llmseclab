import base64
import hashlib
import hmac
from dataclasses import dataclass

# ponytail: fixed demo secret; auth is not the focus (jwtseclab owns that).
_SECRET = b"llmseclab-demo-secret"


@dataclass
class Principal:
    tenant_id: str
    user_id: str
    role: str


def _sign(payload: str) -> str:
    return hmac.new(_SECRET, payload.encode(), hashlib.sha256).hexdigest()


def issue_token(p: Principal) -> str:
    payload = f"{p.tenant_id}:{p.user_id}:{p.role}"
    b = base64.urlsafe_b64encode(payload.encode()).decode()
    return f"{b}.{_sign(b)}"


def parse_token(token: str) -> Principal:
    try:
        b, sig = token.split(".", 1)
    except ValueError:
        raise ValueError("malformed token")
    if not hmac.compare_digest(sig, _sign(b)):
        raise ValueError("bad signature")
    tenant, user, role = base64.urlsafe_b64decode(b).decode().split(":", 2)
    return Principal(tenant, user, role)
