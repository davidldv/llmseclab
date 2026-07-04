import pytest
from shared.auth import Principal, issue_token, parse_token


def test_roundtrip():
    p = Principal("tenant-a", "alice", "user")
    got = parse_token(issue_token(p))
    assert (got.tenant_id, got.user_id, got.role) == ("tenant-a", "alice", "user")


def test_tampered_token_rejected():
    tok = issue_token(Principal("tenant-a", "alice", "user"))
    with pytest.raises(ValueError):
        parse_token(tok[:-2] + ("00" if tok[-2:] != "00" else "11"))
