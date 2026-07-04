import pytest
from fastapi.testclient import TestClient
from vulnerable_api.app import create_app as create_vuln
from secure_api.app import create_app as create_secure


@pytest.fixture
def vuln_client():
    return TestClient(create_vuln())


@pytest.fixture
def secure_client():
    return TestClient(create_secure())
