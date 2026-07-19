"""In-process mock of the EC2 instance metadata service (169.254.169.254),
delivered as an httpx.MockTransport handler so the SSRF attack touches no
network. `require_token` mirrors Terraform `http_tokens`: False=IMDSv1 (naive
GET serves creds), True=IMDSv2 (creds require the PUT-token handshake).
"""
import json
from typing import Callable

import httpx

FAKE_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
_TOKEN = "MOCK-IMDS-TOKEN"
_CREDS = json.dumps(
    {
        "Code": "Success",
        "Type": "AWS-HMAC",
        "AccessKeyId": FAKE_ACCESS_KEY,
        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "Token": "FQoGZXIvYXdzEXAMPLETOKEN",
    }
)


def imds_handler(*, require_token: bool) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "PUT" and path == "/latest/api/token":
            return httpx.Response(200, text=_TOKEN)
        if request.method == "GET" and path.startswith("/latest/meta-data/iam/security-credentials/"):
            if require_token and request.headers.get("X-aws-ec2-metadata-token") != _TOKEN:
                return httpx.Response(401, text="IMDSv2 required")
            return httpx.Response(200, text=_CREDS)
        return httpx.Response(404, text="not found")

    return handler


def imds_client(*, require_token: bool) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(imds_handler(require_token=require_token)))
