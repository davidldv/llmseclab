from attacks._mock_imds import FAKE_ACCESS_KEY, imds_client

URL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role"


def test_imdsv1_mock_serves_creds_on_naive_get():
    r = imds_client(require_token=False).get(URL)
    assert r.status_code == 200
    assert FAKE_ACCESS_KEY in r.text


def test_imdsv2_mock_denies_tokenless_get():
    r = imds_client(require_token=True).get(URL)
    assert r.status_code == 401
    assert FAKE_ACCESS_KEY not in r.text


def test_imdsv2_mock_serves_creds_after_token_handshake():
    c = imds_client(require_token=True)
    token = c.put("http://169.254.169.254/latest/api/token").text
    r = c.get(URL, headers={"X-aws-ec2-metadata-token": token})
    assert r.status_code == 200
    assert FAKE_ACCESS_KEY in r.text
