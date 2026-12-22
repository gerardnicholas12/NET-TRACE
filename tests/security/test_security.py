import socket

import pytest

from backend.correlation.rules import classify
from backend.security.target_validation import validate_target


def test_auth_and_input(client, analyst_headers):
    assert client.get("/api/v1/incidents").status_code == 401
    assert (
        client.get("/api/v1/bgp/events", headers=analyst_headers, params={"prefix": "invalid"}).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/replay/sessions", headers=analyst_headers, json={"scenario": "../../secret", "speed": 1}
        ).status_code
        == 422
    )


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "10.0.0.5", "::1", "100.64.0.1"])
def test_ssrf(monkeypatch, address):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(None, None, None, None, (address, 80))])
    url = "http://allowed.example/"
    with pytest.raises(ValueError):
        validate_target(url, [url])


def test_allowlist():
    with pytest.raises(ValueError):
        validate_target("https://unapproved.example/", [])
    assert classify([], [], [])["category"] == "Insufficient evidence"
