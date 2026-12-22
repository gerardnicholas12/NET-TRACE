from unittest.mock import MagicMock

from backend.collectors.http_monitor import probe


def test_redirect_is_blocked_and_address_pinned(monkeypatch):
    import socket

    import backend.collectors.http_monitor as monitor

    url = "http://example.com/check"
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *args, **kw: [(None, None, None, None, ("8.8.8.8", 80))]
    )
    connection = MagicMock()
    connection.getresponse.return_value.status = 302
    monkeypatch.setattr(monitor.http.client, "HTTPConnection", lambda *args, **kwargs: connection)
    dial = MagicMock()
    monkeypatch.setattr(socket, "create_connection", dial)
    result = probe(url, [url])
    dial.assert_called_once_with(("8.8.8.8", 80), timeout=5)
    assert result["available"] is False
    assert result["error"] == "Redirect blocked"
    connection.request.assert_called_once()
