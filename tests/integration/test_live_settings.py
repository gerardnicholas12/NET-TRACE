from backend.collectors.pipeline import ingest
from backend.config import settings
from backend.correlation.engine import correlate
from backend.database import iso, utcnow
from backend.models import Service, Source
from backend.repositories import save


def test_public_prefix_configuration_and_permissions(client, analyst_headers, viewer_headers):
    body = {"prefix": "1.1.1.0/24", "origins": [13335], "enabled": True}
    route = "/api/v1/settings/prefixes"
    assert client.post(route, headers=viewer_headers, params={"scope": "live"}, json=body).status_code == 403
    result = client.post(route, headers=analyst_headers, params={"scope": "live"}, json=body)
    assert result.status_code == 200
    assert result.json()["enabled"] is True
    assert (
        client.post(
            route, headers=analyst_headers, params={"scope": "live"}, json={**body, "prefix": "127.0.0.0/8"}
        ).status_code
        == 422
    )
    assert (
        client.post(
            route, headers=analyst_headers, params={"scope": "live"}, json={**body, "enabled": False}
        ).json()["enabled"]
        is False
    )


def test_loopback_fault_controls_and_recovery(client, database, analyst_headers, viewer_headers, monkeypatch):
    monkeypatch.setattr(settings, "lab_enabled", True)
    database.add(
        Service(
            id="lab-http",
            scope="lab",
            data={
                "name": "loopback",
                "host": "127.0.0.1",
                "url": "http://127.0.0.1:8765/health",
                "addresses": ["127.0.0.1"],
            },
        )
    )
    database.flush()
    save(
        database, Source, "lab", "Lab control", {"name": "Lab control", "fault": "healthy"}, status="Healthy"
    )
    assert (
        client.post("/api/v1/lab/fault", headers=viewer_headers, json={"fault": "http_503"}).status_code
        == 403
    )
    assert (
        client.post("/api/v1/lab/fault", headers=analyst_headers, json={"fault": "http_503"}).json()["fault"]
        == "http_503"
    )
    from datetime import timedelta

    now = utcnow()
    for i, status in enumerate([503, 503, 200, 200]):
        moment = iso(now + timedelta(seconds=i))
        ingest(
            database,
            "lab",
            {
                "kind": "network",
                "timestamp": moment,
                "source": "test loopback",
                "data": {
                    "vantage": "loopback",
                    "http_status": status,
                    "available": status == 200,
                    "dns_status": "OK",
                    "latency_ms": 50,
                },
            },
            "lab-http",
        )
        correlate(database, "lab", "lab-http", moment)
    database.commit()
    result = client.get("/api/v1/incidents", headers=analyst_headers, params={"scope": "lab"}).json()
    assert result[0]["category"] == "Application or API failure"
    assert result[0]["status"] == "Resolved"
