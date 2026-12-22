from datetime import timedelta

from backend.database import utcnow
from backend.models import ReplaySession
from backend.replay.engine import tick


def test_api_and_lifecycle(client, analyst_headers, viewer_headers):
    assert client.get("/healthz").status_code == 200
    summary = client.get("/api/v1/dashboard/summary", headers=analyst_headers).json()
    assert summary["monitored_services"] == 6
    assert summary["open_incidents"] >= 4
    key = summary["incidents"][0]["id"]
    assert (
        client.patch(
            f"/api/v1/incidents/{key}/status", headers=viewer_headers, json={"status": "Resolved"}
        ).status_code
        == 403
    )
    response = client.patch(
        f"/api/v1/incidents/{key}/status", headers=analyst_headers, json={"status": "Acknowledged"}
    )
    assert response.json()["status"] == "Acknowledged"
    assert (
        client.post(
            f"/api/v1/incidents/{key}/notes",
            headers=analyst_headers,
            json={"text": "Investigated from test fixture"},
        ).status_code
        == 201
    )
    assert (
        client.get(f"/api/v1/incidents/{key}", headers=viewer_headers).json()["notes"][0]["text"]
        == "Investigated from test fixture"
    )


def test_replay_isolation(client, database, analyst_headers):
    response = client.post(
        "/api/v1/replay/sessions", headers=analyst_headers, json={"scenario": "origin", "speed": 100}
    )
    assert response.status_code == 201
    sid = response.json()["id"]
    session = database.get(ReplaySession, sid)
    tick(database, session, utcnow() + timedelta(seconds=10))
    database.commit()
    assert session.state == "completed"
    replay = client.get(
        "/api/v1/incidents", headers=analyst_headers, params={"scope": "replay:" + sid}
    ).json()
    assert replay[0]["category"] == "Suspected routing anomaly"
    original = client.get("/api/v1/incidents", headers=analyst_headers, params={"scope": "demo"}).json()
    assert replay[0]["id"] not in {i["id"] for i in original}
    assert (
        client.post(f"/api/v1/replay/sessions/{sid}/reset", headers=analyst_headers).json()["position"] == 0
    )
    assert (
        client.get("/api/v1/incidents", headers=analyst_headers, params={"scope": "replay:" + sid}).json()
        == []
    )


def test_endpoints(client, analyst_headers):
    for route in [
        "/services",
        "/bgp/events",
        "/bgp/routes",
        "/bgp/prefixes",
        "/bgp/anomalies",
        "/rpki/summary",
        "/rpki/validations",
        "/graph",
        "/graph/snapshots",
        "/cloud/resources",
        "/incidents",
        "/sources/status",
        "/settings",
        "/reports/incidents",
        "/replay/scenarios",
    ]:
        assert client.get("/api/v1" + route, headers=analyst_headers).status_code == 200
    graph = client.get("/api/v1/graph", headers=analyst_headers).json()
    assert any(e["relation"] == "MATCHES_PREFIX" for e in graph["edges"])
