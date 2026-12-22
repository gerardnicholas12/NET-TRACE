from datetime import timedelta

from backend.database import utcnow
from backend.models import ReplaySession
from backend.replay.engine import tick


def test_lab_scope(client, database, analyst_headers):
    response = client.post(
        "/api/v1/replay/sessions",
        headers=analyst_headers,
        json={"scenario": "dns", "speed": 100, "mode": "lab"},
    )
    assert response.status_code == 201
    session = database.get(ReplaySession, response.json()["id"])
    tick(database, session, utcnow() + timedelta(seconds=2))
    database.commit()
    scope = response.json()["scope"]
    assert scope.startswith("lab:")
    assert (
        client.get("/api/v1/incidents", headers=analyst_headers, params={"scope": scope}).json()[0][
            "category"
        ]
        == "DNS failure"
    )
    assert (
        client.get(
            "/api/v1/incidents", headers=analyst_headers, params={"scope": "replay:" + session.id}
        ).status_code
        == 404
    )
