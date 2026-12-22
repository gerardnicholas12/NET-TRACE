import json
from datetime import timedelta
from uuid import uuid4

from sqlalchemy import delete, select

from backend.collectors.pipeline import ingest
from backend.config import ROOT
from backend.correlation.engine import correlate
from backend.database import iso, parse_time, utcnow
from backend.graph.builder import build
from backend.models import (
    VRP,
    Anomaly,
    BGPEvent,
    CloudCheck,
    GraphEdge,
    GraphNode,
    Incident,
    IncidentEvidence,
    NetworkCheck,
    Note,
    ReplaySession,
    RouteState,
    RPKIValidation,
    Source,
    StatusHistory,
)

FIXTURES = ROOT / "data" / "fixtures" / "scenarios"


def session_scope(session):
    return ("lab:" if session.data.get("mode") == "lab" else "replay:") + session.id


def scenarios():
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(FIXTURES.glob("*.json"))}


def describe(session):
    fixture = scenarios()[session.scenario]
    return {
        "id": session.id,
        "scenario": session.scenario,
        "state": session.state,
        "position": session.position,
        "total": len(fixture["events"]),
        "scope": session_scope(session),
        **session.data,
    }


def create(db, scenario, speed, owner, mode="historical"):
    fixture = scenarios()[scenario]
    session = ReplaySession(
        id=uuid4().hex,
        scenario=scenario,
        state="running",
        position=0,
        updated=utcnow(),
        data={
            "speed": speed,
            "elapsed": 0.0,
            "virtual_time": fixture["events"][0]["timestamp"],
            "expected": fixture["expected"],
            "owner": owner,
            "mode": mode,
            "provenance": fixture["provenance"],
        },
    )
    db.add(session)
    db.flush()
    return session


def tick(db, session, now=None):
    now = now or utcnow()
    if session.state != "running":
        return
    fixture = scenarios()[session.scenario]
    events = fixture["events"]
    origin = parse_time(events[0]["timestamp"])
    elapsed = (
        session.data["elapsed"] + max(0, (now - session.updated).total_seconds()) * session.data["speed"]
    )
    scope = session_scope(session)
    previous = session.position
    virtual = origin + timedelta(seconds=elapsed)
    while session.position < len(events) and parse_time(events[session.position]["timestamp"]) <= virtual:
        event = events[session.position]
        ingest(db, scope, event, "demo-edge")
        session.position += 1
    if session.position != previous:
        moment = parse_time(events[session.position - 1]["timestamp"])
        if any(event["kind"] == "network" for event in events[: session.position]) or session.position == len(
            events
        ):
            correlate(db, scope, "demo-edge", moment)
        build(db, scope, "demo", as_of=iso(moment), persist=True)
    session.updated = now
    session.data = {
        **session.data,
        "elapsed": elapsed,
        "virtual_time": iso(min(virtual, parse_time(events[-1]["timestamp"]))),
    }
    if session.position == len(events):
        session.state = "completed"


def reset(db, session):
    scope = session_scope(session)
    for model in (
        BGPEvent,
        RouteState,
        VRP,
        RPKIValidation,
        Anomaly,
        NetworkCheck,
        CloudCheck,
        Incident,
        IncidentEvidence,
        Note,
        StatusHistory,
        GraphNode,
        GraphEdge,
        Source,
    ):
        db.execute(delete(model).where(model.scope == scope))
    session.position = 0
    session.state = "paused"
    session.updated = utcnow()
    session.data = {
        **session.data,
        "elapsed": 0.0,
        "virtual_time": scenarios()[session.scenario]["events"][0]["timestamp"],
    }


def run_pending(db):
    for session in db.scalars(
        select(ReplaySession).where(ReplaySession.state == "running").with_for_update()
    ):
        tick(db, session)
