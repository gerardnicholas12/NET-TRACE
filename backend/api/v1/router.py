import json
from collections import Counter
from datetime import datetime, timedelta
from ipaddress import ip_network
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import delete, func, select

from backend.collectors.pipeline import catalog_scope
from backend.config import ROOT, settings
from backend.database import iso, parse_time, utcnow
from backend.dependencies import get_db, get_scope
from backend.graph.builder import build
from backend.graph.impact import impact
from backend.models import (
    VRP,
    Anomaly,
    AuthorizedOrigin,
    BGPEvent,
    CloudCheck,
    CloudResource,
    GraphEdge,
    GraphNode,
    Incident,
    IncidentEvidence,
    MonitoredPrefix,
    NetworkCheck,
    Note,
    ReplaySession,
    RouteState,
    RPKIValidation,
    Service,
    Source,
    StatusHistory,
)
from backend.replay.engine import create, describe, reset, scenarios, session_scope
from backend.repositories import find, records, rows, save
from backend.schemas import (
    EnabledUpdate,
    LabFaultUpdate,
    NoteCreate,
    OriginsUpdate,
    PrefixUpdate,
    RecordResponse,
    ReplayCreate,
    SpeedUpdate,
    StatusUpdate,
)
from backend.security.audit import audit
from backend.security.authorization import analyst, current_user

router = APIRouter(prefix="/api/v1", dependencies=[Depends(current_user)])


def missing():
    raise HTTPException(404, "Record not found")


def select_service(db, scope, service_id):
    service = db.get(Service, service_id)
    if not service or service.scope != catalog_scope(scope):
        missing()
    return service


def service_result(db, scope, service):
    latest = rows(db, NetworkCheck, scope, service_id=service.id, limit=100)
    last = latest[0].public() if latest else {}
    by_vantage = {}
    for check in latest:
        by_vantage.setdefault(check.data.get("vantage", "local"), check.public())
    threshold = settings.live_latency_threshold_ms if scope == "live" else settings.latency_threshold_ms
    if scope in {"live", "lab"}:
        interval = settings.monitor_interval if scope == "live" else settings.lab_interval
        by_vantage = {
            v: c
            for v, c in by_vantage.items()
            if utcnow() - parse_time(c["timestamp"]) <= timedelta(seconds=interval * 2 + 30)
        }
    state = "Unknown"
    if any(check.get("available") is False for check in by_vantage.values()):
        state = "Degraded"
    elif by_vantage and all(check.get("available") is True for check in by_vantage.values()):
        state = (
            "Degraded"
            if any((check.get("latency_ms") or 0) >= threshold for check in by_vantage.values())
            else "Healthy"
        )
    if service.data.get("enabled") is False:
        state = "Paused"
    return {
        "id": service.id,
        **service.data,
        "health": state,
        "latest": last,
        "vantage_health": list(by_vantage.values()),
    }


def service_list(db, scope):
    services = [
        service_result(db, scope, s)
        for s in db.scalars(select(Service).where(Service.scope == catalog_scope(scope)).order_by(Service.id))
    ]
    return (
        [s for s in services if s["id"] == "demo-edge"] if scope.startswith(("replay:", "lab:")) else services
    )


def public_records(db, model, scope, limit=100, offset=0, **filters):
    return [r.public() for r in rows(db, model, scope, limit=limit, offset=offset, **filters)]


def live_source_status(db, scope):
    sources = public_records(db, Source, scope)
    if scope not in {"live", "lab"}:
        return sources
    for source in sources:
        name = source["id"]
        limits = {
            "Monitoring worker": 35,
            "Network probes": settings.monitor_interval * 2 + 30,
            "Loopback HTTP probe": settings.lab_interval * 3,
            "RIPEstat Looking Glass": settings.routing_snapshot_interval * 2 + 60,
            "VRP snapshot": settings.rpki_refresh_interval * 2 + 60,
        }
        age = max(0, int((utcnow() - parse_time(source["timestamp"])).total_seconds()))
        source["age_seconds"] = age
        if name in limits and age > limits[name] and source["status"] in {"Available", "Running", "Partial"}:
            source["status"] = "Stale"
    return sources


def incident_detail(db, scope, incident_id):
    incident = find(db, Incident, scope, incident_id)
    if not incident:
        missing()
    result = incident.public()
    for model, key in [
        (Note, "notes"),
        (IncidentEvidence, "evidence_history"),
        (StatusHistory, "status_history"),
    ]:
        result[key] = [
            r.public()
            for r in rows(db, model, scope, service_id=incident.service_id)
            if r.data.get("incident_id") == incident_id
        ]
    return result


@router.get("/dashboard/summary", response_model=RecordResponse)
def dashboard(db=Depends(get_db), scope=Depends(get_scope)):
    services = service_list(db, scope)
    incidents = public_records(db, Incident, scope, 500)
    active = [i for i in incidents if i["status"] not in {"Resolved", "False Positive"}]
    events = public_records(db, BGPEvent, scope, 300)
    route_query = (
        select(func.count())
        .select_from(RouteState)
        .where(RouteState.scope == scope, RouteState.status == "active")
    )
    if scope == "live":
        route_query = route_query.where(RouteState.timestamp >= utcnow() - timedelta(hours=24))
    route_count = db.scalar(route_query)
    event_count = db.scalar(select(func.count()).select_from(BGPEvent).where(BGPEvent.scope == scope))
    latest_route = db.scalar(select(func.max(RouteState.timestamp)).where(RouteState.scope == scope))
    hour_count = (
        db.scalar(
            select(func.count())
            .select_from(BGPEvent)
            .where(BGPEvent.scope == scope, BGPEvent.timestamp >= utcnow() - timedelta(hours=1))
        )
        if scope == "live"
        else None
    )
    return {
        "scope": scope,
        "mode": "historical" if scope.startswith("replay:") else "lab" if scope.startswith("lab:") else scope,
        "services": services,
        "monitored_services": len(services),
        "open_incidents": len(active),
        "high_severity": sum(i["severity"] == "High" for i in active),
        "anomalies": db.scalar(select(func.count()).select_from(Anomaly).where(Anomaly.scope == scope)),
        "severity_distribution": dict(Counter(i["severity"] for i in active)),
        "incidents": active[:10],
        "events": events,
        "sources": live_source_status(db, scope),
        "latest_timestamp": max((e["timestamp"] for e in events), default=None),
        "latest_route_timestamp": iso(latest_route) if latest_route else None,
        "active_routes": route_count,
        "event_count": event_count,
        "events_last_hour": hour_count,
        "server_time": iso(utcnow()),
    }


@router.get("/services", response_model=list[RecordResponse])
def services(db=Depends(get_db), scope=Depends(get_scope)):
    return service_list(db, scope)


@router.get("/services/{service_id}", response_model=RecordResponse)
def service(service_id: str, db=Depends(get_db), scope=Depends(get_scope)):
    return service_result(db, scope, select_service(db, scope, service_id))


@router.get("/services/{service_id}/health", response_model=list[RecordResponse])
def service_health(
    service_id: str, limit: int = Query(100, ge=1, le=500), db=Depends(get_db), scope=Depends(get_scope)
):
    select_service(db, scope, service_id)
    return public_records(db, NetworkCheck, scope, limit, service_id=service_id)


@router.get("/bgp/events", response_model=list[RecordResponse])
def bgp_events(
    prefix: str | None = Query(None, max_length=64),
    asn: int | None = Query(None, ge=0, le=4294967295),
    event_type: str | None = Query(None, pattern="^(announcement|withdrawal)$"),
    source: str | None = Query(None, max_length=100),
    start: datetime | None = None,
    end: datetime | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100000),
    db=Depends(get_db),
    scope=Depends(get_scope),
):
    if prefix:
        try:
            prefix = str(ip_network(prefix, strict=False))
        except ValueError:
            raise HTTPException(422, "Invalid IP prefix")
    if start and end and not timedelta(0) <= parse_time(end) - parse_time(start) <= timedelta(days=90):
        raise HTTPException(422, "Date range must be between 0 and 90 days")
    stmt = records(db, BGPEvent, scope, prefix=prefix, asn=asn, status=event_type)
    if source:
        stmt = stmt.where(BGPEvent.data["source"].as_string() == source)
    if start:
        stmt = stmt.where(BGPEvent.timestamp >= parse_time(start))
    if end:
        stmt = stmt.where(BGPEvent.timestamp <= parse_time(end))
    return [
        r.public() for r in db.scalars(stmt.order_by(BGPEvent.timestamp.desc()).offset(offset).limit(limit))
    ]


def register_table(path, model, configured=False):
    def endpoint(
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0, le=100000),
        status: str | None = Query(None, max_length=64),
        prefix: str | None = Query(None, max_length=64),
        asn: int | None = Query(None, ge=0, le=4294967295),
        db=Depends(get_db),
        scope=Depends(get_scope),
    ):
        return public_records(
            db,
            model,
            catalog_scope(scope) if configured else scope,
            limit,
            offset,
            status=status,
            prefix=prefix,
            asn=asn,
        )

    router.add_api_route(
        path, endpoint, methods=["GET"], response_model=list[RecordResponse], name=model.__name__
    )


for path, model, configured in [
    ("/bgp/routes", RouteState, False),
    ("/bgp/prefixes", MonitoredPrefix, True),
    ("/bgp/anomalies", Anomaly, False),
    ("/rpki/validations", RPKIValidation, False),
    ("/cloud/resources", CloudResource, True),
    ("/reports/incidents", Incident, False),
]:
    register_table(path, model, configured)


@router.get("/sources/status", response_model=list[RecordResponse])
def sources_status(db=Depends(get_db), scope=Depends(get_scope)):
    return live_source_status(db, scope)


def current_validations(db, scope):
    if scope != "live":
        return public_records(db, RPKIValidation, scope, 500)
    pairs = {
        (r.prefix, r.asn)
        for r in rows(db, RouteState, scope, limit=8000, status="active")
        if r.asn is not None and utcnow() - r.timestamp <= timedelta(hours=24)
    }
    records_all = db.scalars(
        select(RPKIValidation)
        .where(
            RPKIValidation.scope == scope,
            RPKIValidation.data["validation_kind"].as_string() == "current route",
        )
        .order_by(RPKIValidation.timestamp.desc())
        .limit(1000)
    )
    result = []
    for row in records_all:
        if (row.prefix, row.asn) not in pairs:
            continue
        value = row.public()
        if row.data.get("snapshot") and utcnow() - parse_time(row.data["snapshot"]) > timedelta(
            hours=settings.rpki_max_age_hours
        ):
            value["status"] = "Unknown"
            value["reason"] = "Validator snapshot is stale"
        elif not row.data.get("snapshot") and utcnow() - row.timestamp > timedelta(
            seconds=settings.rpki_refresh_interval * 2
        ):
            value["status"] = "Unknown"
            value["reason"] = "Remote validation is stale"
        result.append(value)
    known = {(r["prefix"], r["asn"]) for r in result}
    for prefix, asn in sorted(pairs - known):
        result.append(
            {
                "prefix": prefix,
                "asn": asn,
                "status": "Unknown",
                "reason": "Awaiting current route validation",
                "validation_kind": "current route",
            }
        )
    return result


@router.get("/rpki/current", response_model=list[RecordResponse])
def rpki_current(db=Depends(get_db), scope=Depends(get_scope)):
    return current_validations(db, scope)[:500]


@router.get("/rpki/vrps", response_model=list[RecordResponse])
def vrp_payloads(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100000),
    prefix: str | None = Query(None, max_length=64),
    asn: int | None = Query(None, ge=0, le=4294967295),
    db=Depends(get_db),
    scope=Depends(get_scope),
):
    query = records(db, VRP, scope, prefix=prefix, asn=asn)
    if scope == "live":
        marker = find(db, Source, scope, "VRP snapshot")
        if marker and marker.data.get("snapshot"):
            query = query.where(VRP.timestamp == parse_time(marker.data["snapshot"]))
    return [
        row.public() for row in db.scalars(query.order_by(VRP.prefix, VRP.asn).offset(offset).limit(limit))
    ]


@router.get("/rpki/summary", response_model=RecordResponse)
def rpki(db=Depends(get_db), scope=Depends(get_scope)):
    counts = Counter(r["status"] for r in current_validations(db, scope))
    vrp = rows(db, VRP, scope, limit=1)
    marker = find(db, Source, scope, "VRP snapshot")
    snapshot = marker.data.get("snapshot") if marker else iso(vrp[0].timestamp) if vrp else None
    return {
        "counts": {s: counts.get(s, 0) for s in ["Valid", "Invalid", "Not Found", "Unknown"]},
        "snapshot": snapshot,
        "source": marker.data.get("validator") if marker else vrp[0].data.get("source") if vrp else None,
        "snapshot_count": marker.data.get("vrp_count") if marker else None,
        "freshness_seconds": int((utcnow() - parse_time(snapshot)).total_seconds())
        if snapshot and scope == "live"
        else None,
        "coverage": marker.data.get("prefixes") if marker else None,
    }


@router.get("/bgp/visibility", response_model=list[RecordResponse])
def visibility(db=Depends(get_db), scope=Depends(get_scope)):
    groups = {}
    for route in rows(db, RouteState, scope, limit=8000, status="active"):
        key = (route.prefix, route.asn)
        group = groups.setdefault(
            key,
            {
                "prefix": route.prefix,
                "origin": route.asn,
                "peers": set(),
                "collectors": set(),
                "latest": iso(route.timestamp),
                "sources": set(),
            },
        )
        group["peers"].add((route.data.get("collector"), route.data.get("peer")))
        group["collectors"].add(route.data.get("collector"))
        group["sources"].add(route.data.get("source"))
    return [
        {**g, "peers": len(g["peers"]), "collectors": len(g["collectors"]), "sources": sorted(g["sources"])}
        for g in groups.values()
    ]


@router.get("/graph", response_model=RecordResponse)
def graph(snapshot: str | None = Query(None, max_length=50), db=Depends(get_db), scope=Depends(get_scope)):
    if snapshot:
        try:
            moment = parse_time(snapshot)
        except ValueError:
            raise HTTPException(422, "Invalid snapshot timestamp")
        ns = [
            r.data
            for r in db.scalars(
                select(GraphNode).where(GraphNode.scope == scope, GraphNode.timestamp == moment).limit(3000)
            )
        ]
        es = [
            r.data
            for r in db.scalars(
                select(GraphEdge).where(GraphEdge.scope == scope, GraphEdge.timestamp == moment).limit(5000)
            )
        ]
        return {"nodes": ns, "edges": es}
    return build(db, scope, catalog_scope(scope))


@router.get("/graph/snapshots", response_model=list[str])
def snapshots(db=Depends(get_db), scope=Depends(get_scope)):
    return sorted({r.data["snapshot"] for r in rows(db, GraphNode, scope, limit=3000)})


@router.get("/graph/node/{node_id:path}", response_model=RecordResponse)
def graph_node(node_id: str, db=Depends(get_db), scope=Depends(get_scope)):
    g = build(db, scope, catalog_scope(scope))
    node = next((n for n in g["nodes"] if n["id"] == node_id), None)
    if node is None:
        missing()
    return node


@router.get("/graph/impact/{service_id}", response_model=RecordResponse)
def graph_impact(service_id: str, db=Depends(get_db), scope=Depends(get_scope)):
    select_service(db, scope, service_id)
    return {
        "service_id": service_id,
        "related_nodes": impact(build(db, scope, catalog_scope(scope)), service_id),
    }


@router.get("/cloud/resources/{resource_id}/health", response_model=list[RecordResponse])
def cloud_health(resource_id: str, db=Depends(get_db), scope=Depends(get_scope)):
    resource = find(db, CloudResource, catalog_scope(scope), resource_id)
    if not resource:
        missing()
    return public_records(db, CloudCheck, scope, service_id=resource.service_id)


@router.get("/incidents", response_model=list[RecordResponse])
def incidents(
    severity: str | None = Query(None, max_length=20),
    status: str | None = Query(None, max_length=30),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db=Depends(get_db),
    scope=Depends(get_scope),
):
    results = public_records(db, Incident, scope, limit, offset, status=status)
    return [r for r in results if severity is None or r["severity"] == severity]


@router.get("/incidents/{incident_id}", response_model=RecordResponse)
def get_incident(incident_id: str, db=Depends(get_db), scope=Depends(get_scope)):
    return incident_detail(db, scope, incident_id)


@router.patch("/incidents/{incident_id}/status", response_model=RecordResponse)
def update_status(
    incident_id: str,
    request: StatusUpdate,
    user=Depends(analyst),
    db=Depends(get_db),
    scope=Depends(get_scope),
):
    incident = find(db, Incident, scope, incident_id)
    if not incident:
        missing()
    old = incident.status
    incident.status = request.status
    incident.data = {**incident.data, "resolved_at": iso(utcnow()) if request.status == "Resolved" else None}
    save(
        db,
        StatusHistory,
        scope,
        uuid4().hex,
        {"incident_id": incident_id, "actor": user["id"], "from": old, "to": request.status},
        service_id=incident.service_id,
    )
    audit(db, scope, user, "incident.status", incident_id)
    db.commit()
    return incident_detail(db, scope, incident_id)


@router.post("/incidents/{incident_id}/notes", response_model=RecordResponse, status_code=201)
def add_note(
    incident_id: str, request: NoteCreate, user=Depends(analyst), db=Depends(get_db), scope=Depends(get_scope)
):
    incident = find(db, Incident, scope, incident_id)
    if not incident:
        missing()
    note = save(
        db,
        Note,
        scope,
        uuid4().hex,
        {"incident_id": incident_id, "actor": user["id"], "text": request.text},
        service_id=incident.service_id,
    )
    audit(db, scope, user, "incident.note", incident_id)
    db.commit()
    return note.public()


@router.get("/replay/scenarios", response_model=list[RecordResponse])
def replay_scenarios():
    return [{k: v for k, v in fixture.items() if k != "events"} for fixture in scenarios().values()]


@router.post("/replay/sessions", response_model=RecordResponse, status_code=201)
def replay_create(request: ReplayCreate, user=Depends(analyst), db=Depends(get_db)):
    if request.scenario not in scenarios():
        missing()
    session = create(db, request.scenario, request.speed, user["id"], request.mode)
    audit(db, session_scope(session), user, "replay.create", session.id)
    db.commit()
    return describe(session)


@router.get("/replay/sessions", response_model=list[RecordResponse])
def replay_sessions(db=Depends(get_db)):
    return [
        describe(s)
        for s in db.scalars(select(ReplaySession).order_by(ReplaySession.updated.desc()).limit(100))
    ]


@router.get("/replay/sessions/{session_id}", response_model=RecordResponse)
def replay_session(session_id: str, db=Depends(get_db)):
    session = db.get(ReplaySession, session_id)
    if not session:
        missing()
    return describe(session)


def control(session_id, db, user, action, speed=None):
    session = db.scalar(select(ReplaySession).where(ReplaySession.id == session_id).with_for_update())
    if not session:
        missing()
    if session.data["owner"] != user["id"]:
        raise HTTPException(403, "Replay owner required")
    if action == "reset":
        reset(db, session)
    elif action in {"resume", "pause", "stop"}:
        if session.state != "completed":
            session.state = {"resume": "running", "pause": "paused", "stop": "stopped"}[action]
            session.updated = utcnow()
    elif action == "speed":
        session.data = {**session.data, "speed": speed}
    audit(db, session_scope(session), user, "replay." + action, session_id)
    db.commit()
    return describe(session)


def register_control(action):
    def endpoint(session_id: str, user=Depends(analyst), db=Depends(get_db)):
        return control(session_id, db, user, action)

    router.add_api_route(
        "/replay/sessions/{session_id}/" + action,
        endpoint,
        methods=["POST"],
        response_model=RecordResponse,
        name="replay_" + action,
    )


for action in ["pause", "resume", "reset", "stop"]:
    register_control(action)


@router.post("/replay/sessions/{session_id}/speed", response_model=RecordResponse)
def speed(session_id: str, request: SpeedUpdate, user=Depends(analyst), db=Depends(get_db)):
    return control(session_id, db, user, "speed", request.speed)


@router.get("/reports/evaluation", response_model=RecordResponse)
def evaluation():
    path = ROOT / "data" / "evaluation_results.json"
    return (
        json.loads(path.read_text(encoding="utf-8"))
        if path.exists()
        else {"available": False, "detail": "Run python -m backend.evaluation.run"}
    )


@router.get("/settings", response_model=RecordResponse)
def configuration(db=Depends(get_db), scope=Depends(get_scope)):
    return {
        "mode": settings.mode,
        "monitor_interval": settings.monitor_interval,
        "routing_snapshot_interval": settings.routing_snapshot_interval,
        "rpki_refresh_interval": settings.rpki_refresh_interval,
        "lab_enabled": settings.lab_enabled,
        "correlation_minutes": settings.correlation_minutes,
        "withdrawal_threshold": settings.withdrawal_threshold,
        "failure_threshold": settings.failure_threshold,
        "latency_threshold_ms": settings.live_latency_threshold_ms
        if scope == "live"
        else settings.latency_threshold_ms,
        "rpki_max_age_hours": settings.rpki_max_age_hours,
        "services": service_list(db, scope),
        "prefixes": public_records(db, MonitoredPrefix, catalog_scope(scope)),
        "role_policy": "Authorized monitoring targets are configured by the local operator in .env.",
    }


@router.get("/me", response_model=RecordResponse)
def me(user=Depends(current_user)):
    return user


@router.patch("/settings/origins", response_model=RecordResponse)
def configure_origins(
    request: OriginsUpdate, user=Depends(analyst), db=Depends(get_db), scope=Depends(get_scope)
):
    if scope != "live":
        raise HTTPException(409, "Baseline changes are available for configured live prefixes")
    try:
        prefix = str(ip_network(request.prefix, strict=False))
    except ValueError:
        raise HTTPException(422, "Invalid prefix")
    if any(origin <= 0 or origin > 4294967295 for origin in request.origins):
        raise HTTPException(422, "Invalid ASN")
    if not find(db, MonitoredPrefix, scope, prefix):
        missing()
    origins = sorted(set(request.origins))
    previous = find(db, MonitoredPrefix, scope, prefix)
    record = save(db, MonitoredPrefix, scope, prefix, {**previous.data, "origins": origins}, prefix=prefix)
    db.execute(
        delete(AuthorizedOrigin).where(AuthorizedOrigin.scope == scope, AuthorizedOrigin.prefix == prefix)
    )
    for origin in origins:
        save(db, AuthorizedOrigin, scope, f"{prefix}:{origin}", {"origin": origin}, prefix=prefix, asn=origin)
    audit(db, scope, user, "baseline.origins", prefix)
    db.commit()
    return record.public()


@router.post("/settings/prefixes", response_model=RecordResponse)
def configure_prefix(
    request: PrefixUpdate, user=Depends(analyst), db=Depends(get_db), scope=Depends(get_scope)
):
    if scope != "live":
        raise HTTPException(409, "Public prefix monitoring is only available in live mode")
    try:
        network = ip_network(request.prefix, strict=False)
    except ValueError:
        raise HTTPException(422, "Invalid prefix")
    if not network.is_global or network.prefixlen < (8 if network.version == 4 else 16):
        raise HTTPException(422, "Select a globally routed public prefix of bounded size")
    if any(origin <= 0 or origin > 4294967295 for origin in request.origins):
        raise HTTPException(422, "Invalid ASN")
    prefix = str(network)
    enabled = [
        p for p in rows(db, MonitoredPrefix, "live") if p.prefix != prefix and p.data.get("enabled", True)
    ]
    if request.enabled and len(enabled) >= 6:
        raise HTTPException(422, "Up to six active public prefixes can be monitored")
    origins = sorted(set(request.origins))
    record = save(
        db, MonitoredPrefix, scope, prefix, {"origins": origins, "enabled": request.enabled}, prefix=prefix
    )
    if not request.enabled:
        remaining = [ip_network(p.prefix) for p in enabled]
        for route in rows(db, RouteState, scope, status="active", limit=8000):
            candidate = ip_network(route.prefix)
            if (
                candidate.version == network.version
                and candidate.subnet_of(network)
                and not any(candidate.version == p.version and candidate.subnet_of(p) for p in remaining)
            ):
                route.status = "Paused"
    db.execute(
        delete(AuthorizedOrigin).where(AuthorizedOrigin.scope == scope, AuthorizedOrigin.prefix == prefix)
    )
    for origin in origins:
        save(db, AuthorizedOrigin, scope, f"{prefix}:{origin}", {"origin": origin}, prefix=prefix, asn=origin)
    audit(db, scope, user, "monitor.prefix", prefix)
    db.commit()
    return record.public()


@router.patch("/settings/services/{service_id}", response_model=RecordResponse)
def service_enabled(
    service_id: str,
    request: EnabledUpdate,
    user=Depends(analyst),
    db=Depends(get_db),
    scope=Depends(get_scope),
):
    if scope != "live":
        raise HTTPException(409, "Only live authorized monitors can be changed")
    service = select_service(db, scope, service_id)
    if service.data.get("url") not in json.loads(settings.live_targets):
        raise HTTPException(409, "Service is not in the operator's URL allowlist")
    service.data = {**service.data, "enabled": request.enabled}
    audit(db, scope, user, "monitor.service", service_id)
    db.commit()
    return service_result(db, scope, service)


@router.get("/lab/state", response_model=RecordResponse)
def lab_state(db=Depends(get_db)):
    control = find(db, Source, "lab", "Lab control")
    if not settings.lab_enabled or not control:
        return {
            "enabled": False,
            "fault": "healthy",
            "detail": "Enable LAB_ENABLED in .env to start the local laboratory.",
        }
    service = db.get(Service, "lab-http")
    return {
        "enabled": True,
        **control.data,
        "service": service_result(db, "lab", service) if service else None,
    }


@router.post("/lab/fault", response_model=RecordResponse)
def lab_fault(request: LabFaultUpdate, user=Depends(analyst), db=Depends(get_db)):
    if not settings.lab_enabled:
        raise HTTPException(409, "Loopback lab is disabled")
    expires = None if request.fault == "healthy" else iso(utcnow() + timedelta(seconds=request.duration))
    result = save(
        db,
        Source,
        "lab",
        "Lab control",
        {
            "name": "Lab control",
            "fault": request.fault,
            "expires_at": expires,
            "detail": "Controlled real loopback HTTP fault",
            "provenance": "local network lab",
        },
        status="Healthy" if request.fault == "healthy" else "Fault injected",
    )
    audit(db, "lab", user, "lab.fault", request.fault)
    db.commit()
    return result.public()
