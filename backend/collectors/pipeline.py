from datetime import timedelta
from ipaddress import ip_address, ip_network

from sqlalchemy import func, select

from backend.config import settings
from backend.correlation.engine import correlate
from backend.database import iso, parse_time, utcnow
from backend.detection.bgp_anomaly import detect
from backend.detection.rpki_validator import validate
from backend.models import (
    VRP,
    Anomaly,
    BGPEvent,
    CloudCheck,
    MonitoredPrefix,
    NetworkCheck,
    RouteState,
    RPKIValidation,
    Service,
    Source,
)
from backend.repositories import find, fingerprint, records, rows, save


def catalog_scope(scope):
    return "demo" if scope.startswith(("replay:", "lab:")) else scope


def related_services(db, scope, prefix):
    route = ip_network(prefix)
    matched = []
    for service in db.scalars(select(Service).where(Service.scope == catalog_scope(scope))):
        checks = rows(db, NetworkCheck, scope, service_id=service.id, limit=1)
        addresses = service.data.get("addresses", []) + (
            checks[0].data.get("addresses", []) if checks else []
        )
        for address in addresses:
            ip = ip_address(address)
            if ip.version == route.version and ip in route:
                matched.append(service.id)
                break
    return matched


def snapshot_validation(db, scope, prefix, origin, moment):
    latest = db.scalar(select(func.max(VRP.timestamp)).where(VRP.scope == scope, VRP.timestamp <= moment))
    marker = find(db, Source, scope, "VRP snapshot")
    if marker and marker.data.get("snapshot"):
        route = ip_network(prefix)
        covered = any(
            route.version == candidate.version and route.subnet_of(candidate)
            for candidate in map(ip_network, marker.data.get("prefixes", []))
        )
        if not covered:
            return {
                "status": "Unknown",
                "reason": "Route is outside the validated snapshot's configured coverage",
                "source": marker.data.get("validator"),
                "snapshot": None,
                "vrp_count": 0,
            }
        published = parse_time(marker.data["snapshot"])
        if published <= moment and (latest is None or published > latest):
            latest = published
    vrps = list(db.scalars(select(VRP).where(VRP.scope == scope, VRP.timestamp == latest))) if latest else []
    status, reason = validate(prefix, origin, [v.data for v in vrps], moment, latest)
    return {
        "status": status,
        "reason": reason,
        "source": marker.data.get("validator", "Local VRP dataset") if marker else "Local VRP dataset",
        "snapshot": iso(latest) if latest else None,
        "vrp_count": len(vrps),
    }


def ingest_route_snapshot(db, scope, observation):
    """Bootstrap peer state from an observed RIB without manufacturing BGP updates."""
    moment = parse_time(observation["timestamp"])
    prefix = str(ip_network(observation["prefix"], strict=False))
    key = fingerprint(observation["collector"], observation["peer"], prefix)
    prior = find(db, RouteState, scope, key)
    if prior and prior.timestamp >= moment:
        return False
    save(
        db,
        RouteState,
        scope,
        key,
        observation,
        moment,
        prefix=prefix,
        asn=observation["origin"],
        status="active",
    )
    return True


def store_current_validation(db, scope, prefix, origin, result, moment=None):
    moment = moment or utcnow()
    key = fingerprint("current", prefix, origin)
    save(
        db,
        RPKIValidation,
        scope,
        key,
        {**result, "validation_kind": "current route", "checked_at": result.get("checked_at", iso(moment))},
        moment,
        prefix=prefix,
        asn=origin,
        status=result["status"],
    )
    if result["status"] == "Invalid":
        for service in related_services(db, scope, prefix) or [None]:
            alert_key = fingerprint("current-rpki-invalid", prefix, origin, service)
            save(
                db,
                Anomaly,
                scope,
                alert_key,
                {
                    "category": "RPKI invalid",
                    "rule": "current_rpki_invalid",
                    "severity": "High",
                    "explanation": result["reason"],
                    "origin": origin,
                    "source": result["source"],
                    "event_id": key,
                    "validation_id": key,
                    "expected_origins": [],
                },
                moment,
                prefix=prefix,
                asn=origin,
                service_id=service,
                status="Open",
            )
    if result["status"] != "Invalid":
        for record in rows(db, Anomaly, scope, prefix=prefix, asn=origin, status="Open"):
            if record.data.get("rule") == "current_rpki_invalid":
                record.status = "Resolved"


def ingest_bgp(db, scope, event):
    key = event["id"]
    if find(db, BGPEvent, scope, key):
        return False
    moment = parse_time(event["timestamp"])
    prefix = str(ip_network(event["prefix"], strict=False))
    if scope == "live":
        enabled = [
            ip_network(r.prefix) for r in rows(db, MonitoredPrefix, scope) if r.data.get("enabled", True)
        ]
        route = ip_network(prefix)
        if not any(route.version == parent.version and route.subnet_of(parent) for parent in enabled):
            return False
    event = {**event, "prefix": prefix}
    fields = {"prefix": prefix, "asn": event["origin"]}
    recent = list(
        db.scalars(
            records(db, BGPEvent, scope, prefix=prefix)
            .where(
                BGPEvent.timestamp.between(moment - timedelta(minutes=settings.correlation_minutes), moment)
            )
            .order_by(BGPEvent.timestamp.desc())
            .limit(500)
        )
    )
    route_key = fingerprint(event["collector"], event["peer"], prefix)
    prior = find(db, RouteState, scope, route_key)
    prior_event = dict(prior.data) if prior else None
    active = [
        r.data for r in rows(db, RouteState, scope, prefix=prefix, status="active") if r.key != route_key
    ]
    save(db, BGPEvent, scope, key, event, moment, **fields, status=event["event_type"])
    if prior and prior.timestamp > moment:
        return True
    save(
        db,
        RouteState,
        scope,
        route_key,
        event,
        moment,
        **fields,
        status="active" if event["event_type"] == "announcement" else "withdrawn",
    )
    expected = {
        r.prefix: r.data["origins"]
        for r in rows(db, MonitoredPrefix, catalog_scope(scope))
        if r.data.get("enabled", True) and r.data.get("origins")
    }
    status = "Unknown"
    if event["event_type"] == "announcement":
        result = snapshot_validation(db, scope, prefix, event["origin"], moment)
        status = result["status"]
        save(
            db,
            RPKIValidation,
            scope,
            key,
            {**result, "validation_kind": "event-time", "event_source": event["source"]},
            moment,
            **fields,
            status=status,
        )
    alerts = detect(event, expected, prior_event, active, [r.data for r in recent], status)
    services = related_services(db, scope, prefix)
    for alert in alerts:
        for service in services or [None]:
            save(
                db,
                Anomaly,
                scope,
                fingerprint(key, alert["rule"], service),
                alert,
                moment,
                **fields,
                service_id=service,
                status="Open",
            )
    if alerts and scope == "live" and moment >= utcnow() - timedelta(minutes=settings.correlation_minutes):
        for service in services:
            correlate(db, scope, service, moment)
    return True


def ingest(db, scope, event, service_id=None):
    moment = parse_time(event["timestamp"])
    kind = event["kind"]
    value = {**event["data"], "source": event.get("source", "synthetic fixture")}
    key = fingerprint(event, service_id if kind in {"network", "cloud"} else None)
    if kind == "bgp":
        ingest_bgp(db, scope, {**value, "id": key, "timestamp": iso(moment)})
    elif kind == "vrp":
        save(db, VRP, scope, key, value, moment, prefix=value["prefix"], asn=value["asn"])
    elif kind in {"network", "cloud"}:
        model = NetworkCheck if kind == "network" else CloudCheck
        save(
            db,
            model,
            scope,
            key,
            value,
            moment,
            service_id=service_id,
            status=value.get("status", "Observed"),
        )
    elif kind == "source":
        save(db, Source, scope, value["name"], value, moment, status=value["status"])
