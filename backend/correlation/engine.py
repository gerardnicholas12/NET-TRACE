from datetime import timedelta

from sqlalchemy import select

from backend.config import settings
from backend.correlation.rules import classify
from backend.database import iso, parse_time
from backend.models import Anomaly, CloudCheck, Incident, IncidentEvidence, NetworkCheck, StatusHistory
from backend.repositories import fingerprint, records, save


def correlate(db, scope, service, observed_at):
    moment = parse_time(observed_at)
    since = moment - timedelta(minutes=settings.correlation_minutes)

    def window(model):
        query = (
            records(db, model, scope, service_id=service)
            .where(model.timestamp.between(since, moment))
            .order_by(model.timestamp)
            .limit(1000)
        )
        return [r.public() for r in db.scalars(query)]

    anomalies, checks, cloud = window(Anomaly), window(NetworkCheck), window(CloudCheck)
    threshold = settings.live_latency_threshold_ms if scope == "live" else settings.latency_threshold_ms
    if scope in {"live", "lab"}:
        anomalies = [a for a in anomalies if a["status"] == "Open"]

        def healthy(check):
            return (
                check.get("available") is True
                and (check.get("latency_ms") or 0) < threshold
                and check.get("tls_status") != "INVALID"
            )

        # Use the latest healthy observation and subsequent consecutive failures at each vantage.
        # Older failures remain persisted in incident evidence/history.
        active_checks = {}
        for check in checks:
            vantage = check.get("vantage", "local")
            if healthy(check):
                active_checks[vantage] = [check]
            else:
                active_checks.setdefault(vantage, []).append(check)
        filtered = [check for group in active_checks.values() for check in group]
        result = classify(anomalies, filtered, cloud[-1:], settings.failure_threshold, threshold)
        recent_healthy = len(checks) >= settings.failure_threshold and all(
            healthy(c) for c in checks[-settings.failure_threshold :]
        )
    else:
        result = classify(anomalies, checks, cloud, settings.failure_threshold, threshold)
        recent_healthy = len(checks) >= settings.failure_threshold and all(
            c.get("available") is True for c in checks[-settings.failure_threshold :]
        )
    existing = db.scalar(
        select(Incident)
        .where(
            Incident.scope == scope,
            Incident.service_id == service,
            Incident.status.in_(["Open", "Investigating", "Acknowledged"]),
        )
        .order_by(Incident.timestamp.desc())
        .limit(1)
    )
    if result is None:
        if existing and recent_healthy:
            existing.status = "Resolved"
            existing.data = {
                **existing.data,
                "resolved_at": iso(moment),
                "resolution": "Repeated successful observations with no current triggering rule",
            }
            save(
                db,
                StatusHistory,
                scope,
                fingerprint(existing.key, "recovered", iso(moment)),
                {"incident_id": existing.key, "actor": "worker", "from": "active", "to": "Resolved"},
                moment,
                service_id=service,
            )
        return None
    if (
        result["category"] == "Insufficient evidence"
        and existing
        and existing.data.get("category") != "Insufficient evidence"
    ):
        return existing
    key = existing.key if existing else fingerprint(scope, service, iso(moment))
    first = existing.data.get("first_observed") if existing else iso(moment)
    payload = {
        **result,
        "title": f"{result['category']} · {service}",
        "first_observed": first,
        "last_observed": iso(moment),
        "affected_services": [service],
        "related_prefixes": sorted({a["prefix"] for a in anomalies if a["prefix"]}),
        "related_asns": sorted({a["asn"] for a in anomalies if a["asn"] is not None}),
        "anomalies": [a["id"] for a in anomalies],
        "source": "correlation engine",
    }
    incident = save(
        db,
        Incident,
        scope,
        key,
        payload,
        moment,
        service_id=service,
        status=existing.status if existing else "Open",
    )
    for evidence in result["evidence"]:
        save(
            db,
            IncidentEvidence,
            scope,
            fingerprint(key, evidence),
            {**evidence, "incident_id": key},
            moment,
            service_id=service,
        )
    return incident
