"""Independent, bounded public-data collection loops for live monitoring."""

import asyncio
import json
import logging
from datetime import timedelta
from ipaddress import ip_network

from sqlalchemy import delete, select

from backend.collectors.aws_monitor import collect_instance
from backend.collectors.http_monitor import probe
from backend.collectors.pipeline import (
    ingest,
    ingest_bgp,
    ingest_route_snapshot,
    snapshot_validation,
    store_current_validation,
)
from backend.collectors.ripestat import bgp_updates, looking_glass, origin_validation
from backend.collectors.ris_live import collect
from backend.collectors.routinator import fetch_snapshot
from backend.config import settings
from backend.correlation.engine import correlate
from backend.database import iso, parse_time, transaction, utcnow
from backend.graph.builder import build
from backend.models import (
    VRP,
    Anomaly,
    BGPEvent,
    CloudCheck,
    GraphEdge,
    GraphNode,
    MonitoredPrefix,
    NetworkCheck,
    RouteState,
    RPKIValidation,
    Service,
    Source,
)
from backend.repositories import find, fingerprint, rows, save

log = logging.getLogger(__name__)


def record_source(name, status, detail, **data):
    with transaction() as db:
        save(
            db,
            Source,
            "live",
            name,
            {"name": name, "detail": detail, "provenance": "live", **data},
            status=status,
        )


def watched_prefixes():
    with transaction() as db:
        return sorted(r.prefix for r in rows(db, MonitoredPrefix, "live") if r.data.get("enabled", True))


async def stream_loop():
    """Reconcile subscriptions as the analyst changes the approved public prefixes."""
    while True:
        prefixes = watched_prefixes()
        if not prefixes:
            record_source("RIS Live", "Unavailable", "No public routing prefixes configured")
            await asyncio.sleep(10)
            continue
        queue = asyncio.Queue(maxsize=256)
        collector = asyncio.create_task(
            collect(
                settings.ris_url,
                prefixes,
                queue,
                lambda state, detail: record_source(
                    "RIS Live", state, detail, prefixes=prefixes, transport="WebSocket"
                ),
            )
        )
        try:
            next_config_check = 0.0
            while True:
                now = asyncio.get_running_loop().time()
                if now >= next_config_check:
                    if prefixes != watched_prefixes():
                        break
                    next_config_check = now + 10
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=10)
                except TimeoutError:
                    if collector.done():
                        collector.result()
                        break
                    continue
                try:
                    with transaction() as db:
                        ingest_bgp(db, "live", event)
                except Exception:
                    log.exception("Unable to persist a live BGP observation")
                finally:
                    queue.task_done()
        except Exception as error:
            record_source("RIS Live", "Gap", type(error).__name__)
            await asyncio.sleep(5)
        finally:
            collector.cancel()
            await asyncio.gather(collector, return_exceptions=True)


async def routing_snapshot_loop():
    """Snapshot RIB state and backfill archived updates only when streaming has a gap."""
    while True:
        prefixes = watched_prefixes()
        total, accepted, failures = 0, 0, []
        latest = None
        for prefix in prefixes:
            try:
                observations = await asyncio.to_thread(looking_glass, prefix)
                if observations:
                    observed = max(parse_time(r["timestamp"]) for r in observations)
                    latest = max(latest, observed) if latest else observed
                with transaction() as db:
                    for record in observations:
                        accepted += ingest_route_snapshot(db, "live", record)
                total += len(observations)
            except Exception as error:
                failures.append(f"{prefix}: {type(error).__name__}")
            await asyncio.sleep(0.2)
        record_source(
            "RIPEstat Looking Glass",
            "Gap"
            if failures and not total
            else "Partial"
            if failures
            else "Available"
            if total
            else "Unavailable",
            f"{total} peer routes observed; {accepted} state updates",
            observation_timestamp=iso(latest) if latest else None,
            route_count=total,
            errors=failures,
            prefixes=prefixes,
        )
        with transaction() as db:
            stream = find(db, Source, "live", "RIS Live")
            streaming = stream and stream.status in {"Streaming", "Connected"}
        if prefixes and not streaming:
            end = utcnow()
            start = end - timedelta(minutes=15)
            archival_count, archival_errors = 0, []
            for prefix in prefixes[:3]:
                try:
                    events = await asyncio.to_thread(bgp_updates, prefix, start, end)
                    with transaction() as db:
                        for event in events:
                            archival_count += ingest_bgp(db, "live", event)
                except Exception as error:
                    archival_errors.append(type(error).__name__)
            record_source(
                "RIPEstat BGP archive",
                "Partial" if archival_errors else "Available",
                f"{archival_count} newly stored archived updates",
                errors=archival_errors,
                window_start=iso(start),
                window_end=iso(end),
            )
        with transaction() as db:
            if total:
                build(db, "live", "live", as_of=iso(utcnow()), persist=True)
        started = asyncio.get_running_loop().time()
        while asyncio.get_running_loop().time() - started < settings.routing_snapshot_interval:
            await asyncio.sleep(15)
            if asyncio.get_running_loop().time() - started >= 60 and watched_prefixes() != prefixes:
                break


def active_pairs(db, prefixes):
    networks = [ip_network(p) for p in prefixes]
    distinct = {}
    for route in rows(db, RouteState, "live", limit=8000, status="active"):
        if route.asn is None or route.timestamp < utcnow() - timedelta(hours=24):
            continue
        network = ip_network(route.prefix)
        if any(network.version == p.version and network.subnet_of(p) for p in networks):
            distinct.setdefault((route.prefix, route.asn), route.timestamp)
    return sorted(distinct, key=lambda pair: (pair[0] not in prefixes, -distinct[pair].timestamp(), pair[0]))


async def rpki_loop():
    """Fetch filtered validator snapshots; use RIPEstat only if the snapshot is unavailable."""
    next_refresh = 0.0
    attempted_prefixes = None
    last_pair_count = None
    while True:
        prefixes = watched_prefixes()
        now = asyncio.get_running_loop().time()
        refresh = now >= next_refresh or attempted_prefixes != prefixes
        if refresh:
            attempted_prefixes = prefixes
        if refresh and prefixes and settings.routinator_url:
            try:
                timestamp, vrps = await asyncio.to_thread(fetch_snapshot, settings.routinator_url, prefixes)
                published = parse_time(timestamp)
                if not timedelta(0) <= utcnow() - published <= timedelta(hours=settings.rpki_max_age_hours):
                    raise ValueError("Validator snapshot is stale or future-dated")
                with transaction() as db:
                    for vrp in vrps:
                        key = fingerprint(
                            "routinator", timestamp, vrp["prefix"], vrp["asn"], vrp["max_length"]
                        )
                        if not find(db, VRP, "live", key):
                            save(
                                db,
                                VRP,
                                "live",
                                key,
                                {**vrp, "source": "Routinator"},
                                published,
                                prefix=vrp["prefix"],
                                asn=vrp["asn"],
                            )
                    save(
                        db,
                        Source,
                        "live",
                        "VRP snapshot",
                        {
                            "name": "Routinator RPKI",
                            "detail": f"{len(vrps)} validated ROA payloads",
                            "snapshot": iso(published),
                            "prefixes": prefixes,
                            "vrp_count": len(vrps),
                            "validator": "RIPE NCC Routinator"
                            if "ripe.net" in settings.routinator_url
                            else "Configured Routinator",
                            "provenance": "live",
                            "coverage": "covering and more-specific VRPs for subscribed prefixes",
                        },
                        status="Available",
                    )
                next_refresh = now + settings.rpki_refresh_interval
                record_source("Routinator connection", "Available", "Filtered validator snapshot retrieved")
            except Exception as error:
                record_source("Routinator connection", "Gap", type(error).__name__)
                next_refresh = now + 120
        with transaction() as db:
            marker = find(db, Source, "live", "VRP snapshot")
            good = (
                marker
                and marker.data.get("snapshot")
                and marker.data.get("prefixes") == prefixes
                and timedelta(0)
                <= utcnow() - parse_time(marker.data["snapshot"])
                <= timedelta(hours=settings.rpki_max_age_hours)
            )
            pairs = active_pairs(db, prefixes)
            if good:
                moment = utcnow()
                for prefix, origin in pairs[:500]:
                    key = fingerprint("current", prefix, origin)
                    current = find(db, RPKIValidation, "live", key)
                    if current and current.data.get("snapshot") == marker.data["snapshot"]:
                        continue
                    result = snapshot_validation(db, "live", prefix, origin, moment)
                    store_current_validation(db, "live", prefix, origin, result, moment)
                record_count = len(pairs)
            else:
                record_count = 0
        if good:
            if refresh or record_count != last_pair_count:
                record_source(
                    "RPKI route checks",
                    "Available",
                    f"{min(record_count, 500)} observed prefix-origin pairs evaluated against current VRPs",
                    observed_pairs=record_count,
                    evaluated_pairs=min(record_count, 500),
                )
                last_pair_count = record_count
        elif refresh and pairs:
            checked, failures = 0, []
            for prefix, origin in pairs[: settings.live_rpki_queries]:
                try:
                    result = await asyncio.to_thread(origin_validation, prefix, origin)
                    with transaction() as db:
                        store_current_validation(db, "live", prefix, origin, result)
                    checked += 1
                except Exception as error:
                    failures.append(type(error).__name__)
            record_source(
                "RIPEstat RPKI Validation",
                "Available" if checked and not failures else "Partial" if checked else "Gap",
                f"{checked} current remote validations; validator snapshot unavailable",
                errors=failures,
            )
        if refresh and next_refresh <= now:
            next_refresh = now + settings.rpki_refresh_interval
        await asyncio.sleep(15)


async def network_loop():
    targets = json.loads(settings.live_targets)
    resources = json.loads(settings.aws_instances)
    while True:
        with transaction() as db:
            services = [
                (s.id, s.data)
                for s in db.scalars(select(Service).where(Service.scope == "live"))
                if s.data.get("enabled", True)
            ]
        outcomes = []
        for service_id, service in services:
            try:
                result = await asyncio.to_thread(probe, service["url"], targets, "live", 10)
                moment = iso(utcnow())
                with transaction() as db:
                    ingest(
                        db,
                        "live",
                        {
                            "kind": "network",
                            "timestamp": moment,
                            "data": result,
                            "source": "authorized local HTTPS probe",
                        },
                        service_id,
                    )
                    correlate(db, "live", service_id, moment)
                outcomes.append(result["available"])
            except Exception as error:
                log.warning(
                    "Network monitoring iteration failed for %s: %s", service_id, type(error).__name__
                )
                outcomes.append(None)
            if service_id in resources:
                result = await asyncio.to_thread(collect_instance, resources[service_id], settings.aws_region)
                moment = iso(utcnow())
                with transaction() as db:
                    ingest(
                        db,
                        "live",
                        {"kind": "cloud", "timestamp": moment, "data": result, "source": "AWS read-only"},
                        service_id,
                    )
                    correlate(db, "live", service_id, moment)
        count = sum(value is not None for value in outcomes)
        record_source(
            "Network probes",
            "Available" if count == len(services) and count else "Partial" if count else "Unavailable",
            f"{count}/{len(services)} authorized endpoints checked; {sum(v is True for v in outcomes)} responding successfully",
            checks=count,
            healthy=sum(v is True for v in outcomes),
        )
        if not resources:
            record_source("AWS", "Not configured", "No AWS instance identifiers or credentials requested")
        with transaction() as db:
            cutoff = utcnow() - timedelta(days=settings.retention_days)
            for model in (
                BGPEvent,
                NetworkCheck,
                CloudCheck,
                RPKIValidation,
                VRP,
                Anomaly,
                GraphNode,
                GraphEdge,
            ):
                db.execute(delete(model).where(model.scope == "live", model.timestamp < cutoff))
        await asyncio.sleep(settings.monitor_interval)
