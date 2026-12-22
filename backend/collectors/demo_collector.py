import json

from backend.collectors.pipeline import ingest
from backend.config import settings
from backend.correlation.engine import correlate
from backend.graph.builder import build
from backend.models import AuthorizedOrigin, CloudResource, MonitoredPrefix, Service, ServiceEndpoint, Source
from backend.replay.engine import scenarios
from backend.repositories import find, save

DEMO = [
    ("demo-edge", "Edge Gateway API", "origin"),
    ("demo-dns", "Identity Portal", "dns"),
    ("demo-api", "Payments API", "api"),
    ("demo-cloud", "Compute Service", "cloud"),
    ("demo-normal", "Status Console", "normal"),
    ("demo-latency", "Content Delivery", "latency"),
]


def seed_demo(db):
    fixtures = scenarios()
    for index, (service_id, name, scenario) in enumerate(DEMO):
        if db.get(Service, service_id):
            continue
        host = service_id.removeprefix("demo-") + ".example.test"
        prefix = f"192.0.2.{index * 16}/28"
        address = f"192.0.2.{index * 16 + 3}"
        db.add(
            Service(
                id=service_id,
                scope="demo",
                data={
                    "name": name,
                    "host": host,
                    "url": f"https://{host}/",
                    "addresses": [address],
                    "type": "API Service" if "API" in name else "Application",
                    "source": "synthetic fixture",
                },
            )
        )
        db.flush()
        save(
            db,
            ServiceEndpoint,
            "demo",
            service_id,
            {"url": f"https://{host}/", "authorized": False},
            service_id=service_id,
        )
        save(db, MonitoredPrefix, "demo", prefix, {"origins": [64496]}, prefix=prefix)
        save(db, AuthorizedOrigin, "demo", prefix + ":64496", {"origin": 64496}, prefix=prefix, asn=64496)
        save(
            db,
            CloudResource,
            "demo",
            "ec2-" + service_id,
            {"name": "EC2 · " + name, "region": "ap-southeast-1", "provider": "AWS (synthetic)"},
            service_id=service_id,
        )
        for event in fixtures[scenario]["events"]:
            copy = json.loads(json.dumps(event))
            if "prefix" in copy["data"]:
                copy["data"]["prefix"] = prefix
            if copy["data"].get("addresses"):
                copy["data"]["addresses"] = [address]
            ingest(db, "demo", copy, service_id)
        correlate(db, "demo", service_id, fixtures[scenario]["events"][-1]["timestamp"])
    for name in ("RIS Live fixture", "DNS / HTTP fixtures", "RPKI fixture", "AWS fixture"):
        if not find(db, Source, "demo", name):
            save(
                db,
                Source,
                "demo",
                name,
                {"name": name, "provenance": "synthetic", "detail": "Offline curated fixture"},
                "2026-01-15T10:00:20+00:00",
                status="Fixture ready",
            )
    build(db, "demo", "demo", as_of="2026-01-15T10:00:20+00:00", persist=True)


def seed_live(db):
    from ipaddress import ip_network
    from urllib.parse import urlsplit

    from sqlalchemy import select

    targets = json.loads(settings.live_targets)
    prefixes = json.loads(settings.live_prefixes)
    for existing in db.scalars(select(Service).where(Service.scope == "live")):
        if existing.data.get("url") not in targets:
            existing.data = {**existing.data, "enabled": False}
    for index, url in enumerate(targets):
        service_id = f"live-{index}"
        hostname = urlsplit(url).hostname
        display_name = {
            "stat.ripe.net": "RIPEstat Public API",
            "rpki-validator.ripe.net": "RIPE NCC RPKI Validator",
        }.get(hostname, hostname)
        if not hostname or urlsplit(url).scheme not in {"http", "https"}:
            raise ValueError("Live target must be an HTTP(S) URL")
        existing = db.get(Service, service_id)
        if not existing:
            db.add(
                Service(
                    id=service_id,
                    scope="live",
                    data={
                        "name": display_name,
                        "host": hostname,
                        "url": url,
                        "type": "Application",
                        "addresses": [],
                        "source": "configured",
                        "enabled": True,
                    },
                )
            )
            db.flush()
        elif existing.data.get("url") != url:
            existing.data = {
                **existing.data,
                "host": hostname,
                "name": display_name,
                "url": url,
                "addresses": [],
                "enabled": True,
            }
        save(db, ServiceEndpoint, "live", service_id, {"url": url, "authorized": True}, service_id=service_id)
    for prefix, origins in prefixes.items():
        normalized = str(ip_network(prefix, strict=False))
        existing = find(db, MonitoredPrefix, "live", normalized)
        if existing:
            continue
        save(
            db, MonitoredPrefix, "live", normalized, {"origins": origins, "enabled": True}, prefix=normalized
        )
        for origin in origins:
            save(
                db,
                AuthorizedOrigin,
                "live",
                f"{normalized}:{origin}",
                {"origin": origin},
                prefix=normalized,
                asn=origin,
            )
    for service_id, instance in json.loads(settings.aws_instances).items():
        if db.get(Service, service_id):
            save(
                db,
                CloudResource,
                "live",
                instance,
                {"name": instance, "provider": "AWS", "region": settings.aws_region},
                service_id=service_id,
            )
