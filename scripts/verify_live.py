"""Opt-in end-to-end verification using real public data and safe loopback faults."""

import argparse
import json
import time
from datetime import timedelta

import httpx

from backend.collectors.ripestat import origin_validation
from backend.config import ROOT, settings
from backend.database import iso, parse_time, utcnow
from dashboard.api_client import Client


def await_condition(operation, name, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = operation()
        if value:
            return value
        time.sleep(3)
    raise RuntimeError(f"Timed out waiting for {name}")


def verify_lab(client):
    state = client.get("/lab/state")
    if not state.get("enabled"):
        raise RuntimeError("Enable the local lab before running --lab")
    started = iso(utcnow())
    base = {"before": state["service"]["latest"]}
    client.post("/lab/fault", {"fault": "http_503", "duration": 90})
    try:

        def incident():
            checks = client.get("/services/lab-http/health")
            failed = [r for r in checks if r["timestamp"] >= started and r.get("http_status") == 503]
            incidents = client.get("/incidents")
            matched = next(
                (
                    r
                    for r in incidents
                    if r["category"] == "Application or API failure"
                    and r["status"] not in {"Resolved", "False Positive"}
                    and r["timestamp"] >= started
                ),
                None,
            )
            return (failed, matched) if len(failed) >= 2 and matched else None

        failed, detected = await_condition(incident, "two real HTTP 503 checks and classified incident", 90)
        base.update(failed_checks=failed[:3], incident=detected)
    finally:
        client.post("/lab/fault", {"fault": "healthy", "duration": 30})
    restored_at = iso(utcnow())

    def recovered():
        checks = client.get("/services/lab-http/health")
        healthy = [r for r in checks if r["timestamp"] >= restored_at and r.get("http_status") == 200]
        item = client.get(f"/incidents/{detected['id']}")
        return (healthy, item) if len(healthy) >= 2 and item["status"] == "Resolved" else None

    healthy, resolved = await_condition(recovered, "two successful probes and incident recovery", 90)
    base.update(
        healthy_checks=healthy[:3],
        recovery_status=resolved["status"],
        recovered_at=resolved.get("resolved_at"),
    )
    return base


def verify(run_lab=False):
    live = Client(settings.analyst_token, "live")
    health = {
        "api": httpx.get(settings.api_url + "/healthz", timeout=5, trust_env=False).status_code,
        "database": httpx.get(settings.api_url + "/readyz", timeout=5, trust_env=False).status_code,
        "dashboard": httpx.get(
            "http://127.0.0.1:8501/_stcore/health", timeout=5, trust_env=False
        ).status_code,
    }
    if not all(code == 200 for code in health.values()):
        raise RuntimeError(f"Health checks unsuccessful: {health}")

    def evidence():
        summary = live.get("/dashboard/summary")
        events = live.get("/bgp/events", source="RIS Live", limit=10)
        rpki = live.get("/rpki/summary")
        current = live.get("/rpki/current")
        services = summary["services"]
        successful = [
            svc
            for svc in services
            if svc.get("latest", {}).get("http_status") == 200
            and svc["latest"].get("dns_status") == "OK"
            and svc["latest"].get("tls_status") == "VALID"
        ]
        fresh = events and timedelta(0) <= utcnow() - parse_time(events[0]["timestamp"]) <= timedelta(
            minutes=5
        )
        if (
            fresh
            and summary["active_routes"]
            and rpki.get("snapshot_count")
            and rpki["counts"]["Valid"]
            and len(successful) >= 2
        ):
            return summary, events, rpki, current, successful
        return None

    summary, events, rpki, current, successful = await_condition(
        evidence, "fresh BGP stream, VRPs and real HTTPS probes", 180
    )
    cross_check = origin_validation("1.1.1.0/24", 13335)
    local = next((r for r in current if r["prefix"] == "1.1.1.0/24" and r["asn"] == 13335), None)
    if local is None or local["status"] != cross_check["status"]:
        raise RuntimeError("Local RPKI route result did not agree with RIPEstat for 1.1.1.0/24 AS13335")
    report = {
        "verified_at": iso(utcnow()),
        "health": health,
        "mode": "live",
        "bgp": {
            "stored_updates": summary["event_count"],
            "active_peer_routes": summary["active_routes"],
            "examples": events[:3],
        },
        "rpki": {"summary": rpki, "independent_query": cross_check, "local": local},
        "network": [
            {"name": s["name"], "url": s["url"], "health": s["health"], "probe": s["latest"]}
            for s in successful
        ],
        "sources": summary["sources"],
        "lab": None,
    }
    if run_lab:
        report["lab"] = verify_lab(Client(settings.analyst_token, "lab"))
    report["verified_at"] = iso(utcnow())
    path = ROOT / "data" / "live_verification.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(
        f"Verified live BGP: {report['bgp']['stored_updates']} stored updates; {report['bgp']['active_peer_routes']} active peer routes"
    )
    print(
        f"RPKI: {rpki['snapshot_count']} real VRPs; {rpki['counts']}; local and independent RIPEstat validation agree"
    )
    for item in report["network"]:
        print(
            item["name"],
            item["probe"]["http_status"],
            item["probe"]["tls_status"],
            item["probe"]["latency_ms"],
            "ms",
        )
    if report["lab"]:
        print("Lab fault:", report["lab"]["incident"]["category"], "->", report["lab"]["recovery_status"])
    print("Verification evidence saved:", path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lab",
        action="store_true",
        help="Inject a bounded loopback HTTP 503, restore healthy service, and verify recovery",
    )
    verify(parser.parse_args().lab)
