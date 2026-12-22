"""Optional isolated FRR topology and real lab RIB capture. Requires Docker Compose."""

import argparse
import json
import subprocess
from ipaddress import ip_network

from backend.collectors.pipeline import ingest_route_snapshot
from backend.config import ROOT
from backend.database import iso, transaction, utcnow
from backend.models import Anomaly, MonitoredPrefix, RouteState, Source
from backend.repositories import fingerprint, rows, save

COMPOSE = ROOT / "infrastructure" / "lab" / "compose.yml"
PREFIX = "198.51.100.0/24"
PEERS = {"172.29.240.11", "172.29.240.12"}


def docker(*args):
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=45,
    ).stdout


def parse_rib(payload, timestamp):
    result = []
    for address, paths in payload.get("routes", {}).items():
        if str(ip_network(address)) != PREFIX:
            continue
        for route in paths:
            peer = route.get("peerId")
            if peer not in PEERS:
                continue
            try:
                as_path = [int(a) for a in route.get("path", "").split()]
            except (TypeError, ValueError):
                continue
            if not as_path or not all(64512 <= a <= 65534 for a in as_path):
                continue
            result.append(
                {
                    "id": fingerprint(address, peer, timestamp),
                    "timestamp": timestamp,
                    "collector": "local-frr-observer",
                    "peer": peer,
                    "prefix": PREFIX,
                    "origin": as_path[-1],
                    "path": as_path,
                    "event_type": "snapshot",
                    "observation_kind": "local FRR RIB",
                    "source": "FRRouting isolated topology",
                }
            )
    return result


def capture():
    data = json.loads(docker("exec", "-T", "observer", "vtysh", "-c", "show bgp ipv4 unicast json"))
    moment = utcnow()
    observations = parse_rib(data, iso(moment))
    with transaction() as db:
        save(db, MonitoredPrefix, "lab-frr", PREFIX, {"origins": [64512], "enabled": True}, prefix=PREFIX)
        present = {(event["collector"], event["peer"], event["prefix"]) for event in observations}
        for route in rows(db, RouteState, "lab-frr", status="active"):
            if (route.data["collector"], route.data["peer"], route.prefix) not in present:
                route.status = "Unobserved"
                save(
                    db,
                    Anomaly,
                    "lab-frr",
                    fingerprint("visibility-loss", route.key, iso(moment)),
                    {
                        "category": "Route visibility loss",
                        "rule": "local_rib_visibility_change",
                        "severity": "Medium",
                        "origin": route.asn,
                        "explanation": "A previously observed peer route is absent from the local observer's RIB.",
                        "source": "FRRouting isolated topology",
                        "event_id": route.key,
                    },
                    moment,
                    prefix=route.prefix,
                    asn=route.asn,
                    status="Open",
                )
        for event in observations:
            ingest_route_snapshot(db, "lab-frr", event)
            if event["origin"] != 64512:
                save(
                    db,
                    Anomaly,
                    "lab-frr",
                    fingerprint("unexpected-origin", event["peer"], event["origin"]),
                    {
                        "category": "Unexpected origin",
                        "rule": "local_rib_origin",
                        "severity": "High",
                        "origin": event["origin"],
                        "explanation": "Local FRR observer sees a route outside the configured origin baseline.",
                        "source": "FRRouting isolated topology",
                        "event_id": event["id"],
                    },
                    moment,
                    prefix=PREFIX,
                    asn=event["origin"],
                    status="Open",
                )
        save(
            db,
            Source,
            "lab-frr",
            "FRRouting observer",
            {
                "name": "FRRouting observer",
                "detail": f"{len(observations)} local peer routes",
                "provenance": "isolated router RIB",
            },
            moment,
            status="Available",
        )
    print(f"Captured {len(observations)} local RIB observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=[
            "capture",
            "announce-alternate",
            "withdraw-alternate",
            "withdraw-primary",
            "restore-primary",
        ],
    )
    args = parser.parse_args()
    if args.action == "capture":
        capture()
        return
    node, asn = ("origin-b", "64513") if "alternate" in args.action else ("origin-a", "64512")
    command = ("no network " if args.action.startswith("withdraw") else "network ") + PREFIX
    docker(
        "exec",
        "-T",
        node,
        "vtysh",
        "-c",
        "configure terminal",
        "-c",
        f"router bgp {asn}",
        "-c",
        "address-family ipv4 unicast",
        "-c",
        command,
    )
    print("Local fixture command applied. Wait for convergence and run capture.")


if __name__ == "__main__":
    main()
