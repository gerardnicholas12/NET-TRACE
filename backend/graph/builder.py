from datetime import timedelta
from ipaddress import ip_address, ip_network

import networkx as nx
from sqlalchemy import select

from backend.database import iso, utcnow
from backend.models import (
    Anomaly,
    CloudResource,
    GraphEdge,
    GraphNode,
    Incident,
    NetworkCheck,
    RouteState,
    Service,
)
from backend.repositories import fingerprint, rows, save


def longest_match(address, prefixes):
    ip = ip_address(address)
    matches = [ip_network(p) for p in prefixes if ip_network(p).version == ip.version and ip in ip_network(p)]
    return str(max(matches, key=lambda p: p.prefixlen)) if matches else None


def build(db, scope, service_scope, as_of=None, persist=False):
    graph = nx.DiGraph()

    def node(key, kind, label, **data):
        graph.add_node(key, type=kind, label=label, **data)

    def edge(a, b, kind, source, timestamp, inferred=False):
        graph.add_edge(
            a,
            b,
            relation=kind,
            source=source,
            timestamp=timestamp,
            inferred=inferred,
            confidence="inferred" if inferred else "observed",
        )

    routes = rows(db, RouteState, scope, limit=3000)
    anomalous = {a.prefix for a in rows(db, Anomaly, scope, status="Open")}
    prefixes = set()
    for route in routes:
        if route.status != "active" or (scope == "live" and utcnow() - route.timestamp > timedelta(hours=24)):
            continue
        r = route.data
        p = route.prefix
        prefixes.add(p)
        node(p, "IP Prefix", p, anomalous=p in anomalous)
        path = r.get("path", [])
        for a in path:
            if type(a) is int:
                node(f"AS{a}", "Autonomous System", f"AS{a}")
        for a, b in zip(path, path[1:]):
            if type(a) is int and type(b) is int and a != b:
                edge(f"AS{a}", f"AS{b}", "OBSERVED_AS_ADJACENCY", r["source"], iso(route.timestamp))
        if route.asn is not None:
            node(f"AS{route.asn}", "Autonomous System", f"AS{route.asn}")
            edge(f"AS{route.asn}", p, "ORIGINATES_PREFIX", r["source"], iso(route.timestamp))
    services = list(db.scalars(select(Service).where(Service.scope == service_scope)))
    if scope.startswith(("replay:", "lab:")):
        services = [s for s in services if s.id == "demo-edge"]
    for service in services:
        s = service.data
        node(service.id, s.get("type", "Application"), s["name"])
        dns = s["host"]
        node(dns, "DNS Name", dns)
        edge(service.id, dns, "DEPENDS_ON", "configuration", None, True)
        checks = rows(db, NetworkCheck, scope, service_id=service.id, limit=30)
        addresses = []
        if checks:
            latest = checks[0]
            addresses = latest.data.get("addresses") or []
            for check in checks:
                vantage = check.data.get("vantage", "local")
                key = f"vantage:{vantage}"
                node(key, "Monitoring Vantage", vantage)
                edge(service.id, key, "OBSERVED_BY", check.data["source"], iso(check.timestamp))
        for address in addresses:
            node(address, "IP Address", address)
            edge(dns, address, "RESOLVES_TO", "DNS observation", iso(latest.timestamp))
            prefix = longest_match(address, prefixes)
            if prefix:
                edge(
                    address, prefix, "MATCHES_PREFIX", "Longest-prefix matching", iso(latest.timestamp), True
                )
        for resource in rows(db, CloudResource, service_scope, service_id=service.id):
            node(resource.key, "Cloud Resource", resource.data["name"])
            edge(resource.key, service.id, "HOSTS_SERVICE", "configuration", None, True)
        for dep in s.get("dependencies", []):
            node(dep, "API Service", dep)
            edge(service.id, dep, "DEPENDS_ON", "configuration", None, True)
    for incident in rows(db, Incident, scope):
        if incident.status not in {"Resolved", "False Positive"} and incident.service_id in graph:
            graph.nodes[incident.service_id]["potentially_affected"] = True
            key = f"incident:{incident.key}"
            node(key, "Network Incident", incident.data["category"], severity=incident.data["severity"])
            edge(
                key,
                incident.service_id,
                "POTENTIALLY_AFFECTS",
                "correlation engine",
                iso(incident.timestamp),
                True,
            )
    result = {
        "nodes": [{"id": n, **d} for n, d in graph.nodes(data=True)],
        "edges": [{"source_id": a, "target_id": b, **d} for a, b, d in graph.edges(data=True)],
    }
    if persist and as_of:
        for n in result["nodes"]:
            save(db, GraphNode, scope, fingerprint(as_of, n["id"]), {**n, "snapshot": as_of}, as_of)
        for e in result["edges"]:
            save(
                db,
                GraphEdge,
                scope,
                fingerprint(as_of, e["source_id"], e["target_id"]),
                {**e, "snapshot": as_of},
                as_of,
            )
    return result
