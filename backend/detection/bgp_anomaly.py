from ipaddress import ip_network

from backend.config import settings
from backend.detection.baseline import unusual_length


def detect(event, expected, prior, active, recent, rpki):
    route = ip_network(event["prefix"])
    origin = event["origin"]
    matched = [
        (ip_network(p), set(asns))
        for p, asns in expected.items()
        if ip_network(p).version == route.version and route.subnet_of(ip_network(p))
    ]
    parent, allowed = max(matched, key=lambda item: item[0].prefixlen) if matched else (route, set())
    alerts = []

    def add(category, severity, reason):
        alerts.append(
            {
                "category": category,
                "rule": category.lower().replace(" ", "_"),
                "severity": severity,
                "explanation": reason,
                "origin": origin,
                "expected_origins": sorted(allowed),
                "event_id": event["id"],
                "source": event["source"],
            }
        )

    if event["event_type"] == "withdrawal":
        peers = {(e["collector"], e["peer"]) for e in recent if e["event_type"] == "withdrawal"}
        peers.add((event["collector"], event["peer"]))
        if len(peers) >= settings.withdrawal_threshold:
            add(
                "Withdrawal burst",
                "High",
                f"Withdrawals from {len(peers)} observed collector/peer pairs within the window",
            )
    else:
        if allowed and origin is not None and origin not in allowed:
            add("Unexpected origin", "High", "Observed origin outside configured authorized baseline")
        if (
            prior
            and prior.get("origin") is not None
            and origin is not None
            and origin != prior["origin"]
            and not ({origin, prior["origin"]} <= allowed)
        ):
            add("Origin change", "High", "Origin changed at the same collector and peer")
        origins = {e["origin"] for e in active if e.get("origin") is not None}
        if origin is not None:
            origins.add(origin)
        if len(origins) > 1 and not origins <= allowed:
            add(
                "Multiple origins", "Medium", "Multiple observed origins outside the allowed multi-origin set"
            )
        if parent != route and event["prefix"] not in expected:
            add(
                "More-specific announcement",
                "Medium",
                "More-specific route absent from configured prefix baseline",
            )
        paths = [e["path"] for e in recent if e["event_type"] == "announcement"]
        if unusual_length(event["path"], paths, settings.baseline_samples):
            add("Abnormal path length", "Medium", "Path length exceeded robust median baseline")
        if (
            len(paths) >= settings.baseline_samples
            and prior
            and prior.get("path")
            and event["path"] != prior["path"]
            and event["path"] not in paths
        ):
            add(
                "Unusual path change",
                "Medium",
                "Previous peer path changed to an unseen path within the baseline",
            )
        seq = [a for a in event["path"] if type(a) is int]
        collapsed = [a for i, a in enumerate(seq) if i == 0 or a != seq[i - 1]]
        if len(collapsed) != len(set(collapsed)):
            add(
                "Potential route leak indicator",
                "Medium",
                "Repeated non-consecutive AS suggests unusual control-plane path; relationship evidence required",
            )
        if rpki == "Invalid":
            add("RPKI invalid", "High", "Observed origin authorization failed")
    if len(recent) + 1 >= settings.update_threshold:
        add(
            "Update frequency",
            "Medium",
            "Configured update-count threshold crossed within the correlation window",
        )
    return alerts
