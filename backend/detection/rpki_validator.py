from datetime import timedelta
from ipaddress import ip_network

from backend.config import settings
from backend.database import parse_time


def validate(prefix, origin, vrps, observed_at, snapshot_at, max_age=None):
    cutoff = timedelta(hours=max_age or settings.rpki_max_age_hours)
    if (
        origin is None
        or snapshot_at is None
        or not timedelta(0) <= parse_time(observed_at) - parse_time(snapshot_at) <= cutoff
    ):
        return "Unknown", "Origin unavailable or VRP snapshot missing, future-dated, or stale"
    route = ip_network(prefix, strict=False)
    covering = []
    for vrp in vrps:
        network = ip_network(vrp["prefix"], strict=False)
        if route.version == network.version and route.subnet_of(network):
            covering.append(vrp)
    if not covering:
        return "Not Found", "No covering VRP in the available snapshot"
    if any(int(vrp["asn"]) == origin and route.prefixlen <= int(vrp["max_length"]) for vrp in covering):
        return "Valid", "At least one covering VRP authorizes the origin and length"
    return "Invalid", "Covering VRPs exist but none authorizes both origin and length"
