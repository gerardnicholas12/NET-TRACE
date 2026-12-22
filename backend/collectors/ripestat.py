"""Public RIPEstat data, with separate provider and retrieval timestamps."""

from ipaddress import ip_network

import httpx

from backend.config import settings
from backend.database import iso, parse_time, utcnow
from backend.repositories import fingerprint


def request(endpoint, params):
    url = f"{settings.ripestat_url.rstrip('/')}/{endpoint}/data.json"
    with httpx.Client(timeout=httpx.Timeout(25, connect=10), follow_redirects=False) as client:
        response = client.get(url, params=params)
        response.raise_for_status()
        payload = response.json()
    if payload.get("status") != "ok" or not isinstance(payload.get("data"), dict):
        raise ValueError("RIPEstat returned an invalid response")
    return payload


def path_segments(value):
    if isinstance(value, list):
        return value
    # Do not infer an origin through an AS set or unknown path segment.
    result = []
    for token in str(value).split():
        if token.isdecimal() and 0 < int(token) <= 4294967295:
            result.append(int(token))
        else:
            result.append(token)
    return result


def normalize_snapshot(payload, monitored_prefix):
    monitored = ip_network(monitored_prefix, strict=False)
    retrieved = iso(utcnow())
    output = []
    for collector in payload["data"].get("rrcs", []):
        for peer in collector.get("peers", []):
            try:
                prefix = ip_network(peer["prefix"], strict=False)
                if prefix.version != monitored.version or not prefix.subnet_of(monitored):
                    continue
                observed = iso(parse_time(peer["latest_time"]))
                updated = iso(parse_time(peer["last_updated"]))
                path = path_segments(peer["as_path"])
                origin = int(peer["asn_origin"])
                if not 0 < origin <= 4294967295 or not path or path[-1] != origin:
                    origin = None
                record = {
                    "timestamp": observed,
                    "retrieved_at": retrieved,
                    "route_updated_at": updated,
                    "collector": collector["rrc"].lower(),
                    "collector_location": collector.get("location"),
                    "peer": peer["peer"],
                    "peer_asn": path[0] if path and type(path[0]) is int else None,
                    "prefix": str(prefix),
                    "origin": origin,
                    "path": path,
                    "next_hop": peer.get("next_hop"),
                    "communities": peer.get("community", "").split(),
                    "event_type": "snapshot",
                    "observation_kind": "looking-glass snapshot",
                    "source": "RIPEstat Looking Glass",
                }
                record["id"] = fingerprint(record["collector"], record["peer"], record["prefix"], observed)
                output.append(record)
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
    return output


def looking_glass(prefix):
    return normalize_snapshot(request("looking-glass", {"resource": prefix}), prefix)


def normalize_validation(payload, prefix, origin):
    data = payload["data"]
    if ip_network(data["prefix"], strict=False) != ip_network(prefix, strict=False):
        raise ValueError("Validator returned a mismatched prefix")
    if int(str(data["resource"]).removeprefix("AS")) != origin:
        raise ValueError("Validator returned a mismatched origin")
    mapping = {
        "valid": "Valid",
        "invalid_asn": "Invalid",
        "invalid_length": "Invalid",
        "unknown": "Not Found",
    }
    reasons = {
        "valid": "RIPE validator found a matching origin authorization",
        "invalid_asn": "Covering ROA does not authorize the observed origin",
        "invalid_length": "Announced prefix exceeds the authorized maximum length",
        "unknown": "RIPE validator reports no covering ROA",
    }
    raw = data.get("status")
    if raw not in mapping:
        raise ValueError("Unrecognized RPKI validation status")
    return {
        "status": mapping[raw],
        "reason": reasons[raw],
        "provider_status": raw,
        "validator": data.get("validator"),
        "source": "RIPEstat RPKI Validation",
        "checked_at": iso(utcnow()),
        "provider_response_at": iso(parse_time(payload["time"])),
        "provider_cache_expires_at": iso(parse_time(payload["expiry"])) if payload.get("expiry") else None,
        "cached": bool(payload.get("cached")),
        "snapshot": None,
        "validating_roas": data.get("validating_roas", []),
    }


def origin_validation(prefix, origin):
    payload = request("rpki-validation", {"resource": str(origin), "prefix": prefix})
    return normalize_validation(payload, prefix, origin)


def bgp_updates(prefix, start, end):
    payload = request("bgp-updates", {"resource": prefix, "starttime": iso(start), "endtime": iso(end)})
    result = []
    monitored = ip_network(prefix)
    for item in payload["data"].get("updates", [])[:5000]:
        try:
            attrs = item["attrs"]
            network = ip_network(attrs["target_prefix"], strict=False)
            if network.version != monitored.version or not network.subnet_of(monitored):
                continue
            kind = {"A": "announcement", "W": "withdrawal"}[item["type"]]
            collector, peer = attrs["source_id"].split("-", 1)
            collector = f"rrc{int(collector):02d}"
            path = path_segments(attrs.get("path", [])) if kind == "announcement" else []
            origin = path[-1] if path and type(path[-1]) is int else None
            moment = iso(parse_time(item["timestamp"]))
            event = {
                "timestamp": moment,
                "collector": collector,
                "peer": peer,
                "prefix": str(network),
                "origin": origin,
                "path": path,
                "event_type": kind,
                "source": "RIPEstat BGP Updates",
                "observation_kind": "archived update",
                "retrieved_at": iso(utcnow()),
            }
            event["id"] = fingerprint(moment, collector, peer, str(network), kind, path)
            result.append(event)
        except (KeyError, TypeError, ValueError):
            continue
    return result
