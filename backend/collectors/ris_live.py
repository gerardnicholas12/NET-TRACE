import asyncio
import json
from datetime import datetime, timezone
from ipaddress import ip_network

import websockets

from backend.repositories import fingerprint


def normalize(message):
    try:
        data = message.get("data", message)
        if data.get("type") != "UPDATE":
            return []
        timestamp = datetime.fromtimestamp(float(data["timestamp"]), timezone.utc).isoformat()
        path = data.get("path", [])
        if not isinstance(path, list):
            return []
        origin = path[-1] if path and type(path[-1]) is int and 0 < path[-1] <= 4294967295 else None
        events = []
        groups = [
            (group["prefixes"], "announcement", group.get("next_hop"))
            for group in data.get("announcements", [])
        ]
        groups.append((data.get("withdrawals", []), "withdrawal", None))
        for prefixes, kind, next_hop in groups:
            for raw in prefixes:
                try:
                    prefix = str(ip_network(raw, strict=False))
                except ValueError:
                    continue
                event = {
                    "timestamp": timestamp,
                    "collector": str(data["host"]).lower().split(".")[0],
                    "peer": str(data["peer"]),
                    "peer_asn": data.get("peer_asn"),
                    "event_type": kind,
                    "prefix": prefix,
                    "path": path if kind == "announcement" else [],
                    "origin": origin if kind == "announcement" else None,
                    "next_hop": next_hop,
                    "communities": data.get("community", []),
                    "source": "RIS Live",
                    "observation_kind": "stream update",
                }
                event["id"] = fingerprint(
                    timestamp, event["collector"], event["peer"], prefix, kind, event["path"]
                )
                events.append(event)
        return events
    except (KeyError, TypeError, ValueError, OverflowError, AttributeError, OSError):
        return []


async def collect(url, prefixes, queue, status):
    monitored = [ip_network(p) for p in prefixes]
    delay = 1
    while True:
        try:
            async with websockets.connect(
                url, max_queue=32, open_timeout=10, ping_interval=20, max_size=2**20
            ) as ws:
                for prefix in prefixes:
                    await ws.send(
                        json.dumps(
                            {
                                "type": "ris_subscribe",
                                "data": {
                                    "type": "UPDATE",
                                    "prefix": prefix,
                                    "moreSpecific": True,
                                    "socketOptions": {"acknowledge": True},
                                },
                            }
                        )
                    )
                status("Connecting", "Subscriptions sent; awaiting acknowledgement")
                count = 0
                last_report = 0.0
                async for raw in ws:
                    delay = 1
                    try:
                        message = json.loads(raw)
                    except (json.JSONDecodeError, TypeError):
                        continue
                    if not isinstance(message, dict):
                        continue
                    if message.get("type") == "ris_subscribe_ok":
                        status("Connected", "RIPE RIS Live acknowledged prefix subscription")
                    if message.get("type") == "ris_error":
                        raise ConnectionError("RIS Live rejected subscription")
                    for update in normalize(message):
                        route = ip_network(update["prefix"])
                        if any(route.version == p.version and route.subnet_of(p) for p in monitored):
                            await queue.put(update)
                            count += 1
                            now = asyncio.get_running_loop().time()
                            if now - last_report >= 15:
                                status("Streaming", f"{count} real BGP updates received this connection")
                                last_report = now
                raise ConnectionError("RIS stream ended")
        except (OSError, TimeoutError, websockets.WebSocketException, ConnectionError) as error:
            status("Gap", f"{type(error).__name__}; reconnecting in {delay}s")
            await asyncio.sleep(delay)
            delay = min(delay * 2, 60)
