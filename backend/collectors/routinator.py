from ipaddress import ip_network

import httpx


def fetch_snapshot(url, prefixes=None):
    params = [("select-prefix", p) for p in prefixes or []]
    if params:
        params.append(("include", "more-specifics"))
    response = httpx.get(url.rstrip("/") + "/json", params=params, timeout=30, follow_redirects=False)
    response.raise_for_status()
    data = response.json()
    # Snapshot timestamp must come from the validator, never the retrieval clock.
    timestamp = data.get("metadata", {}).get("generatedTime") or data.get("metadata", {}).get("generated")
    if not timestamp:
        raise ValueError("Validator did not provide snapshot creation time")
    if isinstance(timestamp, (int, float)):
        from datetime import datetime, timezone

        timestamp = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
    records = []
    for item in data["roas"]:
        prefix = ip_network(item["prefix"])
        maximum = int(item["maxLength"])
        if prefix.prefixlen <= maximum <= prefix.max_prefixlen:
            records.append(
                {
                    "prefix": str(prefix),
                    "max_length": maximum,
                    "asn": int(str(item["asn"]).removeprefix("AS")),
                    "snapshot": timestamp,
                }
            )
    return timestamp, records
