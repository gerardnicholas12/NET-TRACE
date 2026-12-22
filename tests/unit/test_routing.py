import pytest

from backend.collectors.pipeline import ingest_bgp
from backend.collectors.ris_live import normalize
from backend.detection.bgp_anomaly import detect
from backend.detection.rpki_validator import validate
from backend.graph.builder import longest_match
from backend.models import BGPEvent, RouteState
from backend.repositories import rows


def test_normalize_multi_prefix():
    data = {
        "type": "UPDATE",
        "timestamp": 1760000000,
        "host": "rrc00",
        "peer": "198.51.100.1",
        "peer_asn": 64500,
        "path": [64500, [64510, 64511]],
        "announcements": [
            {"prefixes": ["192.0.2.1/24", "2001:db8:1::/48", "bad"], "next_hop": "198.51.100.1"}
        ],
        "withdrawals": ["192.0.2.0/25"],
    }
    events = normalize({"data": data})
    assert len(events) == 3
    assert events[0]["prefix"] == "192.0.2.0/24"
    assert events[1]["origin"] is None
    assert events[2]["event_type"] == "withdrawal"
    assert normalize({"data": {"type": "UPDATE"}}) == []


@pytest.mark.parametrize(
    "prefix,asn,status",
    [
        ("192.0.2.0/24", 64496, "Valid"),
        ("192.0.2.0/25", 64496, "Valid"),
        ("192.0.2.0/26", 64496, "Invalid"),
        ("192.0.2.0/24", 64511, "Invalid"),
        ("198.51.100.0/24", 64496, "Not Found"),
        ("192.0.2.0/24", None, "Unknown"),
        ("2001:db8::/32", 64496, "Not Found"),
    ],
)
def test_rpki(prefix, asn, status):
    vrps = [{"prefix": "192.0.2.0/24", "max_length": 25, "asn": 64496}]
    assert validate(prefix, asn, vrps, "2026-01-01T01:00:00+00:00", "2026-01-01T00:00:00+00:00")[0] == status


def test_stale_future():
    assert validate("192.0.2.0/24", 64496, [], "2026-01-01T01:00:00Z", "2026-01-03T00:00:00Z")[0] == "Unknown"
    assert validate("192.0.2.0/24", 64496, [], "2026-01-03T01:00:00Z", "2026-01-01T00:00:00Z")[0] == "Unknown"


def test_longest_match():
    assert longest_match("192.0.2.3", ["192.0.2.0/24", "192.0.2.0/28", "2001:db8::/32"]) == "192.0.2.0/28"
    assert longest_match("2001:db8::1", ["2001:db8::/32", "2001:db8::/64"]) == "2001:db8::/64"


def test_event_dedup_peer_state(database):
    evt = rows(database, BGPEvent, "demo")[0].data
    assert ingest_bgp(database, "demo", evt) is False
    event = {
        **evt,
        "id": "test-withdrawal",
        "timestamp": "2026-01-15T10:02:00Z",
        "event_type": "withdrawal",
        "origin": None,
        "path": [],
    }
    assert ingest_bgp(database, "demo", event)
    assert any(
        r.status == "withdrawn" and r.data["peer"] == event["peer"]
        for r in rows(database, RouteState, "demo", prefix=event["prefix"])
    )
    assert any(r.status == "active" for r in rows(database, RouteState, "demo", prefix=event["prefix"]))


def test_allowlisted_multi_origin():
    evt = {
        "prefix": "192.0.2.0/24",
        "origin": 64501,
        "event_type": "announcement",
        "path": [64500, 64501],
        "id": "sample",
        "source": "fixture",
    }
    assert (
        detect(evt, {"192.0.2.0/24": [64501, 64502]}, {"origin": 64502}, [{"origin": 64502}], [], "Valid")
        == []
    )
