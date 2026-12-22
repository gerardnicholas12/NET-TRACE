from backend.collectors.pipeline import ingest_route_snapshot, snapshot_validation, store_current_validation
from backend.collectors.ripestat import normalize_snapshot, normalize_validation
from backend.database import iso, utcnow
from backend.models import VRP, BGPEvent, RouteState, RPKIValidation, Source
from backend.repositories import rows, save


def snapshot_payload():
    return {
        "data": {
            "rrcs": [
                {
                    "rrc": "RRC01",
                    "location": "London",
                    "peers": [
                        {
                            "prefix": "1.1.1.0/24",
                            "asn_origin": "13335",
                            "as_path": "15692 13335",
                            "peer": "8.8.8.8",
                            "latest_time": "2026-12-22T09:30:00.000000",
                            "last_updated": "2026-12-01T01:00:00",
                            "next_hop": "8.8.8.8",
                            "community": "1:2",
                        }
                    ],
                }
            ]
        }
    }


def test_looking_glass_does_not_create_new_bgp_update(database):
    routes = normalize_snapshot(snapshot_payload(), "1.1.1.0/24")
    assert len(routes) == 1
    route = routes[0]
    assert route["collector"] == "rrc01" and route["event_type"] == "snapshot"
    assert route["route_updated_at"] != route["timestamp"]
    assert ingest_route_snapshot(database, "live", route)
    assert not ingest_route_snapshot(database, "live", route)
    assert len(rows(database, RouteState, "live")) == 1
    assert rows(database, BGPEvent, "live") == []


def test_filtered_validator_coverage_and_no_covering_roa(database):
    moment = utcnow()
    timestamp = iso(moment)
    save(
        database,
        Source,
        "live",
        "VRP snapshot",
        {"snapshot": timestamp, "prefixes": ["1.1.1.0/24", "8.8.8.0/24"], "validator": "test"},
        status="Available",
    )
    save(
        database,
        VRP,
        "live",
        "test-vrp",
        {"prefix": "1.1.1.0/24", "asn": 13335, "max_length": 24},
        moment,
        prefix="1.1.1.0/24",
        asn=13335,
    )
    assert snapshot_validation(database, "live", "1.1.1.0/24", 13335, moment)["status"] == "Valid"
    assert snapshot_validation(database, "live", "1.1.1.0/25", 13335, moment)["status"] == "Invalid"
    assert snapshot_validation(database, "live", "8.8.8.0/24", 15169, moment)["status"] == "Not Found"
    assert snapshot_validation(database, "live", "9.9.9.0/24", 19281, moment)["status"] == "Unknown"
    data = snapshot_validation(database, "live", "1.1.1.0/24", 13335, moment)
    store_current_validation(database, "live", "1.1.1.0/24", 13335, data, moment)
    assert rows(database, RPKIValidation, "live")[0].data["validation_kind"] == "current route"


def test_ripestat_current_validation_without_snapshot_timestamp():
    payload = {
        "time": "2026-12-22T09:30:00",
        "cached": True,
        "data": {
            "prefix": "1.1.1.0/24",
            "resource": "13335",
            "status": "valid",
            "validator": "riswhois",
            "validating_roas": [{"origin": "13335"}],
        },
    }
    result = normalize_validation(payload, "1.1.1.0/24", 13335)
    assert result["status"] == "Valid"
    assert result["snapshot"] is None and result["provider_response_at"].endswith("+00:00")
