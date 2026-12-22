from scripts.frr_lab import parse_rib


def test_frr_rib_only_accepts_isolated_prefix_and_peer():
    payload = {
        "routes": {
            "198.51.100.0/24": [
                {"peerId": "172.29.240.11", "path": "64512"},
                {"peerId": "1.1.1.1", "path": "64512"},
            ],
            "8.8.8.0/24": [{"peerId": "172.29.240.11", "path": "64512"}],
        }
    }
    records = parse_rib(payload, "2026-12-22T09:00:00Z")
    assert len(records) == 1
    assert records[0]["observation_kind"] == "local FRR RIB"
    assert records[0]["event_type"] == "snapshot"
