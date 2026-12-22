"""Enable a small, public RIPE NCC monitoring profile while preserving secrets."""

import json
from pathlib import Path

from dotenv import set_key

ROOT = Path(__file__).resolve().parents[1]

PROFILE = {
    "MODE": "live",
    "LIVE_TARGETS": json.dumps(
        [
            "https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1",
            "https://rpki-validator.ripe.net/api/v1/status",
        ]
    ),
    "LIVE_PREFIXES": json.dumps(
        {
            "193.0.0.0/21": [3333],
        "193.0.10.0/23": [3333],
            "1.1.1.0/24": [13335],
            "104.16.0.0/13": [],
        }
    ),
    "ROUTINATOR_URL": "https://rpki-validator.ripe.net",
    "MONITOR_INTERVAL": "300",
    "ROUTING_SNAPSHOT_INTERVAL": "900",
    "RPKI_REFRESH_INTERVAL": "900",
    "LIVE_LATENCY_THRESHOLD_MS": "5000",
    "LAB_ENABLED": "true",
    "LAB_INTERVAL": "8",
}


def main():
    env = ROOT / ".env"
    if not env.exists():
        env.touch()
    for key, value in PROFILE.items():
        set_key(str(env), key, value)
    print("Public RIPE monitoring profile configured. Existing credentials preserved.")


if __name__ == "__main__":
    main()
