# Real-time monitoring profile

The public-data profile is configured using `python -m scripts.configure_live`; it preserves local credentials. Choose Live monitoring in the data scope selector to view real observations, and Demo fixtures to return to the original deterministic exercise.

| Public data source | Collection |
| --- | --- |
| RIPE RIS Live | Filtered WebSocket BGP updates with subscription acknowledgement, reconnection and bounded queue |
| RIPEstat Looking Glass | Current per-peer RIB evidence every 15 minutes |
| RIPEstat BGP Updates | Bounded archived update backfill if streaming is unavailable |
| RIPE NCC Routinator | Server-side selected prefix coverage, validated ROA payloads, provider snapshot timestamp every 15 minutes |
| RIPEstat RPKI Validation | Current remote route-origin queries when local snapshot is unavailable |
| Published RIPEstat/validator HTTPS APIs | DNS, pinned-address TCP connection, validated TLS, HTTP and response timing every five minutes |

Configured prefixes are 193.0.0.0/21 and 193.0.10.0/23 (AS3333, covering the two measured RIPE services), 1.1.1.0/24 (AS13335), and 104.16.0.0/13 (public aggregate, observation-only baseline). The aggregate is monitored for updates; its expected origin allowlist is empty because more-specific routes may have different legitimate origins.

Looking Glass responses populate peer-specific routing state using provider observation timestamps. They are excluded from the update event counter. BGP stream messages and archive updates retain separate provenance. The RPKI snapshot contains covering and more-specific VRPs for the configured resource ranges. Current RPKI route assessments and event-time assessments are stored separately, with Unknown for stale or unvalidated observations. A RIPEstat origin-validation response has a query time and may be cached, and its validator snapshot generation time is represented as unavailable when not supplied.

The dashboard updates live data every 15 seconds by default and the worker continues independently. An analyst can add or pause up to six bounded public monitoring prefixes, edit origin baselines, and pause or resume already-approved endpoints. New HTTP URLs require explicit local configuration in LIVE_TARGETS. 

## Verification

`python -m scripts.verify_live --lab` requires a running local application and real public sources. It verifies API readiness, fresh RIS messages, active peer route evidence, a current filtered RPKI dataset and a matching independent RIPEstat validation of AS13335 for 1.1.1.0/24. It records successful DNS/HTTPS/TLS measurements for the two public endpoints and exercises a time-bounded HTTP 503 in the loopback lab, verifying both incident classification and recovery. The machine-readable result is data/live_verification.json.

Cloud telemetry remains optional and requires an AWS account with read-only permissions. A public collector observation measures control-plane evidence from selected peers. The availability measurements originate from one local vantage. An apparent route anomaly does not independently establish a global disruption or attack.

## Official data sources

- [RIPE RIS Live protocol](https://ris-live.ripe.net/manual/)
- [RIPEstat Looking Glass](https://stat.ripe.net/docs/data-api/api-endpoints/looking-glass.html)
- [RIPEstat API usage guidance](https://stat.ripe.net/docs/data-api/ripestat-data-api)
- [Routinator HTTP service and prefix selectors](https://routinator.docs.nlnetlabs.nl/en/latest/http-service.html)
- [RIPEstat RPKI Validation](https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation.html)
