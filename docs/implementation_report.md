# Implementation verification

## Native Windows deployment

Project directory D:\nettrace. Python 3.13.5, isolated .venv, upgraded pip 26.3.1; installed pinned production, cloud and development packages. Local SQLite schema and deterministic fixtures were initialized. Default tokens were generated in .env and the API, worker and Streamlit processes were started.

- API health and readiness and Streamlit health returned successful responses.
- Demo summary returned six services and five incidents.
- Worker replayed the unexpected-origin fixture, completed 12/12 observations, classified the result as suspected routing anomaly with score 90/100 and four evidence contributions.
- Test suite: 26 passed, zero failed, 72% backend statement coverage. Ruff passed.
- Dashboard AppTest exercised all ten pages.
- Synthetic evaluation generated 30 labeled variants. See data/evaluation_results.json and README for metrics.
- Dependency audit reported one known vulnerability in Pillow 13.0.0 (CVE-2026-137940). No fixed package version was available from the package index. See data/dependency_audit.json.

## Live monitoring follow-up

The native worker now connects to real RIS Live, RIPEstat Looking Glass, and RIPE NCC Routinator, and records real DNS, TCP, HTTPS and certificate checks to two published data APIs. See `data/live_verification.json` for the timestamped observations, current authorization status, independent RIPEstat origin cross-check, API readiness and loopback incident recovery evidence.

Recorded at 2026-12-22 09:54:09 UTC:

| Check | Actual result |
| --- | --- |
| Live BGP updates stored | 287 |
| Active observed peer routes | 826 |
| Filtered VRP payloads | 531 |
| Current origin decisions | 101 Valid, 1 Not Found, 0 Invalid, 0 Unknown |
| RIPEstat Public API | DNS OK, HTTP 200, TLS Valid, 624.8 ms |
| RIPE NCC RPKI Validator | DNS OK, HTTP 200, TLS Valid, 623.4 ms |
| Local vs remote RPKI cross-check for 1.1.1.0/24 AS13335 | Agreement |
| Health/readiness | All endpoints HTTP 200 |
| Loopback incident | Application or API failure, automatically Resolved |

The final 33-test suite passed in the deployed directory, including the mixed-precision ISO timestamp chart regression test. Ruff passed. Live counts continue changing while the worker runs.

The real loopback laboratory reproduced a repeated HTTP 503, classified it as Application or API failure with an 80-point evidence score, then observed two successful HTTP 200 probes and automatically resolved the incident. The frontend now has live refresh, current route visibility and validator evidence, management controls, an interactive laboratory and refreshed visual styling.

## Optional systems not executed

PostgreSQL/Docker and the included offline FRRouting topology require Docker access. AWS telemetry requires user-provided AWS account permissions and configured instance identifiers. These systems have not been exercised on this Windows host.

The dashboard is at http://127.0.0.1:8501 and API documentation is at http://127.0.0.1:8000/docs.
