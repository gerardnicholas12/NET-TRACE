# NET-TRACE
**Network Security Intelligence and Cloud Incident Attribution Platform**

Trace the disruption. Identify the cause.

NET-TRACE is a security engineering portfolio prototype for investigating partial application outages. It joins observed BGP control-plane events, RPKI origin authorization, endpoint health, cloud telemetry and a NetworkX dependency graph. The correlation engine records evidence contributions, severity, heuristic confidence, and investigation steps.

## How it works

1. A background worker listens for routing updates on configured prefixes and probes monitored services. Each observation carries its source, time and data scope.
2. The routing pipeline tracks announcements and withdrawals per collector, peer and prefix. It checks route origins against validated RPKI records and flags changes for investigation.
3. The correlation engine combines routing evidence with DNS, TLS, HTTP and optional cloud observations. The dashboard shows the suspected cause, supporting evidence and affected services.
4. An analyst can inspect the dependency graph, acknowledge or resolve an incident, and export the evidence. The local lab demonstrates this workflow with a real HTTP service that can return a controlled 503 and recover.

For a guided tour of the components and tools, see the [technical documentation](docs/README.md).

## Dashboard walkthrough

**Live monitoring.** The command center shows BGP activity, RPKI origin validation and endpoint probes together. Both endpoints returned HTTP 200 in this capture, but the validator took over 11 seconds to respond and was marked degraded.

![NET-TRACE live command center showing BGP updates, RPKI results, and health and latency for two RIPE services](docs/screenshots/command-center.png)

**Detecting a local outage.** In a controlled loopback test, two consecutive HTTP 503 responses triggered an **Application or API failure** incident. DNS remained healthy. The newest incident row shows the open investigation with a confidence score of 80/100.

![Network Laboratory showing two HTTP 503 probes and the corresponding open application incident](docs/screenshots/lab-outage.png)

**Confirming recovery.** After the loopback service resumed returning HTTP 200, NET-TRACE automatically resolved the same incident. The probe history preserves the transition from failure to recovery. To reproduce the test, follow the [local lab guide](docs/live_monitoring.md).

![Network Laboratory showing a healthy loopback service, successful HTTP 200 probes, and the resolved incident](docs/screenshots/lab-recovery.png)

## Architecture

```mermaid
flowchart TD
  RIS[RIPE RIS Live] --> W[Monitoring worker]
  DNS[Authorized DNS HTTP TLS checks] --> W
  AWS[Read-only cloud connector] --> W
  VRP[Validated ROA payloads] --> W
  FX[Curated offline fixtures] --> W
  W --> N[Normalization and route state]
  N --> D[(SQLite or PostgreSQL)]
  N --> R[Detection and correlation]
  R --> D
  D --> API[FastAPI REST]
  API --> UI[Streamlit dashboard]
  API --> G[NetworkX dependency graph]
  UI --> REP[Incident reports and replay]
```

## Local demo (Windows)

Requirements: Python 3.13 (tested), Git optional.

```powershell
Set-Location 'D:\nettrace'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip install -r requirements-cloud.txt
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m scripts.initialize_demo
.\.venv\Scripts\python.exe -m backend.evaluation.run
.\scripts\run_demo.ps1
```

Open [Dashboard](http://127.0.0.1:8501), [OpenAPI](http://127.0.0.1:8000/docs), [Readiness](http://127.0.0.1:8000/readyz). The demo uses curated synthetic documentation-prefix data and does not contact third-party targets. Setup generates distinct random analyst and viewer API tokens in the ignored `.env` file. Keep this local. Swagger's Authorize button accepts either token.

## Real-time public monitoring

The public-data profile subscribes to RIPE RIS Live, supplements its stream with RIPEstat Looking Glass route snapshots, retrieves filtered validated ROA payloads from RIPE NCC's Routinator, and measures the published RIPEstat and validator HTTPS APIs from the local machine. It also starts a loopback-only HTTP fault laboratory.

```powershell
Set-Location 'D:\nettrace'
.\scripts\stop.ps1
.\.venv\Scripts\python.exe -m scripts.configure_live
.\scripts\run_live.ps1
.\.venv\Scripts\python.exe -m scripts.verify_live --lab
```

The verification produces `data/live_verification.json` containing source timestamps, captured BGP messages, RPKI results, real network measurements and incident recovery evidence. Live monitoring and historical/demo fixtures are isolated by data scope. See [live monitoring](docs/live_monitoring.md) for the observed route prefixes, polling intervals, and limitations.

For separate terminals, from the project root after initializing:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
.\.venv\Scripts\python.exe -m backend.workers.monitoring_worker
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501
```

## Linux

```bash
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
sh scripts/run_demo.sh
```

## Docker

Use Docker Compose and set `POSTGRES_PASSWORD`, `ANALYST_TOKEN`, and `VIEWER_TOKEN` to distinct random values in your ignored `.env`. Use a URL-safe database password. Run `docker compose up --build`. PostgreSQL remains internal. Deployment uses readiness checks and a persistent volume. Docker/PostgreSQL were not available for local verification.

## Features

- Ten explainable routing anomaly categories, peer-specific route state, event normalization and deduplication.
- RPKI covering-prefix and maximum length checks, historical snapshot matching and explicit unknown states.
- Layered HTTP/TLS/DNS observations, optional public RIS Live and validator integration, optional AWS read-only status/CPU checks.
- Interactive NetworkX/Plotly graph, longest-prefix association, inferred impact and replay snapshots.
- Multi-source weighted incident attribution, investigation status, audit records, notes, JSON and CSV export.
- Ten deterministic scenarios with independent worker-driven playback, speed, pause, stop, reset and virtual timestamps.

## Technology

Python · FastAPI · Streamlit · Plotly · Pandas · SQLAlchemy · Alembic · SQLite/PostgreSQL · NetworkX · websockets · HTTPX · dnspython · boto3 · Pytest · Ruff.

## Modes and configuration

Copy optional values from `.env.example` into `.env`, preserving generated credentials. Demo is default. For live collection set MODE=live and explicitly list authorized URLs in LIVE_TARGETS and monitored prefix-to-origin lists in LIVE_PREFIXES. Set ROUTINATOR_URL to an authorized validator and AWS_INSTANCES to a service-ID/instance-ID mapping if desired. Read [deployment](docs/deployment.md) and [threat model](docs/threat_model.md) before live use.

Historical playback is explicitly labeled synthetic and isolated from live and demo. The local network laboratory uses actual loopback HTTP observations with controlled faults and automatic restoration. An optional isolated FRRouting Docker topology is included for real router RIB observation. Lab guidance is in [local laboratory](docs/lab.md).

## Evaluation

`python -m backend.evaluation.run` produces `data/evaluation_results.json`. The Reports page reads these actual metrics and chart data. The cases are deterministic synthetic variations of development examples, useful for regression checking; they do not establish Internet-wide accuracy. See [evaluation methodology](docs/evaluation.md).

Measured on 30 synthetic scenario variants, seed 49021.

| Approach | Precision | Recall | F1 | Exact classification |
| --- | ---: | ---: | ---: | ---: |
| Uptime baseline | 0.875 | 0.875 | 0.875 | 20% |
| BGP baseline | 1.000 | 0.375 | 0.5455 | 30% |
| NET-TRACE correlation | 1.000 | 1.000 | 1.000 | 100% |

NET-TRACE identified 24 substantive incidents, six negative/abstention cases and three insufficient-evidence outcomes. Mean first-positive detection latency was 24 seconds.

## Documentation

[Architecture](docs/architecture.md) · [Database](docs/database_design.md) · [Detection](docs/detection_rules.md) · [API](docs/api_documentation.md) · [Threat model](docs/threat_model.md) · [Deployment](docs/deployment.md) · [Troubleshooting](docs/troubleshooting.md) · [Demo guide](docs/demo_guide.md) · [Research context](docs/research.md)

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=backend
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -m pip_audit -r requirements.txt
```

## Limitations

The dependency audit on 2026-12-22 reported CVE-2026-137940 in the installed transitive Pillow 13.0.0. The package index offered no patched release at verification time. NET-TRACE does not accept user image uploads or invoke ImageMath. Review [the vendor advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) and rerun pip-audit when a patched version becomes available. The full audit result is in data/dependency_audit.json.

Single local operator, a bounded telemetry window, single-process worker, and local-role bearer tokens are appropriate for a portfolio demonstration. Real-world service attribution requires independent distributed vantage observations, externally validated time-aligned datasets, managed identities, durable collector coordination, TLS-enabled deployment, telemetry storage scaling, and incident response review. BGP observations concern routing advertisements rather than verified forwarding paths. A routing anomaly or RPKI invalid result alone cannot establish malicious intent.

## Sources

[RIPE RIS Live protocol](https://ris-live.ripe.net/manual/) · [Routinator HTTP API](https://routinator.docs.nlnetlabs.nl/en/latest/http-service.html) · [AWS EC2 status API](https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/client/describe_instance_status.html) · [AWS CloudWatch](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/WhatIsCloudWatch.html)

