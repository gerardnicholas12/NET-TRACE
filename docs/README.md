# NET-TRACE technical guide

## Follow an incident

Start with **Command Center** to check the data scope and collection status. Open **Service Health** to inspect the most recent DNS, TLS and HTTP results. If DNS resolution fails, that probe has no HTTP response to report. If HTTP returns 503, the request reached a responding service.

Use **BGP Monitor** to inspect announcements and withdrawals for the associated prefix. **RPKI Security** shows whether a covering authorization permits the observed origin and prefix length. **Network Graph** connects the service and its observed dependencies. **Incident Investigation** brings the evidence together and records the analyst’s decision.

To exercise detection on demand, enable the documented live profile and open **Network Laboratory**. Select **HTTP 503 outage** for 60 seconds and click **Apply fault**. Watch the loopback probes record failures, then successful responses after restoration. The incident table shows the resulting classification and recovery. [Live setup](live_monitoring.md) · [Lab guide](lab.md)

## Architecture and tools

| Layer | Implementation | Responsibility |
| --- | --- | --- |
| Collection | Python, asyncio, websockets, HTTPX, dnspython, ssl, optional boto3 | Collect public routing observations, measure endpoint health and read configured AWS telemetry |
| Processing | Monitoring worker, ipaddress, rule-based correlation | Normalize route updates, validate origins, associate observations and advance replay clocks |
| Persistence | SQLAlchemy, Alembic, SQLite or PostgreSQL | Store scoped observations, route state, graph snapshots and incident history |
| API | FastAPI, Pydantic, Uvicorn | Validate inputs, enforce role permissions and expose monitoring and investigation workflows |
| Dashboard | Streamlit, Pandas, Plotly, NetworkX | Present route activity, service health, dependency graphs, lab results and incident reports |
| Delivery and verification | Docker Compose, GitHub Actions, Pytest, Ruff, pip-audit | Define container deployment, exercise core workflows, check code and audit dependencies |

The worker runs independently of the browser. Streamlit requests scoped data through FastAPI. SQLite supports the verified native deployment. The Compose configuration adds PostgreSQL. [Architecture](architecture.md) · [Database design](database_design.md) · [API reference](api_documentation.md)

## Reproduce the results

- Run an offline scenario using the [demo guide](demo_guide.md).
- Inspect the [detection rules](detection_rules.md) and [synthetic evaluation methodology](evaluation.md).
- Review the [implementation report](implementation_report.md) for verified features and optional integrations still awaiting end-to-end testing.
- Use the [deployment guide](deployment.md), [threat model](threat_model.md) and [troubleshooting guide](troubleshooting.md) when configuring an installation.
