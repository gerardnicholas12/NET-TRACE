# Deployment

See README for Windows and Linux startup. Run Alembic and seed first, then start API, worker and dashboard in separate terminal processes or use the scripts. The root .streamlit config disables usage telemetry and binds to loopback. Docker Compose uses internal PostgreSQL, environment credentials and health checks.

Use .env.example fields, keeping actual credentials excluded from Git. Live service endpoints must be explicitly authorized by the operator. Configure LIVE_TARGETS as a JSON list, LIVE_PREFIXES as a JSON object mapping CIDR to authorized ASNs. AWS_INSTANCES maps configured live service IDs (live-0, live-1, etc.) to instance identifiers. Configure AWS_REGION and standard SDK credential provider. Required permissions are ec2:DescribeInstanceStatus and cloudwatch:GetMetricStatistics. Missing permissions produce unavailable observations. Optional Routinator URL must be configured by the operator; use a trusted validator endpoint that provides timestamped VRPs. Live integrations are opt-in.

Do not use the local dashboard's automatic analyst token for multi-user deployments. Replace it with individual authenticated sessions, HTTPS and scoped roles before exposing a service.

