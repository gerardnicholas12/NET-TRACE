# Database design

```mermaid
erDiagram
  USERS ||--o{ AUDIT_LOGS : actor
  SERVICES ||--o{ SERVICE_ENDPOINTS : configured
  SERVICES ||--o{ NETWORK_HEALTH_CHECKS : observed
  SERVICES ||--o{ CLOUD_RESOURCES : hosted
  SERVICES ||--o{ CLOUD_HEALTH_CHECKS : observed
  SERVICES ||--o{ INCIDENTS : affected
  SERVICES ||--o{ ANOMALIES : associated
  SERVICES ||--o{ INCIDENT_NOTES : related
  SERVICES ||--o{ INCIDENT_EVIDENCE : related
  SERVICES ||--o{ INCIDENT_STATUS_HISTORY : related
  MONITORED_PREFIXES ||--o{ AUTHORIZED_ORIGINS : authorizes
  BGP_EVENTS ||--o{ ROUTING_STATE : updates
  RPKI_VRPS ||--o{ RPKI_VALIDATIONS : validates
  GRAPH_NODES ||--o{ GRAPH_EDGES : relates
  REPLAY_SESSIONS ||--o{ BGP_EVENTS : scope
```

Logical record tables have primary keys, unique scope/key, timestamp and lookup indexes, service foreign keys where applicable, status and JSON evidence. Some logical relationships, such as incident IDs in evidence JSON and scoped routing state keys, are application-level joins. Replay scope strings partition tables. Alembic creates the schema; initialization idempotently adds local credentials and demo data. Timestamps are stored as naive UTC and serialized with explicit UTC offsets. Live raw observations are pruned by retention policy; incident records and synthetic fixtures are retained.

