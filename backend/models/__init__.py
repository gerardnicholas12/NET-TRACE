from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from backend.database import iso, utcnow


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)


class Service(Base):
    __tablename__ = "services"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    scope: Mapped[str] = mapped_column(String(24), index=True)
    data: Mapped[dict] = mapped_column(JSON)


class ReplaySession(Base):
    __tablename__ = "replay_sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scenario: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(20))
    position: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[dict] = mapped_column(JSON)
    updated: Mapped[object] = mapped_column(DateTime, default=utcnow)


class Record:
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope: Mapped[str] = mapped_column(String(80), index=True)
    key: Mapped[str] = mapped_column(String(255))
    timestamp: Mapped[object] = mapped_column(DateTime, index=True, default=utcnow)
    service_id: Mapped[str | None] = mapped_column(ForeignKey("services.id"), index=True, nullable=True)
    prefix: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    asn: Mapped[int | None] = mapped_column(
        Integer().with_variant(__import__("sqlalchemy").BigInteger(), "postgresql"), index=True, nullable=True
    )
    status: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    data: Mapped[dict] = mapped_column(JSON)

    def public(self):
        return {
            **self.data,
            "id": self.key,
            "scope": self.scope,
            "timestamp": iso(self.timestamp),
            "service_id": self.service_id,
            "prefix": self.prefix,
            "asn": self.asn,
            "status": self.status,
        }


def record_model(name, table):
    return type(
        name,
        (Record, Base),
        {
            "__tablename__": table,
            "__table_args__": (
                UniqueConstraint("scope", "key", name=f"uq_{table}_scope_key"),
                Index(f"ix_{table}_scope_timestamp", "scope", "timestamp"),
            ),
            "__module__": __name__,
        },
    )


ServiceEndpoint = record_model("ServiceEndpoint", "service_endpoints")
MonitoredPrefix = record_model("MonitoredPrefix", "monitored_prefixes")
AuthorizedOrigin = record_model("AuthorizedOrigin", "authorized_origins")
BGPEvent = record_model("BGPEvent", "bgp_events")
RouteState = record_model("RouteState", "routing_state")
VRP = record_model("VRP", "rpki_vrps")
RPKIValidation = record_model("RPKIValidation", "rpki_validations")
Anomaly = record_model("Anomaly", "anomalies")
NetworkCheck = record_model("NetworkCheck", "network_health_checks")
CloudResource = record_model("CloudResource", "cloud_resources")
CloudCheck = record_model("CloudCheck", "cloud_health_checks")
GraphNode = record_model("GraphNode", "graph_nodes")
GraphEdge = record_model("GraphEdge", "graph_edges")
Incident = record_model("Incident", "incidents")
IncidentEvidence = record_model("IncidentEvidence", "incident_evidence")
Note = record_model("Note", "incident_notes")
StatusHistory = record_model("StatusHistory", "incident_status_history")
Source = record_model("Source", "monitoring_sources")
Audit = record_model("Audit", "audit_logs")
