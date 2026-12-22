from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore")
    database_url: str = f"sqlite:///{(ROOT / 'nettrace.db').as_posix()}"
    api_url: str = "http://127.0.0.1:8000"
    mode: str = Field(default="demo", pattern="^(demo|live|historical|lab)$")
    analyst_token: str = ""
    viewer_token: str = ""
    monitor_interval: int = Field(60, ge=30, le=3600)
    routing_snapshot_interval: int = Field(600, ge=300, le=3600)
    rpki_refresh_interval: int = Field(1800, ge=300, le=7200)
    live_rpki_queries: int = Field(3, ge=1, le=8)
    ripestat_url: str = "https://stat.ripe.net/data"
    lab_enabled: bool = False
    lab_port: int = Field(8765, ge=1024, le=65535)
    lab_interval: int = Field(8, ge=3, le=60)
    live_latency_threshold_ms: float = Field(5000, gt=0)
    correlation_minutes: int = Field(10, ge=1, le=120)
    withdrawal_threshold: int = Field(3, ge=2)
    update_threshold: int = Field(12, ge=3)
    baseline_samples: int = Field(5, ge=3)
    failure_threshold: int = Field(2, ge=1)
    latency_threshold_ms: float = Field(500, gt=0)
    rpki_max_age_hours: int = Field(24, ge=1)
    retention_days: int = Field(30, ge=1)
    ris_url: str = "wss://ris-live.ripe.net/v1/ws/"
    routinator_url: str = ""
    live_targets: str = "[]"
    live_prefixes: str = "{}"
    aws_region: str = "us-east-1"
    aws_instances: str = "{}"
    rate_limit: int = Field(240, ge=10)


settings = Settings()
