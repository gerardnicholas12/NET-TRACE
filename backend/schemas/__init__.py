from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class RecordResponse(BaseModel):
    model_config = ConfigDict(extra="allow")


class StatusUpdate(BaseModel):
    status: Literal["Open", "Investigating", "Acknowledged", "Resolved", "False Positive"]


class NoteCreate(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class ReplayCreate(BaseModel):
    scenario: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_-]+$")
    speed: float = Field(default=4, ge=0.25, le=100)
    mode: Literal["historical", "lab"] = "historical"


class SpeedUpdate(BaseModel):
    speed: float = Field(ge=0.25, le=100)


class OriginsUpdate(BaseModel):
    prefix: str = Field(min_length=3, max_length=64)
    origins: list[int] = Field(max_length=32)


class PrefixUpdate(OriginsUpdate):
    enabled: bool = True


class EnabledUpdate(BaseModel):
    enabled: bool


class LabFaultUpdate(BaseModel):
    fault: Literal["healthy", "http_503", "latency", "disconnect"]
    duration: int = Field(default=60, ge=15, le=300)
