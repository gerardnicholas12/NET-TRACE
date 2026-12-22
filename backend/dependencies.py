from fastapi import Depends, HTTPException, Query

from backend.config import settings
from backend.database import Session
from backend.models import ReplaySession


def get_db():
    with Session() as db:
        yield db


def get_scope(scope: str = Query(default=settings.mode, max_length=80), db=Depends(get_db)):
    if scope in {"demo", "live", "lab", "lab-frr"}:
        return scope
    if scope.startswith(("replay:", "lab:")):
        from backend.replay.engine import session_scope

        session = db.get(ReplaySession, scope.split(":", 1)[1])
        if session and session_scope(session) == scope:
            return scope
    raise HTTPException(404, "Data scope not found")
