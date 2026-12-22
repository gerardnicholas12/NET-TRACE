from collections import defaultdict, deque
from threading import Lock
from time import monotonic

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select

from backend.config import settings
from backend.database import Session
from backend.models import User
from backend.security.authentication import digest

bearer = HTTPBearer(auto_error=False)
buckets = defaultdict(deque)
lock = Lock()


def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not credentials:
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    with Session() as db:
        token_hash = digest(credentials.credentials)
        user = db.scalar(select(User).where(User.token_hash == token_hash))
        if not user:
            raise HTTPException(401, "Invalid credentials")
        identity = {"id": user.id, "role": user.role}
    with lock:
        now = monotonic()
        times = buckets[identity["id"]]
        while times and now - times[0] >= 60:
            times.popleft()
        if len(times) >= settings.rate_limit:
            raise HTTPException(429, "Rate limit exceeded")
        times.append(now)
    return identity


def analyst(user=Depends(current_user)):
    if user["role"] != "analyst":
        raise HTTPException(403, "Analyst role required")
    return user
