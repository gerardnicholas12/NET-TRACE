from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from backend.api.v1.router import router
from backend.database import Session

app = FastAPI(
    title="NET-TRACE", description="Network security intelligence and incident attribution", version="1.0.0"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8501", "http://localhost:8501"],
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(router)


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.get("/readyz")
def ready():
    try:
        with Session() as db:
            db.execute(text("select count(*) from users"))
        return {"status": "ready"}
    except Exception:
        raise HTTPException(503, "Database unavailable")
