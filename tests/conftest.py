import pytest
from sqlalchemy.orm import Session, sessionmaker

from backend.collectors.demo_collector import seed_demo
from backend.config import settings
from backend.database import make_engine
from backend.models import Base, User
from backend.security.authentication import digest

# Keep the automated suite deterministic even on a machine running live monitoring.
settings.mode = "demo"
settings.lab_enabled = False
settings.live_targets = "[]"
settings.live_prefixes = "{}"
settings.analyst_token = "test-analyst"
settings.viewer_token = "test-viewer"


@pytest.fixture
def database(tmp_path):
    engine = make_engine("sqlite:///" + (tmp_path / "test.db").as_posix())
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add_all(
            [
                User(id="analyst", role="analyst", token_hash=digest("test-analyst")),
                User(id="viewer", role="viewer", token_hash=digest("test-viewer")),
            ]
        )
        seed_demo(db)
        db.commit()
        yield db
    engine.dispose()


@pytest.fixture
def client(database, monkeypatch):
    from fastapi.testclient import TestClient

    import backend.security.authorization as auth
    from backend.dependencies import get_db
    from backend.main import app

    monkeypatch.setattr(auth, "Session", sessionmaker(bind=database.bind))
    auth.buckets.clear()
    app.dependency_overrides[get_db] = lambda: database
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


@pytest.fixture
def analyst_headers():
    return {"Authorization": "Bearer test-analyst"}


@pytest.fixture
def viewer_headers():
    return {"Authorization": "Bearer test-viewer"}
