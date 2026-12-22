from backend.collectors.demo_collector import seed_demo, seed_live
from backend.database import engine, transaction
from backend.models import Base
from backend.security.authentication import ensure_credentials


def main():
    Base.metadata.create_all(engine)
    with transaction() as db:
        ensure_credentials(db)
        seed_demo(db)
        seed_live(db)
    print("NET-TRACE initialized. Local API tokens are available in .env.")


if __name__ == "__main__":
    main()
