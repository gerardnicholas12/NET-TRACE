import hashlib
import secrets

from backend.config import ROOT, settings
from backend.models import User


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def ensure_credentials(db):
    env = ROOT / ".env"
    values = {"analyst": settings.analyst_token, "viewer": settings.viewer_token}
    missing = {role: secrets.token_urlsafe(32) for role, token in values.items() if not token}
    if missing:
        if env.exists():
            with env.open("a", encoding="utf-8") as file:
                for role, token in missing.items():
                    file.write(f"\n{role.upper()}_TOKEN={token}\n")
        else:
            env.write_text(
                "\n".join(f"{role.upper()}_TOKEN={token}" for role, token in missing.items()) + "\n",
                encoding="utf-8",
            )
        values.update(missing)
    for role, token in values.items():
        user = db.get(User, role)
        if not user:
            db.add(User(id=role, role=role, token_hash=digest(token)))
        else:
            user.token_hash = digest(token)
    return values
