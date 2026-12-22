from uuid import uuid4

from backend.models import Audit
from backend.repositories import save


def audit(db, scope, user, action, target):
    save(db, Audit, scope, uuid4().hex, {"actor": user["id"], "action": action, "target": target})
