import hashlib
import json

from sqlalchemy import select

from backend.database import parse_time, utcnow


def fingerprint(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:32]


def records(db, model, scope, **filters):
    stmt = select(model).where(model.scope == scope)
    for name, value in filters.items():
        if value is not None:
            stmt = stmt.where(getattr(model, name) == value)
    return stmt


def rows(db, model, scope, limit=500, offset=0, **filters):
    return list(
        db.scalars(
            records(db, model, scope, **filters)
            .order_by(model.timestamp.desc(), model.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )


def find(db, model, scope, key):
    return db.scalar(records(db, model, scope, key=key))


def save(db, model, scope, key, data, timestamp=None, **fields):
    record = find(db, model, scope, key)
    if record is None:
        record = model(
            scope=scope,
            key=key,
            data=data,
            timestamp=parse_time(timestamp) if timestamp else utcnow(),
            **fields,
        )
        db.add(record)
    else:
        record.data = data
        record.timestamp = parse_time(timestamp) if timestamp else utcnow()
        for name, value in fields.items():
            setattr(record, name, value)
    db.flush()
    return record
