import asyncio
import logging

from backend.config import settings
from backend.database import iso, transaction, utcnow
from backend.models import Source
from backend.replay.engine import run_pending
from backend.repositories import save
from backend.workers.live import network_loop, routing_snapshot_loop, rpki_loop, stream_loop

log = logging.getLogger(__name__)


async def supervise(name, operation):
    while True:
        try:
            await operation()
            raise RuntimeError("Collector returned unexpectedly")
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("%s collector interrupted; retrying", name)
            await asyncio.sleep(10)


async def main():
    logging.basicConfig(level=logging.INFO)
    work = []
    if settings.mode == "live":
        work = [
            (name, function)
            for name, function in [
                ("RIS Live", stream_loop),
                ("RIPEstat", routing_snapshot_loop),
                ("RPKI", rpki_loop),
                ("Network", network_loop),
            ]
        ]
    if settings.lab_enabled:
        from backend.workers.lab import lab_loop

        work.append(("Local lab", lab_loop))
    tasks = [asyncio.create_task(supervise(name, operation)) for name, operation in work]
    last_heartbeat = 0.0
    try:
        while True:
            try:
                with transaction() as db:
                    run_pending(db)
                    now = asyncio.get_running_loop().time()
                    if now - last_heartbeat >= 10:
                        for scope in {settings.mode, "demo"}:
                            save(
                                db,
                                Source,
                                scope,
                                "Monitoring worker",
                                {
                                    "name": "Monitoring worker",
                                    "detail": "Background collector and replay processes",
                                    "provenance": scope,
                                    "heartbeat": iso(utcnow()),
                                },
                                status="Running",
                            )
                        last_heartbeat = now
            except Exception:
                log.exception("Worker iteration failed")
            await asyncio.sleep(1)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(main())
