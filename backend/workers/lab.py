"""Loopback-only fault-injection service and actual network measurements."""

import asyncio
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from backend.collectors.http_monitor import probe
from backend.collectors.pipeline import ingest
from backend.config import settings
from backend.correlation.engine import correlate
from backend.database import iso, parse_time, transaction, utcnow
from backend.models import Service, Source
from backend.repositories import find, save

FAULTS = {"healthy", "http_503", "latency", "disconnect"}
LAB_SERVICE = "lab-http"


class LabServer(ThreadingHTTPServer):
    daemon_threads = True
    fault = "healthy"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        fault = self.server.fault
        if fault == "disconnect":
            self.close_connection = True
            return
        if fault == "latency":
            time.sleep(1.2)
        status = 503 if fault == "http_503" else 200
        body = b'{"service":"NET-TRACE loopback lab"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *_):
        pass


def ensure_lab(db):
    url = f"http://127.0.0.1:{settings.lab_port}/health"
    service = db.get(Service, LAB_SERVICE)
    data = {
        "name": "Loopback HTTP service",
        "host": "127.0.0.1",
        "url": url,
        "addresses": ["127.0.0.1"],
        "type": "API Service",
        "source": "local network laboratory",
    }
    if service:
        service.data = data
    else:
        db.add(Service(id=LAB_SERVICE, scope="lab", data=data))
    if not find(db, Source, "lab", "Lab control"):
        save(
            db,
            Source,
            "lab",
            "Lab control",
            {"name": "Lab control", "fault": "healthy", "detail": "Loopback-only fault control"},
            status="Healthy",
        )
    return url


async def lab_loop():
    with transaction() as db:
        url = ensure_lab(db)
    server = LabServer(("127.0.0.1", settings.lab_port), Handler)
    thread = Thread(target=server.serve_forever, name="nettrace-lab-http", daemon=True)
    thread.start()
    try:
        while True:
            with transaction() as db:
                control = find(db, Source, "lab", "Lab control")
                expires = control.data.get("expires_at")
                if expires and parse_time(expires) <= utcnow():
                    control.data = {**control.data, "fault": "healthy", "expires_at": None}
                    control.status = "Healthy"
                server.fault = control.data.get("fault", "healthy")
            result = await asyncio.to_thread(probe, url, [url], "lab", 4)
            result["vantage"] = "loopback"
            result["fault"] = server.fault
            result["source"] = "real loopback HTTP probe"
            with transaction() as db:
                moment = iso(utcnow())
                ingest(
                    db,
                    "lab",
                    {
                        "kind": "network",
                        "timestamp": moment,
                        "data": result,
                        "source": "real loopback HTTP probe",
                    },
                    LAB_SERVICE,
                )
                correlate(db, "lab", LAB_SERVICE, moment)
                save(
                    db,
                    Source,
                    "lab",
                    "Loopback HTTP probe",
                    {
                        "name": "Loopback HTTP probe",
                        "detail": f"Fault: {server.fault}",
                        "provenance": "real local network",
                        "last_probe": moment,
                        "fault": server.fault,
                    },
                    status="Available",
                )
            await asyncio.sleep(settings.lab_interval)
    finally:
        await asyncio.to_thread(server.shutdown)
        server.server_close()
        thread.join(timeout=3)
