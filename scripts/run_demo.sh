#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m scripts.initialize_demo
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 &
api=$!
.venv/bin/python -m backend.workers.monitoring_worker &
worker=$!
trap 'kill "$api" "$worker" 2>/dev/null || true' EXIT INT TERM
.venv/bin/python -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501

