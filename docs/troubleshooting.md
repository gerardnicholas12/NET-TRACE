# Troubleshooting

- Backend unavailable: inspect logs/api.err.log or start Uvicorn interactively, check /readyz.
- No replay progress: start the background worker and check logs/worker.err.log. Worker heartbeat appears under sources.
- Database locked: stop duplicate workers and API processes, allow running SQLite transactions to finish.
- Unauthorized: initialize the DB and restart API and dashboard after token generation. Use the correct token from local .env.
- No live results: configure authorized targets and prefixes and confirm connectivity. Inspect source gap state. Missing source data is unknown.
- Port already in use: identify existing process using Get-NetTCPConnection before changing ports.

