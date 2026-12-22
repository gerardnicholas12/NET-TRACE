# REST API

OpenAPI is generated at /docs; /healthz and /readyz are unauthenticated. All /api/v1 endpoints use a bearer token. Viewer allows reads. Analyst allows incident status, notes and approved replay controls.

Use the Postman collection in postman/. Read requests accept scope (demo, live, lab, or a replay session). List routes generally accept limit and offset; BGP events additionally accept prefix, AS number, event type, start and end. Incident status updates accept one of Open, Investigating, Acknowledged, Resolved, False Positive. Replay creation accepts a curated scenario ID and bounded speed. Reports return current-scope evidence or generated synthetic evaluation.

