# Threat model (STRIDE)

| Threat | Local controls | Production work |
|---|---|---|
| Spoofing | High-entropy bearer tokens, SHA-256 token digests in database, authenticated API | SSO, short-lived tokens, TLS and secret rotation |
| Tampering | ORM constraints, request validation, analyst role enforced on writes | Append-only immutable audit storage |
| Repudiation | Incident notes/status and replay audit actor records | Dedicated per-person identities and external audit sink |
| Information disclosure | Local-only listeners, no secrets in responses, safe CSV, error type redaction | Network isolation, disk encryption, granular tenancy |
| Denial of service | Bounded request sizes, authenticated per-user limits, bounded queue and probe timeout | Distributed limits and resource quotas |
| Elevation | Viewer cannot mutate incidents or replay; configuration supplied by local operator | Managed authorization and tenant policies |

The exact allowlist controls service URLs. Connections use validated resolved global addresses, verify TLS against the original hostname and never follow redirects; lab mode can allow loopback only. Credentials remain in local .env, standard AWS credential chain or deployment secret environment. No network changes or resource mutations occur.

