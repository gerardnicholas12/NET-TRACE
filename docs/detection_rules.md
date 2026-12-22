# Detection and attribution

Expected origins and prefixes come from configuration. Unexpected origin, peer-specific origin change, disallowed multiple origins, unconfigured more-specific routes, withdrawal bursts across observed peer pairs, high update counts, new AS paths, path length deviation, heuristic repeated-AS indicator and RPKI invalid generate explainable rules. Statistical path rules require the configured minimum baseline sample count. RPKI valid requires a covering authorization and maximum prefix length permitting the announced route; outdated/unknown origins yield Unknown.

Correlation window defaults to ten minutes. Routing indicator contributes 35 points; invalid RPKI adds 15, repeated health failures 25, healthy alternate vantage 15. Repeated DNS failure contributes 65, successful direct-IP observation adds 20; repeated HTTP 5xx after DNS success scores 80, repeated TLS invalid 85, cloud impairment 45 plus 35 for repeated failure, repeated latency over threshold 75. A score of at least 60 identifies a candidate. Multiple qualifying categories yield multiple causes. Insufficient evidence has a capped score below 60. Scores are deterministic heuristics. Severity reflects repeated observed impact; evidence is persisted and linked to incidents.

Withdrawals from an observed peer affect only its route state. Absence of observed anomalies does not demonstrate healthy worldwide routing. 

