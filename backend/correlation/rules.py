from collections import Counter

STEPS = {
    "Suspected routing anomaly": [
        "Compare independent collector and peer observations",
        "Verify authorized origin and VRP history",
        "Compare independent service vantage checks",
    ],
    "DNS failure": [
        "Check authoritative records and resolver response codes",
        "Compare a separately authorized direct-IP probe",
    ],
    "Application or API failure": [
        "Inspect application logs and upstream dependencies",
        "Compare response codes across vantage points",
    ],
    "TLS failure": ["Verify certificate chain, hostname and expiry"],
    "Cloud infrastructure failure": ["Inspect EC2 system and instance status and CloudWatch metrics"],
    "Network performance degradation": ["Compare latency baseline and authorized vantage measurements"],
    "Insufficient evidence": ["Restore missing monitoring sources and gather independent observations"],
}


def classify(anomalies, checks, cloud, failure_threshold=2, latency_threshold=500):
    recent = sorted(checks, key=lambda item: item.get("timestamp", ""))
    failed = [
        c
        for c in recent
        if c.get("http_status") is not None and c["http_status"] >= 400 or c.get("available") is False
    ]
    counts = Counter()
    evidence = []
    candidates = {}

    def support(category, points, reason, observations):
        if observations:
            counts[category] += points
            evidence.append(
                {
                    "category": category,
                    "points": points,
                    "reason": reason,
                    "observations": [o.get("id") for o in observations],
                }
            )
            candidates[category] = counts[category]

    if anomalies:
        support(
            "Suspected routing anomaly", 35, "Routing anomaly associated with a service prefix", anomalies
        )
        invalid = [a for a in anomalies if a.get("category") == "RPKI invalid"]
        support("Suspected routing anomaly", 15, "RPKI origin validation invalid", invalid)
        if len(failed) >= failure_threshold:
            support("Suspected routing anomaly", 25, "Repeated independent service health failures", failed)
        good = [c for c in recent if c.get("available") is True]
        if failed and any(g.get("vantage") != f.get("vantage") for g in good for f in failed):
            support("Suspected routing anomaly", 15, "Healthy observation at another vantage", good)
    dns = [c for c in recent if c.get("dns_status") in {"FAIL", "NXDOMAIN", "TIMEOUT", "SERVFAIL"}]
    if len(dns) >= failure_threshold:
        support("DNS failure", 65, "Repeated DNS failures", dns)
        support(
            "DNS failure",
            20,
            "Independent direct IP check successful",
            [c for c in dns if c.get("direct_ip_ok")],
        )
    app = [
        c
        for c in recent
        if c.get("dns_status") == "OK" and isinstance(c.get("http_status"), int) and c["http_status"] >= 500
    ]
    if len(app) >= failure_threshold:
        support("Application or API failure", 80, "DNS succeeded; repeated HTTP 5xx responses", app)
    tls = [c for c in recent if c.get("tls_status") == "INVALID"]
    if len(tls) >= failure_threshold:
        support("TLS failure", 85, "Repeated certificate validation failures", tls)
    unhealthy = [
        c
        for c in cloud
        if c.get("instance_status") == "impaired"
        or c.get("system_status") == "impaired"
        or c.get("state") in {"stopped", "terminated"}
    ]
    if unhealthy:
        support("Cloud infrastructure failure", 45, "Cloud status checks indicate impairment", unhealthy)
        if len(failed) >= failure_threshold:
            support(
                "Cloud infrastructure failure",
                35,
                "Repeated service failure accompanies cloud impairment",
                failed,
            )
    slow = [
        c
        for c in recent
        if c.get("latency_ms") is not None
        and c["latency_ms"] >= latency_threshold
        and c.get("dns_status") == "OK"
    ]
    if len(slow) >= failure_threshold:
        support("Network performance degradation", 75, "Repeated high network or response latency", slow)
    strong = sorted([c for c, points in candidates.items() if points >= 60], key=lambda c: -candidates[c])
    if len(strong) > 1:
        category = "Multiple contributing causes"
    elif strong:
        category = strong[0]
    elif anomalies or failed or dns or tls or unhealthy or not recent:
        category = "Insufficient evidence"
    else:
        return None
    score = min(100, max(candidates.values(), default=15))
    return {
        "category": category,
        "confidence": score if category != "Insufficient evidence" else min(score, 59),
        "severity": "High" if len(failed) >= failure_threshold else "Medium",
        "verified_disruption": len(failed) >= failure_threshold,
        "contributing_causes": strong,
        "evidence": evidence,
        "confidence_explanation": "Rule-based evidence points capped at 100; heuristic, not a calibrated probability.",
        "recommendations": list(
            dict.fromkeys(step for cause in (strong or [category]) for step in STEPS[cause])
        ),
    }
