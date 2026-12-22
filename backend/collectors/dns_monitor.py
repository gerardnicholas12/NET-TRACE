from time import perf_counter

import dns.resolver


def resolve(host, timeout=3):
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    start = perf_counter()
    records, statuses = [], []
    for kind in ("A", "AAAA"):
        try:
            records.extend(str(r) for r in resolver.resolve(host, kind, lifetime=timeout))
            statuses.append("OK")
        except dns.resolver.NXDOMAIN:
            statuses.append("NXDOMAIN")
        except dns.resolver.NoAnswer:
            statuses.append("NO_ANSWER")
        except (dns.exception.Timeout, dns.resolver.NoNameservers):
            statuses.append("FAIL")
    return {
        "addresses": records,
        "dns_status": "OK" if records else statuses[0],
        "dns_ms": round((perf_counter() - start) * 1000, 1),
    }
