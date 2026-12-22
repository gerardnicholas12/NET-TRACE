import http.client
import socket
import ssl
from datetime import datetime, timezone
from time import perf_counter

from backend.security.target_validation import validate_target


def probe(url, authorized, mode="live", timeout=5):
    result = {
        "source": "authorized local probe",
        "vantage": "local",
        "available": None,
        "dns_status": "UNKNOWN",
        "tls_status": "UNKNOWN",
        "addresses": [],
    }
    start = perf_counter()
    try:
        parsed, addresses = validate_target(url, authorized, mode)
        result.update(dns_status="OK", dns_ms=round((perf_counter() - start) * 1000, 1), addresses=addresses)
    except socket.gaierror:
        return {**result, "dns_status": "FAIL", "available": False, "error": "DNS resolution failed"}
    except (ValueError, OSError):
        return {**result, "error": "Target validation or resolution failed"}
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    start = perf_counter()
    conn = None
    try:
        # Connect directly to a validated address. DNS is never repeated during HTTP/TLS.
        sock = socket.create_connection((addresses[0], port), timeout=timeout)
        result.update(tcp_ms=round((perf_counter() - start) * 1000, 1), remote_ip=addresses[0])
        conn = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)
        conn.sock = sock
        if parsed.scheme == "https":
            tls_start = perf_counter()
            conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=parsed.hostname)
            cert = conn.sock.getpeercert()
            expiration = ssl.cert_time_to_seconds(cert["notAfter"])
            now = datetime.now(timezone.utc)
            result.update(
                tls_status="VALID",
                tls_expires=cert.get("notAfter"),
                tls_expiry_utc=datetime.fromtimestamp(expiration, timezone.utc).isoformat(),
                tls_days_remaining=round((expiration - now.timestamp()) / 86400, 1),
                tls_ms=round((perf_counter() - tls_start) * 1000, 1),
            )
        else:
            result["tls_status"] = "NOT_APPLICABLE"
        http_start = perf_counter()
        conn.request(
            "GET",
            (parsed.path or "/") + ("?" + parsed.query if parsed.query else ""),
            headers={"Host": parsed.netloc, "Connection": "close", "User-Agent": "NET-TRACE/1.0"},
        )
        response = conn.getresponse()
        result.update(
            http_status=response.status,
            available=200 <= response.status < 300,
            latency_ms=round((perf_counter() - start) * 1000, 1),
            http_ms=round((perf_counter() - http_start) * 1000, 1),
        )
        if 300 <= response.status < 400:
            result["error"] = "Redirect blocked"
    except ssl.SSLCertVerificationError:
        result.update(tls_status="INVALID", available=False, error="Certificate verification failed")
    except (OSError, http.client.HTTPException):
        result.update(available=False, error="Connection or protocol failure")
    finally:
        if conn:
            conn.close()
    return result
