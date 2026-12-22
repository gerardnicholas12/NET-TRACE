from backend.collectors.http_monitor import probe


def check_tls(url, authorized, mode="live"):
    result = probe(url, authorized, mode)
    return {key: value for key, value in result.items() if key.startswith("tls") or key == "error"}
