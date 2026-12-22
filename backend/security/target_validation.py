import ipaddress
import socket
from urllib.parse import urlsplit


def validate_target(url, authorized, mode="live"):
    if url not in authorized:
        raise ValueError("Target is not explicitly authorized")
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ValueError("Unsupported endpoint")
    if (
        parsed.hostname.lower() in {"localhost", "metadata.google.internal", "instance-data", "metadata"}
        and mode != "lab"
    ):
        raise ValueError("Disallowed host")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    addresses = sorted(
        {item[4][0] for item in socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)}
    )
    if not addresses:
        raise ValueError("No resolved addresses")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if mode == "lab" and not ip.is_loopback:
            raise ValueError("Lab targets must resolve to loopback")
        if (
            ip.is_multicast
            or ip.is_unspecified
            or (not ip.is_global and not (mode == "lab" and ip.is_loopback))
        ):
            raise ValueError("Disallowed address")
    return parsed, addresses
