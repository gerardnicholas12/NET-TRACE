"""Opt-in, bounded diagnostics against previously authorized target URLs."""

import ipaddress
import platform
import subprocess

from backend.security.target_validation import validate_target


def diagnose(url, authorized, mode="live", kind="ping", enabled=False):
    if not enabled:
        raise ValueError("Diagnostics are disabled")
    if kind not in {"ping", "traceroute"}:
        raise ValueError("Unknown diagnostic")
    _, addresses = validate_target(url, authorized, mode)
    address = str(ipaddress.ip_address(addresses[0]))
    windows = platform.system() == "Windows"
    if kind == "ping":
        args = (
            ["ping", "-n", "3", "-w", "1000", address] if windows else ["ping", "-c", "3", "-W", "1", address]
        )
    else:
        if mode != "lab":
            raise ValueError("Traceroute is restricted to the local lab")
        args = (
            ["tracert", "-d", "-h", "8", "-w", "1000", address]
            if windows
            else ["traceroute", "-n", "-m", "8", "-w", "1", address]
        )
    completed = subprocess.run(
        args, shell=False, capture_output=True, timeout=15, text=True, errors="replace", check=False
    )
    return {
        "kind": kind,
        "address": address,
        "exit_code": completed.returncode,
        "output": completed.stdout[:10000],
    }
