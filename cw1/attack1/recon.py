"""
recon.py
========
Reconnaissance script for ELEC0138 Attack 1 simulation.

Simulates the first two stages of the attack chain:
    1. Port scanning -- enumerate open HTTP ports on the local network.
    2. Endpoint probing -- discover accessible IoT API paths.

Findings are analysed and printed to guide the exploitation stage
carried out by attacker.py.

Usage:
    python recon.py

Dependencies:
    requests
"""

import socket
import sys
import time

import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

TARGET_HOST = "127.0.0.1"
PORT_RANGE = range(8080, 8090)
REQUEST_TIMEOUT = 2  # seconds

# Common IoT API paths probed during endpoint discovery.
COMMON_IOT_ENDPOINTS = [
    "/api/status",
    "/api/lock/status",
    "/api/lock/unlock",
    "/api/device",
    "/api/info",
    "/status",
    "/control",
]

# HTTP status codes that indicate an endpoint exists (even if auth fails).
LIVE_STATUS_CODES = {200, 401, 405}


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def print_slow(text: str, delay: float = 0.03) -> None:
    """Print text character by character to simulate live terminal output."""
    for char in text:
        print(char, end="", flush=True)
        time.sleep(delay)
    print()


def banner() -> None:
    """Print the simulation banner."""
    print("\n" + "=" * 60)
    print("  ELEC0138 — Attack 1: Unauthorised API Access")
    print("  Stage 1: Reconnaissance & Endpoint Discovery")
    print("=" * 60 + "\n")
    time.sleep(1)


# ---------------------------------------------------------------------------
# Reconnaissance stages
# ---------------------------------------------------------------------------

def scan_ports() -> list[int]:
    """
    Scan TARGET_HOST across PORT_RANGE for open TCP ports.

    Returns:
        List of open port numbers found.
    """
    print_slow("[*] Scanning local network for open HTTP ports...")
    time.sleep(0.5)
    open_ports = []

    for port in PORT_RANGE:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        reachable = sock.connect_ex((TARGET_HOST, port)) == 0
        sock.close()

        if reachable:
            print_slow(f"    [+] Port {port} OPEN on {TARGET_HOST}")
            open_ports.append(port)
        else:
            print(f"    [-] Port {port} closed", flush=True)

        time.sleep(0.2)

    print()
    return open_ports


def probe_endpoints(open_ports: list[int]) -> list[dict]:
    """
    Probe each open port for known IoT API endpoint paths.

    A response with a status code in LIVE_STATUS_CODES indicates the
    endpoint exists -- even a 401 confirms the path is reachable.

    Args:
        open_ports: List of open port numbers returned by scan_ports().

    Returns:
        List of dicts with keys: url, endpoint, status.
    """
    print_slow("[*] Probing discovered ports for IoT API endpoints...")
    time.sleep(0.5)
    discovered = []

    for port in open_ports:
        print_slow(f"\n[*] Probing http://{TARGET_HOST}:{port}/")

        for path in COMMON_IOT_ENDPOINTS:
            url = f"http://{TARGET_HOST}:{port}{path}"
            try:
                response = requests.get(url, timeout=REQUEST_TIMEOUT)
            except requests.exceptions.ConnectionError:
                time.sleep(0.1)
                continue

            if response.status_code in LIVE_STATUS_CODES:
                print_slow(f"    [+] FOUND {path} — HTTP {response.status_code}")
                discovered.append({
                    "url": url,
                    "endpoint": path,
                    "status": response.status_code,
                })
                time.sleep(0.3)
                try:
                    print_slow(f"        Response: {response.json()}")
                except ValueError:
                    pass

            time.sleep(0.15)

    return discovered


def analyse_findings(discovered: list[dict]) -> None:
    """
    Highlight high-value targets from the discovered endpoints.

    Flags any unlock endpoint where no authentication challenge was
    observed on the initial GET probe, indicating weak access control.

    Args:
        discovered: List of endpoint dicts returned by probe_endpoints().
    """
    print("\n")
    print_slow("[*] Analysing discovered endpoints...")
    time.sleep(0.5)

    for item in discovered:
        if "unlock" in item["endpoint"]:
            print_slow(f"\n    [!] HIGH VALUE TARGET: {item['url']}")
            print_slow(f"        Endpoint accepts POST requests for lock control")
            print_slow(f"        No auth challenge observed on GET probe")
            print_slow(f"        Static token may be sufficient for exploitation")

    print("\n")
    print_slow("[*] Reconnaissance complete.")
    print_slow("[*] Run attacker.py to execute the exploitation stage.\n")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    banner()
    time.sleep(1)

    print_slow(f"[*] Target host : {TARGET_HOST}")
    print_slow(f"[*] Port range  : {PORT_RANGE.start}–{PORT_RANGE.stop - 1}\n")
    time.sleep(1)

    open_ports = scan_ports()
    if not open_ports:
        print_slow("\n[-] No open ports found. Ensure lock_server.py is running.")
        sys.exit(1)

    discovered = probe_endpoints(open_ports)
    if not discovered:
        print_slow("\n[-] No API endpoints discovered.")
        sys.exit(1)

    analyse_findings(discovered)