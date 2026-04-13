import socket
import requests
import time
import sys

TARGET_HOST = "127.0.0.1"
PORT_RANGE = range(8080, 8090)

COMMON_IOT_ENDPOINTS = [
    "/api/status",
    "/api/lock/status",
    "/api/lock/unlock",
    "/api/device",
    "/api/info",
    "/status",
    "/control",
]

def print_slow(text, delay=0.03):
    for char in text:
        print(char, end="", flush=True)
        time.sleep(delay)
    print()

def banner():
    print("\n" + "=" * 60)
    print("  ELEC0138 — Attack 1: Unauthorised API Access")
    print("  Stage 1: Reconnaissance & Endpoint Discovery")
    print("=" * 60 + "\n")
    time.sleep(1)

def scan_ports():
    print_slow("[*] Scanning local network for open HTTP ports...")
    time.sleep(0.5)
    open_ports = []

    for port in PORT_RANGE:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((TARGET_HOST, port))
        if result == 0:
            print_slow(f"    [+] Port {port} OPEN on {TARGET_HOST}")
            open_ports.append(port)
        else:
            print(f"    [-] Port {port} closed", flush=True)
        sock.close()
        time.sleep(0.2)

    print()
    return open_ports

def probe_endpoints(open_ports):
    print_slow("[*] Probing discovered ports for IoT API endpoints...")
    time.sleep(0.5)
    discovered = []

    for port in open_ports:
        print_slow(f"\n[*] Probing http://{TARGET_HOST}:{port}/")
        for endpoint in COMMON_IOT_ENDPOINTS:
            url = f"http://{TARGET_HOST}:{port}{endpoint}"
            try:
                response = requests.get(url, timeout=2)
                if response.status_code in [200, 401, 405]:
                    print_slow(f"    [+] FOUND {endpoint} — HTTP {response.status_code}")
                    discovered.append({"url": url, "endpoint": endpoint, "status": response.status_code})
                    time.sleep(0.3)
                    try:
                        data = response.json()
                        print_slow(f"        Response: {data}")
                    except Exception:
                        pass
            except requests.exceptions.ConnectionError:
                pass
            time.sleep(0.15)

    return discovered

def analyse_findings(discovered):
    print("\n")
    print_slow("[*] Analysing discovered endpoints...")
    time.sleep(0.5)

    for item in discovered:
        if "unlock" in item["endpoint"]:
            print_slow(f"\n    [!] HIGH VALUE TARGET: {item['url']}")
            print_slow(f"        Endpoint accepts POST requests for lock control")
            print_slow(f"        No authentication challenge observed on GET probe")
            print_slow(f"        Static token may be sufficient for exploitation")

    print("\n")
    print_slow("[*] Reconnaissance complete.")
    print_slow("[*] Proceeding to vulnerability identification stage...")
    print_slow("[*] Run attacker.py to execute the exploitation stage.\n")

if __name__ == "__main__":
    banner()
    time.sleep(1)

    print_slow(f"[*] Target host: {TARGET_HOST}")
    print_slow(f"[*] Port range:  {PORT_RANGE.start} - {PORT_RANGE.stop - 1}\n")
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
