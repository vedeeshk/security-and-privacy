"""
Advanced safe privacy leakage simulation for coursework.

Windows run command:
python privacy_leakage_demo.py

What this demonstrates:
- A fake IoT device collects synthetic personal data
- It sends that data insecurely over HTTP
- A fake attacker/insecure third party "captures" the data
- A dashboard shows what has leaked and what can be inferred from it

Safety:
- Localhost only (127.0.0.1)
- Synthetic data only
- No real interception, scanning, or external network activity
"""

from __future__ import annotations

import base64
import json
import random
import threading
import time
import urllib.request
from collections import Counter
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any


HOST = "127.0.0.1"
PORT = 8000

RUN_DURATION_SECONDS = 35
SEND_INTERVAL_SECONDS = 2

LEAKED_DATA: list[dict[str, Any]] = []
ATTACK_TIMELINE: list[str] = []
SIMULATION_RUNNING = True


@dataclass
class SyntheticUserRecord:
    user_id: str
    name: str
    room: str
    timestamp: str
    motion_detected: bool
    device_id: str
    frame_b64: str
    heart_rate: int
    wifi_ssid: str


def log_event(message: str) -> None:
    timestamp = time.strftime("%H:%M:%S")
    ATTACK_TIMELINE.append(f"[{timestamp}] {message}")
    if len(ATTACK_TIMELINE) > 50:
        del ATTACK_TIMELINE[0]


def generate_fake_frame_text(name: str, room: str, motion: bool) -> str:
    motion_text = "movement_detected" if motion else "standing_still"
    fake_frame = (
        f"FAKE_VIDEO_FRAME | subject={name} | location={room} | "
        f"activity={motion_text} | privacy_risk=face_visible_and_location_exposed"
    )
    return base64.b64encode(fake_frame.encode("utf-8")).decode("ascii")


def make_synthetic_record() -> SyntheticUserRecord:
    names = ["Alice Carter", "Ben Patel", "Chloe Smith", "Daniel Green"]
    rooms = ["Living Room", "Kitchen", "Bedroom", "Front Door", "Garage"]
    wifi_names = ["HomeWiFi-5G", "FlatNet", "FamilyHub", "IoT-Network"]

    name = random.choice(names)
    room = random.choice(rooms)
    motion = random.choice([True, True, False])

    return SyntheticUserRecord(
        user_id=f"user-{random.randint(1000, 9999)}",
        name=name,
        room=room,
        timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
        motion_detected=motion,
        device_id="iot-cam-01",
        frame_b64=generate_fake_frame_text(name, room, motion),
        heart_rate=random.randint(58, 110),
        wifi_ssid=random.choice(wifi_names),
    )


def decode_frame(frame_b64: str) -> str:
    try:
        return base64.b64decode(frame_b64.encode("ascii")).decode("utf-8")
    except Exception:
        return "Unable to decode frame payload"


def build_attacker_summary() -> dict[str, Any]:
    if not LEAKED_DATA:
        return {
            "records": 0,
            "most_seen_person": "N/A",
            "most_common_room": "N/A",
            "motion_events": 0,
            "unique_people": 0,
            "risk_level": "LOW",
            "latest_decoded_frame": "No data captured yet",
            "behavior_profile": "No behavioural pattern inferred yet",
        }

    names = [r.get("name", "") for r in LEAKED_DATA]
    rooms = [r.get("room", "") for r in LEAKED_DATA]
    motions = [r.get("motion_detected", False) for r in LEAKED_DATA]

    most_seen_person = Counter(names).most_common(1)[0][0]
    most_common_room = Counter(rooms).most_common(1)[0][0]
    motion_events = sum(1 for m in motions if m)
    unique_people = len(set(names))
    latest_decoded_frame = decode_frame(LEAKED_DATA[-1].get("frame_b64", ""))

    if len(LEAKED_DATA) >= 10:
        risk_level = "HIGH"
    elif len(LEAKED_DATA) >= 5:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    behavior_profile = (
        f"The attacker can infer that {most_seen_person} appears most often, "
        f"the {most_common_room} is the most frequently observed location, "
        f"and there have been {motion_events} motion-linked activity events."
    )

    return {
        "records": len(LEAKED_DATA),
        "most_seen_person": most_seen_person,
        "most_common_room": most_common_room,
        "motion_events": motion_events,
        "unique_people": unique_people,
        "risk_level": risk_level,
        "latest_decoded_frame": latest_decoded_frame,
        "behavior_profile": behavior_profile,
    }


class PrivacyLeakHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/collect":
            self._send_json(404, {"error": "Not found"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(content_length)
            data = json.loads(raw.decode("utf-8"))

            LEAKED_DATA.append(data)

            person = data.get("name", "Unknown person")
            room = data.get("room", "Unknown room")
            log_event(f"Leaked plaintext record captured: {person} seen in {room}")
            log_event("Attacker reconstructed sensitive context from unencrypted traffic")

            print("\n[LEAKED] Plaintext personal data captured:")
            print(json.dumps(data, indent=2))

            self._send_json(200, {"status": "captured", "records_stored": len(LEAKED_DATA)})
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})

    def do_GET(self) -> None:
        if self.path == "/":
            self._send_html(200, self.render_dashboard())
            return

        if self.path == "/api/state":
            self._send_json(
                200,
                {
                    "running": SIMULATION_RUNNING,
                    "records": LEAKED_DATA,
                    "timeline": ATTACK_TIMELINE[-20:],
                    "summary": build_attacker_summary(),
                },
            )
            return

        if self.path == "/export":
            self._send_json(
                200,
                {
                    "running": SIMULATION_RUNNING,
                    "captured_records": LEAKED_DATA,
                    "timeline": ATTACK_TIMELINE,
                    "attacker_summary": build_attacker_summary(),
                },
            )
            return

        self._send_json(404, {"error": "Not found"})

    def render_dashboard(self) -> str:
        return """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>IoT Privacy Leakage Simulation</title>
<style>
    body {
        font-family: Arial, sans-serif;
        margin: 0;
        background: #f4f6f8;
        color: #1f2937;
    }
    .wrap {
        max-width: 1200px;
        margin: 0 auto;
        padding: 24px;
    }
    h1 {
        margin-top: 0;
        margin-bottom: 8px;
    }
    .sub {
        margin-bottom: 20px;
        font-size: 18px;
    }
    .banner {
        background: #fff3cd;
        border: 1px solid #ffe69c;
        padding: 12px 16px;
        border-radius: 8px;
        margin-bottom: 20px;
    }
    .grid {
        display: grid;
        grid-template-columns: 1.2fr 1fr;
        gap: 20px;
    }
    .card {
        background: white;
        border-radius: 12px;
        padding: 18px;
        box-shadow: 0 2px 10px rgba(0,0,0,0.08);
        margin-bottom: 20px;
    }
    .stats {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 12px;
        margin-bottom: 16px;
    }
    .stat {
        background: #f8fafc;
        border: 1px solid #e5e7eb;
        border-radius: 10px;
        padding: 12px;
    }
    .stat-label {
        font-size: 12px;
        color: #6b7280;
        margin-bottom: 6px;
        text-transform: uppercase;
    }
    .stat-value {
        font-size: 22px;
        font-weight: bold;
    }
    .risk-low { color: #15803d; }
    .risk-medium { color: #b45309; }
    .risk-high { color: #b91c1c; }

    table {
        width: 100%;
        border-collapse: collapse;
        font-size: 14px;
    }
    th, td {
        padding: 10px 8px;
        border-bottom: 1px solid #e5e7eb;
        text-align: left;
        vertical-align: top;
    }
    th {
        background: #f9fafb;
        position: sticky;
        top: 0;
    }
    .table-wrap {
        max-height: 380px;
        overflow: auto;
        border: 1px solid #e5e7eb;
        border-radius: 10px;
    }
    .codebox, .timeline {
        background: #0f172a;
        color: #e5e7eb;
        padding: 12px;
        border-radius: 10px;
        font-family: Consolas, monospace;
        white-space: pre-wrap;
        font-size: 13px;
    }
    .timeline {
        min-height: 180px;
        max-height: 260px;
        overflow: auto;
    }
    .muted {
        color: #6b7280;
    }
    a {
        color: #2563eb;
        text-decoration: none;
    }
</style>
</head>
<body>
<div class="wrap">
    <h1>IoT Privacy Leakage Simulation</h1>
    <div class="sub">
        Safe localhost-only demo showing how unencrypted IoT traffic can expose private user data.
    </div>

    <div class="banner">
        <strong>Demo status:</strong> <span id="runStatus">Loading...</span><br>
        <span class="muted">
            Synthetic data only. No real devices, users, or external networks are involved.
        </span>
    </div>

    <div class="grid">
        <div>
            <div class="card">
                <h2>Captured Leaked Records</h2>
                <p class="muted">
                    These are the plaintext records received from the fake IoT device over HTTP.
                </p>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>#</th>
                                <th>Timestamp</th>
                                <th>Name</th>
                                <th>Room</th>
                                <th>Motion</th>
                                <th>Heart Rate</th>
                                <th>WiFi</th>
                            </tr>
                        </thead>
                        <tbody id="recordsBody">
                            <tr><td colspan="7">Waiting for leaked records...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <h2>Attack Timeline</h2>
                <div class="timeline" id="timelineBox">Waiting for events...</div>
            </div>
        </div>

        <div>
            <div class="card">
                <h2>Attacker Inference Panel</h2>
                <div class="stats">
                    <div class="stat">
                        <div class="stat-label">Records captured</div>
                        <div class="stat-value" id="recordsCaptured">0</div>
                    </div>
                    <div class="stat">
                        <div class="stat-label">Unique people</div>
                        <div class="stat-value" id="uniquePeople">0</div>
                    </div>
                    <div class="stat">
                        <div class="stat-label">Risk level</div>
                        <div class="stat-value" id="riskLevel">LOW</div>
                    </div>
                </div>

                <p><strong>Most seen person:</strong> <span id="mostSeenPerson">N/A</span></p>
                <p><strong>Most observed room:</strong> <span id="mostCommonRoom">N/A</span></p>
                <p><strong>Motion events:</strong> <span id="motionEvents">0</span></p>
                <p><strong>Behaviour profile:</strong></p>
                <div class="codebox" id="behaviorProfile">No behavioural pattern inferred yet</div>
            </div>

            <div class="card">
                <h2>Decoded Fake Camera Payload</h2>
                <p class="muted">
                    This shows what an attacker could reconstruct from the captured payload.
                </p>
                <div class="codebox" id="decodedFrame">No payload decoded yet</div>
            </div>

            <div class="card">
                <h2>Export</h2>
                <p><a href="/export" target="_blank">Open JSON export</a></p>
            </div>
        </div>
    </div>
</div>

<script>
async function refreshState() {
    try {
        const res = await fetch('/api/state');
        const data = await res.json();

        document.getElementById('runStatus').textContent =
            data.running ? 'Simulation running / server active' : 'Simulation finished / server active';

        const summary = data.summary;
        document.getElementById('recordsCaptured').textContent = summary.records;
        document.getElementById('uniquePeople').textContent = summary.unique_people;
        document.getElementById('mostSeenPerson').textContent = summary.most_seen_person;
        document.getElementById('mostCommonRoom').textContent = summary.most_common_room;
        document.getElementById('motionEvents').textContent = summary.motion_events;
        document.getElementById('behaviorProfile').textContent = summary.behavior_profile;
        document.getElementById('decodedFrame').textContent = summary.latest_decoded_frame;

        const riskEl = document.getElementById('riskLevel');
        riskEl.textContent = summary.risk_level;
        riskEl.className = '';
        if (summary.risk_level === 'HIGH') riskEl.classList.add('risk-high');
        else if (summary.risk_level === 'MEDIUM') riskEl.classList.add('risk-medium');
        else riskEl.classList.add('risk-low');

        const body = document.getElementById('recordsBody');
        if (!data.records.length) {
            body.innerHTML = '<tr><td colspan="7">Waiting for leaked records...</td></tr>';
        } else {
            body.innerHTML = data.records.map((r, i) => `
                <tr>
                    <td>${i + 1}</td>
                    <td>${r.timestamp ?? ''}</td>
                    <td>${r.name ?? ''}</td>
                    <td>${r.room ?? ''}</td>
                    <td>${r.motion_detected ?? ''}</td>
                    <td>${r.heart_rate ?? ''}</td>
                    <td>${r.wifi_ssid ?? ''}</td>
                </tr>
            `).join('');
        }

        const timeline = document.getElementById('timelineBox');
        timeline.textContent = data.timeline.length
            ? data.timeline.join('\\n')
            : 'Waiting for events...';
        timeline.scrollTop = timeline.scrollHeight;
    } catch (err) {
        document.getElementById('runStatus').textContent = 'Unable to load dashboard state';
    }
}

refreshState();
setInterval(refreshState, 1000);
</script>
</body>
</html>
        """

    def log_message(self, format: str, *args) -> None:
        return


def start_server() -> None:
    server = HTTPServer((HOST, PORT), PrivacyLeakHandler)
    print(f"[INFO] Dashboard running at http://{HOST}:{PORT}")
    server.serve_forever()


def send_unencrypted_record(record: SyntheticUserRecord) -> None:
    url = f"http://{HOST}:{PORT}/collect"
    payload = json.dumps(asdict(record)).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=5) as response:
        _ = response.read().decode("utf-8")


def simulate_iot_device(run_seconds: int, interval_seconds: int) -> None:
    log_event("IoT device started normal monitoring operation")
    print("[INFO] Starting IoT device simulation...")

    end_time = time.time() + run_seconds

    while time.time() < end_time:
        record = make_synthetic_record()
        try:
            log_event(f"Device transmitted plaintext data for {record.name}")
            send_unencrypted_record(record)
            print(f"[DEVICE] Sent record for {record.name}")
        except Exception as exc:
            print(f"[ERROR] Failed to send record: {exc}")
            log_event(f"Transmission error: {exc}")

        time.sleep(interval_seconds)

    print("[INFO] Simulation finished.")
    log_event("Simulation finished sending data, exposed records remain viewable")
    global SIMULATION_RUNNING
    SIMULATION_RUNNING = False


def main() -> None:
    server_thread = threading.Thread(target=start_server, daemon=True)
    server_thread.start()

    time.sleep(1)

    simulate_iot_device(
        run_seconds=RUN_DURATION_SECONDS,
        interval_seconds=SEND_INTERVAL_SECONDS,
    )

    print(f"\n[INFO] Open: http://{HOST}:{PORT}")
    print("[INFO] Press Ctrl+C to stop the server when done recording your video.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[INFO] Stopped.")


if __name__ == "__main__":
    main()