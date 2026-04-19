"""
Safe localhost-only command injection simulation for coursework.

Run on Windows with:
python command_injection_demo.py

What it demonstrates:
- A fake IoT API accepts user input
- In vulnerable mode, input is not validated
- Special separators allow injected fake commands to run
- A dashboard shows the impact on the smart-home system
- Secure mode demonstrates input validation blocking the attack

Safety:
- Localhost only
- No real shell commands are executed
- No external devices or networks are touched
- Uses a fake command interpreter only
"""

from __future__ import annotations

import html
import json
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


HOST = "127.0.0.1"
PORT = 8000


DEVICE_STATE: dict[str, Any] = {
    "light": "OFF",
    "door": "LOCKED",
    "alarm": "ARMED",
    "camera": "ON",
    "heating": 20,
    "speaker": "IDLE",
}

ATTACK_TIMELINE: list[str] = []
EXECUTION_LOG: list[str] = []
VULNERABLE_MODE = True


def now() -> str:
    return time.strftime("%H:%M:%S")


def log_event(message: str) -> None:
    ATTACK_TIMELINE.append(f"[{now()}] {message}")
    if len(ATTACK_TIMELINE) > 100:
        ATTACK_TIMELINE.pop(0)


def log_exec(message: str) -> None:
    EXECUTION_LOG.append(f"[{now()}] {message}")
    if len(EXECUTION_LOG) > 100:
        EXECUTION_LOG.pop(0)


def reset_state() -> None:
    DEVICE_STATE.update({
        "light": "OFF",
        "door": "LOCKED",
        "alarm": "ARMED",
        "camera": "ON",
        "heating": 20,
        "speaker": "IDLE",
    })
    ATTACK_TIMELINE.clear()
    EXECUTION_LOG.clear()
    log_event("System reset to safe default state")


def secure_validate(user_input: str) -> bool:
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_ =")
    return all(ch in allowed for ch in user_input)


def fake_execute_single_command(command: str) -> str:
    """
    Fake command interpreter.
    This does NOT execute OS commands.
    It only changes the demo's in-memory device state.
    """
    command = command.strip()
    if not command:
        return "Ignored empty command"

    upper = command.upper()

    if upper == "LIGHT ON":
        DEVICE_STATE["light"] = "ON"
        return "Light turned ON"

    if upper == "LIGHT OFF":
        DEVICE_STATE["light"] = "OFF"
        return "Light turned OFF"

    if upper == "UNLOCK DOOR":
        DEVICE_STATE["door"] = "UNLOCKED"
        return "Door UNLOCKED"

    if upper == "LOCK DOOR":
        DEVICE_STATE["door"] = "LOCKED"
        return "Door LOCKED"

    if upper == "DISABLE ALARM":
        DEVICE_STATE["alarm"] = "DISABLED"
        return "Alarm DISABLED"

    if upper == "ARM ALARM":
        DEVICE_STATE["alarm"] = "ARMED"
        return "Alarm ARMED"

    if upper == "CAMERA OFF":
        DEVICE_STATE["camera"] = "OFF"
        return "Camera turned OFF"

    if upper == "CAMERA ON":
        DEVICE_STATE["camera"] = "ON"
        return "Camera turned ON"

    if upper.startswith("SET HEATING "):
        try:
            value = int(command.split()[-1])
            DEVICE_STATE["heating"] = value
            return f"Heating set to {value}°C"
        except ValueError:
            return "Invalid heating value"

    if upper.startswith("SPEAKER SAY "):
        phrase = command[12:].strip()
        DEVICE_STATE["speaker"] = f"SAYING: {phrase}"
        return f"Speaker message set to: {phrase}"

    return f"Unknown command: {command}"


def vulnerable_process_input(user_input: str) -> list[str]:
    """
    Simulates a vulnerable command handler:
    it treats ';' as a separator and runs multiple fake commands.
    """
    log_event("Vulnerable API accepted raw user input without validation")
    segments = [part.strip() for part in user_input.split(";")]
    results = []
    for cmd in segments:
        result = fake_execute_single_command(cmd)
        log_exec(f"Executed: {cmd} -> {result}")
        results.append(result)
    return results


def secure_process_input(user_input: str) -> list[str]:
    """
    Simulates a secure handler:
    only permits a constrained character set and rejects separators.
    """
    if not secure_validate(user_input):
        log_event("Secure API blocked suspicious input")
        log_exec(f"Blocked input: {user_input}")
        return ["Blocked: input failed validation"]

    result = fake_execute_single_command(user_input.strip())
    log_exec(f"Executed safely: {user_input.strip()} -> {result}")
    return [result]


def run_demo_attack() -> None:
    """
    Sends a built-in demo payload to the API so the user can easily record it.
    """
    payload = "LIGHT ON; UNLOCK DOOR; DISABLE ALARM; CAMERA OFF; SET HEATING 30"
    encoded = urllib.parse.urlencode({"command": payload}).encode("utf-8")
    req = urllib.request.Request(
        f"http://{HOST}:{PORT}/api/device/command",
        data=encoded,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as response:
        _ = response.read().decode("utf-8")


class DemoHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, body_text: str) -> None:
        body = body_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        global VULNERABLE_MODE

        if self.path == "/":
            self._send_html(200, self.render_page())
            return

        if self.path == "/api/state":
            self._send_json(
                200,
                {
                    "device_state": DEVICE_STATE,
                    "timeline": ATTACK_TIMELINE[-30:],
                    "exec_log": EXECUTION_LOG[-30:],
                    "vulnerable_mode": VULNERABLE_MODE,
                },
            )
            return

        if self.path == "/toggle-mode":
            VULNERABLE_MODE = not VULNERABLE_MODE
            mode = "VULNERABLE" if VULNERABLE_MODE else "SECURE"
            log_event(f"System mode changed to {mode}")
            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()
            return

        if self.path == "/reset":
            reset_state()
            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()
            return

        if self.path == "/demo-attack":
            try:
                run_demo_attack()
                log_event("Built-in demo attack was sent to the API")
            except Exception as exc:
                log_event(f"Demo attack failed: {exc}")
            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/api/device/command":
            self._send_json(404, {"error": "Not found"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(content_length).decode("utf-8")
            params = urllib.parse.parse_qs(raw)
            user_input = params.get("command", [""])[0]

            log_event(f"API received user command: {user_input}")

            if VULNERABLE_MODE:
                results = vulnerable_process_input(user_input)
            else:
                results = secure_process_input(user_input)

            self._send_json(
                200,
                {
                    "mode": "VULNERABLE" if VULNERABLE_MODE else "SECURE",
                    "input": user_input,
                    "results": results,
                    "device_state": DEVICE_STATE,
                },
            )
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})

    def render_page(self) -> str:
        mode = "VULNERABLE" if VULNERABLE_MODE else "SECURE"
        mode_color = "#b91c1c" if VULNERABLE_MODE else "#15803d"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Command Injection Demo</title>
<style>
    body {{
        font-family: Arial, sans-serif;
        margin: 0;
        background: #f3f4f6;
        color: #111827;
    }}
    .wrap {{
        max-width: 1250px;
        margin: 0 auto;
        padding: 24px;
    }}
    h1 {{
        margin-top: 0;
        margin-bottom: 8px;
    }}
    .sub {{
        font-size: 18px;
        margin-bottom: 16px;
    }}
    .banner {{
        background: #fff7cc;
        border: 1px solid #f1df7a;
        border-radius: 10px;
        padding: 14px 16px;
        margin-bottom: 20px;
    }}
    .controls {{
        display: flex;
        gap: 10px;
        flex-wrap: wrap;
        margin-top: 12px;
    }}
    .btn {{
        display: inline-block;
        background: #2563eb;
        color: white;
        text-decoration: none;
        padding: 10px 14px;
        border-radius: 8px;
        font-weight: bold;
    }}
    .btn.secondary {{
        background: #4b5563;
    }}
    .btn.warn {{
        background: #b91c1c;
    }}
    .grid {{
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 20px;
    }}
    .card {{
        background: white;
        border-radius: 14px;
        padding: 18px;
        box-shadow: 0 2px 12px rgba(0,0,0,0.08);
        margin-bottom: 20px;
    }}
    .status {{
        font-size: 28px;
        font-weight: bold;
        color: {mode_color};
    }}
    .device-grid {{
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 12px;
    }}
    .tile {{
        border: 1px solid #e5e7eb;
        border-radius: 10px;
        background: #f9fafb;
        padding: 12px;
    }}
    .tile-label {{
        font-size: 12px;
        text-transform: uppercase;
        color: #6b7280;
        margin-bottom: 6px;
    }}
    .tile-value {{
        font-size: 22px;
        font-weight: bold;
    }}
    .mono {{
        background: #0f172a;
        color: #e5e7eb;
        border-radius: 10px;
        padding: 12px;
        font-family: Consolas, monospace;
        white-space: pre-wrap;
        min-height: 180px;
        max-height: 300px;
        overflow: auto;
    }}
    form {{
        display: flex;
        gap: 10px;
        flex-wrap: wrap;
        align-items: center;
    }}
    input[type="text"] {{
        flex: 1;
        min-width: 320px;
        padding: 10px;
        border-radius: 8px;
        border: 1px solid #d1d5db;
        font-size: 15px;
    }}
    button {{
        padding: 10px 14px;
        border: none;
        border-radius: 8px;
        background: #2563eb;
        color: white;
        font-weight: bold;
        cursor: pointer;
    }}
    .small {{
        color: #6b7280;
        margin-top: 10px;
    }}
</style>
</head>
<body>
<div class="wrap">
    <h1>Command Injection via Unvalidated Input</h1>
    <div class="sub">
        Safe localhost-only simulation of a vulnerable IoT API.
    </div>

    <div class="banner">
        <div><strong>Current mode:</strong> <span class="status">{mode}</span></div>
        <div>
            In vulnerable mode, the API accepts raw input and interprets multiple fake commands.
            In secure mode, suspicious input is blocked.
        </div>
        <div class="controls">
            <a class="btn warn" href="/demo-attack">Run Demo Attack</a>
            <a class="btn" href="/toggle-mode">Toggle Vulnerable/Secure Mode</a>
            <a class="btn secondary" href="/reset">Reset System</a>
        </div>
    </div>

    <div class="card">
        <h2>Manual API Input</h2>
        <form method="POST" action="/api/device/command" target="_blank">
            <input type="text" name="command" value="LIGHT ON" />
            <button type="submit">Send Command</button>
        </form>
        <div class="small">
            Try a normal command first. Then use the built-in demo attack button.
        </div>
    </div>

    <div class="grid">
        <div>
            <div class="card">
                <h2>Smart Home Device State</h2>
                <div class="device-grid">
                    <div class="tile"><div class="tile-label">Light</div><div class="tile-value" id="light">-</div></div>
                    <div class="tile"><div class="tile-label">Door</div><div class="tile-value" id="door">-</div></div>
                    <div class="tile"><div class="tile-label">Alarm</div><div class="tile-value" id="alarm">-</div></div>
                    <div class="tile"><div class="tile-label">Camera</div><div class="tile-value" id="camera">-</div></div>
                    <div class="tile"><div class="tile-label">Heating</div><div class="tile-value" id="heating">-</div></div>
                    <div class="tile"><div class="tile-label">Speaker</div><div class="tile-value" id="speaker">-</div></div>
                </div>
            </div>

            <div class="card">
                <h2>Attack Timeline</h2>
                <div class="mono" id="timeline">Waiting for events...</div>
            </div>
        </div>

        <div>
            <div class="card">
                <h2>Execution Log</h2>
                <div class="mono" id="execLog">Waiting for commands...</div>
            </div>

            <div class="card">
                <h2>Why this matters</h2>
                <div class="mono">A single API field should trigger one intended action.
If input is not validated, an attacker can append extra instructions.
That can change device state, disable protections, and affect availability and safety.</div>
            </div>
        </div>
    </div>
</div>

<script>
async function refreshState() {{
    try {{
        const res = await fetch('/api/state');
        const data = await res.json();

        document.getElementById('light').textContent = data.device_state.light;
        document.getElementById('door').textContent = data.device_state.door;
        document.getElementById('alarm').textContent = data.device_state.alarm;
        document.getElementById('camera').textContent = data.device_state.camera;
        document.getElementById('heating').textContent = data.device_state.heating + '°C';
        document.getElementById('speaker').textContent = data.device_state.speaker;

        document.getElementById('timeline').textContent =
            data.timeline.length ? data.timeline.join('\\n') : 'Waiting for events...';

        document.getElementById('execLog').textContent =
            data.exec_log.length ? data.exec_log.join('\\n') : 'Waiting for commands...';
    }} catch (err) {{
        document.getElementById('timeline').textContent = 'Unable to load state';
    }}
}}

refreshState();
setInterval(refreshState, 1000);
</script>
</body>
</html>"""

    def log_message(self, format: str, *args) -> None:
        return


def start_server() -> None:
    server = ThreadingHTTPServer((HOST, PORT), DemoHandler)
    print(f"[INFO] Dashboard running at http://{HOST}:{PORT}")
    print("[INFO] Press Ctrl+C to stop the server.")
    server.serve_forever()


def main() -> None:
    reset_state()
    log_event("IoT API started in VULNERABLE mode")
    start_server()


if __name__ == "__main__":
    main()