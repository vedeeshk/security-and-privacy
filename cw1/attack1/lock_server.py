"""
lock_server.py
==============
Mock smart lock API server for ELEC0138 Attack 1 simulation.

Simulates a consumer IoT smart lock exposing an HTTP control interface
protected only by a static non-rotating bearer token -- the vulnerability
under demonstration. Serves a live web dashboard showing lock state and
an incoming request log.

Usage:
    python lock_server.py

Endpoints:
    GET  /                 Live dashboard
    GET  /api/lock/status  Returns current lock state (unauthenticated)
    POST /api/lock/unlock  Unlocks device (static token accepted)
    POST /api/lock/lock    Locks device   (static token accepted)

Dependencies:
    flask
"""

from datetime import datetime

from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

STATIC_TOKEN = "iot-static-token-2024"
MAX_LOG_ENTRIES = 10

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------

lock_state: dict = {
    "status": "locked",
    "last_changed": None,
    "last_changed_by": None,
}

request_log: list = []

# ---------------------------------------------------------------------------
# Dashboard template
# ---------------------------------------------------------------------------

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="2">
    <title>Smart Lock — Attack Simulation</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');

        :root {
            --bg:      #0d0d0d;
            --surface: #141414;
            --border:  #1f1f1f;
            --accent:  #00ff88;
            --danger:  #ff3c3c;
            --muted:   #555;
            --text:    #e0e0e0;
            --token:   #f0a500;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            background: var(--bg);
            color: var(--text);
            font-family: 'Rajdhani', sans-serif;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            padding: 48px 24px;
            gap: 24px;
        }

        header { text-align: center; }

        header h1 {
            font-size: 1.3rem;
            font-weight: 600;
            letter-spacing: 0.25em;
            text-transform: uppercase;
            color: var(--muted);
        }

        header p {
            font-family: 'Share Tech Mono', monospace;
            font-size: 0.75rem;
            color: var(--muted);
            margin-top: 4px;
        }

        .token-bar {
            font-family: 'Share Tech Mono', monospace;
            font-size: 0.8rem;
            background: var(--surface);
            border: 1px solid var(--border);
            border-left: 3px solid var(--token);
            padding: 10px 20px;
            color: var(--token);
            width: 100%;
            max-width: 560px;
        }

        .token-bar span { color: var(--muted); }

        .lock-card {
            background: var(--surface);
            border: 1px solid var(--border);
            width: 100%;
            max-width: 560px;
            padding: 40px;
            text-align: center;
        }

        .lock-icon { font-size: 72px; line-height: 1; margin-bottom: 16px; }

        .lock-status {
            font-size: 2rem;
            font-weight: 700;
            letter-spacing: 0.3em;
            text-transform: uppercase;
        }

        .lock-status.locked   { color: var(--accent); }
        .lock-status.unlocked { color: var(--danger); }

        .lock-meta {
            font-family: 'Share Tech Mono', monospace;
            font-size: 0.72rem;
            color: var(--muted);
            margin-top: 10px;
        }

        .log-card {
            background: var(--surface);
            border: 1px solid var(--border);
            width: 100%;
            max-width: 560px;
            padding: 20px;
        }

        .log-card h2 {
            font-size: 0.7rem;
            letter-spacing: 0.2em;
            text-transform: uppercase;
            color: var(--muted);
            margin-bottom: 14px;
        }

        .log-entry {
            font-family: 'Share Tech Mono', monospace;
            font-size: 0.7rem;
            padding: 6px 0;
            border-bottom: 1px solid var(--border);
            word-break: break-all;
        }

        .log-entry.attack { color: var(--danger); }
        .log-entry.normal { color: var(--accent); }
        .log-entry.empty  { color: var(--muted); font-style: italic; }
    </style>
</head>
<body>
    <header>
        <h1>Smart Lock Control Panel</h1>
        <p>ELEC0138 &mdash; Attack 1: Unauthorised API Access &mdash; Device: smart_lock_v1</p>
    </header>

    <div class="token-bar">
        <span>static bearer token &rarr; </span>{{ token }}
    </div>

    <div class="lock-card">
        <div class="lock-icon">
            {% if status == "locked" %}🔒{% else %}🔓{% endif %}
        </div>
        <div class="lock-status {{ status }}">{{ status }}</div>
        {% if last_changed %}
        <p class="lock-meta">
            last changed {{ last_changed }} &mdash; {{ last_changed_by }}
        </p>
        {% endif %}
    </div>

    <div class="log-card">
        <h2>Incoming Request Log</h2>
        {% for entry in log %}
        <div class="log-entry {{ entry.type }}">{{ entry.message }}</div>
        {% endfor %}
        {% if not log %}
        <div class="log-entry empty">no requests yet</div>
        {% endif %}
    </div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _timestamp() -> str:
    """Return the current time formatted as HH:MM:SS."""
    return datetime.now().strftime("%H:%M:%S")


def _is_authorised(auth_header: str) -> bool:
    """Return True if the Authorization header matches the static token."""
    return auth_header == f"Bearer {STATIC_TOKEN}"


def _log(message: str, entry_type: str = "normal") -> None:
    """
    Append an entry to the in-memory request log.

    Trims the log to 2 * MAX_LOG_ENTRIES to avoid unbounded growth
    while keeping a comfortable buffer for the dashboard display.
    """
    request_log.append({"message": message, "type": entry_type})
    if len(request_log) > MAX_LOG_ENTRIES * 2:
        del request_log[:-MAX_LOG_ENTRIES]


def _set_lock(status: str, ip: str) -> None:
    """Update the shared lock state dict."""
    lock_state["status"] = status
    lock_state["last_changed"] = _timestamp()
    lock_state["last_changed_by"] = f"request from {ip}"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def dashboard():
    """Render the live lock status dashboard (auto-refreshes every 2 s)."""
    return render_template_string(
        DASHBOARD_HTML,
        status=lock_state["status"],
        last_changed=lock_state["last_changed"],
        last_changed_by=lock_state["last_changed_by"],
        token=STATIC_TOKEN,
        log=list(reversed(request_log[-MAX_LOG_ENTRIES:])),
    )


@app.route("/api/lock/status", methods=["GET"])
def get_status():
    """
    Return current lock state without requiring authentication.

    Intentional vulnerability: unauthenticated status disclosure allows
    an attacker to confirm the device is present and infer its state
    (OWASP IoT Top 10 I2 -- Insecure Network Services).
    """
    auth = request.headers.get("Authorization", "none")
    ts = _timestamp()
    _log(f"[{ts}] GET /api/lock/status from {request.remote_addr} — token: {auth}")

    return jsonify({
        "device": "smart_lock_v1",
        "status": lock_state["status"],
        "api_version": "1.0",
        "auth_required": False,
    })


@app.route("/api/lock/unlock", methods=["POST"])
def unlock():
    """
    Unlock the device if the static bearer token is present.

    Vulnerability demonstrated: no session binding, no rate-limiting,
    and no CSRF protection mean a replayed token obtained via MitM
    interception is sufficient for full device control
    (OWASP IoT Top 10 I1 -- Weak/Hardcoded Credentials).
    """
    auth = request.headers.get("Authorization", "")
    ts = _timestamp()
    ip = request.remote_addr

    if _is_authorised(auth):
        _set_lock("unlocked", ip)
        msg = f"[{ts}] POST /api/lock/unlock from {ip} — ACCEPTED — lock UNLOCKED"
        _log(msg, entry_type="attack")
        print(f"\n[{ts}] UNAUTHORISED UNLOCK accepted from {ip}")
        return jsonify({
            "status": "success",
            "message": "Lock opened",
            "device_state": "unlocked",
        }), 200

    _log(f"[{ts}] POST /api/lock/unlock from {ip} — REJECTED — invalid token")
    return jsonify({"status": "error", "message": "Unauthorised"}), 401


@app.route("/api/lock/lock", methods=["POST"])
def lock():
    """Lock the device. Requires valid static bearer token."""
    auth = request.headers.get("Authorization", "")
    ts = _timestamp()
    ip = request.remote_addr

    if _is_authorised(auth):
        _set_lock("locked", ip)
        _log(f"[{ts}] POST /api/lock/lock from {ip} — ACCEPTED")
        return jsonify({
            "status": "success",
            "message": "Lock secured",
            "device_state": "locked",
        }), 200

    return jsonify({"status": "error", "message": "Unauthorised"}), 401


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    separator = "=" * 56
    print(separator)
    print("  Smart Lock API Server  —  ELEC0138 Attack Simulation")
    print(separator)
    print(f"  Static token : {STATIC_TOKEN}")
    print(f"  Dashboard    : http://127.0.0.1:8080/")
    print(f"  API base     : http://127.0.0.1:8080/api/lock/")
    print(separator)
    print("  Vulnerability: static token, no expiry, no rate-limit,")
    print("  no CSRF protection, no session binding.\n")
    app.run(debug=False, port=8080)