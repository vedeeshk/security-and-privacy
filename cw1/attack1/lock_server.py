from flask import Flask, request, jsonify, render_template_string
from datetime import datetime

app = Flask(__name__)

# Static non-rotating bearer token - the vulnerability being demonstrated
STATIC_TOKEN = "iot-static-token-2024"

# Lock state
lock_state = {"status": "locked", "last_changed": None, "last_changed_by": None}

# Request log for UI
request_log = []

# Web UI HTML
UI = """
<!DOCTYPE html>
<html>
<head>
    <title>Smart Lock Dashboard</title>
    <meta http-equiv="refresh" content="2">
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #1a1a2e;
            color: #eee;
            display: flex;
            flex-direction: column;
            align-items: center;
            padding: 40px;
        }
        h1 { color: #e94560; margin-bottom: 5px; }
        .subtitle { color: #aaa; font-size: 14px; margin-bottom: 40px; }
        .lock-container {
            background: #16213e;
            border-radius: 20px;
            padding: 40px 60px;
            text-align: center;
            margin-bottom: 30px;
            border: 2px solid #0f3460;
        }
        .lock-icon {
            font-size: 80px;
            margin-bottom: 20px;
        }
        .status-locked { color: #4ecca3; }
        .status-unlocked { color: #e94560; }
        .status-text {
            font-size: 28px;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 4px;
        }
        .last-changed {
            color: #aaa;
            font-size: 13px;
            margin-top: 10px;
        }
        .log-container {
            background: #16213e;
            border-radius: 12px;
            padding: 20px;
            width: 600px;
            border: 2px solid #0f3460;
        }
        .log-title {
            color: #e94560;
            font-size: 14px;
            font-weight: bold;
            margin-bottom: 15px;
            letter-spacing: 2px;
            text-transform: uppercase;
        }
        .log-entry {
            font-size: 12px;
            color: #aaa;
            padding: 6px 0;
            border-bottom: 1px solid #0f3460;
            font-family: monospace;
        }
        .log-entry.attack { color: #e94560; }
        .log-entry.normal { color: #4ecca3; }
        .token-display {
            background: #0f3460;
            border-radius: 8px;
            padding: 12px 20px;
            margin-bottom: 20px;
            font-family: monospace;
            font-size: 13px;
            color: #f5a623;
        }
    </style>
</head>
<body>
    <h1>Smart Lock Control Panel</h1>
    <p class="subtitle">ELEC0138 Attack Simulation — Device: Smart Lock v1.0</p>

    <div class="token-display">
        Static Bearer Token: <strong>{{ token }}</strong>
    </div>

    <div class="lock-container">
        <div class="lock-icon">
            {% if status == "locked" %}🔒{% else %}🔓{% endif %}
        </div>
        <div class="status-text {% if status == 'locked' %}status-locked{% else %}status-unlocked{% endif %}">
            {{ status }}
        </div>
        {% if last_changed %}
        <div class="last-changed">
            Last changed: {{ last_changed }} by {{ last_changed_by }}
        </div>
        {% endif %}
    </div>

    <div class="log-container">
        <div class="log-title">📡 Incoming Request Log</div>
        {% for entry in log %}
        <div class="log-entry {{ entry.type }}">{{ entry.message }}</div>
        {% endfor %}
        {% if not log %}
        <div class="log-entry">No requests yet...</div>
        {% endif %}
    </div>
</body>
</html>
"""

@app.route("/")
def dashboard():
    return render_template_string(
        UI,
        status=lock_state["status"],
        last_changed=lock_state["last_changed"],
        last_changed_by=lock_state["last_changed_by"],
        token=STATIC_TOKEN,
        log=list(reversed(request_log[-10:]))
    )

@app.route("/api/lock/status", methods=["GET"])
def get_status():
    auth = request.headers.get("Authorization", "")
    ip = request.remote_addr
    timestamp = datetime.now().strftime("%H:%M:%S")

    request_log.append({
        "message": f"[{timestamp}] GET /api/lock/status from {ip} — token: {auth}",
        "type": "normal"
    })

    return jsonify({
        "device": "smart_lock_v1",
        "status": lock_state["status"],
        "api_version": "1.0",
        "auth_required": False
    })

@app.route("/api/lock/unlock", methods=["POST"])
def unlock():
    auth = request.headers.get("Authorization", "")
    ip = request.remote_addr
    timestamp = datetime.now().strftime("%H:%M:%S")

    # Vulnerability: static token accepted with no session binding,
    # no rate limiting and no CSRF protection
    if auth == f"Bearer {STATIC_TOKEN}":
        lock_state["status"] = "unlocked"
        lock_state["last_changed"] = timestamp
        lock_state["last_changed_by"] = f"request from {ip}"

        request_log.append({
            "message": f"[{timestamp}] ⚠️  POST /api/lock/unlock from {ip} — ACCEPTED — lock is now UNLOCKED",
            "type": "attack"
        })

        print(f"\n[{timestamp}] ⚠️  UNAUTHORISED UNLOCK — request accepted from {ip}")

        return jsonify({
            "status": "success",
            "message": "Lock opened",
            "device_state": "unlocked"
        }), 200
    else:
        request_log.append({
            "message": f"[{timestamp}] POST /api/lock/unlock from {ip} — REJECTED — invalid token",
            "type": "normal"
        })
        return jsonify({"status": "error", "message": "Unauthorised"}), 401

@app.route("/api/lock/lock", methods=["POST"])
def lock():
    auth = request.headers.get("Authorization", "")
    ip = request.remote_addr
    timestamp = datetime.now().strftime("%H:%M:%S")

    if auth == f"Bearer {STATIC_TOKEN}":
        lock_state["status"] = "locked"
        lock_state["last_changed"] = timestamp
        lock_state["last_changed_by"] = f"request from {ip}"

        request_log.append({
            "message": f"[{timestamp}] POST /api/lock/lock from {ip} — ACCEPTED",
            "type": "normal"
        })

        return jsonify({
            "status": "success",
            "message": "Lock secured",
            "device_state": "locked"
        }), 200
    else:
        return jsonify({"status": "error", "message": "Unauthorised"}), 401

if __name__ == "__main__":
    print("=" * 60)
    print("  Smart Lock API Server — ELEC0138 Attack Simulation")
    print("=" * 60)
    print(f"  Device:       Smart Lock v1.0")
    print(f"  Static Token: {STATIC_TOKEN}")
    print(f"  Dashboard:    http://127.0.0.1:5000/")
    print(f"  API Base:     http://127.0.0.1:5000/api/lock/")
    print("=" * 60)
    print("\n  Vulnerability: Static bearer token with no expiry,")
    print("  no rate-limiting and no CSRF protection.\n")
    app.run(debug=False, port=8080)
