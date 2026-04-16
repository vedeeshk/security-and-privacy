from flask import Flask, request, render_template_string
from datetime import datetime

app = Flask(__name__)       # create web server app

VALID_TOKEN = "ABC123"      # simulates weak static token (authenticatio token)

# track lock state
lock_state = {
    "status": "locked",
    "last_changed": None,
    "last_changed_by": None
}

# request log
request_log = []

# UI
UI = """
<!DOCTYPE html>
<html>
<head>
    <title>Smart Lock Dashboard — MITM Simulation</title>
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

        h1 {
            color: #e94560;
            margin-bottom: 5px;
        }

        .subtitle {
            color: #aaa;
            font-size: 14px;
            margin-bottom: 30px;
        }

        .info-box {
            background: #0f3460;
            border-radius: 8px;
            padding: 12px 20px;
            margin-bottom: 25px;
            font-family: monospace;
            font-size: 13px;
            color: #f5a623;
        }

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
            margin-bottom: 15px;
        }

        .status-locked {
            color: #4ecca3;
        }

        .status-unlocked {
            color: #e94560;
        }

        .status-text {
            font-size: 28px;
            font-weight: bold;
            letter-spacing: 4px;
            text-transform: uppercase;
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
            width: 550px;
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

        .log-entry.attack {
            color: #e94560;
        }

        .log-entry.normal {
            color: #4ecca3;
        }
    </style>
</head>

<body>

<h1>Smart Lock Dashboard</h1>
<p class="subtitle">Attack 2 — Man-in-the-Middle Interception (ELEC0138)</p>

<div class="info-box">
    Communication: Unencrypted HTTP<br>
    Token: {{ token }}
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
    <div class="log-title">📡 MITM Traffic Log</div>

    {% for entry in log %}
        <div class="log-entry {{ entry.type }}">{{ entry.message }}</div>
    {% endfor %}

    {% if not log %}
        <div class="log-entry">No intercepted traffic yet...</div>
    {% endif %}
</div>

</body>
</html>
"""

# Dashboard
@app.route("/")
def dashboard():
    return render_template_string(
        UI,
        status=lock_state["status"],
        last_changed=lock_state["last_changed"],
        last_changed_by=lock_state["last_changed_by"],
        token=VALID_TOKEN,
        log=list(reversed(request_log[-10:]))
    )


@app.route("/unlock", methods=["POST"])     # defines API endpoint, only accepts POST requests
# Function that runs when endpoint is hit
def unlock():
    token = request.headers.get("Authorization")    # extracts token
    data = request.get_json(silent=True)
    action = data.get("action") if data else "unlock"

    timestamp = datetime.now().strftime("%H:%M:%S")
    
    # valid token
    if token == VALID_TOKEN:

        if action == "unlock":
            lock_state["status"] = "unlocked"
            log_type = "attack"   # highlight attack
        else:
            lock_state["status"] = "locked"
            log_type = "normal"

        lock_state["last_changed"] = timestamp
        lock_state["last_changed_by"] = "client"

        request_log.append({
            "message": f"[{timestamp}] {action.upper()} request executed",
            "type": log_type
        })

        return f"Door {lock_state['status'].capitalize()}"

    # ❌ Invalid token
    else:
        request_log.append({
            "message": f"[{timestamp}] INVALID TOKEN ATTEMPT",
            "type": "attack"
        })
        return "Access Denied", 403

app.run(port=5001)