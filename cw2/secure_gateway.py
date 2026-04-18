import hmac
import hashlib
import json
import time
from collections import deque, defaultdict
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# Demo credentials
VALID_TOKEN = "iot-static-token-2024"
SHARED_SECRET = b"super-secret-hmac-key"

# Privacy / telemetry settings
PRIVACY_MODE = True

# Replay protection
USED_NONCES = set()
NONCE_QUEUE = deque(maxlen=200)

# Freshness window in seconds
MAX_TIME_SKEW = 10

# Allowed actions only
ALLOWED_ACTIONS = {
    "lock_door",
    "unlock_door",
    "light_on",
    "light_off",
    "alarm_arm",
    "alarm_disarm",
}

# Rate limiting / anomaly detection
RATE_LIMIT_WINDOW = 10
RATE_LIMIT_MAX_REQUESTS = 5
BLOCK_DURATION = 30

REQUEST_HISTORY = defaultdict(deque)
BLOCKED_IPS = {}

FAILED_ATTEMPT_WINDOW = 15
FAILED_ATTEMPT_THRESHOLD = 3
FAILED_ATTEMPTS = defaultdict(deque)

# Smart home state
device_state = {
    "door": "locked",
    "light": "off",
    "alarm": "armed",
    "last_changed": None,
    "last_changed_by": None
}

request_log = []

UI = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Smart Home Security Gateway</title>
    <meta http-equiv="refresh" content="3">
    <style>
        :root {
            --bg: #050505;
            --panel: #0a0a0a;
            --border: rgba(255,255,255,0.08);
            --text: #f5f5f5;
            --muted: #a3a3a3;
            --muted-2: #7a7a7a;
            --success: #4ade80;
            --danger: #f87171;
            --warn: #fbbf24;
            --accent: #38bdf8;
            --shadow: 0 10px 30px rgba(0,0,0,0.22);
        }

        * { box-sizing: border-box; }

        html, body {
            margin: 0;
            padding: 0;
            background: var(--bg);
            color: var(--text);
            font-family: Inter, Arial, sans-serif;
        }

        .page {
            max-width: 1120px;
            margin: 0 auto;
            padding: 28px 24px 48px;
        }

        .nav {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 10px 0 28px;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
            font-weight: 600;
            font-size: 1rem;
        }

        .brand-dot {
            width: 18px;
            height: 18px;
            border-radius: 999px;
            background: linear-gradient(135deg, #38bdf8, #14b8a6);
        }

        .nav-links {
            display: flex;
            gap: 28px;
            color: var(--muted);
            font-size: 0.95rem;
        }

        .shell {
            border: 1px solid var(--border);
            border-radius: 28px;
            background: linear-gradient(180deg, rgba(255,255,255,0.015), rgba(255,255,255,0.005));
            box-shadow: var(--shadow);
            padding: 42px;
        }

        .hero h1 {
            margin: 0 0 12px;
            font-size: 3.15rem;
            line-height: 1.05;
            letter-spacing: -0.05em;
            font-weight: 700;
            max-width: 780px;
        }

        .hero p {
            margin: 0;
            max-width: 560px;
            font-size: 1rem;
            line-height: 1.6;
            color: var(--muted);
        }

        .hero-actions {
            display: flex;
            flex-wrap: wrap;
            gap: 28px;
            margin-top: 28px;
            margin-bottom: 30px;
            color: var(--text);
            font-size: 0.95rem;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 16px;
            margin-top: 8px;
        }

        .mini-card {
            background: rgba(255,255,255,0.02);
            border: 1px solid var(--border);
            border-radius: 18px;
            padding: 20px;
        }

        .mini-top {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 16px;
        }

        .icon-wrap {
            width: 34px;
            height: 34px;
            border-radius: 10px;
            background: #161616;
            border: 1px solid rgba(255,255,255,0.06);
            display: flex;
            align-items: center;
            justify-content: center;
            color: #f3f4f6;
            font-size: 0.95rem;
        }

        .mini-title {
            font-size: 1.02rem;
            font-weight: 600;
        }

        .mini-card p {
            margin: 0;
            color: var(--muted);
            font-size: 0.93rem;
            line-height: 1.55;
        }

        .state-list {
            display: flex;
            flex-direction: column;
            gap: 8px;
            margin-top: 12px;
            font-size: 0.95rem;
        }

        .state-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding-bottom: 6px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
        }

        .value-good { color: var(--success); font-weight: 600; text-transform: uppercase; }
        .value-bad { color: var(--danger); font-weight: 600; text-transform: uppercase; }
        .value-mid { color: var(--accent); font-weight: 600; text-transform: uppercase; }

        .muted-small {
            margin-top: 10px;
            color: var(--muted-2);
            font-size: 0.84rem;
            line-height: 1.5;
        }

        .log-section {
            margin-top: 28px;
            border-top: 1px solid rgba(255,255,255,0.06);
            padding-top: 22px;
        }

        .log-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 16px;
        }

        .log-header h2 {
            margin: 0;
            font-size: 1rem;
            font-weight: 600;
        }

        .log-sub {
            color: var(--muted-2);
            font-size: 0.88rem;
        }

        .log-wrap {
            display: flex;
            flex-direction: column;
            gap: 10px;
            max-height: 320px;
            overflow-y: auto;
            padding-right: 4px;
        }

        .log-entry {
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 12px 14px;
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: 0.84rem;
            line-height: 1.5;
            background: rgba(255,255,255,0.015);
        }

        .log-entry.ok {
            color: #dcfce7;
            border-left: 3px solid var(--success);
        }

        .log-entry.bad {
            color: #fee2e2;
            border-left: 3px solid var(--danger);
        }

        .log-entry.alert {
            color: #fde68a;
            border-left: 3px solid var(--warn);
        }

        .empty {
            color: var(--muted);
            font-size: 0.94rem;
            padding: 10px 0;
        }

        .footer {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 16px;
            color: var(--muted-2);
            font-size: 0.9rem;
            margin-top: 26px;
        }

        .footer-links {
            display: flex;
            gap: 22px;
        }

        @media (max-width: 980px) {
            .hero h1 { font-size: 2.4rem; }
            .grid { grid-template-columns: 1fr 1fr; }
        }

        @media (max-width: 900px) {
            .nav { flex-direction: column; align-items: flex-start; gap: 14px; }
            .footer { flex-direction: column; align-items: flex-start; }
            .shell { padding: 28px; }
        }

        @media (max-width: 640px) {
            .grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <div class="page">
        <div class="nav">
            <div class="brand">
                <div class="brand-dot"></div>
                <span>Smart Home Security Gateway</span>
            </div>
            <div class="nav-links">
                <span>Overview</span>
                <span>Prototype</span>
                <span>Logs</span>
            </div>
        </div>

        <div class="shell">
            <div class="hero">
                <h1>Smart Home Security Gateway</h1>
                <p>Prototype gateway for defended smart-home control with authenticated requests, privacy-aware monitoring, and constrained safe actions.</p>

                <div class="hero-actions">
                    <div>Signed requests</div>
                    <div>Replay protection</div>
                    <div>Rate limiting</div>
                    <div>Minimal telemetry</div>
                </div>
            </div>

            <div class="grid">
                <div class="mini-card">
                    <div class="mini-top">
                        <div class="icon-wrap">🏠</div>
                        <div class="mini-title">Device State</div>
                    </div>

                    <div class="state-list">
                        <div class="state-item">
                            <span>Door</span>
                            <span class="{% if door == 'locked' %}value-good{% else %}value-bad{% endif %}">{{ door }}</span>
                        </div>
                        <div class="state-item">
                            <span>Light</span>
                            <span class="{% if light == 'on' %}value-mid{% else %}value-good{% endif %}">{{ light }}</span>
                        </div>
                        <div class="state-item">
                            <span>Alarm</span>
                            <span class="{% if alarm == 'armed' %}value-good{% else %}value-bad{% endif %}">{{ alarm }}</span>
                        </div>
                    </div>

                    <div class="muted-small">
                        Last changed:
                        {{ last_changed if last_changed else "Not yet changed" }}
                        by {{ last_changed_by if last_changed_by else "N/A" }}
                    </div>
                </div>

                <div class="mini-card">
                    <div class="mini-top">
                        <div class="icon-wrap">✓</div>
                        <div class="mini-title">Security Controls</div>
                    </div>
                    <p>TLS, token validation, HMAC signatures, nonce checks, timestamp freshness, and constrained actions.</p>
                </div>

                <div class="mini-card">
                    <div class="mini-top">
                        <div class="icon-wrap">⚠</div>
                        <div class="mini-title">Monitoring</div>
                    </div>
                    <p>Sliding-window rate limiting, repeated-failure alerts, and privacy-aware event logging.</p>
                </div>

                <div class="mini-card">
                    <div class="mini-top">
                        <div class="icon-wrap">i</div>
                        <div class="mini-title">Threat Coverage</div>
                    </div>
                    <p>MITM-enabled replay, request tampering, command injection, and abusive request flooding.</p>
                </div>
            </div>

            <div class="log-section">
                <div class="log-header">
                    <h2>Gateway Log</h2>
                    <div class="log-sub">Accepted, rejected, and alerted requests</div>
                </div>

                <div class="log-wrap">
                    {% for entry in log %}
                        <div class="log-entry {{ entry.type }}">{{ entry.message }}</div>
                    {% endfor %}
                    {% if not log %}
                        <div class="empty">No requests processed yet.</div>
                    {% endif %}
                </div>
            </div>
        </div>

        <div class="footer">
            <div>© 2026 Smart Home Security Gateway.</div>
            <div class="footer-links">
                <span>GitHub</span>
                <span>Demo</span>
            </div>
        </div>
    </div>
</body>
</html>
"""

def mask_ip(ip):
    if not ip or ip == "unknown":
        return "unknown"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.x.x"
    return "masked-client"

def log_event(message, event_type="ok"):
    timestamp = time.strftime("%H:%M:%S")
    request_log.append({
        "message": f"[{timestamp}] {message}",
        "type": event_type
    })
    if len(request_log) > 80:
        request_log.pop(0)

def canonical_message(token, timestamp, nonce, body):
    body_json = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return f"{token}|{timestamp}|{nonce}|{body_json}".encode()

def verify_signature(token, timestamp, nonce, body, signature):
    message = canonical_message(token, timestamp, nonce, body)
    expected = hmac.new(SHARED_SECRET, message, hashlib.sha3_256).hexdigest()
    return hmac.compare_digest(expected, signature)

def mark_nonce_used(nonce):
    USED_NONCES.add(nonce)
    NONCE_QUEUE.append(nonce)
    while len(USED_NONCES) > NONCE_QUEUE.maxlen:
        oldest = NONCE_QUEUE.popleft()
        USED_NONCES.discard(oldest)

def cleanup_request_history(ip, now):
    window = REQUEST_HISTORY[ip]
    while window and now - window[0] > RATE_LIMIT_WINDOW:
        window.popleft()

def cleanup_failed_attempts(ip, now):
    window = FAILED_ATTEMPTS[ip]
    while window and now - window[0] > FAILED_ATTEMPT_WINDOW:
        window.popleft()

def is_ip_blocked(ip, now):
    unblock_time = BLOCKED_IPS.get(ip)
    if unblock_time is None:
        return False
    if now >= unblock_time:
        del BLOCKED_IPS[ip]
        log_event(f"Rate-limit block expired for {mask_ip(ip)}", "alert")
        return False
    return True

def apply_rate_limit(ip, now):
    if is_ip_blocked(ip, now):
        remaining = int(BLOCKED_IPS[ip] - now)
        return False, remaining

    cleanup_request_history(ip, now)
    REQUEST_HISTORY[ip].append(now)

    if len(REQUEST_HISTORY[ip]) > RATE_LIMIT_MAX_REQUESTS:
        BLOCKED_IPS[ip] = now + BLOCK_DURATION
        log_event(
            f"ALERT: {mask_ip(ip)} blocked for {BLOCK_DURATION}s due to excessive requests",
            "alert"
        )
        return False, BLOCK_DURATION

    return True, 0

def register_failed_attempt(ip, reason):
    now = time.time()
    cleanup_failed_attempts(ip, now)
    FAILED_ATTEMPTS[ip].append(now)

    masked = mask_ip(ip)
    log_event(f"Rejected request from {masked}: {reason}", "bad")

    if len(FAILED_ATTEMPTS[ip]) >= FAILED_ATTEMPT_THRESHOLD:
        log_event(f"ALERT: repeated failed requests detected from {masked}", "alert")

def apply_action(action):
    if action == "lock_door":
        device_state["door"] = "locked"
    elif action == "unlock_door":
        device_state["door"] = "unlocked"
    elif action == "light_on":
        device_state["light"] = "on"
    elif action == "light_off":
        device_state["light"] = "off"
    elif action == "alarm_arm":
        device_state["alarm"] = "armed"
    elif action == "alarm_disarm":
        device_state["alarm"] = "disarmed"

def action_result_message(action):
    mapping = {
        "lock_door": "Door locked",
        "unlock_door": "Door unlocked",
        "light_on": "Light switched on",
        "light_off": "Light switched off",
        "alarm_arm": "Alarm armed",
        "alarm_disarm": "Alarm disarmed",
    }
    return mapping.get(action, "Action applied")

def log_success(ip, action):
    masked = mask_ip(ip)
    if PRIVACY_MODE:
        log_event(f"Accepted valid request from {masked}: action={action}", "ok")
    else:
        log_event(f"Accepted valid request from {masked}: action={action} via secure gateway", "ok")

@app.route("/")
def dashboard():
    return render_template_string(
        UI,
        door=device_state["door"],
        light=device_state["light"],
        alarm=device_state["alarm"],
        last_changed=device_state["last_changed"],
        last_changed_by=device_state["last_changed_by"],
        log=list(reversed(request_log[-25:]))
    )

@app.route("/secure/status", methods=["GET"])
def status():
    return jsonify(device_state), 200

@app.route("/secure/control", methods=["POST"])
def secure_control():
    ip = request.remote_addr or "unknown"
    now = time.time()

    allowed, block_remaining = apply_rate_limit(ip, now)
    if not allowed:
        log_event(
            f"Rejected request from {mask_ip(ip)}: rate limit active ({block_remaining}s remaining)",
            "alert"
        )
        return jsonify({
            "status": "error",
            "message": f"Rate limit exceeded. Retry in {block_remaining}s"
        }), 429

    auth = request.headers.get("Authorization", "")
    signature = request.headers.get("X-Signature", "")
    timestamp_header = request.headers.get("X-Timestamp", "")
    nonce = request.headers.get("X-Nonce", "")

    data = request.get_json(silent=True) or {}
    action = data.get("action", "")

    if auth != f"Bearer {VALID_TOKEN}":
        register_failed_attempt(ip, "invalid token")
        return jsonify({"status": "error", "message": "Invalid token"}), 401

    try:
        timestamp_value = int(timestamp_header)
    except ValueError:
        register_failed_attempt(ip, "invalid timestamp format")
        return jsonify({"status": "error", "message": "Invalid timestamp"}), 400

    current_time = int(time.time())
    if abs(current_time - timestamp_value) > MAX_TIME_SKEW:
        register_failed_attempt(ip, "stale or future timestamp")
        return jsonify({"status": "error", "message": "Request expired"}), 401

    if nonce in USED_NONCES:
        register_failed_attempt(ip, "replayed nonce detected")
        return jsonify({"status": "error", "message": "Replay detected"}), 401

    if not verify_signature(VALID_TOKEN, timestamp_value, nonce, data, signature):
        register_failed_attempt(ip, "HMAC signature verification failed")
        return jsonify({"status": "error", "message": "Invalid signature"}), 401

    if action not in ALLOWED_ACTIONS:
        register_failed_attempt(ip, f"disallowed action '{action}'")
        return jsonify({"status": "error", "message": "Invalid action"}), 400

    mark_nonce_used(nonce)

    apply_action(action)
    device_state["last_changed"] = time.strftime("%H:%M:%S")
    device_state["last_changed_by"] = "secure gateway"

    log_success(ip, action)

    return jsonify({
        "status": "success",
        "message": action_result_message(action),
        "device_state": {
            "door": device_state["door"],
            "light": device_state["light"],
            "alarm": device_state["alarm"],
        }
    }), 200

if __name__ == "__main__":
    print("=" * 70)
    print("Smart Home Security Gateway")
    print("HTTPS dashboard: https://127.0.0.1:8443/")
    print("Secure API:      https://127.0.0.1:8443/secure/control")
    print("TLS mode:        Explicit self-signed certificate")
    print(f"Privacy mode:    {'ON' if PRIVACY_MODE else 'OFF'}")
    print("=" * 70)

    app.run(
        host="127.0.0.1",
        port=8443,
        ssl_context=("cert.pem", "key.pem"),
        debug=False
    )