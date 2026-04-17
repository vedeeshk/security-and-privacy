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
PRIVACY_MODE = True   # If True, minimise retained event detail

# Replay protection
USED_NONCES = set()
NONCE_QUEUE = deque(maxlen=200)

# Freshness window in seconds
MAX_TIME_SKEW = 10

# Allowed actions only
ALLOWED_ACTIONS = {"lock", "unlock"}

# Rate limiting / anomaly detection
RATE_LIMIT_WINDOW = 10
RATE_LIMIT_MAX_REQUESTS = 5
BLOCK_DURATION = 30

REQUEST_HISTORY = defaultdict(deque)   # ip -> deque[timestamps]
BLOCKED_IPS = {}                       # ip -> unblock_time

# Failed-attempt monitoring
FAILED_ATTEMPT_WINDOW = 15
FAILED_ATTEMPT_THRESHOLD = 3
FAILED_ATTEMPTS = defaultdict(deque)   # ip -> deque[timestamps]

# Device state
lock_state = {
    "status": "locked",
    "last_changed": None,
    "last_changed_by": None
}

request_log = []

UI = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Secure Smart Lock Control Gateway</title>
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
            --shadow: 0 10px 30px rgba(0,0,0,0.2);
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
            max-width: 1080px;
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
            background: linear-gradient(135deg, #2563eb, #14b8a6);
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
            font-size: 3.2rem;
            line-height: 1.05;
            letter-spacing: -0.05em;
            font-weight: 700;
            max-width: 760px;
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
            font-size: 0.9rem;
        }

        .mini-title {
            font-size: 1.05rem;
            font-weight: 600;
        }

        .mini-card p {
            margin: 0;
            color: var(--muted);
            font-size: 0.94rem;
            line-height: 1.55;
        }

        .status-value {
            margin-top: 12px;
            font-size: 1.8rem;
            font-weight: 700;
            letter-spacing: -0.04em;
        }

        .locked { color: var(--success); }
        .unlocked { color: var(--danger); }

        .muted-small {
            margin-top: 8px;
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
                <span>Secure Gateway</span>
            </div>
            <div class="nav-links">
                <span>Overview</span>
                <span>Prototype</span>
                <span>Logs</span>
            </div>
        </div>

        <div class="shell">
            <div class="hero">
                <h1>Secure Smart Lock Control Gateway</h1>
                <p>Prototype gateway for defended smart home device control with privacy-aware monitoring.</p>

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
                        <div class="icon-wrap">🔒</div>
                        <div class="mini-title">Lock Status</div>
                    </div>
                    <p>Current protected device state.</p>
                    <div class="status-value {% if status == 'locked' %}locked{% else %}unlocked{% endif %}">
                        {{ status }}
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
                    <p>TLS, token validation, HMAC signatures, nonce checks, and timestamp freshness.</p>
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
                    <p>MITM-enabled replay, tampering, command injection, and abusive request flooding.</p>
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
            <div>© 2026 Secure Smart Lock Control Gateway.</div>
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
    expected = hmac.new(SHARED_SECRET, message, hashlib.sha256).hexdigest()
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
        masked = mask_ip(ip)
        log_event(f"Rate-limit block expired for {masked}", "alert")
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
        masked = mask_ip(ip)
        log_event(
            f"ALERT: {masked} blocked for {BLOCK_DURATION}s due to excessive requests",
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
        log_event(
            f"ALERT: repeated failed requests detected from {masked}",
            "alert"
        )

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
        status=lock_state["status"],
        last_changed=lock_state["last_changed"],
        last_changed_by=lock_state["last_changed_by"],
        log=list(reversed(request_log[-25:]))
    )

@app.route("/secure/status", methods=["GET"])
def status():
    return jsonify(lock_state), 200

@app.route("/secure/control", methods=["POST"])
def secure_control():
    ip = request.remote_addr or "unknown"
    now = time.time()

    allowed, block_remaining = apply_rate_limit(ip, now)
    if not allowed:
        masked = mask_ip(ip)
        log_event(
            f"Rejected request from {masked}: rate limit active ({block_remaining}s remaining)",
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

    lock_state["status"] = "locked" if action == "lock" else "unlocked"
    lock_state["last_changed"] = time.strftime("%H:%M:%S")
    lock_state["last_changed_by"] = "secure gateway"

    log_success(ip, action)

    return jsonify({
        "status": "success",
        "message": f"Door {lock_state['status']}",
        "device_state": lock_state["status"]
    }), 200

if __name__ == "__main__":
    print("=" * 70)
    print("Secure Smart Lock Control Gateway")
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