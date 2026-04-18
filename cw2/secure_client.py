import hmac
import hashlib
import json
import time
import uuid
import sys
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VALID_TOKEN = "iot-static-token-2024"
SHARED_SECRET = b"super-secret-hmac-key"
URL = "https://127.0.0.1:8443/secure/control"

ALLOWED_ACTIONS = {
    "lock_door",
    "unlock_door",
    "light_on",
    "light_off",
    "alarm_arm",
    "alarm_disarm",
}

def build_signature(token, timestamp, nonce, body):
    body_json = json.dumps(body, sort_keys=True, separators=(",", ":"))
    message = f"{token}|{timestamp}|{nonce}|{body_json}".encode()
    return hmac.new(SHARED_SECRET, message, hashlib.sha3_256).hexdigest()

action = sys.argv[1] if len(sys.argv) > 1 else "unlock_door"

if action not in ALLOWED_ACTIONS:
    print("Invalid action.")
    print("Valid actions:", ", ".join(sorted(ALLOWED_ACTIONS)))
    sys.exit(1)

payload = {"action": action}
timestamp_value = int(time.time())
nonce = str(uuid.uuid4())
signature = build_signature(VALID_TOKEN, timestamp_value, nonce, payload)

headers = {
    "Authorization": f"Bearer {VALID_TOKEN}",
    "X-Timestamp": str(timestamp_value),
    "X-Nonce": nonce,
    "X-Signature": signature,
    "Content-Type": "application/json"
}

print("=" * 60)
print("Secure Client Request")
print("=" * 60)
print(f"Action:     {action}")
print(f"Timestamp:  {timestamp_value}")
print(f"Nonce:      {nonce}")
print(f"Signature:  {signature[:16]}...")

response = requests.post(URL, headers=headers, json=payload, verify=False)

print("\nResponse")
print("-" * 60)
print(f"HTTP {response.status_code}")
print(response.text)