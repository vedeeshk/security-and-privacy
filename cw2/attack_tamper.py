import hmac
import hashlib
import json
import time
import uuid
import requests

VALID_TOKEN = "iot-static-token-2024"
SHARED_SECRET = b"super-secret-hmac-key"
URL = "https://127.0.0.1:8443/secure/control"

def build_signature(token, timestamp, nonce, body):
    body_json = json.dumps(body, sort_keys=True, separators=(",", ":"))
    message = f"{token}|{timestamp}|{nonce}|{body_json}".encode()
    return hmac.new(SHARED_SECRET, message, hashlib.sha3_256).hexdigest()

original_payload = {"action": "lock"}
tampered_payload = {"action": "unlock"}

timestamp_value = int(time.time())
nonce = str(uuid.uuid4())

# Signature built for the ORIGINAL payload only
signature = build_signature(VALID_TOKEN, timestamp_value, nonce, original_payload)

headers = {
    "Authorization": f"Bearer {VALID_TOKEN}",
    "X-Timestamp": str(timestamp_value),
    "X-Nonce": nonce,
    "X-Signature": signature,
    "Content-Type": "application/json"
}

print("Sending tampered request...")
r = requests.post(URL, headers=headers, json=tampered_payload, verify=False)
print(r.status_code, r.text)