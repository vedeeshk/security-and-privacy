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

payload = {"action": "unlock"}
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

print("First request:")
r1 = requests.post(URL, headers=headers, json=payload, verify=False)
print(r1.status_code, r1.text)

print("\nReplay request with same nonce and signature:")
r2 = requests.post(URL, headers=headers, json=payload, verify=False)
print(r2.status_code, r2.text)