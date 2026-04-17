import requests
import time

URL = "https://127.0.0.1:8443/secure/control"

for i in range(8):
    r = requests.post(URL, verify=False, json={"action": "unlock"})
    print(i + 1, r.status_code, r.text)
    time.sleep(0.5)