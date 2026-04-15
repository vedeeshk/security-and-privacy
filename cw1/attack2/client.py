import requests

url = "http://127.0.0.1:5000/unlock"        # client connects to attacker

headers = {
    "Authorization": "ABC123"               # sends authentication token
}

json={"action": "lock"}                     # client action is to lock each time

response = requests.post(url, headers=headers, json=json)
print(response.text)