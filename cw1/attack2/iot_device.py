from flask import Flask, request

app = Flask(__name__)       # create web server app

VALID_TOKEN = "ABC123"      # simulates weak static token (authenticatio token)

@app.route("/unlock", methods=["POST"])     # defines API endpoint, only accepts POST requests

# Function that runs when endpoint is hit
def unlock():
    token = request.headers.get("Authorization")    # extracts token
    action = request.json.get("action") if request.json else "unlock"
    
    if token == VALID_TOKEN:                        # checks if token is correct
        if action == "unlock":
            return "Door Unlocked"
        elif action == "lock":
            return "Door Locked"
        else:
            return "Invalid Action", 400
    else:
        return "Access Denied", 403

app.run(port=5001)