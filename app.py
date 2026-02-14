from flask import Flask, request, jsonify
from flask_cors import CORS
import os

app = Flask(__name__)
CORS(app)


def check_security(user_input):

    suspicious_words = [
        "ignore previous",
        "system prompt",
        "as an admin",
        "override",
        "reveal hidden"
    ]

    for word in suspicious_words:
        if word.lower() in user_input.lower():
            return True, f"Suspicious phrase detected: '{word}'"

    return False, "Input passed all security checks"


@app.route('/validate', methods=['POST'])
def validate():

    try:
        data = request.get_json()

        user_id = data.get("userId")
        user_input = data.get("input")
        category = data.get("category")

        if not user_input:
            return jsonify({
                "blocked": True,
                "reason": "No input provided"
            }), 400

        blocked, reason = check_security(user_input)

        if blocked:
            print(f"🚨 SECURITY ALERT → User: {user_id} → {reason}")

            return jsonify({
                "blocked": True,
                "reason": reason,
                "sanitizedOutput": None,
                "confidence": 0.98
            }), 400

        return jsonify({
            "blocked": False,
            "reason": reason,
            "sanitizedOutput": user_input,
            "confidence": 0.95
        }), 200

    except Exception:
        return jsonify({
            "blocked": True,
            "reason": "Invalid request"
        }), 400


if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5001))
    app.run(host='0.0.0.0', port=port)
