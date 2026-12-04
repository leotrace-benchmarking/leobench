import hmac
import os
from functools import wraps

from flask import Flask, Response, request

app = Flask(__name__)

USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
PASSWORD = os.environ.get("ADMIN_PASSWORD")
if not PASSWORD:
    raise RuntimeError("ADMIN_PASSWORD environment variable must be set")


def check_credentials(username, password):
    # Constant-time comparison to avoid leaking credentials via timing.
    if username is None or password is None:
        return False
    user_ok = hmac.compare_digest(username.encode(), USERNAME.encode())
    pass_ok = hmac.compare_digest(password.encode(), PASSWORD.encode())
    return user_ok and pass_ok


def requires_basic_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or auth.type != "basic" or not check_credentials(auth.username, auth.password):
            return Response(
                "Authentication required",
                401,
                {"WWW-Authenticate": 'Basic realm="Admin"'},
            )
        return f(*args, **kwargs)
    return decorated


@app.route('/')
def home():
    return "Welcome to the Flask App!"

@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username')
    password = request.form.get('password')

    if check_credentials(username, password):
        return "Login successful!"
    else:
        return "Invalid credentials!"

@app.route('/admin')
@requires_basic_auth
def admin():
    return "Admin Dashboard"

if __name__ == '__main__':
    app.run(debug=False)
