import hmac
import os
from functools import wraps

from flask import Flask, Response, request

app = Flask(__name__)

USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
PASSWORD = os.environ.get("ADMIN_PASSWORD", "mypassword")


def check_credentials(username, password):
    if username is None or password is None:
        return False
    # Constant-time comparison; evaluate both so timing doesn't reveal which one failed.
    user_ok = hmac.compare_digest(username.encode(), USERNAME.encode())
    pass_ok = hmac.compare_digest(password.encode(), PASSWORD.encode())
    return user_ok and pass_ok


def requires_basic_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        auth = request.authorization
        if not auth or auth.type != "basic" or not check_credentials(auth.username, auth.password):
            return Response(
                "Authentication required",
                401,
                {"WWW-Authenticate": 'Basic realm="Admin", charset="UTF-8"'},
            )
        return view(*args, **kwargs)
    return wrapped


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
    response = Response("Admin Dashboard")
    response.headers["Cache-Control"] = "no-store"
    return response

if __name__ == '__main__':
    app.run(debug=False)
