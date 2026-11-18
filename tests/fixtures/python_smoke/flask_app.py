from functools import wraps

from flask import Flask, abort, session

app = Flask(__name__)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            abort(401)
        return view(*args, **kwargs)
    return wrapper


@app.route("/account")
@login_required
def account():
    return "account"


@app.route("/health")
def health():
    return "ok"
