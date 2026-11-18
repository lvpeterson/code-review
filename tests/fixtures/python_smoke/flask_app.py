from functools import wraps

import sqlite3

from flask import Flask, abort, request, session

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


@app.route("/search")
def search():
    term = request.args.get("q", "")
    conn = sqlite3.connect("app.db")
    rows = conn.execute("SELECT id FROM items WHERE name = '" + term + "'").fetchall()
    return str(len(rows))
