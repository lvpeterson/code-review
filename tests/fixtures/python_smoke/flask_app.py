from functools import wraps

import sqlite3

from flask import Flask, abort, request, session
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
db = SQLAlchemy(app)


class Item(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String)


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


@app.route("/items/<int:item_id>")
@login_required
def item(item_id):
    return Item.query.get_or_404(item_id).name
