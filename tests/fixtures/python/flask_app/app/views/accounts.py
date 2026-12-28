from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from app import services
from app.models import User, db

accounts = Blueprint("accounts", __name__)


@accounts.route("/login", methods=["POST"])
def login():
    email = request.form["email"]
    password = request.form["password"]
    services.record_attempt(email, password)
    user = User.query.filter_by(email=email, password_hash=services.password_digest(password)).first()
    return jsonify({"ok": user is not None})


@accounts.route("/<int:user_id>")
@login_required
def show(user_id):
    return jsonify(User.query.get_or_404(user_id).to_dict())


@accounts.route("/<int:user_id>", methods=["POST"])
@login_required
def update(user_id):
    user = User.query.get_or_404(user_id)
    for key, value in request.json.items():
        setattr(user, key, value)
    db.session.commit()
    services.notify(user.email)
    return jsonify({"ok": True})


@accounts.route("/")
@login_required
def index():
    size = int(request.args.get("per_page", 20))
    return jsonify([u.id for u in User.query.limit(size).all()])


@accounts.route("/search")
@login_required
def search():
    return jsonify([row[1] for row in services.search_users(request.args.get("q", ""))])


@accounts.route("/admin/<int:user_id>/delete", methods=["POST"])
@login_required
def admin_delete(user_id):
    db.session.delete(User.query.get_or_404(user_id))
    db.session.commit()
    return jsonify({"ok": True})


@accounts.route("/profile")
def profile():
    return render_template("profile.html", bio=request.args.get("bio", ""))


@accounts.route("/reset", methods=["POST"])
def reset():
    return jsonify({"reset_token": services.reset_token()})
