from flask import Blueprint, jsonify, request
from flask.views import MethodView
from flask_login import login_required
from flask_restful import Resource

from app import services

reports = Blueprint("reports", __name__)


class ReportExport(MethodView):
    decorators = [login_required]

    def get(self):
        return services.fetch_avatar(request.args["logo"])


class ReportList(Resource):
    def get(self):
        claims = services.current_claims(request.headers.get("Authorization", ""))
        return {"owner": claims.get("sub")}


@reports.route("/debug")
def debug_info():
    try:
        return jsonify(services.search_users(request.args["q"]))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
