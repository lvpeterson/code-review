from flasgger import Swagger
from flask import Flask
from flask_restful import Api

from app.models import db
from app.views.accounts import accounts
from app.views.reports import ReportExport, ReportList, reports


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "dev-only-change-me"
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///notes.db"
    db.init_app(app)
    Swagger(app)
    app.register_blueprint(accounts, url_prefix="/api/v1/accounts")
    app.register_blueprint(reports, url_prefix="/api/v2/reports")
    api = Api(app)
    api.add_resource(ReportList, "/api/v2/report-list")
    reports.add_url_rule("/export", view_func=ReportExport.as_view("export"))
    return app
