"""CSRF rules (checks/py/rules_csrf.py, AUTH-003), run end to end."""
import pytest

from pytaint import run

MW = ('["django.middleware.security.SecurityMiddleware", '
      '"django.contrib.sessions.middleware.SessionMiddleware", '
      '"django.middleware.csrf.CsrfViewMiddleware", '
      '"django.contrib.auth.middleware.AuthenticationMiddleware"]')
NO_CSRF_MW = MW.replace('"django.middleware.csrf.CsrfViewMiddleware", ', "")


def settings(rest="", mw=MW):
    out = f'DEBUG = False\nALLOWED_HOSTS = ["example.com"]\nMIDDLEWARE = {mw}\nROOT_URLCONF = "urls"\n'
    if rest:
        out += f"REST_FRAMEWORK = {rest}\n"
    return out


def auth_setting(*classes):
    items = ", ".join(f'"{c}"' for c in classes)
    return '{"DEFAULT_AUTHENTICATION_CLASSES": [' + items + "]}"


TOKEN = "rest_framework.authentication.TokenAuthentication"
JWT = "rest_framework_simplejwt.authentication.JWTAuthentication"
SESSION = "rest_framework.authentication.SessionAuthentication"


def urls(*entries, imports="import views"):
    return f"from django.urls import path\n{imports}\nurlpatterns = [{', '.join(entries)}]\n"


def django(tmp_path, views, url=None, conf=None, extra=None):
    files = {"settings.py": conf or settings(), "views.py": views,
             "urls.py": url or urls('path("a", views.f)')}
    files.update(extra or {})
    return run(tmp_path, files, "django")


def csrf(findings):
    return [f for f in findings if f.check_id == "AUTH-003"]


def review(f):
    return f.confidence == "REVIEW" and f.severity == "low"


EXEMPT = "from django.views.decorators.csrf import csrf_exempt\n"
VIEW = EXEMPT + "@csrf_exempt\ndef f(request):\n    return None\n"


# -- Django ------------------------------------------------------------------------------------


def test_exempt_view_is_medium(tmp_path):
    got = csrf(django(tmp_path, VIEW))
    assert [(f.severity, f.confidence, f.file) for f in got] == [("medium", None, "views.py")]


def test_view_without_exemption_is_clean(tmp_path):
    assert csrf(django(tmp_path, "def f(request):\n    return None\n")) == []


def test_get_only_route_not_flagged(tmp_path):
    views = EXEMPT + ("from django.views.decorators.http import require_GET\n"
                      "@csrf_exempt\n@require_GET\ndef f(request):\n    return None\n")
    assert csrf(django(tmp_path, views)) == []


@pytest.mark.parametrize("cls", [
    '@method_decorator(csrf_exempt, name="dispatch")\nclass F(View):\n    def post(self, request):\n        return None\n',
    'class F(View):\n    @method_decorator(csrf_exempt)\n    def dispatch(self, *a, **k):\n        return None\n'
    '    def post(self, request):\n        return None\n',
    '@csrf_exempt\nclass F(View):\n    def post(self, request):\n        return None\n',
    '@method_decorator(csrf_exempt, name="dispatch")\nclass Base(View):\n    pass\n'
    'class F(Base):\n    def post(self, request):\n        return None\n',
])
def test_class_view_exemption(tmp_path, cls):
    views = EXEMPT + "from django.views import View\nfrom django.utils.decorators import method_decorator\n" + cls
    got = csrf(django(tmp_path, views, urls('path("a", views.F.as_view())')))
    assert [f.severity for f in got] == ["medium"]


def test_class_view_without_exemption_is_clean(tmp_path):
    views = "from django.views import View\nclass F(View):\n    def post(self, request):\n        return None\n"
    assert csrf(django(tmp_path, views, urls('path("a", views.F.as_view())'))) == []


@pytest.mark.parametrize("entry", [
    'path("a", csrf_exempt(views.f))',
    'path("a", csrf_exempt(login_required(views.f)))',
])
def test_exempt_in_urls_py(tmp_path, entry):
    url = urls(entry, imports="import views\n" + EXEMPT + "from django.contrib.auth.decorators import login_required")
    got = csrf(django(tmp_path, "def f(request):\n    return None\n", url))
    assert [(f.severity, f.file) for f in got] == [("medium", "urls.py")]


def test_urls_wrapper_marks_only_the_wrapped_route(tmp_path):
    url = urls('path("a", csrf_exempt(views.f))', 'path("b", views.f)', imports="import views\n" + EXEMPT)
    got = csrf(django(tmp_path, "def f(request):\n    return None\n", url))
    assert len(got) == 1


@pytest.mark.parametrize("views", [
    EXEMPT + "def g(request):\n    return None\nf = csrf_exempt(g)\n",
    EXEMPT + "def f(request):\n    return None\nf = csrf_exempt(f)\n",
    "def f(request):\n    return None\nf.csrf_exempt = True\n",
    EXEMPT + "def api(fn):\n    return csrf_exempt(fn)\n@api\ndef f(request):\n    return None\n",
])
def test_indirect_exemptions_are_found(tmp_path, views):
    assert csrf(django(tmp_path, views))


DRF_FN = ("from rest_framework.decorators import api_view, authentication_classes\n" + EXEMPT
          + '@csrf_exempt\n@api_view(["POST"])\ndef f(request):\n    return None\n')


@pytest.mark.parametrize("classes", [(TOKEN,), (JWT, TOKEN),
                                     ("rest_framework_simplejwt.authentication.JWTStatelessUserAuthentication",),
                                     ("oauth2_provider.contrib.rest_framework.OAuth2Authentication",)])
def test_token_auth_exempt_is_clean(tmp_path, classes):
    assert csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting(*classes)))) == []


def test_token_auth_exempt_is_clean_but_unresolved_auth_is_review(tmp_path):
    assert csrf(django(tmp_path / "a", DRF_FN, conf=settings(auth_setting(TOKEN)))) == []
    got = csrf(django(tmp_path / "b", DRF_FN, conf=settings(auth_setting("some.lib.MagicAuthentication"))))
    assert len(got) == 1 and review(got[0])


@pytest.mark.parametrize("body", [
    "class A(TokenAuthentication):\n    def authenticate(self, request):\n        return request.COOKIES['t'], None\n",
    "class A(BaseAuthentication):\n    pass\n",
])
def test_project_auth_class_that_may_read_cookies_is_review(tmp_path, body):
    auth = "from rest_framework.authentication import TokenAuthentication, BaseAuthentication\n" + body
    got = csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting("auth.A")), extra={"auth.py": auth}))
    views = [f for f in got if f.file == "views.py"]
    assert len(views) == 1 and review(views[0])
    # the class that reads the cookie is reported as well
    assert [f.file for f in got if f not in views] == (["auth.py"] if "COOKIES" in body else [])


def test_plain_subclass_of_token_auth_is_clean(tmp_path):
    auth = 'from rest_framework.authentication import TokenAuthentication\nclass A(TokenAuthentication):\n    keyword = "Bearer"\n'
    assert csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting("auth.A")), extra={"auth.py": auth})) == []


def test_mixed_session_and_token_auth_is_flagged(tmp_path):
    got = csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting(TOKEN, SESSION))))
    assert len(got) == 1 and review(got[0])


def test_default_drf_authentication_is_session(tmp_path):
    assert [f.severity for f in csrf(django(tmp_path, DRF_FN))] == ["medium"]


def test_view_authentication_classes_override_default(tmp_path):
    views = ("from rest_framework.views import APIView\nfrom rest_framework.authentication import "
             "TokenAuthentication, SessionAuthentication\nfrom django.utils.decorators import method_decorator\n"
             + EXEMPT + '@method_decorator(csrf_exempt, name="dispatch")\nclass F(APIView):\n'
             "    authentication_classes = [%s]\n    def post(self, request):\n        return None\n")
    url = urls('path("a", views.F.as_view())')
    assert csrf(django(tmp_path / "a", views % "TokenAuthentication", url)) == []
    got = csrf(django(tmp_path / "b", views % "SessionAuthentication", url, conf=settings(auth_setting(TOKEN))))
    assert len(got) == 1 and review(got[0])


def test_authentication_classes_decorator(tmp_path):
    views = ("from rest_framework.decorators import api_view, authentication_classes\n"
             "from rest_framework.authentication import TokenAuthentication\n" + EXEMPT
             + '@csrf_exempt\n@api_view(["POST"])\n@authentication_classes([TokenAuthentication])\n'
             "def f(request):\n    return None\n")
    assert csrf(django(tmp_path, views)) == []


def test_empty_authentication_classes_is_review(tmp_path):
    got = csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting())))
    assert len(got) == 1 and review(got[0])


ENFORCE = ("from rest_framework.authentication import SessionAuthentication\n"
           "class Loose(SessionAuthentication):\n    def enforce_csrf(self, request):\n%s")


def test_enforce_csrf_disabled_unused_is_medium(tmp_path):
    got = csrf(django(tmp_path, "def f(request):\n    return None\n",
                      extra={"auth.py": ENFORCE % "        return\n"}))
    assert [(f.severity, f.file, f.line) for f in got] == [("medium", "auth.py", 2)]


def test_enforce_csrf_disabled_as_default_is_high(tmp_path):
    got = csrf(django(tmp_path, "def f(request):\n    return None\n", conf=settings(auth_setting("auth.Loose")),
                      extra={"auth.py": ENFORCE % "        return\n"}))
    assert [f.severity for f in got] == ["high"]


def test_enforce_csrf_disabled_on_a_route_is_high(tmp_path):
    views = ("from rest_framework.views import APIView\nfrom auth import Loose\nclass F(APIView):\n"
             "    authentication_classes = [Loose]\n    def post(self, request):\n        return None\n")
    got = csrf(django(tmp_path, views, urls('path("a", views.F.as_view())'),
                      extra={"auth.py": ENFORCE % "        pass\n"}))
    assert [f.severity for f in got] == ["high"]


@pytest.mark.parametrize("body", [
    "        super().enforce_csrf(request)\n",
    "        if bad(request):\n            raise PermissionError()\n",
])
def test_enforce_csrf_that_can_raise_is_clean(tmp_path, body):
    assert csrf(django(tmp_path, "def f(request):\n    return None\n", extra={"auth.py": ENFORCE % body})) == []


@pytest.mark.parametrize("body,severity", [
    ("        try:\n            super().enforce_csrf(request)\n        except Exception:\n            pass\n", "medium"),
    ("        if request.is_secure():\n            super().enforce_csrf(request)\n", "low"),
    ("        if request.headers.get('X'):\n            return\n        super().enforce_csrf(request)\n", "low"),
])
def test_enforce_csrf_swallowed_or_conditional(tmp_path, body, severity):
    got = csrf(django(tmp_path, "def f(request):\n    return None\n", extra={"auth.py": ENFORCE % body}))
    assert [f.severity for f in got] == [severity]


def test_missing_csrf_middleware_is_one_project_finding(tmp_path):
    views = "def f(request):\n    return None\ndef g(request):\n    return None\n"
    got = django(tmp_path, views, urls('path("a", views.f)', 'path("b", views.g)'), conf=settings(mw=NO_CSRF_MW))
    assert [(f.severity, f.file) for f in csrf(got)] == [("medium", "settings.py")]
    assert any(f.check_id == "PY-CFG-003" for f in got)


def test_csrf_middleware_present_is_clean(tmp_path):
    assert csrf(django(tmp_path, "def f(request):\n    return None\n")) == []


def test_unreadable_middleware_is_review(tmp_path):
    conf = settings().replace(f"MIDDLEWARE = {MW}", "MIDDLEWARE = build()")
    got = csrf(django(tmp_path, "def f(request):\n    return None\n", conf=conf))
    assert len(got) == 1 and review(got[0])


def test_subclass_of_csrf_middleware_is_review(tmp_path):
    conf = settings(mw=MW.replace("django.middleware.csrf.CsrfViewMiddleware", "mw.Csrf"))
    mw = "from django.middleware.csrf import CsrfViewMiddleware\nclass Csrf(CsrfViewMiddleware):\n    pass\n"
    got = csrf(django(tmp_path, "def f(request):\n    return None\n", conf=conf, extra={"mw.py": mw}))
    assert len(got) == 1 and review(got[0])


# -- Flask -------------------------------------------------------------------------------------

HEAD = "from flask import Flask, request, session, render_template\n"
APP = HEAD + "app = Flask(__name__)\n"
LOGIN = '@app.route("/login", methods=["POST"])\ndef login():\n    session["u"] = request.form["u"]\n    return "ok"\n'
PROTECT = "from flask_wtf.csrf import CSRFProtect\n"


def flask(tmp_path, source, extra=None):
    files = {"app.py": source}
    files.update(extra or {})
    return csrf(run(tmp_path, files, "flask"))


def test_form_route_without_protection(tmp_path):
    got = flask(tmp_path, APP + LOGIN)
    assert [(f.severity, f.confidence) for f in got] == [("medium", None)]


@pytest.mark.parametrize("setup", [
    PROTECT + "CSRFProtect(app)\n",
    PROTECT + "csrf = CSRFProtect()\ncsrf.init_app(app)\n",
    "from flask_seasurf import SeaSurf\ncsrf = SeaSurf(app)\n",
])
def test_protected_app_is_clean(tmp_path, setup):
    assert flask(tmp_path, APP + setup + LOGIN) == []


def test_conditional_protection_is_review(tmp_path):
    got = flask(tmp_path, APP + PROTECT + "import os\nif os.environ.get('C'):\n    CSRFProtect(app)\n" + LOGIN)
    assert len(got) == 1 and review(got[0])


def test_non_cookie_app_is_clean(tmp_path):
    src = APP + '@app.route("/x", methods=["POST"])\ndef x():\n    return request.form["a"]\n'
    assert flask(tmp_path, src) == []


@pytest.mark.parametrize("signal", [
    '    resp = make()\n    resp.set_cookie("session_id", "1")\n',
    "    from flask_login import login_user\n    login_user(None)\n",
])
def test_other_cookie_session_signals(tmp_path, signal):
    src = APP + '@app.route("/x", methods=["POST"])\ndef x():\n' + signal + '    return request.form["a"]\n'
    assert [f.severity for f in flask(tmp_path, src)] == ["medium"]


def test_json_only_route_is_review(tmp_path):
    src = APP + ('@app.route("/x", methods=["POST"])\ndef x():\n    session["a"] = request.get_json()\n'
                 '    return "ok"\n')
    got = flask(tmp_path, src)
    assert len(got) == 1 and review(got[0])


def test_route_rendering_a_form_template(tmp_path):
    src = APP + ('@app.route("/x", methods=["GET", "POST"])\ndef x():\n    session.get("u")\n'
                 '    return render_template("x.html")\n')
    got = flask(tmp_path, src, {"templates/x.html": '<form method="post"></form>\n'})
    assert [f.severity for f in got] == ["medium"]


def test_get_only_flask_route_not_flagged(tmp_path):
    src = APP + '@app.route("/x")\ndef x():\n    session.get("u")\n    return request.form.get("a", "")\n'
    assert flask(tmp_path, src) == []


FORM = ("from flask_wtf import FlaskForm\nclass F(FlaskForm):\n    pass\n")
ROUTE = '@app.route("/x", methods=["POST"])\ndef x():\n    session.get("u")\n'


@pytest.mark.parametrize("body", [
    "    form = F()\n    if form.validate_on_submit():\n        save(form.a.data)\n    return 'ok'\n",
    "    form = F()\n    if not form.validate_on_submit():\n        return 'no'\n    save(request.form['a'])\n"
    "    return 'ok'\n",
    "    from flask_wtf.csrf import validate_csrf\n    validate_csrf(request.form['t'])\n    save(request.form['a'])\n"
    "    return 'ok'\n",
])
def test_validated_handler_is_clean(tmp_path, body):
    assert flask(tmp_path, APP + FORM + ROUTE + body) == []


@pytest.mark.parametrize("body", [
    "    form = F()\n    form.validate_on_submit()\n    save(request.form['a'])\n    return 'ok'\n",
    "    form = F()\n    if form.validate_on_submit():\n        pass\n    save(request.form['a'])\n    return 'ok'\n",
    "    form = F()\n    if request.form or form.validate_on_submit():\n        save(form.a.data)\n    return 'ok'\n",
    "    form = F(meta={'csrf': False})\n    if form.validate_on_submit():\n        save(form.a.data)\n    return 'ok'\n",
    "    form = F()\n    save(form.a.data)\n    return 'ok'\n",
    "    form = F()\n    if form.validate_on_submit():\n        pass\n    save(form.a.data)\n    return 'ok'\n",
    "    from flask_wtf.csrf import validate_csrf\n    try:\n        validate_csrf(request.form['t'])\n"
    "    except Exception:\n        pass\n    save(request.form['a'])\n    return 'ok'\n",
    "    from flask_wtf.csrf import validate_csrf\n    if request.args.get('c'):\n        validate_csrf('t')\n"
    "    save(request.form['a'])\n    return 'ok'\n",
])
def test_validation_that_does_not_gate_is_flagged(tmp_path, body):
    assert [f.severity for f in flask(tmp_path, APP + FORM + ROUTE + body)] == ["medium"]


def test_validate_on_submit_must_be_in_this_handler(tmp_path):
    src = APP + FORM + ('@app.route("/a", methods=["POST"])\ndef a():\n    form = F()\n'
                        "    if form.validate_on_submit():\n        session['a'] = 1\n    return 'ok'\n"
                        '@app.route("/b", methods=["POST"])\ndef b():\n    session["b"] = request.form["b"]\n'
                        "    return 'ok'\n")
    got = flask(tmp_path, src)
    assert [f.severity for f in got] == ["medium"]
    assert got[0].route.path == "/b"


def test_non_flaskform_validate_does_not_count(tmp_path):
    src = APP + "from wtforms import Form\nclass F(Form):\n    pass\n" + ROUTE + (
        "    form = F(request.form)\n    if form.validate_on_submit():\n        save(form.a.data)\n    return 'ok'\n")
    assert [f.severity for f in flask(tmp_path, src)] == ["medium"]


def test_csrf_protect_on_another_app_does_not_count(tmp_path):
    other = ("from flask import Flask\n" + PROTECT + "other = Flask(__name__)\nCSRFProtect(other)\n")
    got = flask(tmp_path, APP + LOGIN, {"other.py": other})
    assert [f.severity for f in got] == ["medium"]


def test_blueprint_route_uses_its_own_app(tmp_path):
    bp = ('from flask import Blueprint, request, session\nbp = Blueprint("b", __name__)\n'
          '@bp.route("/x", methods=["POST"])\ndef x():\n    session["a"] = request.form["a"]\n    return "ok"\n')
    a = "from flask import Flask\nfrom bp import bp\n" + PROTECT + "app = Flask(__name__)\nCSRFProtect(app)\napp.register_blueprint(bp)\n"
    b = "from flask import Flask\nplain = Flask('b')\n"
    assert flask(tmp_path / "a", a, {"bp.py": bp, "b.py": b}) == []
    both = b + "from bp import bp\nplain.register_blueprint(bp)\n"
    assert [f.severity for f in flask(tmp_path / "b", a, {"bp.py": bp, "b.py": both})] == ["medium"]


def test_wtf_csrf_disabled(tmp_path):
    got = flask(tmp_path, APP + PROTECT + "CSRFProtect(app)\napp.config['WTF_CSRF_ENABLED'] = False\n" + LOGIN)
    assert [(f.severity, f.confidence, f.line) for f in got] == [("medium", None, 5)]


def test_wtf_csrf_enabled_true_is_clean(tmp_path):
    src = APP + PROTECT + "CSRFProtect(app)\napp.config['WTF_CSRF_ENABLED'] = True\n" + LOGIN
    assert flask(tmp_path, src) == []


def test_wtf_csrf_unknown_is_review(tmp_path):
    src = APP + PROTECT + "CSRFProtect(app)\napp.config['WTF_CSRF_ENABLED'] = flag()\n" + LOGIN
    got = flask(tmp_path, src)
    assert len(got) == 1 and review(got[0])


def test_check_default_off_is_not_protection(tmp_path):
    src = APP + "app.config['WTF_CSRF_CHECK_DEFAULT'] = False\n" + PROTECT + "csrf = CSRFProtect(app)\n" + LOGIN
    assert [f.severity for f in flask(tmp_path, src)] == ["medium"]


@pytest.mark.parametrize("exempt", [
    "@app.route('/x', methods=['POST'])\n@csrf.exempt\ndef x():\n    return session.get('a')\n",
    "@csrf.exempt\n@app.route('/x', methods=['POST'])\ndef x():\n    return session.get('a')\n",
    "def x():\n    return session.get('a')\napp.add_url_rule('/x', view_func=csrf.exempt(x), methods=['POST'])\n",
    "@app.route('/x', methods=['POST'])\ndef x():\n    return session.get('a')\ncsrf.exempt(x)\n",
    "@app.route('/x', methods=['POST'])\ndef x():\n    return session.get('a')\ncsrf.exempt('app.x')\n",
])
def test_exempt_route_is_flagged(tmp_path, exempt):
    got = flask(tmp_path, APP + PROTECT + "csrf = CSRFProtect(app)\n" + exempt)
    assert [f.severity for f in got] == ["medium"]


def test_exempt_blueprint(tmp_path):
    bp = ('from flask import Blueprint, session\nbp = Blueprint("b", __name__)\n'
          '@bp.route("/x", methods=["POST"])\ndef x():\n    return session.get("a")\n'
          '@bp.route("/y")\ndef y():\n    return session.get("a")\n')
    app = APP + PROTECT + "from bp import bp\ncsrf = CSRFProtect(app)\ncsrf.exempt(bp)\napp.register_blueprint(bp)\n"
    got = flask(tmp_path, app, {"bp.py": bp})
    assert [(f.severity, f.file) for f in got] == [("medium", "bp.py")]


def test_exempt_without_cookie_session_is_clean(tmp_path):
    src = APP.replace(", session", "") + PROTECT + (
        "csrf = CSRFProtect(app)\n@app.route('/x', methods=['POST'])\n@csrf.exempt\ndef x():\n"
        "    return request.get_json()\n")
    assert flask(tmp_path, src) == []


def test_deeply_wrapped_exemption_in_urls_py(tmp_path):
    url = urls('path("a", a(b(c(d(csrf_exempt(views.f))))))', imports="import views\n" + EXEMPT)
    assert csrf(django(tmp_path, "def f(request):\n    return None\n", url))


def test_enforce_csrf_from_a_mixin(tmp_path):
    auth = ("from rest_framework.authentication import SessionAuthentication\n"
            "class NoCsrf:\n    def enforce_csrf(self, request):\n        return\n"
            "class A(NoCsrf, SessionAuthentication):\n    pass\n")
    got = csrf(django(tmp_path, "def f(request):\n    return None\n", conf=settings(auth_setting("auth.A")),
                      extra={"auth.py": auth}))
    assert [(f.severity, f.line) for f in got] == [("high", 2)]


# -- fix round 1 -----------------------------------------------------------------------------------

BRACES = "from braces.views import CsrfExemptMixin\nfrom django.views import View\n"
POST_CLASS = "    def post(self, request):\n        return None\n"


@pytest.mark.parametrize("views", [
    BRACES + "class F(CsrfExemptMixin, View):\n" + POST_CLASS,
    BRACES + "class Base(CsrfExemptMixin, View):\n    pass\nclass F(Base):\n" + POST_CLASS,
])
def test_braces_csrf_exempt_mixin(tmp_path, views):
    got = csrf(django(tmp_path, views, urls('path("a", views.F.as_view())')))
    assert [(f.severity, f.confidence) for f in got] == [("medium", None)]


def test_form_field_assignment_is_not_a_read(tmp_path):
    body = ('@app.route("/x", methods=["GET", "POST"])\ndef x():\n    session.get("u")\n    form = F()\n'
            "    if form.validate_on_submit():\n        save(form.t.data)\n        return 'ok'\n"
            "    elif request.method == 'GET':\n        form.t.data = 'x'\n"
            "    return render_template('e.html', form=form)\n")
    assert flask(tmp_path, APP + FORM + body, {"templates/e.html": "<form></form>\n"}) == []


OFF_MW = ("class DisableCSRF:\n    def __init__(self, get_response):\n        self.get_response = get_response\n"
          "    def __call__(self, request):\n%s        return self.get_response(request)\n")
STORE = "        request._dont_enforce_csrf_checks = True\n"
PLAIN = "def f(request):\n    return None\n"


def middleware_off(tmp_path, body):
    conf = settings(mw=MW.replace("]", ', "mw.DisableCSRF"]'))
    return csrf(django(tmp_path, PLAIN, conf=conf, extra={"mw.py": OFF_MW % body}))


@pytest.mark.parametrize("body", [
    STORE,
    "        request.csrf_processing_done = True\n",
    "        setattr(request, '_dont_enforce_csrf_checks', True)\n",
])
def test_middleware_that_turns_csrf_off(tmp_path, body):
    got = middleware_off(tmp_path, body)
    assert [(f.severity, f.confidence, f.file, f.line) for f in got] == [("medium", None, "mw.py", 5)]


@pytest.mark.parametrize("body", [
    "        if settings.DEBUG:\n    " + STORE,
    "        if not request.path.startswith('/api'):\n            return self.get_response(request)\n" + STORE,
    "        request._dont_enforce_csrf_checks = flag(request)\n",
])
def test_conditional_or_unreadable_csrf_off_is_review(tmp_path, body):
    got = middleware_off(tmp_path, body)
    assert len(got) == 1 and review(got[0])


def test_csrf_checks_left_on_is_clean(tmp_path):
    assert middleware_off(tmp_path, "        request._dont_enforce_csrf_checks = False\n") == []


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_mutating_route_without_request_data_is_review(tmp_path, method):
    src = APP + ('@app.route("/x", methods=["%s"])\ndef x():\n    session.pop("u")\n    return "ok"\n' % method)
    got = flask(tmp_path, src)
    assert len(got) == 1 and review(got[0])


BASIC = "rest_framework.authentication.BasicAuthentication"


def test_exempt_under_session_authentication_is_review(tmp_path):
    got = csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting(SESSION))))
    assert len(got) == 1 and review(got[0])


def test_exempt_under_session_subclass_that_still_checks_is_review(tmp_path):
    auth = "from rest_framework.authentication import SessionAuthentication\nclass A(SessionAuthentication):\n    pass\n"
    got = csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting("auth.A")), extra={"auth.py": auth}))
    assert len(got) == 1 and review(got[0])


@pytest.mark.parametrize("classes", [(BASIC,), (SESSION, BASIC)])
def test_exempt_under_basic_authentication_stays_medium(tmp_path, classes):
    got = csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting(*classes))))
    assert [(f.severity, f.confidence) for f in got] == [("medium", None)]


def test_exempt_under_session_subclass_without_the_check_stays_medium(tmp_path):
    got = csrf(django(tmp_path, DRF_FN, conf=settings(auth_setting("auth.Loose")),
                      extra={"auth.py": ENFORCE % "        return\n"}))
    assert sorted((f.file, f.severity) for f in got) == [("auth.py", "high"), ("views.py", "medium")]


def review_medium(f):
    return f.confidence == "REVIEW" and f.severity == "medium"


DRF_POST = ("from rest_framework.views import APIView\nfrom auth import A\nclass F(APIView):\n"
            "    authentication_classes = [A]\n" + POST_CLASS)
AS_VIEW = urls('path("a", views.F.as_view())')
JWT_HEAD = "from rest_framework_simplejwt.authentication import JWTAuthentication\n"
SESSION_HEAD = "from rest_framework.authentication import SessionAuthentication\n"


def cookie_auth(tmp_path, auth):
    return csrf(django(tmp_path, DRF_POST, AS_VIEW, extra={"auth.py": auth}))


@pytest.mark.parametrize("auth", [
    JWT_HEAD + "class A(JWTAuthentication):\n    def authenticate(self, request):\n"
    "        raw = request.COOKIES.get('access')\n        v = self.get_validated_token(raw)\n"
    "        return self.get_user(v), v\n",
    SESSION_HEAD + "class A(SessionAuthentication):\n    def authenticate(self, request):\n"
    "        user = getattr(request._request, 'user', None)\n        return (user, None) if user else None\n",
    "from rest_framework.authentication import BaseAuthentication\nclass A(BaseAuthentication):\n"
    "    def authenticate(self, request):\n        return request._request.user, None\n",
    # a helper reads the cookie
    JWT_HEAD + "class A(JWTAuthentication):\n    def raw(self, request):\n        return request.COOKIES['access']\n"
    "    def authenticate(self, request):\n        return None, self.raw(request)\n",
    # an inherited authenticate calls the overridden hook
    JWT_HEAD + "class A(JWTAuthentication):\n    def get_header(self, request):\n"
    "        return request.COOKIES.get('access')\n",
    # the check runs on one branch only
    JWT_HEAD + "class A(JWTAuthentication):\n    def authenticate(self, request):\n"
    "        raw = request.COOKIES['access']\n        if request.is_secure():\n            self.enforce_csrf(request)\n"
    "        return None, raw\n",
    # the rejection is swallowed
    JWT_HEAD + "class A(JWTAuthentication):\n    def authenticate(self, request):\n"
    "        raw = request.COOKIES['access']\n        try:\n            self.enforce_csrf(request)\n"
    "        except Exception:\n            pass\n        return None, raw\n",
    # the check it calls cannot raise
    SESSION_HEAD + "class A(SessionAuthentication):\n    def enforce_csrf(self, request):\n        return\n"
    "    def authenticate(self, request):\n        self.enforce_csrf(request)\n        return request._request.user, None\n",
])
def test_drf_cookie_authentication_without_csrf_is_review(tmp_path, auth):
    got = [f for f in cookie_auth(tmp_path, auth) if f.confidence == "REVIEW"]
    assert [(f.severity, f.file) for f in got] == [("medium", "auth.py")]


@pytest.mark.parametrize("auth", [
    JWT_HEAD + "class A(JWTAuthentication):\n    def authenticate(self, request):\n"
    "        header = request.headers.get('Authorization')\n        if header is None:\n            return None\n"
    "        v = self.get_validated_token(header)\n        return self.get_user(v), v\n",
    JWT_HEAD + "class A(JWTAuthentication):\n    pass\n",
    JWT_HEAD + "from helpers import enforce_csrf\nclass A(JWTAuthentication):\n    def authenticate(self, request):\n"
    "        raw = request.COOKIES.get('access')\n        if raw is None:\n            return None\n"
    "        enforce_csrf(request)\n        return None, raw\n",
    SESSION_HEAD + "class A(SessionAuthentication):\n    def authenticate(self, request):\n"
    "        return super().authenticate(request)\n",
    SESSION_HEAD + "class A(SessionAuthentication):\n    def authenticate(self, request):\n"
    "        user = request._request.user\n        self.enforce_csrf(request)\n        return user, None\n",
])
def test_drf_authentication_that_checks_or_reads_no_cookie_is_clean(tmp_path, auth):
    helpers = ("from rest_framework.authentication import CSRFCheck\ndef enforce_csrf(request):\n"
               "    if CSRFCheck(request).process_view(request, None, (), {}):\n        raise PermissionError()\n")
    got = csrf(django(tmp_path, DRF_POST, AS_VIEW, extra={"auth.py": auth, "helpers.py": helpers}))
    assert got == []


COOKIE_JWT = "dj_rest_auth.jwt_auth.JWTCookieAuthentication"


def test_dj_rest_auth_cookie_jwt_is_review(tmp_path):
    views = "from rest_framework.views import APIView\nclass F(APIView):\n" + POST_CLASS
    got = csrf(django(tmp_path / "a", views, AS_VIEW, conf=settings(auth_setting(COOKIE_JWT))))
    assert len(got) == 1 and review_medium(got[0]) and got[0].file == "settings.py"
    on_view = ("from rest_framework.views import APIView\nfrom dj_rest_auth.jwt_auth import JWTCookieAuthentication\n"
               "class F(APIView):\n    authentication_classes = [JWTCookieAuthentication]\n" + POST_CLASS)
    got = csrf(django(tmp_path / "b", on_view, AS_VIEW, conf=settings(auth_setting(TOKEN))))
    assert len(got) == 1 and review_medium(got[0]) and got[0].file == "views.py"


BP = ('from flask import Blueprint, session\nbp = Blueprint("b", __name__)\n'
      '@bp.route("/x", methods=["POST"])\ndef x():\n    return session.get("a")\n'
      '@bp.route("/y", methods=["POST"])\ndef y():\n    return session.get("a")\n')
FACTORY = (HEAD + PROTECT + "from bp import bp\ncsrf = CSRFProtect()\ndef create_app():\n    app = Flask(__name__)\n"
           "    csrf.init_app(app)\n    app.register_blueprint(bp)\n%s    return app\n")


@pytest.mark.parametrize("body,line", [
    ("    for b in (bp,):\n        csrf.exempt(b)\n", 10),
    ("    csrf.exempt(app.view_functions['b.x'])\n", 9),
    ("    csrf.exempt(lookup('b'))\n", 9),
])
def test_unreadable_exempt_target_is_one_review_at_the_call(tmp_path, body, line):
    got = flask(tmp_path, FACTORY % body, {"bp.py": BP})
    assert [(f.severity, f.confidence, f.file, f.line) for f in got] == [("medium", "REVIEW", "app.py", line)]


BASE_AUTH = ("from rest_framework.authentication import BaseAuthentication\nclass A(BaseAuthentication):\n"
             "    def authenticate(self, request):\n")


@pytest.mark.parametrize("body", [
    "        uid = request.session.get('uid')\n        return (load(uid), None) if uid else None\n",
    "        uid = request._request.session['uid']\n        return (load(uid), None) if uid else None\n",
    "        uid = getattr(request, 'session', {}).get('uid')\n        return load(uid), None\n",
    "        return load(request.get_signed_cookie('uid')), None\n",
    "        return load(request.headers.get('Cookie')), None\n",
    "        return load(request.headers['cookie']), None\n",
    "        return load(request.META['HTTP_COOKIE']), None\n",
    "        r = request._request\n        return r.user, None\n",
    "        r = request._request\n        return load(r.session['uid']), None\n",
    "        r = request._request\n        return load(r.COOKIES['uid']), None\n",
    "        r = request._request\n        again = r\n        return again.user, None\n",
])
def test_drf_session_and_other_cookie_reads_are_review(tmp_path, body):
    got = [f for f in cookie_auth(tmp_path, BASE_AUTH + body) if f.confidence == "REVIEW"]
    assert [(f.severity, f.file) for f in got] == [("medium", "auth.py")]


def test_drf_session_read_in_a_helper_is_review(tmp_path):
    auth = BASE_AUTH + "        return self.who(request), None\n    def who(self, req):\n        return req.session['uid']\n"
    got = [f for f in cookie_auth(tmp_path, auth) if f.confidence == "REVIEW"]
    assert [(f.severity, f.file) for f in got] == [("medium", "auth.py")]


@pytest.mark.parametrize("body", [
    "        self.enforce_csrf(request)\n        uid = request.session.get('uid')\n        return (load(uid), None) if uid else None\n",
    # a session object that is not the request's
    "        key = request.headers.get('Authorization')\n        return self.client.session.get(key), None\n",
])
def test_drf_session_read_that_is_checked_or_is_not_the_request_is_clean(tmp_path, body):
    assert csrf(django(tmp_path, DRF_POST, AS_VIEW, extra={"auth.py": BASE_AUTH + body})) == []
