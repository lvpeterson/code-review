from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.flask_analyzer import FlaskAnalyzer

HEAD = "from flask import Flask, Blueprint, abort, g, request\nfrom flask_login import login_required\napp = Flask(__name__)\n"


def _scan(tmp_path, body):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\n", "app.py": HEAD + body})
    res = FlaskAnalyzer(tmp_path).analyze()
    return {r.path: r for r in res.routes}, res.findings


def test_known_and_resolved_decorators(tmp_path):
    rs, fs = _scan(tmp_path,
        "def admin_only(f):\n    def w(*a, **k):\n        if not g.user.admin:\n            abort(403)\n        return f(*a, **k)\n    return w\n"
        "@app.route('/a')\n@login_required\ndef a(): pass\n"
        "@app.route('/b')\n@admin_only\ndef b(): pass\n"
        "@app.route('/c')\ndef c(): pass\n")
    assert rs["/a"].meta["auth_state"] == "protected" and rs["/b"].meta["auth_source"] == "@admin_only"
    assert rs["/c"].meta["auth_state"] == "unprotected"
    assert [f.route.path for f in fs if f.check_id == "AUTH-001"] == ["/c"]


def test_app_before_request_with_literal_exemptions(tmp_path):
    rs, fs = _scan(tmp_path,
        "PUBLIC = {'login', 'health'}\n"
        "@app.before_request\ndef gate():\n    if request.endpoint in PUBLIC:\n        return\n    if not g.user:\n        abort(401)\n"
        "@app.route('/login', methods=['POST'])\ndef login(): pass\n"
        "@app.route('/data')\ndef data(): pass\n")
    assert rs["/data"].meta["auth_state"] == "protected"
    assert rs["/login"].meta["auth_state"] == "unprotected"


def test_blueprint_before_request_scoped(tmp_path):
    rs, _ = _scan(tmp_path,
        "bp = Blueprint('admin', __name__, url_prefix='/admin')\n"
        "@bp.before_request\ndef gate():\n    if not g.user:\n        abort(401)\n"
        "@bp.route('/x')\ndef x(): pass\n@app.route('/y')\ndef y(): pass\napp.register_blueprint(bp)\n")
    assert rs["/admin/x"].meta["auth_state"] == "protected" and rs["/y"].meta["auth_state"] == "unprotected"


def test_unknown_guard_is_review(tmp_path):
    rs, fs = _scan(tmp_path, "from mylib import require_scope\n@app.route('/z')\n@require_scope('read')\ndef z(): pass\n")
    f = next(f for f in fs if f.check_id == "AUTH-001")
    assert rs["/z"].meta["auth_state"] == "unknown" and f.confidence == "REVIEW"


def test_cache_decorator_is_not_auth_and_never_denies_is_flagged(tmp_path):
    rs, fs = _scan(tmp_path,
        "from flask_caching import Cache\ncache = Cache()\n"
        "def require_login(f):\n    return f\n"
        "@app.route('/p')\n@cache.cached(60)\ndef p(): pass\n"
        "@app.route('/q')\n@require_login\ndef q(): pass\n")
    assert rs["/p"].meta["auth_state"] == "unprotected" and rs["/p"].auth_decorators == []
    assert rs["/q"].meta["auth_state"] == "unprotected"
    assert any(f.check_id == "PY-AUTHZ-004" for f in fs)


def test_methodview_decorators_and_public_marker(tmp_path):
    rs, fs = _scan(tmp_path,
        "from flask.views import MethodView\n"
        "def public(f):\n    return f\n"
        "class V(MethodView):\n    decorators = [login_required]\n    def get(self): pass\n"
        "app.add_url_rule('/v', view_func=V.as_view('v'))\n"
        "@app.route('/open')\n@public\ndef open_(): pass\n")
    assert rs["/v"].meta["auth_state"] == "protected"
    assert rs["/open"].explicit_access == "PermitAll"
    assert not any(f.check_id == "AUTH-001" and f.route.path == "/open" for f in fs)


def test_guard_above_route_decorator_does_not_protect(tmp_path):
    rs, _ = _scan(tmp_path, "@login_required\n@app.route('/w')\ndef w(): pass\n")
    assert rs["/w"].meta["auth_state"] == "unprotected"


def test_non_denying_before_request_is_not_protection(tmp_path):
    rs, _ = _scan(tmp_path,
        "@app.before_request\ndef load():\n    g.user = request.headers.get('X-User')\n"
        "@app.route('/d')\ndef d(): pass\n")
    assert rs["/d"].meta["auth_state"] == "unprotected"


def test_nonliteral_exemption_makes_hook_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "from cfg import PUBLIC\n"
        "@app.before_request\ndef gate():\n    if request.endpoint in PUBLIC:\n        return\n    if not g.user:\n        abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    assert rs["/d"].meta["auth_state"] == "unknown"
    assert any(f.check_id == "AUTH-001" and f.confidence == "REVIEW" for f in fs)


def test_mutated_exemption_set_is_not_literal(tmp_path):
    rs, _ = _scan(tmp_path,
        "PUBLIC = set()\nPUBLIC.add('login')\n"
        "@app.before_request\ndef gate():\n    if request.endpoint in PUBLIC:\n        return\n    if not g.user:\n        abort(401)\n"
        "@app.route('/login')\ndef login(): pass\n")
    assert rs["/login"].meta["auth_state"] == "unknown"


def test_unrecognized_endpoint_condition_is_unknown(tmp_path):
    rs, _ = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if request.endpoint.endswith('_open') or not g.user:\n        abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    assert rs["/d"].meta["auth_state"] == "unknown"


def test_exemption_helper_reading_request_path_is_unknown(tmp_path):
    rs, _ = _scan(tmp_path,
        "def is_open():\n    return request.path == '/ping'\n"
        "@app.before_request\ndef gate():\n    if is_open():\n        return\n    if not g.user:\n        abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    assert rs["/d"].meta["auth_state"] == "unknown"


def test_path_prefix_and_negative_form_exemptions(tmp_path):
    rs, _ = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if request.path.startswith(('/static', '/public/')):\n        return\n"
        "    if request.endpoint != 'login' and not g.user:\n        abort(401)\n"
        "@app.route('/public/x')\ndef px(): pass\n"
        "@app.route('/login')\ndef login(): pass\n"
        "@app.route('/secret')\ndef secret(): pass\n"
        "@app.route('/<name>')\ndef catch(name): pass\n")
    assert rs["/public/x"].meta["auth_state"] == "unprotected"
    assert rs["/login"].meta["auth_state"] == "unprotected"
    assert rs["/secret"].meta["auth_state"] == "protected"
    assert rs["/<name>"].meta["auth_state"] == "unknown"


def test_blueprint_endpoint_dotted_exemption(tmp_path):
    rs, _ = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if request.endpoint == 'auth.login':\n        return\n    if not g.user:\n        abort(401)\n"
        "bp = Blueprint('auth', __name__)\n"
        "@bp.route('/login')\ndef login(): pass\n"
        "@bp.route('/me')\ndef me(): pass\napp.register_blueprint(bp)\n")
    assert rs["/login"].meta["auth_state"] == "unprotected"
    assert rs["/me"].meta["auth_state"] == "protected"


def test_nested_blueprint_inherits_parent_hook_not_sibling(tmp_path):
    rs, _ = _scan(tmp_path,
        "parent = Blueprint('p', __name__, url_prefix='/p')\nchild = Blueprint('c', __name__, url_prefix='/c')\n"
        "other = Blueprint('o', __name__, url_prefix='/o')\n"
        "@parent.before_request\ndef gate():\n    if not g.user:\n        abort(401)\n"
        "@child.route('/x')\ndef x(): pass\n@other.route('/x')\ndef ox(): pass\n"
        "parent.register_blueprint(child)\napp.register_blueprint(parent)\napp.register_blueprint(other)\n")
    assert rs["/p/c/x"].meta["auth_state"] == "protected"
    assert rs["/o/x"].meta["auth_state"] == "unprotected"


def test_method_decorators_dict_partial_coverage_is_not_protected(tmp_path):
    rs, _ = _scan(tmp_path,
        "from flask_restful import Api, Resource\napi = Api(app)\n"
        "class R(Resource):\n    method_decorators = {'get': [login_required]}\n"
        "    def get(self): pass\n    def post(self): pass\n"
        "api.add_resource(R, '/r')\n"
        "class S(Resource):\n    method_decorators = [login_required]\n    def get(self): pass\n"
        "api.add_resource(S, '/s')\n")
    assert rs["/r"].meta["auth_state"] == "unknown"
    assert rs["/s"].meta["auth_state"] == "protected"


def test_global_auth_source_set_for_app_wide_hook(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\n", "app.py": HEAD +
        "@app.before_request\ndef gate():\n    if not g.user:\n        abort(401)\n@app.route('/x')\ndef x(): pass\n"})
    res = FlaskAnalyzer(tmp_path).analyze()
    assert res.global_auth_source and res.global_auth_source[0] == "app.py"
    assert not any("global auth mechanism" in f.description for f in res.findings)


def _unknown_review(rs, fs, path):
    assert rs[path].meta["auth_state"] == "unknown"
    assert any(f.check_id == "AUTH-001" and f.route.path == path and f.confidence == "REVIEW" for f in fs)


def test_config_flag_early_return_is_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if app.config.get('OPEN'):\n        return\n    if not g.user:\n        abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")


def test_method_early_return_is_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if request.method == 'GET':\n        return\n    if not g.user:\n        abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")


def test_deny_only_under_method_test_is_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if request.method == 'POST':\n        if not g.user:\n            abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if request.method == 'POST':\n        abort(403)\n"
        "@app.route('/e')\ndef e(): pass\n")
    _unknown_review(rs, fs, "/e")


def test_auth_variable_and_header_conditions_are_protected(tmp_path):
    rs, _ = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    token = request.headers.get('Authorization')\n    if not token or not verify_token(token):\n        abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    assert rs["/d"].meta["auth_state"] == "protected"


def test_header_presence_only_hook_is_unknown(tmp_path):
    for cond in ("not request.headers.get('X-Token')", "not request.authorization", "'Authorization' not in request.headers"):
        rs, fs = _scan(tmp_path,
            "@app.before_request\ndef gate():\n    if " + cond + ":\n        abort(401)\n"
            "@app.route('/d')\ndef d(): pass\n")
        _unknown_review(rs, fs, "/d")


def _two_files(tmp_path, app_extra):
    clear_project_cache()
    make_tree(tmp_path, {
        "requirements.txt": "flask\n",
        "app.py": HEAD + "@app.route('/d')\ndef d(): pass\n" + app_extra,
        "hooks.py": "from flask import abort, g\nfrom app import app\n"
                    "@app.before_request\ndef gate():\n    if not g.user:\n        abort(401)\n"})
    res = FlaskAnalyzer(tmp_path).analyze()
    return {r.path: r for r in res.routes}


def test_hook_in_never_imported_module_is_unknown(tmp_path):
    assert _two_files(tmp_path, "")["/d"].meta["auth_state"] == "unknown"


def test_hook_in_imported_module_is_protected(tmp_path):
    assert _two_files(tmp_path, "import hooks\n")["/d"].meta["auth_state"] == "protected"


def test_conditionally_registered_hook_is_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "import os\nif os.getenv('AUTH'):\n    @app.before_request\n    def gate():\n        if not g.user:\n            abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")
    rs, fs = _scan(tmp_path,
        "def create():\n    @app.before_request\n    def gate():\n        if not g.user:\n            abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")


def test_auth_state_early_exit_is_protected(tmp_path):
    rs, _ = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if g.user:\n        return\n    abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    assert rs["/d"].meta["auth_state"] == "protected"


def test_mixed_or_negated_auth_early_exit_is_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if g.user or app.debug:\n        return\n    abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if not g.user:\n        return\n    abort(401)\n"
        "@app.route('/e')\ndef e(): pass\n")
    _unknown_review(rs, fs, "/e")


def _early_exit(tmp_path, cond):
    return _scan(tmp_path,
        "@app.before_request\ndef gate():\n    if " + cond + ":\n        return\n    abort(401)\n"
        "@app.route('/d')\ndef d(): pass\n")


def test_negative_attr_early_exit_is_unknown(tmp_path):
    for cond in ("current_user.is_anonymous", "g.guest", "current_user.is_authenticated is not None and current_user.is_guest"):
        rs, fs = _early_exit(tmp_path, cond)
        _unknown_review(rs, fs, "/d")


def test_client_controlled_early_exit_is_unknown(tmp_path):
    for cond in ("request.headers.get('X-Auth-Skip')", "request.cookies.get('session_skip')", "g.get('skip')", "g.skip"):
        rs, fs = _early_exit(tmp_path, cond)
        _unknown_review(rs, fs, "/d")


def test_server_side_early_exits_stay_protected(tmp_path):
    for cond in ("g.user", "current_user.is_authenticated", "session.get('user_id')"):
        rs, _ = _early_exit(tmp_path, cond)
        assert rs["/d"].meta["auth_state"] == "protected", cond


def test_deny_swallowed_by_try_is_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    try:\n        if not g.user:\n            abort(401)\n    except Exception:\n        pass\n"
        "@app.route('/d')\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    try:\n        if not g.user:\n            abort(401)\n    except HTTPException:\n        pass\n"
        "@app.route('/e')\ndef e(): pass\n")
    _unknown_review(rs, fs, "/e")
    rs, fs = _scan(tmp_path,
        "@app.before_request\ndef gate():\n    try:\n        if not g.user:\n            abort(401)\n    except ValueError:\n        pass\n"
        "@app.route('/f')\ndef f(): pass\n")
    _unknown_review(rs, fs, "/f")  # which errors reach a handler is not known, so a narrow one ends the check too


def test_deny_inside_contextlib_suppress_is_unknown(tmp_path):
    rs, fs = _scan(tmp_path,
        "import contextlib\n@app.before_request\ndef gate():\n    with contextlib.suppress(Exception):\n        if not g.user:\n            abort(401)\n"
        "@app.route(\"/d\")\ndef d(): pass\n")
    _unknown_review(rs, fs, "/d")


def test_resolved_decorator_swallowed_or_env_gated_is_unknown(tmp_path):
    bodies = (
        "        try:\n            if not g.user:\n                abort(401)\n        except Exception:\n            pass\n",
        "        with contextlib.suppress(Exception):\n            if not g.user:\n                abort(401)\n",
        "        if os.getenv('AUTH') and not g.user:\n            abort(401)\n",
        "        if app.config.get('AUTH') and not g.user:\n            abort(401)\n",
        "        if request.method == 'POST' and not g.user:\n            abort(401)\n",
    )
    for body in bodies:
        rs, fs = _scan(tmp_path,
            "import os\nimport contextlib\n"
            "def guard(f):\n    def w(*a, **k):\n" + body + "        return f(*a, **k)\n    return w\n"
            "@app.route('/d')\n@guard\ndef d(): pass\n")
        _unknown_review(rs, fs, "/d")




def test_presence_only_decorator_is_unknown_and_comparison_is_protected(tmp_path):
    def deco(cond):
        return ("def guard(f):\n    def w(*a, **k):\n        if " + cond + ":\n            abort(401)\n"
                "        return f(*a, **k)\n    return w\n@app.route('/d')\n@guard\ndef d(): pass\n")
    for cond in ("not request.headers.get('X-Api-Key')", "request.cookies.get('k') is None"):
        rs, fs = _scan(tmp_path, deco(cond))
        _unknown_review(rs, fs, "/d")
    for cond in ("request.headers.get('X-Api-Key') != KEY", "request.headers.get('X-Api-Key') != app.config['KEY']"):
        rs, _ = _scan(tmp_path, "KEY = 'k'\n" + deco(cond))
        assert rs["/d"].meta["auth_state"] == "protected", cond


def test_rebound_auth_local_is_not_evidence(tmp_path):
    def state(body):
        rs, _ = _scan(tmp_path, "@app.before_request\ndef gate():\n    " + body + "@app.route('/x')\ndef x(): pass\n")
        return rs["/x"].meta["auth_state"]
    assert state("ok = g.user\n    if not ok:\n        abort(401)\n") == "protected"
    assert state("ok = g.user\n    ok = True\n    if not ok:\n        abort(401)\n") == "unknown"
    assert state("ok = g.user\n    if request.method == 'GET':\n        ok = True\n    if not ok:\n        abort(401)\n") == "unknown"
    rs, _ = _scan(tmp_path, "def deco(fn):\n    def w(*a, **k):\n        ok = g.user\n        ok = True\n"
                            "        if not ok:\n            abort(401)\n        return fn(*a, **k)\n    return w\n"
                            "@app.route('/x')\n@deco\ndef x(): pass\n")
    assert rs["/x"].meta["auth_state"] == "unknown"


# -- fix round 2: resolved guards need evidence in the deny condition, on all bindings ----------

_R2_IMPORTS = "from flask import session\nfrom flask_login import current_user\nfrom functools import wraps\nimport jwt\n"


def _r2_dec(body):
    return (_R2_IMPORTS + "def deco(fn):\n    @wraps(fn)\n    def w(*a, **k):\n" + body +
            "        return fn(*a, **k)\n    return w\n@app.route('/x')\n@deco\ndef x(): pass\n")


def _r2_state(tmp_path, src):
    rs, _ = _scan(tmp_path, src)
    return rs["/x"].meta["auth_state"]


def test_r2_flask_decorator_rebound_or_computed_locals_are_unknown(tmp_path):
    cu = "        ok = current_user.is_authenticated\n"
    abt = "        if not ok:\n            abort(401)\n"
    shapes = {
        "compute": "        ok = compute()\n" + abt,
        "aug": cu + "        ok |= True\n" + abt,
        "for": cu + "        for ok in [True]:\n            pass\n" + abt,
        "with": cu + "        with open('f') as ok:\n            pass\n" + abt,
        "unpack": cu + "        ok, y = True, 1\n" + abt,
        "list": cu + "        ok = [1]\n" + abt,
        "not_false": cu + "        ok = not False\n" + abt,
        "other_call": cu + "        if request.method == 'GET':\n            ok = other()\n" + abt,
        "config": cu + "        if request.method == 'GET':\n            ok = app.config['OPEN']\n" + abt,
        "presence_plus_bare_callee_read": "        if not request.headers.get('K'):\n            abort(401)\n        helper()\n",
    }
    for name, body in shapes.items():
        src = _r2_dec(body)
        if name.startswith("presence"):
            src = "def helper():\n    u = g.user\n" + src
        assert _r2_state(tmp_path, src) == "unknown", name


def test_r2_flask_canonical_decorators_stay_protected(tmp_path):
    shapes = {
        "current_user": "        if not current_user.is_authenticated:\n            abort(401)\n",
        "local": "        ok = current_user.is_authenticated\n        if not ok:\n            abort(401)\n",
        "jwt": "        t = request.headers.get('Authorization', '')\n        if not t:\n            abort(401)\n"
               "        data = jwt.decode(t, 'k', algorithms=['HS256'])\n        g.uid = data['sub']\n",
        "session": "        if 'uid' not in session:\n            abort(401)\n",
        "session_get": "        if not session.get('user_id'):\n            abort(401)\n",
        "lookup": "        t = request.headers.get('X-Token')\n        u = User.query.filter_by(token=t).first()\n"
                  "        if not u:\n            abort(401)\n",
    }
    for name, body in shapes.items():
        assert _r2_state(tmp_path, _r2_dec(body)) == "protected", name
    helper = "def get_current():\n    return g.user\n"
    src = _r2_dec("        if not get_current():\n            abort(401)\n")
    assert _r2_state(tmp_path, helper + src) == "protected"


_I = "        "
_A = _I + "if not current_user.is_authenticated:\n" + _I + "    abort(401)\n"


def test_r3_flask_compositional_evidence_must_be_unknown(tmp_path):
    shapes = {
        "early allow arg": _I + "if request.args.get('debug'):\n" + _I + "    return fn(*a, **k)\n" + _A,
        "early allow header": _I + "if request.headers.get('X-Internal') == '1':\n" + _I + "    return fn(*a, **k)\n" + _A,
        "early allow method": _I + "if request.method == 'OPTIONS':\n" + _I + "    return fn(*a, **k)\n" + _A,
        "elif presence": _I + "if request.headers.get('X-Internal'):\n" + _I + "    pass\n" + _I +
                         "elif not current_user.is_authenticated:\n" + _I + "    abort(401)\n",
        "and with arg": _I + "if not current_user.is_authenticated and request.args.get('k'):\n" + _I + "    abort(401)\n",
        "or True": _I + "if not (current_user.is_authenticated or True):\n" + _I + "    abort(401)\n",
        "auth or header": _I + "if not (current_user.is_authenticated or request.headers.get('X')):\n" + _I + "    abort(401)\n",
        "local or True": _I + "ok = current_user.is_authenticated or True\n" + _I + "if not ok:\n" + _I + "    abort(401)\n",
        "local and arg": _I + "ok = current_user.is_authenticated and request.args.get('k')\n" + _I + "if not ok:\n" + _I + "    abort(401)\n",
        "local or header": _I + "ok = current_user.is_authenticated or request.headers.get('X')\n" + _I + "if not ok:\n" + _I + "    abort(401)\n",
        "ifexp": _I + "ok = current_user.is_authenticated if request.args.get('a') else True\n" + _I + "if not ok:\n" + _I + "    abort(401)\n",
        "deny after return": _I + "return fn(*a, **k)\n" + _A,
        "session and arg": _I + "if 'uid' not in session and not request.args.get('k'):\n" + _I + "    abort(401)\n",
    }
    for name, body in shapes.items():
        assert _r2_state(tmp_path, _r2_dec(body)) == "unknown", name
    helpers = {
        "callee or True": "def helper():\n    return g.user or True\n",
        "callee cond return": "def helper():\n    if request.args.get('d'):\n        return True\n    return g.user\n",
        "callee rebound": "def helper():\n    u = g.user\n    u = True\n    return u\n",
        "callee arg only": "def helper():\n    return request.args.get('t')\n",
    }
    for name, h in helpers.items():
        src = _r2_dec(_I + "if not helper():\n" + _I + "    abort(401)\n")
        assert _r2_state(tmp_path, h + src) == "unknown", name
    src = _r2_dec(_I + "if request.args.get('d'):\n" + _I + "    return fn(*a, **k)\n" + _I + "if not helper():\n" + _I + "    abort(401)\n")
    assert _r2_state(tmp_path, "def helper():\n    return g.user\n" + src) == "unknown"


def test_r3_flask_compositional_evidence_stays_protected(tmp_path):
    shapes = {
        "or force": _I + "if not current_user.is_authenticated or request.args.get('force'):\n" + _I + "    abort(401)\n",
        "positive early allow": _I + "if current_user.is_authenticated:\n" + _I + "    return fn(*a, **k)\n" + _I + "abort(401)\n",
        "session early allow": _I + "if 'uid' in session:\n" + _I + "    return fn(*a, **k)\n" + _I + "abort(401)\n",
        "presence then evidence": _I + "if not request.headers.get('K'):\n" + _I + "    abort(401)\n" + _A,
        "two denies": _A + _I + "if request.args.get('x'):\n" + _I + "    abort(403)\n",
    }
    for name, body in shapes.items():
        assert _r2_state(tmp_path, _r2_dec(body)) == "protected", name


def test_r3_flask_hook_local_or_true_is_unknown(tmp_path):
    def state(body):
        rs, _ = _scan(tmp_path, "@app.before_request\ndef gate():\n    " + body + "@app.route('/x')\ndef x(): pass\n")
        return rs["/x"].meta["auth_state"]
    assert state("ok = g.user\n    if not ok:\n        abort(401)\n") == "protected"
    assert state("ok = g.user or True\n    if not ok:\n        abort(401)\n") == "unknown"
    assert state("if not (g.user or request.args.get('x')):\n        abort(401)\n") == "unknown"
