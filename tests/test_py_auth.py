from pyfix import make_tree
from core.models import Route
from checks.py.project import get_project, clear_project_cache
from checks.py import auth as A

KNOWN = {"login_required"}

def _p(tmp_path, files):
    clear_project_cache()
    return get_project(make_tree(tmp_path, files))

GUARDS = (
    "from flask import abort, g, redirect, url_for\nimport jwt\n"
    "def require_admin(f):\n    def w(*a, **k):\n        if not g.user.is_admin:\n            abort(403)\n        return f(*a, **k)\n    return w\n"
    "def needs_token(f):\n    def w(*a, **k):\n        jwt.decode(k['t'], 'k', algorithms=['HS256'])\n        return f(*a, **k)\n    return w\n"
    "def auth_logged(f):\n    def w(*a, **k):\n        print('call')\n        return f(*a, **k)\n    return w\n"
    "def log_calls(f):\n    return f\n"
    "def via_helper(f):\n    def w(*a, **k):\n        _check()\n        return f(*a, **k)\n    return w\n"
    "def _check():\n    if not g.user:\n        return redirect(url_for('login'))\n"
    "def loop_guard(f):\n    return loop_guard(f)\n"
)

def test_classify(tmp_path):
    p = _p(tmp_path, {"g.py": GUARDS, "v.py": "from g import *\nfrom ext import custom_auth, cached\n"})
    v = lambda n: A.classify_guard(p, "v", n, KNOWN, None).verdict
    assert v("require_admin") == "protects"
    assert v("needs_token") == "protects"          # verifier call counts as deny
    assert v("via_helper") == "protects"           # deny found in a callee
    assert v("auth_logged") == "never"             # auth-named, resolved, no deny
    assert v("log_calls") == "not_guard"           # resolved, not auth-named, no deny
    assert v("custom_auth") == "unknown"           # unresolved, auth-named
    assert v("cached") == "not_guard"              # unresolved, NON_AUTH
    assert v("login_required") == "protects"       # unresolved, known library name
    assert v("loop_guard") == "not_guard"          # recursion terminates

def test_project_definition_beats_known_name(tmp_path):
    p = _p(tmp_path, {"d.py": "def login_required(f):\n    return f\n"})
    assert A.classify_guard(p, "d", "login_required", KNOWN, None).verdict == "never"

def test_rebound_known_name_is_not_trusted(tmp_path):
    p = _p(tmp_path, {"d.py": "login_required = make_guard()\n"})
    assert A.classify_guard(p, "d", "login_required", KNOWN, None).verdict == "unknown"

def test_public_marker_is_not_a_guard(tmp_path):
    p = _p(tmp_path, {"d.py": "x = 1\n"})
    assert A.classify_guard(p, "d", "public", KNOWN, None).verdict == "not_guard"

def test_permission_class_and_status_denials(tmp_path):
    p = _p(tmp_path, {"d.py": (
        "class Deny:\n    def has_permission(self, request, view):\n        return request.user.ok\n"
        "class Allow:\n    def has_permission(self, request, view):\n        return True\n"
        "def resp(f):\n    def w():\n        return {}, 401\n    return w\n"
    )})
    v = lambda n: A.classify_guard(p, "d", n, KNOWN, None).verdict
    assert v("Deny") == "protects"
    assert v("Allow") == "not_guard"
    assert v("resp") == "protects"

def test_is_auth_named():
    assert A.is_auth_named("maybe_user")
    assert A.is_auth_named("get_current_user")
    assert not A.is_auth_named("list_users_page")

def test_decide_precedence():
    prot, unk, nev = A.Guard("a", "protects"), A.Guard("b", "unknown"), A.Guard("c", "never")
    assert A.decide([unk, prot], []).state == A.PROTECTED
    assert A.decide([unk], []).state == A.UNKNOWN and A.decide([unk], []).unresolved == "b"
    assert A.decide([nev], []).state == A.UNPROTECTED
    assert A.decide([], [("protects", "before_request x")]).source == "before_request x"
    assert A.decide([], [("unknown", "middleware M")]).state == A.UNKNOWN

def test_findings(tmp_path):
    r_unp = Route("/a", ["POST"], "a", "v.py", 1)
    r_unk = Route("/b", ["GET"], "b", "v.py", 2)
    r_pub = Route("/c", ["GET"], "c", "v.py", 3, explicit_access="PermitAll")
    A.apply(r_unp, A.AuthResult(A.UNPROTECTED))
    A.apply(r_unk, A.AuthResult(A.UNKNOWN, unresolved="custom_auth"))
    A.apply(r_pub, A.AuthResult(A.UNPROTECTED))
    fs = A.missing_auth_findings([r_unp, r_unk, r_pub])
    assert [(f.route.path, f.severity, f.confidence) for f in fs] == [("/a", "medium", None), ("/b", "low", "REVIEW")]
    assert "custom_auth" in fs[1].description
    assert r_unk.meta["auth_state"] == "unknown"

def test_apply_sets_decorators_and_source():
    r = Route("/a", ["GET"], "a", "v.py", 1)
    A.apply(r, A.decide([A.Guard("x", "protects"), A.Guard("y", "never")], []))
    assert r.auth_decorators == ["x"]
    assert r.meta["auth_state"] == "protected" and r.meta["auth_source"] == "@x"
    assert "auth_unresolved" not in r.meta

def test_never_denies_finding(tmp_path):
    p = _p(tmp_path, {"g.py": GUARDS})
    g = A.classify_guard(p, "g", "auth_logged", KNOWN, None)
    fs = A.never_denies_findings([g, g], p)
    assert [(f.check_id, f.file, f.severity) for f in fs] == [("PY-AUTHZ-004", "g.py", "high")]

def test_weak_evidence_needs_auth_name(tmp_path):
    p = _p(tmp_path, {"w.py": (
        "from fastapi import HTTPException\n"
        "class NotLoggedIn(Exception):\n    pass\n"
        "def validate_json(f):\n    def w(d):\n        if not d:\n            raise BadRequest('x')\n        return f(d)\n    return w\n"
        "def decodes(f):\n    def w(data):\n        data.decode()\n        return f(data)\n    return w\n"
        "def get_item_or_404(i):\n    raise HTTPException(status_code=404)\n"
        "def require_login(f):\n    def w():\n        raise NotLoggedIn()\n    return w\n"
        "class IsAdminPerm:\n    def helper(self):\n        raise ValueError('x')\n"
        "    def has_permission(self, request, view):\n        return True\n"
    )})
    v = lambda n: A.classify_guard(p, "w", n, KNOWN, None).verdict
    assert v("validate_json") == "not_guard"
    assert v("decodes") == "not_guard"
    assert v("get_item_or_404") == "not_guard"
    assert v("require_login") == "protects"
    assert v("IsAdminPerm") == "never"
    sym = p.resolve("w", "require_login")
    assert A.deny_strength(p, sym) == "weak"
    assert A.deny_strength(p, p.resolve("w", "IsAdminPerm")) is None

ROUND2 = (
    "from django.contrib.auth import get_user_model, login\nimport jwt\n"
    "from flask import abort, redirect, url_for\nfrom django.conf import settings\n"
    "class InvalidTokenizerError(Exception):\n    pass\n"
    "def contains_forbidden_words(t):\n    return 'x' in t\n"
    "def n1(f):\n    def w(t):\n        contains_forbidden_words(t)\n        return f(t)\n    return w\n"
    "def n2(f):\n    def w(r):\n        get_user_model()\n        login(r, None)\n        jwt.encode({}, 'k')\n        return f(r)\n    return w\n"
    "def n3(f):\n    def w(r):\n        redirect('/blog/login-tips')\n        redirect(url_for('post_login_home'))\n        return f(r, status=settings.PORT_4013)\n    return w\n"
    "def tok(f):\n    raise InvalidTokenizerError()\n"
    "def oauth(f):\n    raise OAuthError()\n"
    "def fad(f):\n    raise FileAccessDenied()\n"
    "def require_json(f):\n    raise BadRequest()\n"
    "def secure_headers(f):\n    raise ValueError()\n"
    "def _nf():\n    abort(404)\n"
    "def admin_item(f):\n    _nf()\n    return f\n"
    "def require_item(f):\n    _nf()\n    return f\n"
    "def is_login(f):\n    def w(r):\n        return redirect('/accounts/login/?next=/')\n    return w\n"
    "def ep_login(f):\n    def w(r):\n        return redirect(url_for('auth.login'))\n    return w\n"
    "def code_name(f):\n    def w(r):\n        return {}, 403\n    return w\n"
    "def raises_forbidden(f):\n    def w(r):\n        raise Forbidden()\n    return w\n"
)

def test_round2_matchers(tmp_path):
    p = _p(tmp_path, {"r.py": ROUND2})
    v = lambda n: A.classify_guard(p, "r", n, KNOWN, None).verdict
    for n in ("n1", "n2", "n3"):
        assert v(n) == "not_guard", n
    # resolved, no deny: "never" needs a strictly auth-shaped name
    for n in ("require_json", "secure_headers", "require_item"):
        assert v(n) == "not_guard", n
    assert v("admin_item") == "never"
    for n in ("tok", "oauth", "fad"):
        assert A.deny_strength(p, p.resolve("r", n)) == "weak", n
    for n in ("is_login", "ep_login", "code_name", "raises_forbidden"):
        assert v(n) == "protects", n

def test_never_uses_strict_name_unknown_uses_broad(tmp_path):
    p = _p(tmp_path, {"m.py": "def maybe_user(f):\n    return f\ndef require_login(f):\n    return f\n"})
    assert A.classify_guard(p, "m", "maybe_user", KNOWN, None).verdict == "never"
    assert A.classify_guard(p, "m", "require_login", KNOWN, None).verdict == "never"
    p2 = _p(tmp_path / "x", {"u.py": "from ext import require_json\n"})
    assert A.classify_guard(p2, "u", "require_json", KNOWN, None).verdict == "unknown"


def test_round4_http_forbidden_family(tmp_path):
    p = _p(tmp_path, {"h.py": (
        "from django.http import HttpResponseForbidden\nfrom aiohttp import web\n"
        "def require_staff(f):\n    def w(r):\n        if not r.user.is_staff:\n            return HttpResponseForbidden()\n        return f(r)\n    return w\n"
        "def gate(f):\n    def w(r):\n        if not r.ok:\n            raise web.HTTPUnauthorized()\n        return f(r)\n    return w\n"
        "def gate2(f):\n    def w(r):\n        raise web.HTTPForbidden()\n    return w\n"
    )})
    v = lambda n: A.classify_guard(p, "h", n, KNOWN, None).verdict
    assert v("require_staff") == "protects"
    assert v("gate") == "protects"
    assert v("gate2") == "protects"


def test_round4_strict_name_segments():
    s = A._is_strict_auth_name
    for n in ("validate_author", "log_users_page", "require_json", "secure_headers"):
        assert not s(n), n
    for n in ("auth_required", "requireAdmin", "IsStaffPermission", "maybe_user",
              "get_current_user", "require_token", "JWTAuth", "auth_logged"):
        assert s(n), n


def test_round4_reraise_is_not_evidence(tmp_path):
    p = _p(tmp_path, {"x.py": (
        "def auth_a(f):\n    def w():\n        try:\n            return f()\n        except Exception:\n            log()\n            raise\n    return w\n"
        "def auth_b(f):\n    def w():\n        try:\n            return f()\n        except Exception as e:\n            raise RuntimeError('x') from e\n    return w\n"
        "def auth_c(f):\n    def w():\n        try:\n            return f()\n        except ValueError:\n            raise PermissionDenied()\n    return w\n"
    )})
    v = lambda n: A.classify_guard(p, "x", n, KNOWN, None).verdict
    assert v("auth_a") == "never"
    assert v("auth_b") == "never"
    assert v("auth_c") == "protects"  # strong auth exception still counts


def test_round4_code_name_anchored(tmp_path):
    p = _p(tmp_path, {"c.py": (
        "from http import HTTPStatus\nfrom fastapi import HTTPException, status\nfrom flask import abort\n"
        "def auth_cfg(f):\n    def w(r):\n        return respond(r, status=cfg.is_forbidden)\n    return w\n"
        "def auth_abort(f):\n    def w(r):\n        abort(HTTPStatus.FORBIDDEN)\n    return w\n"
        "def other_abort(f):\n    def w(r):\n        abort(HTTPStatus.NOT_FOUND)\n    return w\n"
        "def other_http(f):\n    def w(r):\n        raise HTTPException(status.HTTP_403_FORBIDDEN)\n    return w\n"
    )})
    v = lambda n: A.classify_guard(p, "c", n, KNOWN, None).verdict
    assert A.deny_strength(p, p.resolve("c", "auth_cfg")) is None
    assert v("auth_cfg") == "never"
    assert A.deny_strength(p, p.resolve("c", "auth_abort")) == "strong"
    assert A.deny_strength(p, p.resolve("c", "other_abort")) == "weak"
    assert v("other_abort") == "not_guard"
    assert A.deny_strength(p, p.resolve("c", "other_http")) == "strong"
    assert v("other_http") == "protects"


def test_round4_unverified_jwt_is_not_evidence(tmp_path):
    p = _p(tmp_path, {"j.py": (
        "import jwt\n"
        "def auth_a(f):\n    def w(t):\n        jwt.decode(t, options={'verify_signature': False})\n        return f(t)\n    return w\n"
        "def auth_b(f):\n    def w(t):\n        jwt.decode(t, 'k', verify=False)\n        return f(t)\n    return w\n"
        "def auth_c(f):\n    def w(t):\n        jwt.decode(t, 'k', algorithms=['HS256'])\n        return f(t)\n    return w\n"
    )})
    v = lambda n: A.classify_guard(p, "j", n, KNOWN, None).verdict
    assert v("auth_a") == "never"
    assert v("auth_b") == "never"
    assert v("auth_c") == "protects"


def test_round4_never_uses_resolved_leaf(tmp_path):
    p = _p(tmp_path, {
        "g.py": "def auth_logged(f):\n    return f\ndef plain(f):\n    return f\n",
        "v.py": "from g import auth_logged as deco, plain as auth_required\n",
    })
    assert A.classify_guard(p, "v", "deco", KNOWN, None).verdict == "never"
    assert A.classify_guard(p, "v", "auth_required", KNOWN, None).verdict == "not_guard"
