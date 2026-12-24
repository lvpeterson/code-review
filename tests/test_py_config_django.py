"""Django configuration rules (checks/py/rules_config_django.py), run end to end."""
import pytest

from pytaint import run
from languages.python.django_analyzer import DjangoAnalyzer

HARDENED = {
    "DEBUG": "False",
    "ALLOWED_HOSTS": '["example.com"]',
    "INSTALLED_APPS": '["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions"]',
    "MIDDLEWARE": ('["django.middleware.security.SecurityMiddleware", '
                   '"django.contrib.sessions.middleware.SessionMiddleware", '
                   '"django.middleware.csrf.CsrfViewMiddleware", '
                   '"django.contrib.auth.middleware.AuthenticationMiddleware", '
                   '"django.middleware.clickjacking.XFrameOptionsMiddleware"]'),
    "SECURE_SSL_REDIRECT": "True",
    "SECURE_HSTS_SECONDS": "31536000",
    "SESSION_COOKIE_SECURE": "True",
    "CSRF_COOKIE_SECURE": "True",
    "SESSION_COOKIE_HTTPONLY": "True",
    "SESSION_COOKIE_SAMESITE": '"Lax"',
    "X_FRAME_OPTIONS": '"DENY"',
    "SECURE_CONTENT_TYPE_NOSNIFF": "True",
    "SECURE_REFERRER_POLICY": '"same-origin"',
    "PASSWORD_HASHERS": '["django.contrib.auth.hashers.Argon2PasswordHasher"]',
    "AUTH_PASSWORD_VALIDATORS": '[{"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"}]',
    "SESSION_COOKIE_AGE": "1209600",
    "DATA_UPLOAD_MAX_MEMORY_SIZE": "2621440",
    "DATA_UPLOAD_MAX_NUMBER_FIELDS": "1000",
    "FILE_UPLOAD_MAX_MEMORY_SIZE": "2621440",
    "LOGGING": '{"version": 1, "disable_existing_loggers": False, "handlers": {"console": {"class": "logging.StreamHandler"}}}',
}
IDS = {"CONFIG-001", "CONFIG-002", "PY-CFG-001", "PY-CFG-002", "PY-CFG-003", "PY-CFG-004", "AUTH-006",
       "PY-SESS-002", "PY-SESS-003", "PY-RES-002", "PY-ERR-004", "PY-LOG-004"}
LOWER = {"high": "medium", "medium": "low", "low": "low"}


@pytest.fixture(autouse=True)
def every_candidate_is_settings(monkeypatch):
    """These tests read values from bare settings files with no Django project around them. Which
    modules count as settings is tested in test_py_plan3_fixes."""
    from checks.py import config_model
    monkeypatch.setattr(config_model, "_proven_settings",
                        lambda p: {m.name for m in config_model._settings_candidates(p)})


def src(extra="", **over):
    d = dict(HARDENED)
    d.update(over)
    lines = ["import os", "import re"] + ([extra.strip()] if extra else []) + [
        f"{k} = {v}" for k, v in d.items() if v is not None]
    return "\n".join(lines) + "\n"


def scan(tmp_path, source, extra_files=None, routes=True):
    files = {"settings.py": source}
    if routes:
        files["urls.py"] = "from django.urls import path\nurlpatterns = []\n"
    files.update(extra_files or {})
    return run(tmp_path, files, "django")


def hits(findings, rid, setting=None):
    return [f for f in findings if f.check_id == rid and (setting is None or setting.lower() in f.title.lower())]


def mine(findings):
    return [f for f in findings if f.check_id in IDS]


# id, setting, insecure expr, severity, secure expr, insecure env default, None is insecure, missing is insecure
ROWS = [
    ("CONFIG-001", "DEBUG", "True", "medium", "False", 'os.environ.get("DEBUG", "True")', False, False),
    ("PY-CFG-001", "ALLOWED_HOSTS", '["*"]', "medium", '["example.com"]',
     'os.environ.get("H", "*").split(",")', False, False),
    ("PY-CFG-002", "SECURE_SSL_REDIRECT", "False", "low", "True", 'os.environ.get("R", "")', True, True),
    ("PY-CFG-002", "SECURE_HSTS_SECONDS", "0", "low", "31536000", 'int(os.environ.get("H", "0"))', True, True),
    ("PY-CFG-004", "X_FRAME_OPTIONS", '"ALLOWALL"', "low", '"SAMEORIGIN"',
     'os.environ.get("X", "ALLOWALL")', False, False),
    ("PY-CFG-004", "SECURE_CONTENT_TYPE_NOSNIFF", "False", "low", "True", 'os.environ.get("N", "")', True, False),
    ("PY-CFG-004", "SECURE_REFERRER_POLICY", '"unsafe-url"', "low", '"strict-origin"',
     'os.environ.get("P", "origin-when-cross-origin")', False, False),
    ("AUTH-006", "SESSION_COOKIE_SECURE", "False", "medium", "True", 'os.environ.get("S", "")', True, True),
    ("AUTH-006", "CSRF_COOKIE_SECURE", "False", "medium", "True", 'os.environ.get("S", "")', True, True),
    ("AUTH-006", "SESSION_COOKIE_HTTPONLY", "False", "medium", "True", 'os.environ.get("S", "")', True, False),
    ("AUTH-006", "SESSION_COOKIE_SAMESITE", '"None"', "low", '"Strict"', 'os.environ.get("S", "None")', True, False),
    ("PY-SESS-002", "PASSWORD_HASHERS", '["django.contrib.auth.hashers.MD5PasswordHasher", "x.Argon2"]', "high",
     '["x.Argon2", "django.contrib.auth.hashers.MD5PasswordHasher"]',
     '[os.environ.get("H", "django.contrib.auth.hashers.UnsaltedSHA1PasswordHasher")]', False, False),
    ("PY-SESS-002", "AUTH_PASSWORD_VALIDATORS", "[]", "low", '[{"NAME": "x"}]',
     'list(os.environ.get("V", "").split())', True, True),
    ("PY-SESS-003", "SESSION_COOKIE_AGE", "31536000", "low", "2592000",
     'int(os.environ.get("A", "31536000"))', False, False),
    ("PY-RES-002", "DATA_UPLOAD_MAX_MEMORY_SIZE", "None", "medium", "2621440",
     'None if os.getenv("D", "") == "" else 5', True, False),
    ("PY-RES-002", "DATA_UPLOAD_MAX_NUMBER_FIELDS", "None", "medium", "1000",
     'None if os.getenv("D", "") == "" else 5', True, False),
    ("PY-RES-002", "FILE_UPLOAD_MAX_MEMORY_SIZE", "1073741824", "low", "104857600",
     'int(os.environ.get("F", "1073741824"))', False, False),
]
_PARAMS = [pytest.param(*r, id=r[1]) for r in ROWS]


@pytest.mark.parametrize("rid,name,bad,sev,ok,bad_env,none_bad,missing_bad", _PARAMS)
def test_insecure_const(tmp_path, rid, name, bad, sev, ok, bad_env, none_bad, missing_bad):
    found = hits(scan(tmp_path, src(**{name: bad})), rid, name)
    assert len(found) == 1, found
    assert found[0].severity == sev and found[0].confidence is None
    assert found[0].file == "settings.py"
    assert found[0].line == [ln for ln in src(**{name: bad}).splitlines()].index(f"{name} = {bad}") + 1


@pytest.mark.parametrize("rid,name,bad,sev,ok,bad_env,none_bad,missing_bad", _PARAMS)
def test_secure_const_is_clean(tmp_path, rid, name, bad, sev, ok, bad_env, none_bad, missing_bad):
    assert hits(scan(tmp_path, src(**{name: ok})), rid, name) == []


@pytest.mark.parametrize("rid,name,bad,sev,ok,bad_env,none_bad,missing_bad", _PARAMS)
def test_required_env_is_not_reported(tmp_path, rid, name, bad, sev, ok, bad_env, none_bad, missing_bad):
    assert hits(scan(tmp_path, src(**{name: 'os.environ["X"]'})), rid, name) == []


@pytest.mark.parametrize("rid,name,bad,sev,ok,bad_env,none_bad,missing_bad", _PARAMS)
def test_env_without_default_ships_none(tmp_path, rid, name, bad, sev, ok, bad_env, none_bad, missing_bad):
    found = hits(scan(tmp_path, src(**{name: 'os.getenv("X")'})), rid, name)
    if none_bad:
        assert [(f.severity, f.confidence) for f in found] == [(LOWER[sev], "REVIEW")]
    else:
        assert found == []


@pytest.mark.parametrize("rid,name,bad,sev,ok,bad_env,none_bad,missing_bad", _PARAMS)
def test_insecure_env_default_ships(tmp_path, rid, name, bad, sev, ok, bad_env, none_bad, missing_bad):
    found = hits(scan(tmp_path, src(**{name: bad_env})), rid, name)
    assert [(f.severity, f.confidence) for f in found] == [(sev, None)]


@pytest.mark.parametrize("rid,name,bad,sev,ok,bad_env,none_bad,missing_bad", _PARAMS)
def test_unknown_is_review_one_lower(tmp_path, rid, name, bad, sev, ok, bad_env, none_bad, missing_bad):
    found = hits(scan(tmp_path, src(**{name: "get_flag()"})), rid, name)
    assert [(f.severity, f.confidence) for f in found] == [(LOWER[sev], "REVIEW")]


@pytest.mark.parametrize("rid,name,bad,sev,ok,bad_env,none_bad,missing_bad", _PARAMS)
def test_missing_setting(tmp_path, rid, name, bad, sev, ok, bad_env, none_bad, missing_bad):
    complete = hits(scan(tmp_path, src(**{name: None})), rid, name)
    incomplete = hits(scan(tmp_path, src("from external_pkg import *\n", **{name: None})), rid, name)
    if missing_bad:
        assert [(f.severity, f.confidence, f.line) for f in complete] == [(sev, None, 1)]
        assert [(f.severity, f.confidence, f.line) for f in incomplete] == [(LOWER[sev], "REVIEW", 1)]
    else:
        assert complete == [] and incomplete == []


def test_missing_settings_review_when_view_incomplete(tmp_path):
    source = src("from external_pkg import *\n", SECURE_HSTS_SECONDS=None, SECURE_SSL_REDIRECT=None,
                 SESSION_COOKIE_SECURE=None, CSRF_COOKIE_SECURE=None)
    found = scan(tmp_path, source)
    for rid, name in (("PY-CFG-002", "SECURE_HSTS_SECONDS"), ("PY-CFG-002", "SECURE_SSL_REDIRECT"),
                      ("AUTH-006", "SESSION_COOKIE_SECURE"), ("AUTH-006", "CSRF_COOKIE_SECURE")):
        got = hits(found, rid, name)
        assert len(got) == 1 and got[0].confidence == "REVIEW", name
    assert hits(found, "CONFIG-001") == []  # DEBUG is set, not missing


def test_debug_missing_is_safe_even_when_incomplete(tmp_path):
    found = scan(tmp_path, src("from external_pkg import *\n", DEBUG=None))
    assert hits(found, "CONFIG-001") == []


def test_debug_finding_uses_the_shared_builder(tmp_path):
    f = hits(scan(tmp_path, src(DEBUG="True")), "CONFIG-001")[0]
    assert f.title == "Debug mode appears to be enabled" and f.severity == "medium"


def test_dev_settings_not_flagged(tmp_path):
    found = scan(tmp_path, src(DEBUG="False"), {"settings_dev.py": "DEBUG = True\nSECURE_SSL_REDIRECT = False\n",
                                                "local.py": "DEBUG = True\n"})
    assert mine(found) == []


def test_prod_override_clears_base(tmp_path):
    files = {"conf/__init__.py": "", "conf/settings/__init__.py": "",
             "conf/settings/base.py": src(DEBUG="True", SECURE_SSL_REDIRECT="False"),
             "conf/settings/prod.py": "from .base import *\nDEBUG = False\nSECURE_SSL_REDIRECT = True\n"}
    found = run(tmp_path, files, "django")
    assert mine(found) == []


def test_base_assignment_inherited_by_two_views_is_reported_once(tmp_path):
    files = {"conf/__init__.py": "", "conf/settings/__init__.py": "",
             "conf/settings/base.py": src(DEBUG="True"),
             "conf/settings/prod.py": "from .base import *\n",
             "conf/settings/staging.py": "from .base import *\n",
             "conf/settings/qa.py": "from .base import *\n"}
    # base is star-imported, so it is not a view itself; prod and staging inherit the one assignment
    found = hits(run(tmp_path, files, "django"), "CONFIG-001")
    assert len(found) == 1
    assert found[0].file.endswith("base.py")
    assert "conf.settings.prod" in found[0].description and "conf.settings.staging" in found[0].description


def test_missing_finding_is_reported_per_view_and_per_setting(tmp_path):
    files = {"a/__init__.py": "", "a/settings.py": src(SECURE_SSL_REDIRECT=None, SECURE_HSTS_SECONDS=None),
             "b/__init__.py": "", "b/settings.py": src(SECURE_SSL_REDIRECT=None),
             "a/manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'a.settings')\n",
             "b/wsgi.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'b.settings')\n"}
    found = hits(run(tmp_path, files, "django"), "PY-CFG-002")
    got = sorted((f.file, f.title.split()[0]) for f in found)
    assert got == [("a/settings.py", "SECURE_HSTS_SECONDS"), ("a/settings.py", "SECURE_SSL_REDIRECT"),
                   ("b/settings.py", "SECURE_SSL_REDIRECT")]


def test_hardened_settings_are_clean(tmp_path):
    assert mine(scan(tmp_path, src())) == []


def test_not_django_framework_reports_nothing(tmp_path):
    from checks.py.config_model import django_settings  # noqa: F401
    from checks.py.rules_config_django import django_config
    from checks.py.project import clear_project_cache, get_project
    from pyfix import make_tree
    clear_project_cache()
    make_tree(tmp_path, {"settings.py": src(DEBUG="True")})
    project = get_project(tmp_path)
    assert django_config(project, [], "flask") == []
    assert django_config(project, [], "fastapi") == []
    assert django_config(project, [], "django") != []


def test_api_surface_stamped_when_any_route_is_api(tmp_path):
    files = {"settings.py": src(DEBUG="True", SECURE_SSL_REDIRECT=None),
             "urls.py": "from django.urls import path\nfrom rest_framework.decorators import api_view\n"
                        "from rest_framework.response import Response\n\n"
                        "@api_view(['GET'])\ndef ping(request):\n    return Response({})\n\n"
                        "urlpatterns = [path('ping/', ping)]\n"}
    found = mine(run(tmp_path, files, "django"))
    assert found and all(f.api_surface is True for f in found)


def test_api_surface_unknown_without_api_routes(tmp_path):
    found = mine(scan(tmp_path, src(DEBUG="True")))
    assert found and all(f.api_surface is None for f in found)


# -- PY-CFG-001 ------------------------------------------------------------------------------


def test_allowed_hosts_star_inside_a_partly_unreadable_list_ships(tmp_path):
    f = hits(scan(tmp_path, src(ALLOWED_HOSTS='["*", get_host()]')), "PY-CFG-001")
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]


def test_allowed_hosts_partly_unreadable_without_star_is_review(tmp_path):
    f = hits(scan(tmp_path, src(ALLOWED_HOSTS='["a.example", get_host()]')), "PY-CFG-001")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_allowed_hosts_string_star(tmp_path):
    assert len(hits(scan(tmp_path, src(ALLOWED_HOSTS='"*"')), "PY-CFG-001")) == 1


def test_allowed_hosts_star_substring_of_a_host_is_not_a_wildcard(tmp_path):
    assert hits(scan(tmp_path, src(ALLOWED_HOSTS='["*.example.com", ".example.com"]')), "PY-CFG-001") == []


# -- PY-CFG-002 SECURE_PROXY_SSL_HEADER ----------------------------------------------------------


def test_proxy_ssl_header_is_review(tmp_path):
    f = hits(scan(tmp_path, src(SECURE_PROXY_SSL_HEADER='("HTTP_X_FORWARDED_PROTO", "https")')),
             "PY-CFG-002", "SECURE_PROXY_SSL_HEADER")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_proxy_ssl_header_none_or_absent_is_clean(tmp_path):
    assert hits(scan(tmp_path, src(SECURE_PROXY_SSL_HEADER="None")), "PY-CFG-002", "PROXY") == []
    assert hits(scan(tmp_path, src()), "PY-CFG-002", "PROXY") == []


def test_hsts_is_independent_of_ssl_redirect(tmp_path):
    # no combination of the redirect setting clears a missing/zero HSTS finding
    for redirect in ("True", "False", "get_flag()", 'os.environ["R"]', 'os.getenv("R")', None):
        f = hits(scan(tmp_path, src(SECURE_SSL_REDIRECT=redirect, SECURE_HSTS_SECONDS="0")),
                 "PY-CFG-002", "SECURE_HSTS_SECONDS")
        assert [(x.severity, x.confidence) for x in f] == [("low", None)], redirect


# -- PY-CFG-003 --------------------------------------------------------------------------------

SEC = "django.middleware.security.SecurityMiddleware"
SESS = "django.contrib.sessions.middleware.SessionMiddleware"
CSRF = "django.middleware.csrf.CsrfViewMiddleware"
AUTHMW = "django.contrib.auth.middleware.AuthenticationMiddleware"
XFO = "django.middleware.clickjacking.XFrameOptionsMiddleware"


def mw(*items):
    return "[" + ", ".join(f'"{i}"' for i in items) + "]"


@pytest.mark.parametrize("missing,cls,sev", [
    (SEC, "SecurityMiddleware", "medium"), (CSRF, "CsrfViewMiddleware", "medium"),
    (AUTHMW, "AuthenticationMiddleware", "medium"), (XFO, "XFrameOptionsMiddleware", "low")])
def test_missing_middleware_class(tmp_path, missing, cls, sev):
    full = [SEC, SESS, CSRF, AUTHMW, XFO]
    items = [m for m in full if m != missing]
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(*items))), "PY-CFG-003")
    assert [(x.severity, x.confidence) for x in f] == [(sev, None)]
    assert cls in f[0].title


def test_one_finding_per_missing_class(tmp_path):
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(SESS))), "PY-CFG-003")
    assert sorted(x.title for x in f) == sorted(set(x.title for x in f)) and len(f) == 4


def test_auth_middleware_not_required_without_contrib_auth(tmp_path):
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(SEC, SESS, CSRF, XFO), INSTALLED_APPS='["django.contrib.sessions"]')),
             "PY-CFG-003")
    assert f == []


@pytest.mark.parametrize("apps,expect", [
    ('["django.contrib.auth"]', ("medium", None)),
    ('["django.contrib.auth.apps.AuthConfig"]', ("medium", None)),
    ('get_apps()', ("low", "REVIEW")),
    ('os.environ["APPS"].split(",")', ("low", "REVIEW")),
    ('["django.contrib.authx", "myauth"]', None),
    (None, ("low", "REVIEW")),
])
def test_auth_middleware_depends_on_installed_apps(tmp_path, apps, expect):
    extra = "from external_pkg import *\n" if apps is None else ""
    f = hits(scan(tmp_path, src(extra, MIDDLEWARE=mw(SEC, SESS, CSRF, XFO), INSTALLED_APPS=apps)), "PY-CFG-003")
    if expect is None:
        assert f == []
    else:
        assert [(x.severity, x.confidence) for x in f] == [expect]


def test_installed_apps_absent_in_complete_view_means_auth_not_installed(tmp_path):
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(SEC, SESS, CSRF, XFO), INSTALLED_APPS=None)), "PY-CFG-003")
    assert f == []


def test_security_middleware_not_first(tmp_path):
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(SESS, SEC, CSRF, AUTHMW, XFO))), "PY-CFG-003")
    assert [(x.severity, x.confidence) for x in f] == [("low", None)]
    assert "first" in f[0].title


def test_unknown_middleware_is_review(tmp_path):
    f = hits(scan(tmp_path, src(MIDDLEWARE="build()")), "PY-CFG-003")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_partly_unreadable_middleware_with_every_class_listed_is_clean(tmp_path):
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(SEC, SESS, CSRF, AUTHMW, XFO)[:-1] + ", extra()]")), "PY-CFG-003")
    assert f == []


def test_middleware_absent_is_review(tmp_path):
    f = hits(scan(tmp_path, src(MIDDLEWARE=None)), "PY-CFG-003")
    assert len(f) == 1 and f[0].confidence == "REVIEW" and f[0].line == 1


def test_same_named_class_from_another_module_is_review_not_clean(tmp_path):
    items = ["app.mw.SecurityMiddleware", SESS, CSRF, AUTHMW, XFO]
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(*items))), "PY-CFG-003")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_substring_of_a_class_name_is_not_a_match(tmp_path):
    items = ["app.mw.NotSecurityMiddlewareX", SESS, CSRF, AUTHMW, XFO]
    f = hits(scan(tmp_path, src(MIDDLEWARE=mw(*items))), "PY-CFG-003")
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]


# -- PY-CFG-004 / AUTH-006 details -----------------------------------------------------------------


@pytest.mark.parametrize("policy,flagged", [
    ('"unsafe-url"', True), ('"no-referrer-when-downgrade"', True), ('"origin-when-cross-origin"', True),
    ('"no-referrer"', False), ('"same-origin"', False),
    ('("no-referrer-when-downgrade", "strict-origin-when-cross-origin")', False),
    ('"strict-origin-when-cross-origin, unsafe-url"', True),
    ('["same-origin", "unsafe-url"]', True),
])
def test_referrer_policy_values(tmp_path, policy, flagged):
    f = hits(scan(tmp_path, src(SECURE_REFERRER_POLICY=policy)), "PY-CFG-004", "SECURE_REFERRER_POLICY")
    assert bool(f) is flagged


@pytest.mark.parametrize("value,flagged", [
    ('"DENY"', False), ('"SAMEORIGIN"', False), ('"deny"', False), ('"ALLOW-FROM https://a"', True),
    ('"ALLOWALL"', True), ('""', True), ('None', True), ('False', True)])
def test_x_frame_options_values(tmp_path, value, flagged):
    f = hits(scan(tmp_path, src(X_FRAME_OPTIONS=value)), "PY-CFG-004", "X_FRAME_OPTIONS")
    assert bool(f) is flagged


@pytest.mark.parametrize("value,flagged", [
    ("None", True), ('"None"', True), ('"none"', True), ("False", True), ('"Lax"', False), ('"Strict"', False)])
def test_samesite_values(tmp_path, value, flagged):
    f = hits(scan(tmp_path, src(SESSION_COOKIE_SAMESITE=value)), "AUTH-006", "SESSION_COOKIE_SAMESITE")
    assert bool(f) is flagged


@pytest.mark.parametrize("hasher,flagged", [
    ("django.contrib.auth.hashers.MD5PasswordHasher", True),
    ("django.contrib.auth.hashers.SHA1PasswordHasher", True),
    ("django.contrib.auth.hashers.UnsaltedMD5PasswordHasher", True),
    ("django.contrib.auth.hashers.UnsaltedSHA1PasswordHasher", True),
    ("django.contrib.auth.hashers.PBKDF2PasswordHasher", False),
    ("django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher", False),
    ("django.contrib.auth.hashers.Argon2PasswordHasher", False),
    ("django.contrib.auth.hashers.BCryptSHA256PasswordHasher", False),
])
def test_first_password_hasher(tmp_path, hasher, flagged):
    f = hits(scan(tmp_path, src(PASSWORD_HASHERS=f'["{hasher}"]')), "PY-SESS-002", "PASSWORD_HASHERS")
    assert bool(f) is flagged
    if flagged:
        assert f[0].severity == "high"


def test_password_hashers_unreadable_first_entry_is_review(tmp_path):
    f = hits(scan(tmp_path, src(PASSWORD_HASHERS='[make_hasher(), "django.contrib.auth.hashers.MD5PasswordHasher"]')),
             "PY-SESS-002", "PASSWORD_HASHERS")
    assert [(x.severity, x.confidence) for x in f] == [("medium", "REVIEW")]


def test_session_cookie_age_boundary(tmp_path):
    assert hits(scan(tmp_path, src(SESSION_COOKIE_AGE="2592000")), "PY-SESS-003") == []
    assert len(hits(scan(tmp_path, src(SESSION_COOKIE_AGE="2592001")), "PY-SESS-003")) == 1


def test_upload_limit_boundary(tmp_path):
    assert hits(scan(tmp_path, src(FILE_UPLOAD_MAX_MEMORY_SIZE="104857600")), "PY-RES-002") == []
    assert len(hits(scan(tmp_path, src(FILE_UPLOAD_MAX_MEMORY_SIZE="104857601")), "PY-RES-002")) == 1


# -- CONFIG-002 ------------------------------------------------------------------------------------

CORS_APPS = '["django.contrib.auth", "corsheaders"]'


def cors(tmp_path, **over):
    over.setdefault("INSTALLED_APPS", CORS_APPS)
    return hits(scan(tmp_path, src(**over)), "CONFIG-002")


@pytest.mark.parametrize("name", ["CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"])
def test_cors_allow_all_severity_follows_credentials(tmp_path, name):
    cases = [("True", "high", None), ("False", "medium", None), (None, "medium", None),
             ('os.getenv("C")', "medium", None), ("get_flag()", "medium", None),
             ('os.environ["C"]', "medium", None)]
    for creds, sev, conf in cases:
        f = cors(tmp_path, **{name: "True", "CORS_ALLOW_CREDENTIALS": creds})
        assert [(x.severity, x.confidence) for x in f] == [(sev, conf)], creds


def test_cors_allow_all_false_or_unset_is_clean(tmp_path):
    assert cors(tmp_path, CORS_ALLOW_ALL_ORIGINS="False", CORS_ALLOW_CREDENTIALS="True") == []
    assert cors(tmp_path, CORS_ALLOW_CREDENTIALS="True") == []
    assert cors(tmp_path, CORS_ALLOW_ALL_ORIGINS='os.environ["X"]') == []
    assert cors(tmp_path, CORS_ALLOW_ALL_ORIGINS='os.getenv("X")') == []


def test_cors_allow_all_unknown_is_review_one_lower(tmp_path):
    f = cors(tmp_path, CORS_ALLOW_ALL_ORIGINS="get_flag()", CORS_ALLOW_CREDENTIALS="True")
    assert [(x.severity, x.confidence) for x in f] == [("medium", "REVIEW")]
    f = cors(tmp_path, CORS_ALLOW_ALL_ORIGINS="get_flag()", CORS_ALLOW_CREDENTIALS="False")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_cors_env_default_true_ships(tmp_path):
    f = cors(tmp_path, CORS_ALLOW_ALL_ORIGINS='os.environ.get("C", "1") == "1"', CORS_ALLOW_CREDENTIALS="True")
    assert [(x.severity, x.confidence) for x in f] == [("high", None)]


def test_cors_credentials_missing_in_incomplete_view_may_be_set(tmp_path):
    f = cors(tmp_path, CORS_ALLOW_ALL_ORIGINS="True", CORS_ALLOW_CREDENTIALS=None)
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]
    f = hits(scan(tmp_path, src("from external_pkg import *\n", CORS_ALLOW_ALL_ORIGINS="True",
                                CORS_ALLOW_CREDENTIALS=None, INSTALLED_APPS=CORS_APPS)), "CONFIG-002")
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]
    assert "high if" in f[0].description


def test_cors_not_reported_when_corsheaders_is_visibly_not_installed(tmp_path):
    f = hits(scan(tmp_path, src(CORS_ALLOW_ALL_ORIGINS="True")), "CONFIG-002")
    assert f == []


@pytest.mark.parametrize("apps,mws,reported", [
    ('["corsheaders"]', None, True),
    ('["django.contrib.auth"]', '"corsheaders.middleware.CorsMiddleware"', True),
    ('["corsheaders.apps.X"]', None, True),
    ('get_apps()', None, True),
    ('["django.contrib.auth", "mycorsheaders"]', None, False),
    ('["django.contrib.auth"]', "build()", True),
])
def test_cors_installed_app_gate(tmp_path, apps, mws, reported):
    base = [SEC, SESS, CSRF, AUTHMW, XFO]
    middleware = mw(*base) if mws is None else (mw(*base)[:-1] + f", {mws}]" if mws != "build()" else "build()")
    f = hits(scan(tmp_path, src(CORS_ALLOW_ALL_ORIGINS="True", INSTALLED_APPS=apps, MIDDLEWARE=middleware)), "CONFIG-002")
    assert bool(f) is reported


@pytest.mark.parametrize("pattern,expect", [
    (r"^https?://.*$", ("medium", None)),
    (r".*", ("medium", None)),
    (r"https?://.+", ("medium", None)),
    (r"^https?://[a-z.]+$", ("medium", None)),
    (r"^https://.*\.example\.com$", None),
    (r"^https://app\.example\.com$", None),
    (r"^http://a\.b$", None),
    (r"(a+)+$", ("low", "REVIEW")),
    (r"^(\w+\s?)*$", ("low", "REVIEW")),
    (r"(.*)*", ("low", "REVIEW")),
    (r"^(a|aa)+$", ("low", "REVIEW")),
    (r"(.*)\1", ("low", "REVIEW")),
    (r".*.*.*.*.*.*.*.*.*.*x", ("low", "REVIEW")),
])
def test_cors_regex_judged_without_running_hostile_patterns(tmp_path, pattern, expect):
    names = ("CORS_ALLOWED_ORIGIN_REGEXES", "CORS_ORIGIN_REGEX_WHITELIST")
    for name in names:
        f = cors(tmp_path, **{name: f"[{pattern!r}]"})
        if expect is None:
            assert f == [], (name, pattern)
        else:
            sev, conf = expect
            assert [(x.severity, x.confidence) for x in f] == [(sev, conf)], (name, pattern)


def test_cors_regex_with_credentials_is_high(tmp_path):
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r".*"]', CORS_ALLOW_CREDENTIALS="True")
    assert [(x.severity, x.confidence) for x in f] == [("high", None)]


def test_cors_regex_hostile_pattern_returns_quickly(tmp_path):
    import time
    t = time.time()
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r"^(a|a)*(a|a)*(a|a)*(a|a)*(a|a)*$"]')
    assert time.time() - t < 20 and f and f[0].confidence == "REVIEW"


def test_cors_regex_unknown_list_and_partial(tmp_path):
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES="get_regexes()")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r".*", get_regexes()]')
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r"^https://app\\.example\\.com$", get_regexes()]')
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


# -- PY-ERR-004 ------------------------------------------------------------------------------------

URLS_H500 = "from django.urls import path\nurlpatterns = []\nhandler500 = 'app.views.err'\n"
URLS_PLAIN = "from django.urls import path\nurlpatterns = []\n"


@pytest.mark.parametrize("dpe,urls,expect", [
    ("True", URLS_PLAIN, ("low", None)),
    ("True", URLS_H500, None),
    ("False", URLS_PLAIN, None),
    ("get_flag()", URLS_PLAIN, ("low", "REVIEW")),
    ("get_flag()", URLS_H500, None),
    ('os.environ["D"]', URLS_PLAIN, None),
    ('os.getenv("D")', URLS_PLAIN, None),
    ('os.environ.get("D", "1")', URLS_PLAIN, ("low", None)),
    (None, URLS_PLAIN, None),
])
def test_debug_propagate_exceptions(tmp_path, dpe, urls, expect):
    f = hits(scan(tmp_path, src(DEBUG_PROPAGATE_EXCEPTIONS=dpe, ROOT_URLCONF='"urls"'), {"urls.py": urls}),
             "PY-ERR-004")
    assert [(x.severity, x.confidence) for x in f] == ([expect] if expect else [])


def test_handler500_in_another_urls_module_does_not_clear(tmp_path):
    files = {"urls.py": URLS_PLAIN, "other/__init__.py": "", "other/urls.py": URLS_H500}
    f = hits(scan(tmp_path, src(DEBUG_PROPAGATE_EXCEPTIONS="True", ROOT_URLCONF='"urls"'), files), "PY-ERR-004")
    assert [(x.severity, x.confidence) for x in f] == [("low", None)]


def test_handler500_with_unreadable_root_urlconf_is_review(tmp_path):
    files = {"urls.py": URLS_H500}
    f = hits(scan(tmp_path, src(DEBUG_PROPAGATE_EXCEPTIONS="True", ROOT_URLCONF="get_root()"), files), "PY-ERR-004")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_handler500_imported_or_conditional(tmp_path):
    imported = "from django.urls import path\nfrom app.views import handler500\nurlpatterns = []\n"
    conditional = "from django.urls import path\nurlpatterns = []\nif FLAG:\n    handler500 = 'x'\n"
    star = "from django.urls import path\nfrom app.errors import *\nurlpatterns = []\n"
    none = "from django.urls import path\nurlpatterns = []\nhandler500 = None\n"
    for urls, expect in ((imported, []), (conditional, [("low", "REVIEW")]), (star, [("low", "REVIEW")]),
                         (none, [("low", None)])):
        f = hits(scan(tmp_path, src(DEBUG_PROPAGATE_EXCEPTIONS="True", ROOT_URLCONF='"urls"'), {"urls.py": urls}),
                 "PY-ERR-004")
        assert [(x.severity, x.confidence) for x in f] == expect, urls


# -- PY-LOG-004 ------------------------------------------------------------------------------------


@pytest.mark.parametrize("logging,expect", [
    ('{"version": 1, "disable_existing_loggers": True}', ("low", None)),
    ('{"version": 1, "disable_existing_loggers": True, "handlers": {}}', ("low", None)),
    ('{"version": 1, "disable_existing_loggers": True, "handlers": {"c": {"class": "x"}}}', None),
    ('{"version": 1, "disable_existing_loggers": False}', None),
    ('{"version": 1, "disable_existing_loggers": os.environ.get("L", "1") == "1"}', ("low", None)),
    ('{"version": 1, "disable_existing_loggers": True, "handlers": get_handlers()}', ("low", "REVIEW")),
    ("make_logging()", ("low", "REVIEW")),
])
def test_logging_disable_existing_loggers(tmp_path, logging, expect):
    f = hits(scan(tmp_path, src(LOGGING=logging)), "PY-LOG-004", "LOGGING")
    f = [x for x in f if "LOGGING_CONFIG" not in x.title]
    assert [(x.severity, x.confidence) for x in f] == ([expect] if expect else [])


def test_logging_config_none_needs_a_logging_config_call(tmp_path):
    f = hits(scan(tmp_path, src(LOGGING_CONFIG="None")), "PY-LOG-004", "LOGGING_CONFIG")
    assert [(x.severity, x.confidence) for x in f] == [("low", None)]
    for call in ("import logging.config\nlogging.config.dictConfig({})\n",
                 "from logging.config import dictConfig\ndictConfig({})\n",
                 "from logging import config as c\nc.fileConfig('x.ini')\n"):
        f = hits(scan(tmp_path, src(LOGGING_CONFIG="None"), {"logsetup.py": call}), "PY-LOG-004", "LOGGING_CONFIG")
        assert f == [], call


def test_logging_config_other_value_is_clean_and_unknown_is_review(tmp_path):
    assert hits(scan(tmp_path, src(LOGGING_CONFIG='"myapp.log.setup"')), "PY-LOG-004", "LOGGING_CONFIG") == []
    f = hits(scan(tmp_path, src(LOGGING_CONFIG="get_cfg()")), "PY-LOG-004", "LOGGING_CONFIG")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_logging_config_call_in_a_test_module_does_not_clear(tmp_path):
    files = {"tests/test_log.py": "import logging.config\nlogging.config.dictConfig({})\n"}
    f = hits(scan(tmp_path, src(LOGGING_CONFIG="None"), files), "PY-LOG-004", "LOGGING_CONFIG")
    assert len(f) == 1


# -- structure and legacy debug coverage --------------------------------------------------------------


def test_unknown_middleware_is_review_per_view_not_collapsed_with_other_ids(tmp_path):
    found = scan(tmp_path, src(MIDDLEWARE="build()", SECURE_SSL_REDIRECT=None, SECURE_HSTS_SECONDS=None))
    titles = {f.title for f in found if f.check_id in ("PY-CFG-002", "PY-CFG-003")}
    assert len(titles) == 3


def test_debug_in_a_conditional_is_review_not_silent(tmp_path):
    source = "import os\nif os.environ.get('X'):\n    DEBUG = True\nelse:\n    DEBUG = False\n"
    f = hits(scan(tmp_path, source, routes=False), "CONFIG-001")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_analyzer_no_longer_has_its_own_debug_detector():
    import languages.python.django_analyzer as da
    assert not hasattr(da, "_detect_debug_mode")


def test_debug_through_run_baseline_checks(tmp_path):
    (tmp_path / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")
    analyzer = DjangoAnalyzer(tmp_path)
    found = analyzer.run_baseline_checks(analyzer.find_routes())
    assert [f.check_id for f in found if f.check_id == "CONFIG-001"] == ["CONFIG-001"]


def test_debug_assigned_inside_a_function_is_still_reported(tmp_path):
    # the retired detector walked every statement of settings.py; what the model does not follow stays REVIEW
    source = "def enable():\n    global DEBUG\n    DEBUG = True\n\nenable()\n"
    f = hits(scan(tmp_path, source, routes=False), "CONFIG-001")
    assert [(x.severity, x.confidence, x.line) for x in f] == [("low", "REVIEW", 3)]


def test_function_assignment_with_a_later_false_stays_review(tmp_path):
    # the model cannot tell whether the function runs, so DEBUG is unknown and reported as REVIEW
    source = "def enable():\n    global DEBUG\n    DEBUG = True\n\nDEBUG = False\n"
    f = hits(scan(tmp_path, source, routes=False), "CONFIG-001")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


@pytest.mark.parametrize("pattern,expect", [
    (r"^https?://(.*\.)?example\.com$", None),
    (r"^(?:https?://)?.*$", ("medium", None)),
    (r"^(https?|ftp)://.*", ("medium", None)),
    (r"(?i)^HTTPS?://.*", ("medium", None)),
    (r"[\s\S]*", ("medium", None)),
    (r"^https?://(?:[a-z]+\.)*example\.com$", None),
    (r"((a)?)*", ("low", "REVIEW")),
    (r"(?=.).*", ("low", "REVIEW")),
    (r"^.?.?.?.?.?.?.?x", ("low", "REVIEW")),
    ("a" * 400, ("low", "REVIEW")),
    ("[", ("low", "REVIEW")),
])
def test_cors_regex_shapes(tmp_path, pattern, expect):
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES=f"[{pattern!r}]")
    assert [(x.severity, x.confidence) for x in f] == ([expect] if expect else [])


@pytest.mark.parametrize("hasher,flagged", [
    ("app.hashers.sha1_hasher", True), ("app.hashers.Md5Hasher", True),
    ("app.hashers.MyHasher", False), ("django.contrib.auth.hashers.ScryptPasswordHasher", False)])
def test_hasher_names_by_word(tmp_path, hasher, flagged):
    f = hits(scan(tmp_path, src(PASSWORD_HASHERS=f'["{hasher}"]')), "PY-SESS-002", "PASSWORD_HASHERS")
    assert bool(f) is flagged


# -- fix round 1: DEBUG stays a certain finding next to an optional local settings import ---------------------

_LOCAL_TRY = "try:\n    from .local_settings import *\nexcept ImportError:\n    pass\n"


def _debug_hits(found):
    return [(f.severity, f.confidence) for f in found if f.check_id == "CONFIG-001"]


def test_debug_true_with_a_missing_local_settings_import_is_certain(tmp_path):
    source = "DEBUG = True\n" + _LOCAL_TRY
    assert _debug_hits(scan(tmp_path, source, routes=False)) == [("medium", None)]


def test_debug_true_with_a_present_local_settings_that_sets_false_is_certain(tmp_path):
    files = {"local_settings.py": "DEBUG = False\n"}
    found = scan(tmp_path, "DEBUG = True\n" + _LOCAL_TRY, files, routes=False)
    assert _debug_hits(found) == [("medium", None)]


def test_debug_true_in_a_settings_package_with_a_local_settings_import(tmp_path):
    files = {"conf/__init__.py": "", "conf/settings/__init__.py": "from .base import *\n",
             "conf/settings/base.py": "DEBUG = True\n" + _LOCAL_TRY,
             "conf/settings/local_settings.py": "DEBUG = False\n"}
    found = scan(tmp_path, "DEBUG = True\n" + _LOCAL_TRY, files, routes=False)
    assert _debug_hits(found)
    assert all(h == ("medium", None) for h in _debug_hits(found))


# -- fix round 1: partly readable containers ---------------------------------------------------------------------

BASE = "from pathlib import Path\nBASE_DIR = Path(__file__).resolve().parent.parent"


def log_hits(tmp_path, logging):
    f = hits(scan(tmp_path, src(BASE, LOGGING=logging)), "PY-LOG-004", "LOGGING")
    return [(x.severity, x.confidence) for x in f if "LOGGING_CONFIG" not in x.title]


FILE_H = '{"f": {"class": "logging.FileHandler", "filename": os.path.join(BASE_DIR, "x.log")}}'


@pytest.mark.parametrize("logging,expect", [
    ('{"version": 1, "disable_existing_loggers": False, "handlers": ' + FILE_H + '}', []),
    ('{"version": 1, "disable_existing_loggers": True, "handlers": ' + FILE_H + '}', []),
    ('{"version": 1, "handlers": ' + FILE_H + '}', []),
    ('{"version": 1, "disable_existing_loggers": True, "handlers": {}, "formatters": {"f": {"format": os.path.join(BASE_DIR, "a")}}}',
     [("low", None)]),
    ('{"version": 1, "disable_existing_loggers": False, "handlers": {}, "x": get()}', []),
    ('{"version": 1, "handlers": {}, "x": get()}', [("low", "REVIEW")]),
    ('{"version": 1, "x": get()}', [("low", "REVIEW")]),
    ('{"version": 1, "disable_existing_loggers": get_flag(), "x": get()}', [("low", "REVIEW")]),
    ('{"version": 1, "disable_existing_loggers": get_flag(), "handlers": ' + FILE_H + '}', []),
    ('{"version": 1, "disable_existing_loggers": True, "handlers": get_handlers(), "x": get()}', [("low", "REVIEW")]),
    ('{"version": 1, "disable_existing_loggers": os.environ["L"], "handlers": {}, "x": get()}', []),
])
def test_logging_with_unreadable_elements(tmp_path, logging, expect):
    assert log_hits(tmp_path, logging) == expect


def test_logging_with_a_star_unpack_stays_review(tmp_path):
    assert log_hits(tmp_path, '{"version": 1, **extra()}') == [("low", "REVIEW")]


@pytest.mark.parametrize("hosts,expect", [
    ('["localhost", os.environ["H"]]', []),
    ('["localhost", os.getenv("H")]', []),
    ('["*", os.environ["H"]]', [("medium", None)]),
    ('["a", get_host()]', [("low", "REVIEW")]),
    ('["a", get_host(), os.environ["H"]]', [("low", "REVIEW")]),
    ('["*", get_host()]', [("medium", None)]),
    ('["a"] + more()', [("low", "REVIEW")]),
])
def test_allowed_hosts_with_unreadable_elements(tmp_path, hosts, expect):
    f = hits(scan(tmp_path, src(ALLOWED_HOSTS=hosts)), "PY-CFG-001")
    assert [(x.severity, x.confidence) for x in f] == expect


def mwl(*items):
    return "[" + ", ".join(i if i.endswith(")") or i.startswith("os.") else f'"{i}"' for i in items) + "]"


def mw_hits(tmp_path, middleware, **over):
    f = hits(scan(tmp_path, src(MIDDLEWARE=middleware, **over)), "PY-CFG-003")
    return sorted((x.title.split()[-1] if "first" not in x.title else "first", x.severity, x.confidence) for x in f)


def test_middleware_with_an_unreadable_element_is_review_only_for_classes_not_found(tmp_path):
    ok = mwl(SEC, SESS, CSRF, AUTHMW, XFO, "extra()")
    assert mw_hits(tmp_path, ok) == []
    missing = mwl(SEC, SESS, CSRF, AUTHMW, "extra()")
    assert mw_hits(tmp_path, missing) == [("XFrameOptionsMiddleware", "low", "REVIEW")]
    env = mwl(SEC, SESS, CSRF, AUTHMW, 'os.environ["X"]')
    assert mw_hits(tmp_path, env) == [("XFrameOptionsMiddleware", "low", "REVIEW")]
    nothing_readable = mwl("extra()", "other()")
    got = mw_hits(tmp_path, nothing_readable)
    assert got and all(c == "REVIEW" for _, _, c in got)


def test_security_middleware_first_place_needs_readable_earlier_elements(tmp_path):
    assert mw_hits(tmp_path, mwl(SESS, SEC, CSRF, AUTHMW, XFO, "extra()")) == [("first", "low", None)]
    assert mw_hits(tmp_path, mwl("extra()", SEC, SESS, CSRF, AUTHMW, XFO)) == []
    assert mw_hits(tmp_path, mwl(SEC, SESS, CSRF, AUTHMW, XFO, "extra()")) == []


def test_partial_installed_apps_with_auth_listed_still_requires_authentication_middleware(tmp_path):
    f = mw_hits(tmp_path, mwl(SEC, SESS, CSRF, XFO), INSTALLED_APPS='["django.contrib.auth", get_app()]')
    assert f == [("AuthenticationMiddleware", "medium", None)]
    f = mw_hits(tmp_path, mwl(SEC, SESS, CSRF, XFO), INSTALLED_APPS='["myapp", get_app()]')
    assert f == [("AuthenticationMiddleware", "low", "REVIEW")]


def test_password_hashers_judge_the_first_element(tmp_path):
    md5 = "django.contrib.auth.hashers.MD5PasswordHasher"
    argon = "django.contrib.auth.hashers.Argon2PasswordHasher"

    def run_h(value):
        f = hits(scan(tmp_path, src(PASSWORD_HASHERS=value)), "PY-SESS-002", "PASSWORD_HASHERS")
        return [(x.severity, x.confidence) for x in f]
    assert run_h(f'["{md5}", make_hasher()]') == [("high", None)]
    assert run_h(f'["{argon}", make_hasher()]') == []
    assert run_h(f'[make_hasher(), "{md5}"]') == [("medium", "REVIEW")]
    assert run_h(f'[os.environ["H"], "{md5}"]') == [("medium", "REVIEW")]


def test_non_empty_validators_with_an_unreadable_element_are_clean(tmp_path):
    value = '[{"NAME": os.path.join(BASE_DIR, "v")}, {"NAME": "x"}]'
    f = hits(scan(tmp_path, src(BASE, AUTH_PASSWORD_VALIDATORS=value)), "PY-SESS-002", "AUTH_PASSWORD")
    assert f == []


# -- fix round 1: CORS regex judgement ----------------------------------------------------------------------------


@pytest.mark.parametrize("pattern,expect", [
    (r"^https://.*", ("medium", None)),
    (r"https://.*", ("medium", None)),
    (r"^https://.*$", ("medium", None)),
    (r"^http://.*$", ("medium", None)),
    (r"^https://.*example\.com$", ("low", "REVIEW")),
    (r"^https://.*example.com$", ("low", "REVIEW")),
    (r"^https://.+example\.com$", ("low", "REVIEW")),
    (r"^https://app\.example\.com", ("low", "REVIEW")),
    (r"^https://[a-z]+example\.com$", ("low", "REVIEW")),
    (r"^https?://([a-z0-9-]+\.)*example\.com$", None),
    (r"^https://\w+\.example\.com$", None),
    (r"^https://.*\.example\.com$", None),
    (r"^https://app\.example\.com$", None),
    (r"^https://app\.example\.com/?$", None),
    (r"^https?://localhost:\d+$", None),
    (r"^(https://a\.example\.com|https://b\.example\.com)$", None),
    (r"^(https://a\.example\.com|https://b\.example\.com)", ("low", "REVIEW")),
    (r"^(?:a+)+$", ("low", "REVIEW")),
    (r"^https://app\.example\.com.*$", ("low", "REVIEW")),
    (r"^https://.*\.example\.com.*$", ("low", "REVIEW")),
    (r"^https://app\.example\.com(.*)$", ("low", "REVIEW")),
    (r"^https://app\.example\.com.+?\Z", ("low", "REVIEW")),
    (r"^https://app\.example\.com.{2,}/?$", ("low", "REVIEW")),
    (r"^https://app\.example\.com/.*$", None),
    (r"^https://app\.example\.com(/.*)?$", None),
])
def test_cors_regex_permissiveness(tmp_path, pattern, expect):
    for name in ("CORS_ALLOWED_ORIGIN_REGEXES", "CORS_ORIGIN_REGEX_WHITELIST"):
        f = cors(tmp_path, **{name: f"[{pattern!r}]"})
        assert [(x.severity, x.confidence) for x in f] == ([expect] if expect else []), (name, pattern)


def test_cors_regex_as_a_bare_string_is_one_pattern(tmp_path):
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='r"^https://.*"')
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]
    assert cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='r"^https://app\\.example\\.com$"') == []


def test_cors_regex_with_credentials_and_a_one_origin_match_is_high(tmp_path):
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r"^https://.*"]', CORS_ALLOW_CREDENTIALS="True")
    assert [(x.severity, x.confidence) for x in f] == [("high", None)]
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r"^https://.*example\\.com$"]', CORS_ALLOW_CREDENTIALS="True")
    assert [(x.severity, x.confidence) for x in f] == [("medium", "REVIEW")]


def test_cors_regex_partial_list_judges_each_readable_element(tmp_path):
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r"^https://app\\.example\\.com$", os.environ["R"]]')
    assert f == []
    f = cors(tmp_path, CORS_ALLOWED_ORIGIN_REGEXES='[r"^https://app\\.example\\.com$", get_re()]')
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


# -- fix round 1: CORS credentials not confirmed, text ----------------------------------------------------------


def test_cors_allow_all_with_unconfirmed_credentials_is_a_certain_medium_that_says_it_may_be_high(tmp_path):
    for creds in ("get_flag()", 'os.environ["C"]'):
        f = cors(tmp_path, CORS_ALLOW_ALL_ORIGINS="True", CORS_ALLOW_CREDENTIALS=creds)
        assert [(x.severity, x.confidence) for x in f] == [("medium", None)]
        assert "high if" in f[0].description
    f = cors(tmp_path, CORS_ALLOW_ALL_ORIGINS="True", CORS_ALLOW_CREDENTIALS="False")
    assert "high if" not in f[0].description


def test_descriptions_have_no_double_period(tmp_path):
    found = scan(tmp_path, src(DEBUG="True", CORS_ALLOW_ALL_ORIGINS="True", INSTALLED_APPS=CORS_APPS,
                               SECURE_SSL_REDIRECT="False", MIDDLEWARE="build()"))
    assert found
    for f in mine(found):
        assert ".." not in f.description, f.description


def test_an_inherited_assignment_names_the_settings_module_even_for_one_view(tmp_path):
    files = {"conf/__init__.py": "", "conf/settings/__init__.py": "",
             "conf/settings/base.py": src(DEBUG="True"), "conf/settings/prod.py": "from .base import *\n"}
    f = hits(run(tmp_path, files, "django"), "CONFIG-001")
    assert len(f) == 1 and "conf.settings.prod" in f[0].description
    own = hits(scan(tmp_path / "own", src(DEBUG="True")), "CONFIG-001")
    assert "Affects settings module" not in own[0].description


def test_ordinary_settings_with_base_dir_logging_and_env_host_are_clean(tmp_path):
    source = src(
        BASE,
        LOGGING='{"version": 1, "disable_existing_loggers": False, "handlers": {"file": '
                '{"class": "logging.FileHandler", "filename": os.path.join(BASE_DIR, "x.log")}}}',
        ALLOWED_HOSTS='["localhost", os.environ["H"]]')
    source += 'MIDDLEWARE.insert(1, "whitenoise.middleware.WhiteNoiseMiddleware")\n'
    assert mine(scan(tmp_path, source)) == []


def test_allowed_hosts_star_appended_to_an_empty_list_is_a_certain_medium(tmp_path):
    source = src(ALLOWED_HOSTS="[]") + 'ALLOWED_HOSTS.append("*")\n'
    f = hits(scan(tmp_path, source), "PY-CFG-001", "ALLOWED_HOSTS")
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]
