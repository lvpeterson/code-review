from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.django_analyzer import DjangoAnalyzer

VIEWS_HEAD = ("from django.contrib.auth.decorators import login_required\n"
              "from django.contrib.auth.mixins import LoginRequiredMixin\nfrom django.utils.decorators import method_decorator\n"
              "from django.views import View\nfrom rest_framework.views import APIView\n"
              "from rest_framework.permissions import AllowAny, IsAuthenticated, BasePermission\n")

def _scan(tmp_path, views, urls, settings="", extra=None):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "",
                         "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n" + settings,
                         "proj/urls.py": "from django.urls import path\nfrom django.contrib.auth.decorators import login_required\nfrom app import views as v\nurlpatterns = [" + urls + "]\n",
                         "app/__init__.py": "", "app/views.py": VIEWS_HEAD + views, **(extra or {})})
    res = DjangoAnalyzer(tmp_path).analyze()
    return {r.path: r for r in res.routes}, res.findings

def test_decorators_mixins_method_decorator_and_urls_wrapping(tmp_path):
    rs, _ = _scan(tmp_path,
        "@login_required\ndef a(r): pass\n"
        "class B(LoginRequiredMixin, View):\n    def get(self, r): pass\n"
        "@method_decorator(login_required, name='dispatch')\nclass C(View):\n    def get(self, r): pass\n"
        "def d(r): pass\ndef e(r): pass\n",
        "path('a/', v.a), path('b/', v.B.as_view()), path('c/', v.C.as_view()), path('d/', login_required(v.d)), path('e/', v.e)")
    assert {p: r.meta["auth_state"] for p, r in rs.items()} == {
        "a/": "protected", "b/": "protected", "c/": "protected", "d/": "protected", "e/": "unprotected"}

def test_drf_defaults_and_overrides(tmp_path):
    rs, fs = _scan(tmp_path,
        "class P(APIView):\n    def get(self, r): pass\n"
        "class Q(APIView):\n    permission_classes = [AllowAny]\n    def get(self, r): pass\n",
        "path('p/', v.P.as_view()), path('q/', v.Q.as_view())",
        settings="REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n")
    assert rs["p/"].meta["auth_state"] == "protected"
    assert rs["q/"].explicit_access == "PermitAll"

def test_drf_missing_default_is_allow_any(tmp_path):
    rs, _ = _scan(tmp_path, "class P(APIView):\n    def get(self, r): pass\n", "path('p/', v.P.as_view())")
    assert rs["p/"].meta["auth_state"] == "unprotected"

def test_dev_only_default_counts_as_absent(tmp_path):
    rs, _ = _scan(tmp_path, "class P(APIView):\n    def get(self, r): pass\n", "path('p/', v.P.as_view())",
                  extra={"proj/settings_dev.py": "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"})
    assert rs["p/"].meta["auth_state"] == "unprotected"

def test_custom_permission_never_denies(tmp_path):
    rs, fs = _scan(tmp_path,
        "class Anyone(BasePermission):\n    def has_permission(self, request, view):\n        return True\n"
        "class Owner(BasePermission):\n    def has_permission(self, request, view):\n        return request.user.is_staff\n"
        "class P(APIView):\n    permission_classes = [Anyone]\n    def get(self, r): pass\n"
        "class Q(APIView):\n    permission_classes = [Owner]\n    def get(self, r): pass\n",
        "path('p/', v.P.as_view()), path('q/', v.Q.as_view())")
    assert rs["p/"].meta["auth_state"] == "unprotected" and rs["q/"].meta["auth_state"] == "protected"
    assert any(f.check_id == "PY-AUTHZ-004" for f in fs)

def test_login_required_middleware(tmp_path):
    rs, _ = _scan(tmp_path,
        "from django.contrib.auth.decorators import login_not_required\n"
        "def a(r): pass\n@login_not_required\ndef b(r): pass\n",
        "path('a/', v.a), path('b/', v.b)",
        settings="MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n")
    assert rs["a/"].meta["auth_state"] == "protected" and rs["b/"].explicit_access == "PermitAll"


# -- adversarial cases: protected only with positive, sound evidence -----------------------

HEAD2 = ("from django.contrib.auth.decorators import login_required, user_passes_test, permission_required\n"
         "from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin\n"
         "from django.core.exceptions import PermissionDenied\nfrom django.conf import settings\n"
         "from django.http import HttpResponseForbidden\nfrom django.shortcuts import redirect\n"
         "from django.views import View\nfrom django.utils.decorators import method_decorator\n"
         "from rest_framework.decorators import api_view, permission_classes, action\n"
         "from rest_framework.viewsets import ModelViewSet\n"
         "from rest_framework.views import APIView\n"
         "from rest_framework.permissions import AllowAny, IsAuthenticated, IsAuthenticatedOrReadOnly, BasePermission\n")
DRF_ON = "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"


def _st(tmp_path, views, urls, settings="", extra=None):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "",
                         **({} if settings is None else {"proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n" + settings}),
                         "proj/urls.py": "from django.urls import path, include\nfrom django.contrib.auth.decorators import login_required, user_passes_test, permission_required\n"
                                         "from app import views as v\nurlpatterns = [" + urls + "]\n",
                         "app/__init__.py": "", "app/views.py": HEAD2 + views, **(extra or {})})
    res = DjangoAnalyzer(tmp_path).analyze()
    return {r.path: r.meta["auth_state"] for r in res.routes}, res


def _one(tmp_path, views, settings="", extra=None, cls=False):
    """State of route 'x/' for the view named `x` (function) or `X` (class)."""
    urls = "path('x/', v.X.as_view())" if cls else "path('x/', v.x)"
    states, res = _st(tmp_path, views, urls, settings, extra)
    return states["x/"], res


def test_user_passes_test_needs_a_real_test(tmp_path):
    assert _one(tmp_path, "@user_passes_test(lambda u: u.is_staff)\ndef x(r): pass\n")[0] == "protected"
    assert _one(tmp_path, "@user_passes_test(lambda u: u.is_authenticated and u.is_active)\ndef x(r): pass\n")[0] == "protected"
    assert _one(tmp_path, "@user_passes_test(lambda u: True)\ndef x(r): pass\n")[0] == "unknown"
    assert _one(tmp_path, "@user_passes_test(lambda u: u.is_staff or True)\ndef x(r): pass\n")[0] == "unknown"
    assert _one(tmp_path, "@user_passes_test(lambda u: u.is_anonymous)\ndef x(r): pass\n")[0] == "unknown"
    assert _one(tmp_path, "def ok(u):\n    return u.groups.filter(name='a').exists()\n"
                          "@user_passes_test(ok)\ndef x(r): pass\n")[0] == "protected"


def test_urls_wrapping_variants(tmp_path):
    states, _ = _st(tmp_path, "def a(r): pass\ndef b(r): pass\ndef c(r): pass\n",
                    "path('a/', permission_required('app.x')(v.a)), "
                    "path('b/', user_passes_test(lambda u: u.is_staff)(v.b)), "
                    "path('c/', user_passes_test(lambda u: True)(v.c))")
    assert states == {"a/": "protected", "b/": "protected", "c/": "unknown"}


def test_custom_decorators_need_server_side_evidence(tmp_path):
    deco = ("def staff_only(view):\n    def w(request, *a, **k):\n        if not request.user.is_staff:\n"
            "            raise PermissionDenied\n        return view(request, *a, **k)\n    return w\n"
            "def header_only(view):\n    def w(request, *a, **k):\n        if not request.META.get('HTTP_X_TOKEN'):\n"
            "            return HttpResponseForbidden()\n        return view(request, *a, **k)\n    return w\n"
            "def key_only(view):\n    def w(request, *a, **k):\n        if request.META.get('HTTP_X_TOKEN') != settings.API_KEY:\n"
            "            return HttpResponseForbidden()\n        return view(request, *a, **k)\n    return w\n"
            "def env_only(view):\n    def w(request, *a, **k):\n        if settings.PROD and not request.user.is_staff:\n"
            "            return HttpResponseForbidden()\n        return view(request, *a, **k)\n    return w\n"
            "def swallow(view):\n    def w(request, *a, **k):\n        try:\n            if not request.user.is_staff:\n"
            "                raise PermissionDenied\n        except Exception:\n            pass\n"
            "        return view(request, *a, **k)\n    return w\n")
    names = ("staff_only", "header_only", "key_only", "env_only", "swallow")
    states, _ = _st(tmp_path, deco + "".join(f"@{n}\ndef f{n}(r): pass\n" for n in names),
                    ", ".join(f"path('{n}/', v.f{n})" for n in names))
    assert states == {"staff_only/": "protected", "header_only/": "unknown", "key_only/": "protected",
                      "env_only/": "unknown", "swallow/": "unknown"}


def test_auth_named_decorator_that_never_denies(tmp_path):
    state, res = _one(tmp_path, "def login_check(view):\n    return view\n@login_check\ndef x(r): pass\n")
    assert state == "unprotected" and any(f.check_id == "PY-AUTHZ-004" for f in res.findings)


def test_method_decorator_coverage(tmp_path):
    two = "    def get(self, r): pass\n    def post(self, r): pass\n"
    one = "    def get(self, r): pass\n"
    assert _one(tmp_path, "@method_decorator(login_required, name='get')\nclass X(View):\n" + two, cls=True)[0] == "unprotected"
    assert _one(tmp_path, "@method_decorator(login_required, name='get')\nclass X(View):\n" + one, cls=True)[0] == "protected"
    assert _one(tmp_path, "class X(View):\n    @method_decorator(login_required)\n    def dispatch(self, *a, **k):\n"
                          "        return super().dispatch(*a, **k)\n" + two, cls=True)[0] == "protected"
    assert _one(tmp_path, "@method_decorator(login_required, name='dispatch')\nclass X(View):\n" + one, cls=True)[0] == "protected"


def test_mixin_order_and_overrides(tmp_path):
    get = "    def get(self, r): pass\n"
    assert _one(tmp_path, "class X(View, LoginRequiredMixin):\n" + get, cls=True)[0] == "unknown"
    assert _one(tmp_path, "class X(LoginRequiredMixin, View):\n" + get, cls=True)[0] == "protected"
    assert _one(tmp_path, "class X(LoginRequiredMixin, View):\n    def dispatch(self, *a, **k):\n"
                          "        return View.dispatch(self, *a, **k)\n" + get, cls=True)[0] == "unknown"
    assert _one(tmp_path, "class X(LoginRequiredMixin, View):\n    def dispatch(self, *a, **k):\n"
                          "        return super().dispatch(*a, **k)\n" + get, cls=True)[0] == "protected"


def test_user_passes_test_mixin_test_func(tmp_path):
    def t(body):
        return _one(tmp_path, "class X(UserPassesTestMixin, View):\n    def test_func(self):\n" + body +
                    "    def get(self, r): pass\n", cls=True)[0]
    assert t("        return self.request.user.is_staff\n") == "protected"
    assert t("        return True\n") == "unprotected"
    assert t("        return settings.DEBUG or self.request.user.is_staff\n") == "unknown"
    assert t("        if self.request.method == 'GET':\n            return True\n"
             "        return self.request.user.is_staff\n") == "unknown"
    assert _one(tmp_path, "class X(UserPassesTestMixin, View):\n    def get(self, r): pass\n", cls=True)[0] == "unknown"


def test_permission_required_mixin_overridden_has_permission(tmp_path):
    head = "from django.contrib.auth.mixins import PermissionRequiredMixin\n"
    plain = head + "class X(PermissionRequiredMixin, View):\n    permission_required = 'a.b'\n    def get(self, r): pass\n"
    assert _one(tmp_path, plain, cls=True)[0] == "protected"
    weak = head + ("class X(PermissionRequiredMixin, View):\n    def has_permission(self):\n        return True\n"
                   "    def get(self, r): pass\n")
    assert _one(tmp_path, weak, cls=True)[0] == "unprotected"


def test_project_mixin_dispatch(tmp_path):
    mixin = ("class Guarded:\n    def dispatch(self, request, *a, **k):\n        if not request.user.is_authenticated:\n"
             "            return redirect('/login/')\n        return super().dispatch(request, *a, **k)\n"
             "class HeaderGuarded:\n    def dispatch(self, request, *a, **k):\n        if not request.headers.get('X-Key'):\n"
             "            return HttpResponseForbidden()\n        return super().dispatch(request, *a, **k)\n")
    get = "    def get(self, r): pass\n"
    assert _one(tmp_path, mixin + "class X(Guarded, View):\n" + get, cls=True)[0] == "protected"
    assert _one(tmp_path, mixin + "class X(HeaderGuarded, View):\n" + get, cls=True)[0] == "unknown"


def test_user_alias_is_auth_state(tmp_path):
    dec = ("def staff_only(view):\n    def w(request, *a, **k):\n        user = request.user\n        if not user.is_staff:\n"
           "            raise PermissionDenied\n        return view(request, *a, **k)\n    return w\n"
           "def truthy_only(view):\n    def w(request, *a, **k):\n        user = request.user\n        if not user:\n"
           "            raise PermissionDenied\n        return view(request, *a, **k)\n    return w\n")
    states, _ = _st(tmp_path, dec + "@staff_only\ndef a(r): pass\n@truthy_only\ndef b(r): pass\n",
                    "path('a/', v.a), path('b/', v.b)")
    assert states == {"a/": "protected", "b/": "unknown"}


def test_drf_permission_class_soundness(tmp_path):
    def perm(body):
        return _one(tmp_path, "class P(BasePermission):\n    def has_permission(self, request, view):\n" + body +
                    "class X(APIView):\n    permission_classes = [P]\n    def get(self, r): pass\n", cls=True)[0]
    assert perm("        return request.user and request.user.is_authenticated\n") == "protected"
    assert perm("        if not request.user.is_authenticated:\n            return False\n        return True\n") == "protected"
    assert perm("        return request.META.get('HTTP_X_KEY') == settings.API_KEY\n") == "protected"
    assert perm("        return bool(request.META.get('HTTP_X_KEY'))\n") == "unknown"
    assert perm("        return request.user.is_anonymous\n") == "unknown"
    assert perm("        if request.method == 'GET':\n            return True\n        return request.user.is_authenticated\n") == "unknown"
    assert perm("        if settings.DEBUG:\n            return True\n        return request.user.is_authenticated\n") == "unknown"
    assert perm("        return request.method == 'GET' or request.user.is_staff\n") == "unknown"
    assert perm("        if request.method == 'POST' and not request.user.is_authenticated:\n            return False\n        return True\n") == "unknown"
    assert perm("        return view.action == 'list'\n") == "unknown"


def test_drf_is_authenticated_or_read_only_is_unsafe_only(tmp_path):
    head = "class X(APIView):\n    permission_classes = [IsAuthenticatedOrReadOnly]\n"
    assert _one(tmp_path, head + "    def get(self, r): pass\n", cls=True)[0] == "unprotected"
    assert _one(tmp_path, head + "    def post(self, r): pass\n", cls=True)[0] == "protected"
    assert _one(tmp_path, head + "    def get(self, r): pass\n    def post(self, r): pass\n", cls=True)[0] == "unprotected"


def test_drf_permission_expressions_and_unresolved(tmp_path):
    base = "class X(APIView):\n    permission_classes = %s\n    def get(self, r): pass\n"
    def s(src):
        return _one(tmp_path, src, cls=True)[0]
    assert s(base % "[IsAuthenticated & AllowAny]") == "protected"
    assert s(base % "[IsAuthenticated | AllowAny]") == "unprotected"
    assert s(base % "[~IsAuthenticated]") == "unknown"
    assert s(base % "[AllowAny, IsAuthenticated]") == "protected"
    assert s(base % "get_perms()") == "unknown"
    assert s("from lib import Mystery\n" + base % "[Mystery]") == "unknown"
    assert s("from lib import Mystery\nclass X(Mystery, APIView):\n    def get(self, r): pass\n") == "unknown"
    assert s("from lib import StaffBase\nclass X(StaffBase, View):\n    def get(self, r): pass\n") == "unknown"
    assert s("class X(APIView):\n    permission_classes = []\n    def get(self, r): pass\n") == "unprotected"


def test_drf_get_permissions_override_is_unknown(tmp_path):
    cls = ("class X(APIView):\n    permission_classes = [IsAuthenticated]\n    def get_permissions(self):\n"
           "        return [AllowAny()]\n    def get(self, r): pass\n")
    assert _one(tmp_path, cls, settings=DRF_ON, cls=True)[0] == "unknown"


def test_api_view_permission_classes_decorator_order(tmp_path):
    assert _one(tmp_path, "@api_view(['GET'])\n@permission_classes([IsAuthenticated])\ndef x(r): pass\n")[0] == "protected"
    assert _one(tmp_path, "@permission_classes([IsAuthenticated])\n@api_view(['GET'])\ndef x(r): pass\n")[0] == "unprotected"
    assert _one(tmp_path, "@api_view(['GET'])\ndef x(r): pass\n", settings=DRF_ON)[0] == "protected"
    assert _one(tmp_path, "@api_view(['GET'])\n@permission_classes([AllowAny])\ndef x(r): pass\n", settings=DRF_ON)[0] == "unprotected"


def test_viewset_default_and_action_override(tmp_path):
    views = ("class VS(ModelViewSet):\n    queryset = None\n    @action(detail=False, methods=['get'], permission_classes=[AllowAny])\n"
             "    def pub(self, request): pass\n")
    states, _ = _st(tmp_path, views, "path('api/', include(router.urls))", DRF_ON,
                    {"proj/urls.py": "from django.urls import path, include\nfrom rest_framework.routers import DefaultRouter\n"
                                     "from app import views as v\nrouter = DefaultRouter()\nrouter.register('vs', v.VS)\n"
                                     "urlpatterns = [path('api/', include(router.urls))]\n"})
    assert states["api/vs/"] == "protected" and states["api/vs/<pk>/"] == "protected"
    assert states["api/vs/pub/"] == "unprotected"


def test_settings_following_star_imports_and_conditionals(tmp_path):
    cls = "class X(APIView):\n    def get(self, r): pass\n"
    drf = DRF_ON
    pkg = {"proj/settings/__init__.py": "from .prod import *\n",
           "proj/settings/base.py": "ROOT_URLCONF = 'proj.urls'\n" + drf, "proj/settings/prod.py": "from .base import *\n"}
    states, _ = _st(tmp_path, cls, "path('x/', v.X.as_view())", None, pkg)
    assert states["x/"] == "protected"
    def s(settings, extra=None):
        return _st(tmp_path, cls, "path('x/', v.X.as_view())", settings, extra)[0]["x/"]
    assert s(drf + "if FLAG:\n    REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'] = []\n") == "unknown"
    assert s(drf + "if FLAG:\n    REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES'] = []\n") == "protected"
    assert s(drf + "from somewhere import *\n") == "unknown"
    assert s("try:\n    from .settings_dev import *\nexcept ImportError:\n    pass\n" + drf,
             {"proj/settings_dev.py": "REST_FRAMEWORK = {}\n"}) == "protected"
    assert s("REST_FRAMEWORK = build()\n") == "unknown"


def _mw(tmp_path, middleware, mwsrc="", settings_extra="", views="def x(r): pass\n"):
    st, _ = _st(tmp_path, views + "def login(r): pass\n", "path('x/', v.x), path('login/', v.login)",
                "MIDDLEWARE = [" + middleware + "]\n" + settings_extra,
                {"app/mw.py": "from django.http import HttpResponseForbidden\nfrom django.conf import settings\n"
                              "from django.shortcuts import redirect\n" + mwsrc})
    return st


_AUTH_MW = ("class Auth:\n    def __init__(self, get_response):\n        self.get_response = get_response\n"
            "    def __call__(self, request):\n        if request.path != '/login/' and not request.user.is_authenticated:\n"
            "            return HttpResponseForbidden()\n        return self.get_response(request)\n")


def test_project_middleware_soundness(tmp_path):
    def s(src):
        return _mw(tmp_path, "'app.mw.Auth'", src)
    assert s(_AUTH_MW) == {"x/": "protected", "login/": "unprotected"}
    prefix = _AUTH_MW.replace("request.path != '/login/'", "not request.path.startswith('/login')")
    assert s(prefix) == {"x/": "protected", "login/": "unprotected"}
    cases = {
        "nonliteral": _AUTH_MW.replace("request.path != '/login/'", "request.path not in settings.OPEN"),
        "resolver": _AUTH_MW.replace("request.path != '/login/'", "resolve(request.path_info).url_name != 'login'"),
        "method": _AUTH_MW.replace("request.path != '/login/' and ", "request.method == 'POST' and "),
        "env": _AUTH_MW.replace("request.path != '/login/' and ", "settings.ENFORCE and "),
        "header": _AUTH_MW.replace("not request.user.is_authenticated", "not request.META.get('HTTP_AUTHORIZATION')"),
        "swallow": ("class Auth:\n    def __init__(self, get_response):\n        self.get_response = get_response\n"
                    "    def __call__(self, request):\n        try:\n            if not request.user.is_authenticated:\n"
                    "                return HttpResponseForbidden()\n        except Exception:\n            pass\n"
                    "        return self.get_response(request)\n"),
        "early": _AUTH_MW.replace("    def __call__(self, request):\n",
                                  "    def __call__(self, request):\n        if settings.DEBUG:\n            return self.get_response(request)\n"),
    }
    for name, src in cases.items():
        assert s(src)["x/"] == "unknown", name


def test_function_and_process_view_middleware(tmp_path):
    fn = ("def auth_mw(get_response):\n    def middleware(request):\n        if not request.user.is_authenticated:\n"
          "            return HttpResponseForbidden()\n        return get_response(request)\n    return middleware\n")
    assert _mw(tmp_path, "'app.mw.auth_mw'", fn)["x/"] == "protected"
    pv = ("class Auth:\n    def __init__(self, get_response):\n        self.get_response = get_response\n"
          "    def __call__(self, request):\n        return self.get_response(request)\n"
          "    def process_view(self, request, view_func, view_args, view_kwargs):\n"
          "        if not request.user.is_authenticated:\n            return redirect('/login/')\n")
    assert _mw(tmp_path, "'app.mw.Auth'", pv)["x/"] == "protected"
    branch = pv.replace("if not request.user.is_authenticated:",
                        "if view_func.__name__ != 'login' and not request.user.is_authenticated:")
    assert _mw(tmp_path, "'app.mw.Auth'", branch)["x/"] == "unknown"


def test_middleware_registration_and_dev_exclusion(tmp_path):
    lrm = "'django.contrib.auth.middleware.LoginRequiredMiddleware'"
    assert _mw(tmp_path, lrm)["x/"] == "protected"
    assert _mw(tmp_path, "", settings_extra="if FLAG:\n    MIDDLEWARE.append(%s)\n" % lrm)["x/"] == "unknown"
    assert _mw(tmp_path, "'a.B'", settings_extra="MIDDLEWARE += [%s]\n" % lrm)["x/"] == "protected"
    assert _mw(tmp_path, "")["x/"] == "unprotected"
    st, _ = _st(tmp_path, "def x(r): pass\n", "path('x/', v.x)", "MIDDLEWARE = []\n",
                {"proj/settings_dev.py": "MIDDLEWARE = [%s]\n" % lrm})
    assert st["x/"] == "unprotected"
    st, _ = _st(tmp_path, "def x(r): pass\n", "path('x/', v.x)", "MIDDLEWARE = BASE + ['x.y']\n")
    assert st["x/"] == "unknown"


def test_unresolved_auth_named_middleware_is_unknown(tmp_path):
    assert _mw(tmp_path, "'thirdparty.mw.TokenAuthMiddleware'")["x/"] == "unknown"
    assert _mw(tmp_path, "'django.contrib.auth.middleware.AuthenticationMiddleware', "
                         "'django.contrib.sessions.middleware.SessionMiddleware'")["x/"] == "unprotected"
    assert _mw(tmp_path, "'thirdparty.mw.LoginRequiredMiddleware'")["x/"] == "unknown"


def test_login_required_middleware_does_not_cover_drf_or_unresolved_views(tmp_path):
    lrm = "MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n"
    states, _ = _st(tmp_path, "class X(APIView):\n    def get(self, r): pass\n",
                    "path('x/', v.X.as_view()), path('y/', other.view)", lrm)
    assert states["x/"] == "unprotected" and states["y/"] == "unknown"


def test_decorator_include_wraps_the_subtree(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
                         "proj/urls.py": "from django.urls import path, include\nfrom django.contrib.auth.decorators import login_required\n"
                                         "from decorator_include import decorator_include\n"
                                         "urlpatterns = [path('in/', decorator_include(login_required, 'app.urls')), path('out/', include('app.urls'))]\n",
                         "app/__init__.py": "", "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('a/', views.a)]\n",
                         "app/views.py": "def a(r): pass\n"})
    res = DjangoAnalyzer(tmp_path).analyze()
    assert {r.path: r.meta["auth_state"] for r in res.routes} == {"in/a/": "protected", "out/a/": "unprotected"}


def test_as_view_permission_classes_override(tmp_path):
    cls = "class X(APIView):\n    def get(self, r): pass\n"
    for expected, perm in (("protected", "IsAuthenticated"), ("unprotected", "AllowAny")):
        urls = ("from django.urls import path\nfrom rest_framework.permissions import IsAuthenticated, AllowAny\n"
                "from app import views as v\nurlpatterns = [path('x/', v.X.as_view(permission_classes=[%s]))]\n" % perm)
        states, _ = _st(tmp_path, cls, "", "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.AllowAny']}\n",
                        {"proj/urls.py": urls})
        assert states["x/"] == expected


# -- fix round 1: a local is auth evidence only if every binding of it is ---------------

def test_flow_insensitive_locals_are_not_evidence(tmp_path):
    def perm(body):
        return _one(tmp_path, "class P(BasePermission):\n    def has_permission(self, request, view):\n" + body +
                    "class X(APIView):\n    permission_classes = [P]\n    def get(self, r): pass\n", cls=True)[0]
    assert perm("        ok = request.user.is_authenticated\n        return ok\n") == "protected"
    assert perm("        ok = request.user.is_authenticated\n        if request.method == 'GET':\n"
                "            ok = True\n        return ok\n") == "unknown"
    assert perm("        ok = request.user.is_authenticated\n        ok = True\n        return ok\n") == "unknown"
    assert perm("        ok = request.user.is_authenticated\n        ok += 1\n        return ok\n") == "unknown"
    assert perm("        ok = request.user.is_authenticated\n        for ok in (True,):\n            pass\n"
                "        return ok\n") == "unknown"
    assert perm("        ok = request.user.is_authenticated\n        (ok, x) = (True, 1)\n        return ok\n") == "unknown"
    assert perm("        ok = request.user.is_authenticated\n        if (ok := True):\n            pass\n"
                "        return ok\n") == "unknown"
    assert _one(tmp_path, "@user_passes_test(lambda u: u.is_staff)\ndef x(r): pass\n")[0] == "protected"
    assert _one(tmp_path, "def t(u):\n    u = object()\n    return u.is_staff\n@user_passes_test(t)\ndef x(r): pass\n")[0] == "unknown"


def test_settings_item_stores_and_deletes_are_unknown(tmp_path):
    lrm = "'django.contrib.auth.middleware.LoginRequiredMiddleware'"
    base = "MIDDLEWARE = [%s]\n" % lrm
    def mw(extra):
        st, _ = _st(tmp_path, "def x(r): pass\n", "path('x/', v.x)", base + extra)
        return st["x/"]
    assert mw("") == "protected"
    assert mw("MIDDLEWARE[0] = 'x.Y'\n") == "unknown"
    assert mw("MIDDLEWARE[:] = []\n") == "unknown"
    assert mw("del MIDDLEWARE[0]\n") == "unknown"
    assert mw("del MIDDLEWARE\n") == "unknown"
    assert mw("MIDDLEWARE[0] += 'x'\n") == "unknown"
    assert mw("MIDDLEWARE.remove(%s)\n" % lrm) == "unknown"
    assert mw("MIDDLEWARE[:].sort()\n") == "unknown"
    cls = "class X(APIView):\n    def get(self, r): pass\n"
    def drf(extra):
        st, _ = _st(tmp_path, cls, "path('x/', v.X.as_view())", DRF_ON + extra)
        return st["x/"]
    assert drf("") == "protected"
    assert drf("del REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES']\n") == "unknown"
    assert drf("REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'][0] = 'rest_framework.permissions.AllowAny'\n") == "unknown"
    assert drf("REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'].clear()\n") == "unknown"
    assert drf("REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'] += []\n") == "unknown"
    assert drf("REST_FRAMEWORK |= {}\n") == "unknown"
    assert drf("del REST_FRAMEWORK\n") == "unknown"
    assert drf("REST_FRAMEWORK[key()] = 1\n") == "unknown"
    assert drf("del REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES']\n") == "protected"
    assert drf("REST_FRAMEWORK['PAGE_SIZE'] = 10\n") == "protected"


def test_r3_django_decorator_and_predicate_compositional_evidence(tmp_path):
    def deco(body):
        src = ("def d(view):\n    def w(request, *a, **k):\n" + body + "        return view(request, *a, **k)\n    return w\n"
               "@d\ndef x(r): pass\n")
        return _one(tmp_path, src)[0]
    ok = "        if not request.user.is_authenticated:\n            raise PermissionDenied\n"
    assert deco(ok) == "protected"
    assert deco("        if not request.user.is_authenticated or request.GET.get('force'):\n            raise PermissionDenied\n") == "protected"
    assert deco("        if request.GET.get('debug'):\n            return view(request, *a, **k)\n" + ok) == "unknown"
    assert deco("        if not (request.user.is_authenticated or request.GET.get('x')):\n            raise PermissionDenied\n") == "unknown"
    assert deco("        ok = request.user.is_authenticated or True\n        if not ok:\n            raise PermissionDenied\n") == "unknown"
    assert deco("        if not request.user.is_authenticated and request.GET.get('k'):\n            raise PermissionDenied\n") == "unknown"

    def perm(body):
        return _one(tmp_path, "class P(BasePermission):\n    def has_permission(self, request, view):\n" + body +
                    "class X(APIView):\n    permission_classes = [P]\n    def get(self, r): pass\n", cls=True)[0]
    assert perm("        ok = request.user.is_authenticated or True\n        return ok\n") == "unknown"
    assert perm("        ok = authenticate(username='a') or True\n        return ok\n") == "unknown"
    assert perm("        ok = authenticate(username='a')\n        return ok\n") == "protected"
    assert perm("        if request.GET.get('debug'):\n            return True\n        return request.user.is_authenticated\n") == "unknown"
