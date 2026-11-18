from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.django_analyzer import DjangoAnalyzer

def _routes(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n", **files})
    return {(r.path, tuple(r.methods)): r for r in DjangoAnalyzer(tmp_path).find_routes()}

def test_include_prefix_and_same_name_views_in_two_apps(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path, include\nurlpatterns = [path('shop/', include('shop.urls')), path('blog/', include('blog.urls'))]\n",
        "shop/__init__.py": "", "blog/__init__.py": "",
        "shop/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('', views.index)]\n",
        "blog/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('', views.index)]\n",
        "shop/views.py": "from django.views.decorators.http import require_POST\n@require_POST\ndef index(request): pass\n",
        "blog/views.py": "from django.shortcuts import render\ndef index(request):\n    return render(request, 'b.html')\n",
    })
    shop = rs[("shop/", ("POST",))]
    assert shop.source_file.replace("\\", "/") == "shop/views.py"
    blog = next(r for (p, _), r in rs.items() if p == "blog/")
    assert blog.source_file.replace("\\", "/") == "blog/views.py" and blog.meta["methods_unknown"] is True
    assert blog.methods == ["GET", "POST", "PUT", "PATCH", "DELETE"] and blog.meta["api_surface"] is False

def test_class_view_methods_and_api_view(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\n"
                        "urlpatterns = [path('c/', views.C.as_view()), path('f/', views.f), path('g/', views.G.as_view())]\n",
        "app/__init__.py": "",
        "app/views.py": "from django.views import View\nfrom rest_framework.decorators import api_view\n"
                        "from rest_framework.generics import ListCreateAPIView\n"
                        "class C(View):\n    def get(self, r): pass\n    def post(self, r): pass\n"
                        "@api_view(['GET', 'DELETE'])\ndef f(request): pass\n"
                        "class G(ListCreateAPIView):\n    pass\n",
    })
    assert ("c/", ("GET", "POST")) in rs
    assert rs[("f/", ("DELETE", "GET"))].meta["api_surface"] is True
    assert ("g/", ("GET", "POST")) in rs

def test_drf_router_expansion_with_actions(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path, include\nfrom rest_framework.routers import DefaultRouter\n"
                        "from app.views import UserViewSet\nrouter = DefaultRouter()\nrouter.register(r'users', UserViewSet)\n"
                        "urlpatterns = [path('api/', include(router.urls))]\n",
        "app/__init__.py": "",
        "app/views.py": "from rest_framework import viewsets\nfrom rest_framework.decorators import action\n"
                        "class UserViewSet(viewsets.ModelViewSet):\n"
                        "    @action(detail=True, methods=['post'])\n    def set_password(self, request, pk=None): pass\n",
    })
    paths = {p for p, _ in rs}
    assert {"api/users/", "api/users/<pk>/", "api/users/<pk>/set_password/"} <= paths
    assert ("api/users/<pk>/", ("DELETE", "GET", "PATCH", "PUT")) in rs
    assert all(r.meta["api_surface"] is True for r in rs.values())

def test_unreached_urls_still_listed(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "urlpatterns = []\n",
        "old/__init__.py": "", "old/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('legacy/', views.v)]\n",
        "old/views.py": "def v(request): pass\n",
    })
    r = next(r for (p, _), r in rs.items() if p == "legacy/")
    assert r.meta["unreached"] is True

def test_router_urls_forms_and_function_view_derivation(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom rest_framework.routers import SimpleRouter\n"
                        "from app import views\nrouter = SimpleRouter()\nrouter.register('items', views.Items)\n"
                        "urlpatterns = [path('x/', views.x), path('y/', views.y)] + router.urls\n"
                        "urlpatterns += [path('z/', views.z)]\n",
        "app/__init__.py": "",
        "app/views.py": "from rest_framework import viewsets, mixins\n"
                        "from django.views.decorators.http import require_http_methods, require_GET\n"
                        "class Items(mixins.ListModelMixin, mixins.DestroyModelMixin, viewsets.GenericViewSet):\n    pass\n"
                        "@require_http_methods(['PUT', 'post'])\ndef x(request): pass\n"
                        "@require_GET\ndef y(request): pass\n"
                        "def z(request):\n    if request.method == 'POST':\n        pass\n",
    })
    assert ("items/", ("GET",)) in rs
    assert ("items/<pk>/", ("DELETE",)) in rs
    assert ("x/", ("POST", "PUT")) in rs
    assert ("y/", ("GET",)) in rs
    z = rs[("z/", tuple(["GET", "POST", "PUT", "PATCH", "DELETE"]))]
    assert z.meta["methods_unknown"] is True and z.meta["methods_seen"] == ["POST"]

def test_without_root_urlconf_included_urls_are_not_roots(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "site/__init__.py": "", "app/__init__.py": "",
        "site/urls.py": "from django.urls import path, include\nurlpatterns = [path('a/', include('app.urls'))]\n",
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('v/', views.v)]\n",
        "app/views.py": "def v(request): pass\n",
    })
    paths = [r.path for r in DjangoAnalyzer(tmp_path).find_routes()]
    assert paths == ["a/v/"]

FIVE = ("GET", "POST", "PUT", "PATCH", "DELETE")

def test_non_literal_path_still_emitted_as_unknown(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nP = 'x/'\n"
                        "urlpatterns = [path(P + 'a', views.v)]\n",
        "app/__init__.py": "", "app/views.py": "from django.views.decorators.http import require_POST\n@require_POST\ndef v(request): pass\n",
    })
    r = rs[("?", ("POST",))]
    assert r.source_file.replace("\\", "/") == "app/views.py"

def test_viewset_with_unresolved_base_is_emitted_unknown(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path, include\nfrom rest_framework.routers import DefaultRouter\n"
                        "from app.views import V\nrouter = DefaultRouter()\nrouter.register('v', V)\n"
                        "urlpatterns = [path('', include(router.urls))]\n",
        "app/__init__.py": "", "app/views.py": "from ext import BaseVS\nclass V(BaseVS):\n    pass\n",
    })
    assert rs[("v/", FIVE)].meta["methods_unknown"] is True
    assert rs[("v/<pk>/", FIVE)].meta["methods_unknown"] is True

def test_method_comparison_does_not_bound_function_view(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('b/', views.b)]\n",
        "app/__init__.py": "",
        "app/views.py": "def b(request):\n    if request.method == 'GET':\n        return 1\n    do_write()\n",
    })
    r = rs[("b/", FIVE)]
    assert r.meta["methods_unknown"] is True and r.meta["methods_seen"] == ["GET"]

def test_class_view_with_external_base_is_unknown(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('d/', views.D.as_view())]\n",
        "app/__init__.py": "",
        "app/views.py": "from ext import Base\nclass D(Base):\n    def get(self, r): pass\n",
    })
    r = rs[("d/", FIVE)]
    assert r.meta["methods_unknown"] is True and r.meta["methods_seen"] == ["GET"]

def test_urls_included_only_from_non_urls_module_is_a_root(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "app/__init__.py": "", "routing.py": "urlpatterns = [path('a/', include('app.urls'))]\n",
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('v/', views.v)]\n",
        "app/views.py": "def v(request): pass\n",
    })
    paths = [r.path for r in DjangoAnalyzer(tmp_path).find_routes()]
    assert paths == ["v/"]

def _router_tree(reg, views):
    return {
        "proj/urls.py": "from django.urls import path, include\nfrom rest_framework.routers import DefaultRouter\n"
                        "from app.views import V\nP = 'x'\nrouter = DefaultRouter()\n"
                        f"router.register({reg}, V)\nurlpatterns = [path('', include(router.urls))]\n",
        "app/__init__.py": "", "app/views.py": views,
    }

def test_unknown_register_prefix_keeps_list_and_detail(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
                         **_router_tree("P + 'y'", "from rest_framework import viewsets\nclass V(viewsets.ReadOnlyModelViewSet):\n    pass\n")})
    rs = DjangoAnalyzer(tmp_path).find_routes()
    assert sorted(r.meta["view_kind"] for r in rs) == ["detail", "list"] and {r.path for r in rs} == {"?"}

def test_unknown_viewset_with_unknown_prefix_keeps_two_routes(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
                         **_router_tree("P", "from ext import BaseVS\nclass V(BaseVS):\n    pass\n")})
    assert len(DjangoAnalyzer(tmp_path).find_routes()) == 2

def test_negative_comparisons_recorded_as_seen(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('n/', views.n)]\n",
        "app/__init__.py": "",
        "app/views.py": "def n(request):\n    if request.method != 'POST' or request.method not in ('PUT', 'PATCH'):\n        return 1\n",
    })
    assert rs[("n/", FIVE)].meta["methods_seen"] == ["PATCH", "POST", "PUT"]

def test_django_generic_class_views_are_recognised(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\n"
                        "urlpatterns = [path('t/', views.T.as_view()), path('u/', views.U.as_view())]\n",
        "app/__init__.py": "",
        "app/views.py": "from django.views.generic import TemplateView, UpdateView\nclass T(TemplateView):\n    pass\n"
                        "class U(UpdateView):\n    pass\n",
    })
    assert "methods_unknown" not in rs[("t/", ("GET",))].meta
    assert ("u/", ("GET", "POST")) in rs
