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
    assert ("z/", ("POST",)) in rs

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
