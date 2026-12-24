"""PY-AUTHZ-001 (ownership of loaded objects) and IDOR-001 as its fallback."""
import pytest

from pytaint import run, run_results

_FLASK = ("from flask import Flask, request, jsonify, abort, g\n"
          "from flask_login import current_user, login_required\n"
          "from models import Order, Item, db\n"
          "app = Flask(__name__)\n")
_MODELS = "class Order:\n    pass\nclass Item:\n    pass\nclass User:\n    pass\ndb = make()\n"


def _flask(body, path="/o/<int:order_id>", params="order_id", methods="'GET'", extra="", decorator="@login_required\n"):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return {"models.py": _MODELS, "app.py": _FLASK + extra +
            f"@app.route('{path}', methods=[{methods}])\n{decorator}def h({params}):\n{lines}"}


def _authz(found):
    return [f for f in found if f.check_id == "PY-AUTHZ-001"]


def _idor(found):
    return [f for f in found if f.check_id == "IDOR-001"]


def _check(tmp_path, framework, files):
    return run(tmp_path, {"requirements.txt": framework + "\n", **files}, framework)


def _flags(tmp_path, framework, files, severity="medium", confidence=None):
    found = _check(tmp_path, framework, files)
    got = _authz(found)
    assert [(f.severity, f.confidence) for f in got] == [(severity, confidence)], [f.description for f in found]
    assert not _idor(found)
    return got[0]


def _clean(tmp_path, framework, files):
    found = _check(tmp_path, framework, files)
    assert [f.check_id for f in found if f.check_id in ("PY-AUTHZ-001", "IDOR-001")] == [], \
        [f.description for f in found]


# -- FastAPI and Django fixtures ---------------------------------------------------

_AUTH = ("import jwt\n"
         "from fastapi import Depends, HTTPException\n"
         "from fastapi.security import OAuth2PasswordBearer\n"
         "from models import User\n"
         "from db import get_db\n"
         "oauth = OAuth2PasswordBearer('t')\n"
         "def get_current_user(token: str = Depends(oauth), s=Depends(get_db)):\n"
         "    payload = jwt.decode(token, 'k', algorithms=['HS256'])\n"
         "    user = s.query(User).filter(User.id == payload.get('sub')).first()\n"
         "    if user is None:\n"
         "        raise HTTPException(401)\n"
         "    return user\n")


def _fastapi(body, params="order_id: int", path="/o/{order_id}", method="get", extra="", repo=""):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return {
        "models.py": _MODELS, "db.py": "def get_db():\n    yield make()\n", "auth.py": _AUTH,
        "repo.py": "from models import Order\n" + repo,
        "main.py": ("from fastapi import FastAPI, Depends, HTTPException\n"
                    "from auth import get_current_user\nfrom db import get_db\nfrom models import Order\n"
                    "import repo\napp = FastAPI()\n" + extra +
                    f"@app.{method}('{path}')\n"
                    f"def h({params}, user=Depends(get_current_user), s=Depends(get_db)):\n{lines}"),
    }


def _django(views, urls="path('o/<int:order_id>/', views.h)", extra=None):
    return {"urls.py": "from django.urls import path\nimport views\nurlpatterns = [" + urls + "]\n",
            "models.py": _MODELS, "views.py": views, **(extra or {})}


_DJ = ("from django.contrib.auth.decorators import login_required\n"
       "from django.core.exceptions import PermissionDenied\n"
       "from django.http import JsonResponse, HttpResponseForbidden\n"
       "from django.shortcuts import get_object_or_404\n"
       "from models import Order\n")


def _dj_func(body, extra=""):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return _django(_DJ + extra + "@login_required\ndef h(request, order_id):\n" + lines)


_DRF = ("from rest_framework import viewsets, permissions, generics\n"
        "from rest_framework.views import APIView\n"
        "from rest_framework.response import Response\n"
        "from django.shortcuts import get_object_or_404\n"
        "from models import Order\n")
_ROUTER = ("from django.urls import path\nimport views\n"
           "urlpatterns = [path('o/<int:pk>/', views.V.as_view({'get': 'retrieve'}))]\n")


def _viewset(body, extra=""):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return {"urls.py": _ROUTER, "models.py": _MODELS,
            "views.py": _DRF + extra + "class V(viewsets.ModelViewSet):\n" + lines}


def _perm(method):
    lines = "".join(f"        {line}\n" for line in method.splitlines())
    return ("class IsOwner(permissions.BasePermission):\n"
            "    def has_object_permission(self, request, view, obj):\n" + lines)


_VS = "queryset = Order.objects.all()\npermission_classes = [permissions.IsAuthenticated, IsOwner]"


# -- positive table ---------------------------------------------------------------

_POSITIVE = [
    ("flask", _flask("return jsonify(Order.query.get_or_404(order_id).to_dict())")),
    ("flask", _flask("o = db.session.get(Order, order_id)\nreturn jsonify(o.to_dict())")),
    ("fastapi", _fastapi("return repo.get_order(s, order_id)",
                         repo="def get_order(s, order_id: int):\n"
                              "    return s.query(Order).filter(Order.id == order_id).first()\n")),
    ("django", _dj_func("return JsonResponse(get_object_or_404(Order, pk=order_id).data)")),
    ("django", _viewset("queryset = Order.objects.all()\npermission_classes = [permissions.IsAuthenticated]")),
    ("django", _django("from django.contrib.auth.mixins import LoginRequiredMixin\n"
                       "from django.views.generic import UpdateView\nfrom models import Order\n"
                       "class V(LoginRequiredMixin, UpdateView):\n    model = Order\n",
                       "path('o/<int:pk>/', views.V.as_view())")),
    ("flask", _flask("return jsonify(mongo.db.orders.find_one({'_id': order_id}))", extra="mongo = connect()\n")),
]


@pytest.mark.parametrize("framework,files", _POSITIVE,
                         ids=["get_or_404", "session_get", "repository", "django", "viewset", "updateview", "mongo"])
def test_unscoped_load_is_reported(tmp_path, framework, files):
    found = _check(tmp_path, framework, files)
    got = _authz(found)
    assert len(got) == 1, [f.description for f in found]
    assert got[0].confidence is None
    assert got[0].severity == ("high" if set(got[0].route.methods) & {"POST", "PUT", "PATCH", "DELETE"}
                               else "medium")
    assert got[0].api_surface is not None or framework != "fastapi"
    assert not _idor(found)


def test_mutating_route_is_high_and_listed(tmp_path):
    f = _flags(tmp_path, "flask", _flask("o = Order.query.get_or_404(order_id)\ndb.session.delete(o)\nreturn ''",
                                         methods="'DELETE'"), "high")
    assert f.file.endswith("app.py") and "DELETE /o/<int:order_id>" in f.description


def test_one_finding_per_load_lists_every_route(tmp_path):
    files = {"models.py": _MODELS, "repo.py": "from models import Order\ndef load(k):\n    return Order.query.get(k)\n",
             "app.py": _FLASK + "import repo\n"
             "@app.route('/a/<int:order_id>')\n@login_required\ndef a(order_id):\n    return jsonify(repo.load(order_id))\n"
             "@app.route('/b/<int:order_id>', methods=['PUT'])\n@login_required\ndef b(order_id):\n"
             "    return jsonify(repo.load(order_id))\n"}
    f = _flags(tmp_path, "flask", files, "high")
    assert f.file.endswith("repo.py") and f.line == 3
    assert "/a/<int:order_id>" in f.description and "/b/<int:order_id>" in f.description


# -- negative table: every owned form, neither id -----------------------------------

_OWNED_FLASK = {
    "filter_by": "return jsonify(Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404())",
    "filter_expr": "return jsonify(Order.query.filter(Order.id == order_id, Order.user_id == current_user.id).first())",
    "second_filter": "return jsonify(Order.query.filter_by(id=order_id).filter_by(user_id=current_user.id).first())",
    "base_query": "q = Order.query.filter_by(user_id=current_user.id)\nreturn jsonify(q.filter_by(id=order_id).first())",
    "user_relation": "return jsonify(current_user.orders.filter_by(id=order_id).first_or_404())",
    "user_get": "return jsonify(current_user.orders.get_or_404(order_id))",
    "and_": "return jsonify(Order.query.filter(and_(Order.id == order_id, Order.user_id == current_user.id)).first())",
    "compare": "o = Order.query.get_or_404(order_id)\nif o.user_id != current_user.id:\n    abort(403)\n"
               "return jsonify(o.to_dict())",
    "compare_missing": "o = Order.query.get(order_id)\nif o is None or o.user_id != current_user.id:\n"
                       "    return jsonify(error='no'), 404\nreturn jsonify(o.to_dict())",
    "allow_branch": "o = Order.query.get_or_404(order_id)\nif o.user_id == current_user.id:\n"
                    "    return jsonify(o.to_dict())\nabort(403)",
    "membership": "o = Order.query.get_or_404(order_id)\nif current_user.id not in o.member_ids:\n    abort(403)\n"
                  "return jsonify(o.to_dict())",
    "flag_name": "o = Order.query.get_or_404(order_id)\nis_owner = o.user_id == current_user.id\n"
                 "if not is_owner:\n    abort(403)\nreturn jsonify(o.to_dict())",
}


@pytest.mark.parametrize("body", list(_OWNED_FLASK.values()), ids=list(_OWNED_FLASK))
def test_owned_flask_forms(tmp_path, body):
    _clean(tmp_path, "flask", _flask(body, extra="from sqlalchemy import and_\n"))


@pytest.mark.parametrize("helper,body", [
    ("def check(o, user):\n    if o.user_id != user.id:\n        abort(403)\n",
     "o = Order.query.get_or_404(order_id)\ncheck(o, current_user)\nreturn jsonify(o.to_dict())"),
    ("def check(o):\n    if current_user.is_admin:\n        return\n    if o.user_id != current_user.id:\n"
     "        abort(403)\n",
     "o = Order.query.get_or_404(order_id)\ncheck(o)\nreturn jsonify(o.to_dict())"),
    ("def can(o, user):\n    return o.user_id == user.id\n",
     "o = Order.query.get_or_404(order_id)\nif not can(o, current_user):\n    abort(403)\nreturn jsonify(o.to_dict())"),
    ("def can(o, user):\n    if user.is_admin:\n        return True\n    if o.user_id != user.id:\n"
     "        return False\n    return True\n",
     "o = Order.query.get_or_404(order_id)\nif not can(o, current_user):\n    abort(403)\nreturn jsonify(o.to_dict())"),
], ids=["raising", "global_user", "boolean", "boolean_guarded"])
def test_owned_through_project_helper(tmp_path, helper, body):
    _clean(tmp_path, "flask", _flask(body, extra=helper))


def test_owned_through_query_helper(tmp_path):
    # IDOR-001 may stay: the value flow marks this flow truncated.
    f = _check(tmp_path, "flask", _flask(
        "return jsonify(mine(current_user).filter_by(id=order_id).first_or_404())",
        extra="def mine(user):\n    return Order.query.filter_by(user_id=user.id)\n"))
    assert not _authz(f)


def test_owned_check_in_handler_for_repository_load(tmp_path):
    _clean(tmp_path, "fastapi", _fastapi(
        "o = repo.get_order(s, order_id)\nif o.user_id != user.id:\n    raise HTTPException(403)\nreturn o",
        repo="def get_order(s, order_id: int):\n    return s.query(Order).filter(Order.id == order_id).first()\n"))


@pytest.mark.parametrize("body", [
    "return s.query(Order).filter(Order.id == order_id, Order.user_id == user.id).first()",
    "stmt = select(Order).where(Order.id == order_id, Order.user_id == user.id)\n"
    "return s.execute(stmt).scalar_one_or_none()",
    "o = s.get(Order, order_id)\nif o.user_id != user.id:\n    raise HTTPException(status_code=404)\nreturn o",
], ids=["query", "select", "compare"])
def test_owned_fastapi_forms(tmp_path, body):
    _clean(tmp_path, "fastapi", _fastapi(body, extra="from sqlalchemy import select\n"))


_OWNED_DJANGO = {
    "get_kwarg": "return JsonResponse(Order.objects.get(pk=order_id, owner=request.user).data)",
    "filter": "return JsonResponse(Order.objects.filter(owner=request.user).get(pk=order_id).data)",
    "shortcut": "return JsonResponse(get_object_or_404(Order, pk=order_id, owner=request.user).data)",
    "relation": "return JsonResponse(request.user.orders.get(pk=order_id).data)",
    "relation_shortcut": "return JsonResponse(get_object_or_404(request.user.orders, pk=order_id).data)",
    "queryset_shortcut": "return JsonResponse(get_object_or_404("
                         "Order.objects.filter(owner=request.user), pk=order_id).data)",
    "q_and": "return JsonResponse(Order.objects.get(Q(owner=request.user) & Q(pk=order_id)).data)",
    "has_perm": "o = get_object_or_404(Order, pk=order_id)\nif not request.user.has_perm('app.view', o):\n"
                "    raise PermissionDenied\nreturn JsonResponse(o.data)",
    "compare": "o = get_object_or_404(Order, pk=order_id)\nif o.owner != request.user:\n"
               "    return HttpResponseForbidden()\nreturn JsonResponse(o.data)",
    "guardian_list": "return JsonResponse(get_objects_for_user(request.user, 'app.view', Order).get(pk=order_id).data)",
    "guardian_403": "return JsonResponse(get_object_or_403(Order, pk=order_id).data)",
}


@pytest.mark.parametrize("body", list(_OWNED_DJANGO.values()), ids=list(_OWNED_DJANGO))
def test_owned_django_forms(tmp_path, body):
    _clean(tmp_path, "django", _dj_func(
        body, extra="from django.db.models import Q\n"
                    "from guardian.shortcuts import get_objects_for_user, get_object_or_403\n"))


def test_owned_by_object_permission(tmp_path):
    _clean(tmp_path, "django", _viewset(_VS, extra=_perm("return obj.owner == request.user")))


def test_owned_by_object_permission_with_deny(tmp_path):
    _clean(tmp_path, "django", _viewset(_VS, extra=_perm(
        "if obj.owner != request.user:\n    return False\nreturn True")))


def test_owned_by_scoped_get_queryset(tmp_path):
    _clean(tmp_path, "django", _viewset(
        "def get_queryset(self):\n    return Order.objects.filter(owner=self.request.user)"))


def test_owned_by_check_object_permissions(tmp_path):
    _clean(tmp_path, "django", {"urls.py": "from django.urls import path\nimport views\n"
                                "urlpatterns = [path('o/<int:pk>/', views.V.as_view())]\n", "models.py": _MODELS,
                                "views.py": _DRF + _perm("return obj.owner == request.user") +
                                "class V(APIView):\n    permission_classes = [permissions.IsAuthenticated, IsOwner]\n"
                                "    def get(self, request, pk):\n        o = get_object_or_404(Order, pk=pk)\n"
                                "        self.check_object_permissions(request, o)\n"
                                "        return Response(o.data)\n"})


# -- bypasses ----------------------------------------------------------------------


def _bad_flask(tmp_path, body, severity="medium", confidence=None, extra="", methods="'GET'"):
    return _flags(tmp_path, "flask", _flask(body, extra=extra, methods=methods), severity, confidence)


_LOAD = "o = Order.query.get_or_404(order_id)\n"
_RET = "return jsonify(o.to_dict())"


def test_attacker_controlled_and_operand_is_unowned(tmp_path):
    _bad_flask(tmp_path, _LOAD + "if o.user_id != current_user.id and not request.args.get('force'):\n"
                                 "    abort(403)\n" + _RET)


def test_config_and_operand_is_unowned(tmp_path):
    _bad_flask(tmp_path, _LOAD + "if o.user_id != current_user.id and settings.STRICT:\n    abort(403)\n" + _RET)


def test_staff_bypass_operand_is_owned(tmp_path):
    _clean(tmp_path, "flask", _flask(
        _LOAD + "if o.user_id != current_user.id and not current_user.is_staff:\n    abort(403)\n" + _RET))


@pytest.mark.parametrize("body", [
    "if o.user_id == current_user.id:\n    abort(403)\n",
    "if o.user_id != current_user.id:\n    pass\n",
    "if o.user_id != current_user.id or True:\n    pass\n",
    "if o.user_id != current_user.id and False:\n    abort(403)\n",
    "if o.user_id == current_user.id or request.args.get('x'):\n    return jsonify(o.to_dict())\nabort(403)\n",
], ids=["inverted", "no_deny", "or_true", "and_false", "or_request"])
def test_wrong_polarity_is_unowned(tmp_path, body):
    _bad_flask(tmp_path, _LOAD + body + _RET)


def test_check_on_another_object_is_unowned(tmp_path):
    f = _check(tmp_path, "flask", _flask(
        "o = Order.query.get_or_404(order_id)\nother = Order.query.filter_by(user_id=current_user.id).first()\n"
        "if other.user_id != current_user.id:\n    abort(403)\n" + _RET))
    assert [x.line for x in _authz(f)] == [8]


@pytest.mark.parametrize("body", [
    _LOAD + "data = jsonify(o.to_dict())\nif request.args.get('a'):\n    return data\n"
            "if o.user_id != current_user.id:\n    abort(403)\nreturn data",
    _LOAD + "db.session.delete(o)\nif o.user_id != current_user.id:\n    abort(403)\nreturn ''",
    _LOAD + "o.status = 'x'\nif o.user_id != current_user.id:\n    abort(403)\n" + _RET,
    _LOAD + "if request.args.get('a'):\n    if o.user_id != current_user.id:\n        abort(403)\n" + _RET,
    "Order.query.filter_by(id=order_id).delete()\nreturn ''",
], ids=["return_first", "delete_first", "write_first", "one_branch", "bulk_delete"])
def test_check_after_return_or_mutation_is_unowned(tmp_path, body):
    _bad_flask(tmp_path, body)


@pytest.mark.parametrize("body", [
    "return jsonify(Order.query.filter(Order.id == order_id, or_(Order.user_id == current_user.id, "
    "Order.public == True)).first())",
    "return jsonify(Order.query.filter(Order.id == order_id, (Order.user_id == current_user.id) | "
    "(Order.public == True)).first())",
    "return jsonify(Order.query.filter_by(user_id=current_user.id).union(Order.query).filter_by(id=order_id).first())",
    "return jsonify(Order.query.filter(Order.id == order_id, Order.user_id != current_user.id).first())",
    "return jsonify(Order.query.filter(Order.id == order_id, Order.level <= current_user.level).first())",
    "return jsonify(Order.query.filter(Order.id == order_id, current_user.active == True).first())",
    "return jsonify(Order.query.filter_by(id=order_id, public=current_user.is_active).first())",
], ids=["or_", "pipe", "union", "not_equal", "not_equality", "no_column", "flag"])
def test_or_scoped_query_is_unowned(tmp_path, body):
    _bad_flask(tmp_path, body, extra="from sqlalchemy import or_\n")


@pytest.mark.parametrize("body", [
    "return JsonResponse(Order.objects.exclude(owner=request.user).get(pk=order_id).data)",
    "return JsonResponse(Order.objects.filter(~Q(owner=request.user)).get(pk=order_id).data)",
    "return JsonResponse(Order.objects.get(Q(owner=request.user) | Q(public=True), pk=order_id).data)",
    "return JsonResponse(Order.objects.get(pk=order_id, created__gt=request.user.date_joined).data)",
    "return JsonResponse(request.user.orders.model.objects.get(pk=order_id).data)",
], ids=["exclude", "not_q", "q_or", "range_lookup", "back_to_model"])
def test_exclude_owner_is_unowned(tmp_path, body):
    _flags(tmp_path, "django", _dj_func(body, extra="from django.db.models import Q\n"), "high")


@pytest.mark.parametrize("body", [
    "return jsonify(Order.query.filter_by(id=order_id, user_id=request.args.get('user_id')).first())",
    "return jsonify(Order.query.filter_by(id=order_id, user_id=current_user.id if order_id else "
    "request.args.get('u')).first())",
])
def test_user_id_from_query_is_not_ownership(tmp_path, body):
    _bad_flask(tmp_path, body)


@pytest.mark.parametrize("body", [
    "try:\n    if o.user_id != current_user.id:\n        abort(403)\nexcept Exception:\n    pass\n",
    "with contextlib.suppress(Exception):\n    if o.user_id != current_user.id:\n        abort(403)\n",
], ids=["except", "suppress"])
def test_swallowed_deny_is_unowned(tmp_path, body):
    _bad_flask(tmp_path, _LOAD + body + _RET, extra="import contextlib\n")


def test_swallowed_helper_deny_is_unowned(tmp_path):
    _bad_flask(tmp_path, _LOAD + "try:\n    check(o)\nexcept Exception:\n    pass\n" + _RET,
               extra="def check(o):\n    if o.user_id != current_user.id:\n        abort(403)\n")


@pytest.mark.parametrize("helper", [
    "def check(o):\n    if request.args.get('skip'):\n        return\n    if o.user_id != current_user.id:\n"
    "        abort(403)\n",
    "def check(o):\n    try:\n        if o.user_id != current_user.id:\n            abort(403)\n"
    "    except Exception:\n        pass\n",
    "def check(o):\n    if o.user_id != current_user.id:\n        log('no')\n",
], ids=["client_bypass", "swallows", "never_denies"])
def test_helper_that_does_not_protect_is_unowned(tmp_path, helper):
    _bad_flask(tmp_path, _LOAD + "check(o)\n" + _RET, extra=helper)


def test_boolean_helper_result_ignored_is_unowned(tmp_path):
    _bad_flask(tmp_path, _LOAD + "can(o)\n" + _RET,
               extra="def can(o):\n    return o.user_id == current_user.id\n")


def test_helper_mutating_before_check_is_unowned(tmp_path):
    _bad_flask(tmp_path, _LOAD + "touch(o)\nif o.user_id != current_user.id:\n    abort(403)\n" + _RET,
               extra="def touch(o):\n    o.seen = True\n    db.session.commit()\n")


@pytest.mark.parametrize("method", [
    "return True",
    "if request.method == 'GET':\n    return True\nreturn obj.owner == request.user",
    "return obj.owner == request.user or request.query_params.get('a')",
    "return request.user.is_authenticated",
    "return obj.public",
], ids=["true", "get_open", "client_or", "authenticated", "no_user"])
def test_has_object_permission_returning_true_is_unowned(tmp_path, method):
    _flags(tmp_path, "django", _viewset(_VS, extra=_perm(method)))


def test_owner_or_read_only_protects_writes_only(tmp_path):
    perm = _perm("if request.method in permissions.SAFE_METHODS:\n    return True\nreturn obj.owner == request.user")
    files = _viewset(_VS, extra=perm)
    _flags(tmp_path, "django", files, "low", "REVIEW")
    files["urls.py"] = files["urls.py"].replace("'get': 'retrieve'", "'delete': 'destroy'")
    _clean(tmp_path / "w", "django", files)


def test_has_object_permission_never_called_is_unowned(tmp_path):
    f = _check(tmp_path, "django", {
        "urls.py": "from django.urls import path\nimport views\n"
                   "urlpatterns = [path('o/<int:pk>/', views.V.as_view())]\n", "models.py": _MODELS,
        "views.py": _DRF + _perm("return obj.owner == request.user") +
        "class V(APIView):\n    permission_classes = [permissions.IsAuthenticated, IsOwner]\n    def get(self, request, pk):\n"
        "        o = get_object_or_404(Order, pk=pk)\n        return Response(o.data)\n"})
    assert [(x.severity, x.confidence) for x in _authz(f)] == [("medium", None)]


@pytest.mark.parametrize("body", [
    "def get_queryset(self):\n    if self.request.query_params.get('all'):\n        return Order.objects.all()\n"
    "    return Order.objects.filter(owner=self.request.user)",
    "def get_queryset(self):\n    return Order.objects.filter(Q(owner=self.request.user) | Q(public=True))",
], ids=["client", "q_or"])
def test_one_unscoped_return_in_get_queryset_is_unowned(tmp_path, body):
    _flags(tmp_path, "django", _viewset("permission_classes = [permissions.IsAuthenticated]\n" + body,
                                        extra="from django.db.models import Q\n"))


def test_two_ids_one_unscoped(tmp_path):
    f = _check(tmp_path, "flask", _flask(
        "o = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()\n"
        "i = Item.query.get_or_404(iid)\nreturn jsonify(i.to_dict())", path="/orders/<int:order_id>/items/<int:iid>",
        params="order_id, iid"))
    assert [x.line for x in _authz(f)] == [9] and "Item" in _authz(f)[0].title
    assert not _idor(f)


# -- fallback and REVIEW ------------------------------------------------------------


def test_idor_kept_for_id_without_seen_load(tmp_path):
    f = _check(tmp_path, "flask", _flask("return jsonify(fetch(order_id))", extra="from vendor import fetch\n"))
    assert [(x.severity, x.confidence) for x in _idor(f)] == [("info", "REVIEW")] and not _authz(f)


def test_idor_kept_when_only_one_of_two_ids_reaches_a_load(tmp_path):
    f = _check(tmp_path, "flask", _flask(
        "o = Order.query.filter_by(id=order_id, user_id=current_user.id).first()\nreturn jsonify(o)",
        path="/a/<int:order_id>/<int:item_id>", params="order_id, item_id"))
    assert len(_idor(f)) == 1


def test_idor_kept_when_flow_truncated(tmp_path):
    f = _check(tmp_path, "flask", _flask(
        "o = Order.query.filter_by(id=order_id, user_id=current_user.id).first()\naudit(order_id)\nreturn jsonify(o)",
        extra="from vendor import audit\n"))
    assert len(_idor(f)) == 1 and not _authz(f)


def test_truncated_flow_that_leaks_the_object_is_review(tmp_path):
    f = _check(tmp_path, "flask", _flask(_LOAD + "vendor.publish(o, order_id)\nreturn ''", extra="import vendor\n"))
    assert [(x.severity, x.confidence) for x in _authz(f)] == [("low", "REVIEW")] and len(_idor(f)) == 1


def test_unresolved_helper_is_review(tmp_path):
    _bad_flask(tmp_path, _LOAD + "authorize(current_user, o)\n" + _RET, "low", "REVIEW",
               extra="from vendor import authorize\n")


@pytest.mark.parametrize("body", [
    "q = Order.query.filter_by(id=order_id)\nif not current_user.is_admin:\n"
    "    q = q.filter_by(user_id=current_user.id)\nreturn jsonify(q.first())",
    "q = Order.query\nif request.args.get('mine'):\n    q = q.filter_by(user_id=current_user.id)\n"
    "return jsonify(q.filter_by(id=order_id).first())",
    "f = {}\nif request.args.get('mine'):\n    f['user_id'] = current_user.id\n"
    "return jsonify(Order.query.filter_by(id=order_id, **f).first())",
])
def test_conditionally_added_filter_is_review(tmp_path, body):
    _bad_flask(tmp_path, body, "low", "REVIEW")


def test_unknown_user_dependency_is_review(tmp_path):
    files = _fastapi("o = s.get(Order, order_id)\nif o.user_id != user.id:\n    raise HTTPException(403)\nreturn o")
    files["main.py"] = files["main.py"].replace("from auth import get_current_user",
                                                "from vendor import get_current_user")
    f = _check(tmp_path, "fastapi", files)
    assert [(x.severity, x.confidence) for x in _authz(f)] == [("low", "REVIEW")]


def test_auth_dependency_user_lookup_is_not_reported(tmp_path):
    f = _check(tmp_path, "fastapi", _fastapi(
        "return user", params="user_id: int", path="/u/{user_id}"))
    assert not _authz(f) and len(_idor(f)) == 1


def test_dependency_that_loads_by_route_id_is_reported(tmp_path):
    files = _fastapi("return o", params="order_id: int, o=Depends(require_order_access)",
                     extra="from auth import get_current_user\n"
                           "def require_order_access(order_id: int, u=Depends(get_current_user), s=Depends(get_db)):\n"
                           "    o = s.get(Order, order_id)\n    if not o:\n        raise HTTPException(403)\n"
                           "    return o\n")
    assert len(_authz(_check(tmp_path, "fastapi", files))) == 1


@pytest.mark.parametrize("decorator,extra", [
    ("@roles_required('support')\n", "from flask_security import roles_required\n"),
    ("@admin_required\n", "def admin_required(f):\n    def w(*a, **k):\n        if not current_user.is_admin:\n"
                          "            abort(403)\n        return f(*a, **k)\n    return w\n"),
])
def test_role_guard_is_review(tmp_path, decorator, extra):
    _flags(tmp_path, "flask", _flask(_LOAD + _RET, extra=extra, decorator=decorator), "low", "REVIEW")


def test_django_staff_guard_is_review(tmp_path):
    files = _dj_func("return JsonResponse(get_object_or_404(Order, pk=order_id).data)",
                     extra="from django.contrib.admin.views.decorators import staff_member_required\n")
    files["views.py"] = files["views.py"].replace("@login_required\n", "@staff_member_required\n")
    _flags(tmp_path, "django", files, "medium", "REVIEW")


def test_unprotected_route_is_review(tmp_path):
    f = _check(tmp_path, "flask", _flask(_LOAD + _RET, decorator=""))
    assert [(x.severity, x.confidence) for x in _authz(f)] == [("low", "REVIEW")]
    assert [x for x in f if x.check_id == "AUTH-001"]


@pytest.mark.parametrize("extra", [
    "from vendor import ObjectPerm\n",
    "from vendor import Base\nclass ObjectPerm(Base):\n    pass\n",
])
def test_unresolved_permission_class_is_review(tmp_path, extra):
    files = _viewset("queryset = Order.objects.all()\npermission_classes = [ObjectPerm]", extra=extra)
    assert [x.confidence for x in _authz(_check(tmp_path, "django", files))] == ["REVIEW"]


# -- Lambda --------------------------------------------------------------------------

_HANDLER = ("import json\nimport boto3\ntable = boto3.resource('dynamodb').Table('t')\n"
            "def handler(event, context):\n")


def _lambda(body, name="fn.py"):
    return {name: _HANDLER + "".join(f"    {line}\n" for line in body.splitlines())}


_GET = ("order_id = event['pathParameters']['id']\nitem = table.get_item(Key={'id': order_id}).get('Item')\n"
        "return {'statusCode': 200, 'body': json.dumps(item)}")


def test_lambda_unowned_load(tmp_path):
    f = _authz(run(tmp_path, _lambda(_GET), "lambda"))
    assert [(x.severity, x.confidence, x.api_surface, x.line) for x in f] == [("medium", None, True, 6)]
    assert "fn.handler" in f[0].description


def test_lambda_write_is_high(tmp_path):
    f = _authz(run(tmp_path, _lambda(
        "order_id = event['pathParameters']['id']\nitem = table.get_item(Key={'id': order_id}).get('Item')\n"
        "table.delete_item(Key={'id': order_id})\nreturn {'statusCode': 204}"), "lambda"))
    assert [x.severity for x in f] == ["high"]


@pytest.mark.parametrize("body", [
    "sub = event['requestContext']['authorizer']['claims']['sub']\norder_id = event['pathParameters']['id']\n"
    "item = table.get_item(Key={'owner': sub, 'id': order_id}).get('Item')\n"
    "return {'statusCode': 200, 'body': json.dumps(item)}",
    "sub = event['requestContext']['authorizer']['claims']['sub']\norder_id = event['pathParameters']['id']\n"
    "key = {'pk': f'USER#{sub}', 'sk': order_id}\n"
    "return {'statusCode': 200, 'body': json.dumps(table.get_item(Key=key))}",
    "sub = event['requestContext']['authorizer']['claims']['sub']\norder_id = event['pathParameters']['id']\n"
    "item = table.get_item(Key={'id': order_id})['Item']\nif item['owner'] != sub:\n    return {'statusCode': 403}\n"
    "return {'statusCode': 200, 'body': json.dumps(item)}",
], ids=["key", "composite", "compare"])
def test_lambda_authorizer_scoped_key_is_owned(tmp_path, body):
    assert not _authz(run(tmp_path, _lambda(body), "lambda"))


def test_lambda_header_as_owner_is_unowned(tmp_path):
    body = ("sub = event['headers']['x-user']\norder_id = event['pathParameters']['id']\n"
            "return table.get_item(Key={'owner': sub, 'id': order_id})")
    assert len(_authz(run(tmp_path, _lambda(body), "lambda"))) == 1


def test_lambda_queue_handler_skipped(tmp_path):
    body = "for r in event['Records']:\n    table.get_item(Key={'id': r['body']})"
    assert not _authz(run(tmp_path, _lambda(body), "lambda"))


def test_lambda_http_handler_guessed_as_event_is_review(tmp_path):
    body = ("order_id = event.get('body')\nitem = table.get_item(Key={'id': order_id})\n"
            "return {'detail': item}")
    assert [x.confidence for x in _authz(run(tmp_path, _lambda(body), "lambda"))] == ["REVIEW"]


def test_lambda_unknown_trigger_is_review(tmp_path):
    body = "return table.get_item(Key={'id': event['order']})"
    f = _authz(run(tmp_path, _lambda(body), "lambda"))
    assert [(x.severity, x.confidence, x.api_surface) for x in f] == [("low", "REVIEW", False)]


def test_load_shared_by_web_and_lambda_reported_once(tmp_path):
    files = {
        "requirements.txt": "flask\n", "models.py": _MODELS,
        "repo.py": "from models import Order\ndef load(k):\n    return Order.query.get(k)\n",
        "app.py": _FLASK + "import repo\n@app.route('/a/<int:order_id>')\n@login_required\ndef a(order_id):\n"
                  "    return jsonify(repo.load(order_id))\n",
        "fn.py": "import json\nimport repo\ndef handler(event, context):\n"
                 "    return {'body': json.dumps(repo.load(event['pathParameters']['id']))}\n",
    }
    results = run_results(tmp_path, files, ["flask", "lambda"])
    got = [(r.framework, f) for r in results for f in _authz(r.findings)]
    assert [fw for fw, _f in got] == ["flask"]
    assert got[0][1].route is not None and got[0][1].confidence is None


# -- probes: evidence that looks like a check ----------------------------------------


def test_reassigned_name_does_not_carry_the_check_over(tmp_path):
    f = _check(tmp_path, "flask", _flask(
        "o = Order.query.get_or_404(order_id)\nif o.user_id != current_user.id:\n    abort(403)\n"
        "o = Item.query.get_or_404(item_id)\nreturn jsonify(o.to_dict())",
        path="/a/<int:order_id>/<int:item_id>", params="order_id, item_id"))
    assert 11 in [x.line for x in _authz(f)], [x.description for x in _authz(f)]


def test_check_on_a_value_derived_from_the_object_is_review(tmp_path):
    _bad_flask(tmp_path, _LOAD + "log = Item.query.filter_by(order_id=o.id).first()\n"
                                 "if log.actor_id != current_user.id:\n    abort(403)\n" + _RET, "low", "REVIEW")


def test_protected_session_dependency_is_not_the_user(tmp_path):
    files = _fastapi("return s.get(Order, order_id)")
    files["db.py"] = ("from fastapi import Header, HTTPException\n"
                      "def get_db(x_api_key: str = Header()):\n    if x_api_key != 'k':\n"
                      "        raise HTTPException(401)\n    return make()\n")
    assert len(_authz(_check(tmp_path, "fastapi", files))) == 1


@pytest.mark.parametrize("dep", [
    "def require_thing(x_item: str = Header(), s=Depends(get_db)):\n    i = s.get(Item, x_item)\n",
    "def require_thing(x_user_id: str = Header(), s=Depends(get_db)):\n    i = s.get(User, x_user_id)\n",
], ids=["other_model", "header_names_the_user"])
def test_dependency_load_by_client_id_is_reported(tmp_path, dep):
    files = _fastapi("return i", params="order_id: int, i=Depends(require_thing)",
                     extra="from fastapi import Header\nfrom models import Item, User\n" + dep +
                           "    if not i:\n        raise HTTPException(401)\n    return i\n")
    assert len(_authz(_check(tmp_path, "fastapi", files))) == 1


def test_write_statement_before_check_is_unowned(tmp_path):
    _bad_flask(tmp_path, _LOAD + "db.session.execute(delete(Item).where(Item.order_id == o.id))\n"
                                 "if o.user_id != current_user.id:\n    abort(403)\n" + _RET,
               extra="from sqlalchemy import delete\n")


@pytest.mark.parametrize("test", [
    "o and o.user_id != current_user.id",
    "o is not None and o.user_id != current_user.id",
])
def test_existence_operand_does_not_spoil_the_check(tmp_path, test):
    _clean(tmp_path, "flask", _flask(f"o = Order.query.get(order_id)\nif {test}:\n    abort(403)\n" + _RET))


def test_object_flag_is_not_an_existence_operand(tmp_path):
    _bad_flask(tmp_path, _LOAD + "secret = o.secret\nif secret and o.user_id != current_user.id:\n"
                                 "    abort(403)\n" + _RET)


@pytest.mark.parametrize("body", [
    "return jsonify(mongo.db.orders.find_one({'_id': order_id, 'owner': {'$ne': current_user.id}}))",
    "return jsonify(mongo.db.orders.find_one({'$or': [{'_id': order_id}, {'owner': current_user.id}]}))",
    "o = Order.query.filter_by(id=order_id).first()\nassert o.user_id == current_user.id\n" + _RET,
])
def test_more_non_scoping_forms(tmp_path, body):
    _bad_flask(tmp_path, body, extra="mongo = connect()\n")


def test_user_compared_with_a_setting_in_a_query_is_not_scoping(tmp_path):
    _bad_flask(tmp_path, "return jsonify(Order.query.filter(Order.id == order_id, "
                         "settings.OWNER_ID == current_user.id).first())", "low", "REVIEW")


# -- fix round 1: the auth dependency's own lookup needs a key from the credential (P51) --

_TENANT_HEAD = ("from fastapi import Header, Query, Request\nimport jwt\n"
                "from fastapi.security import OAuth2PasswordBearer\nfrom models import User, Account\n"
                "oauth2 = OAuth2PasswordBearer('t')\n")

_CLIENT_KEYS = {
    "header_account": ("def dep(x_account_id: int = Header(...), token: str = Depends(oauth2), s=Depends(get_db)):\n",
                       "a = s.get(Account, x_account_id)"),
    "header_user": ("def dep(x_user_id: int = Header(...), token: str = Depends(oauth2), s=Depends(get_db)):\n",
                    "a = s.get(User, x_user_id)"),
    "query_account": ("def dep(account_id: int = Query(...), token: str = Depends(oauth2), s=Depends(get_db)):\n",
                      "a = s.query(Account).filter(Account.id == account_id).first()"),
    "json_body": ("async def dep(request: Request, token: str = Depends(oauth2), s=Depends(get_db)):\n",
                  "a = s.get(User, (await request.json())['user_id'])"),
}


def _dependency(head, load, method="get", use="return {'n': acct.name}"):
    dep = (head + "    claims = jwt.decode(token, 'k', algorithms=['HS256'])\n"
           f"    {load}\n    if a is None:\n        raise HTTPException(403)\n    return a\n")
    files = _fastapi(use, params="page: int = 0, acct=Depends(dep)", path="/billing", method=method,
                     extra=_TENANT_HEAD + dep)
    files["models.py"] = _MODELS + "class Account:\n    pass\n"
    return files


@pytest.mark.parametrize("key", _CLIENT_KEYS)
@pytest.mark.parametrize("method,use,severity", [
    ("get", "return {'n': acct.name}", "medium"),
    ("delete", "s.delete(acct)\nreturn {}", "high"),
], ids=["get", "delete"])
def test_dependency_load_keyed_by_the_client_after_a_verifier_is_reported(tmp_path, key, method, use, severity):
    head, load = _CLIENT_KEYS[key]
    _flags(tmp_path, "fastapi", _dependency(head, load, method, use), severity)


@pytest.mark.parametrize("load", [
    "a = s.get(User, claims['sub'])",
    "payload = claims\n    a = s.query(User).filter_by(id=payload['user_id']).first()",
    "uid = claims.get('sub')\n    a = s.query(User).filter(User.id == int(uid)).first()",
    "data = TokenData(**claims)\n    a = s.get(User, data.sub)",
    "a = lookup(s, claims['sub'])",
    "a = User.objects.get(pk=verify_token(token).user_id)",
], ids=["claims", "filter_by", "converted", "schema", "helper", "token_object"])
def test_dependency_load_keyed_by_the_verified_credential_is_not_reported(tmp_path, load):
    head = ("class TokenData:\n    pass\n"
            "def lookup(s, uid):\n    return s.get(User, uid)\n"
            "def dep(token: str = Depends(oauth2), s=Depends(get_db)):\n")
    _clean(tmp_path, "fastapi", _dependency(head, load))


@pytest.mark.parametrize("load", [
    "claims['sub'] = x_as\n    a = s.get(User, claims['sub'])",
    "claims.update(x_as)\n    a = s.get(User, claims['sub'])",
    "a = s.get(User, x_as or claims['sub'])",
    "a = s.query(User).filter(User.id == claims['sub'])\n    a = a.filter(User.org == x_as).first()",
], ids=["overwritten", "updated", "or_override", "second_filter"])
def test_verified_claims_overridden_by_the_client_are_reported(tmp_path, load):
    head = "def dep(x_as: str = Header(None), token: str = Depends(oauth2), s=Depends(get_db)):\n"
    _flags(tmp_path, "fastapi", _dependency(head, load))


# -- fix round 1: Lambda calls that reach an item by a client id without a load site (P52) --

_OID = "oid = event['pathParameters']['id']\n"
_SUB_ID = "oid = event['requestContext']['authorizer']['claims']['sub']\n"
_OPAQUE = {
    "delete_item": "table.delete_item(Key={'id': oid})",
    "update_item": "table.update_item(Key={'id': oid}, UpdateExpression='SET s = :s')",
    "put_item": "table.put_item(Item={'id': oid, 'v': 'x'})",
    "query": "table.query(KeyConditionExpression=Key('pk').eq(oid))",
    "query_string": "table.query(KeyConditionExpression='pk = :p', ExpressionAttributeValues={':p': oid})",
    "sql_delete": 'cur.execute("DELETE FROM o WHERE id=%s", (oid,))',
    "sql_fstring": 'cur.execute(f"DELETE FROM o WHERE id={oid}")',
    "query_spread": "table.query(**{'KeyConditionExpression': Key('pk').eq(oid)})",
}


@pytest.mark.parametrize("call", _OPAQUE.values(), ids=_OPAQUE)
def test_lambda_opaque_access_by_a_client_id_is_review(tmp_path, call):
    f = _authz(run(tmp_path, _lambda(_OID + call + "\nreturn {'statusCode': 204}"), "lambda"))
    assert [(x.severity, x.confidence, x.line) for x in f] == [("medium", "REVIEW", 6)]


@pytest.mark.parametrize("call", _OPAQUE.values(), ids=_OPAQUE)
def test_lambda_opaque_access_by_the_authorizer_is_clean(tmp_path, call):
    assert not _authz(run(tmp_path, _lambda(_SUB_ID + call + "\nreturn {'statusCode': 204}"), "lambda"))


@pytest.mark.parametrize("body", [
    "table.delete_item(Key={'owner': sub, 'id': oid})",
    "table.delete_item(Key={'pk': f'USER#{sub}', 'sk': oid})",
    "table.query(KeyConditionExpression=Key('pk').eq(sub) & Key('sk').eq(oid))",
    'cur.execute("DELETE FROM o WHERE id=%s AND owner=%s", (oid, sub))',
    'cur.execute("INSERT INTO o (id, owner) VALUES (%s, %s)", (oid, sub))',
    "table.put_item(Item={'id': str(uuid.uuid4()), 'text': oid})",
    "item = table.get_item(Key={'id': oid})['Item']\nif item['owner'] != sub:\n    return {'statusCode': 403}\n"
    "table.delete_item(Key={'id': oid})",
], ids=["key", "composite", "condition", "sql_owner", "sql_insert", "generated_id", "checked_first"])
def test_lambda_scoped_opaque_access_is_clean(tmp_path, body):
    head = _OID + "sub = event['requestContext']['authorizer']['claims']['sub']\n"
    assert not _authz(run(tmp_path, _lambda(head + body + "\nreturn {'statusCode': 204}"), "lambda"))


@pytest.mark.parametrize("body", [
    'cur.execute("UPDATE o SET owner=%s WHERE id=%s", (sub, oid))',
    'cur.execute("DELETE FROM o WHERE id=%s OR owner=%s", (oid, sub))',
], ids=["user_is_assigned", "or"])
def test_lambda_sql_that_does_not_scope_by_the_user_is_review(tmp_path, body):
    head = _OID + "sub = event['requestContext']['authorizer']['claims']['sub']\n"
    f = _authz(run(tmp_path, _lambda(head + body + "\nreturn {'statusCode': 204}"), "lambda"))
    assert [x.confidence for x in f] == ["REVIEW"]


def test_lambda_access_before_the_check_is_reported(tmp_path):
    body = (_OID + "sub = event['requestContext']['authorizer']['claims']['sub']\n"
            "item = table.get_item(Key={'id': oid})['Item']\ntable.delete_item(Key={'id': oid})\n"
            "if item['owner'] != sub:\n    return {'statusCode': 403}\nreturn {'statusCode': 204}")
    assert len(_authz(run(tmp_path, _lambda(body), "lambda"))) == 1


# -- fix round 1: role-gated querysets (P45) and read-only-open permissions (P46) --


@pytest.mark.parametrize("body", [
    "if self.request.user.is_staff:\n        return Order.objects.all()\n"
    "    return Order.objects.filter(owner=self.request.user)",
    "if not self.request.user.is_superuser:\n        return Order.objects.filter(owner=self.request.user)\n"
    "    return Order.objects.all()",
    "if self.request.user.role == 'manager':\n        return Order.objects.all()\n"
    "    else:\n        return Order.objects.filter(owner=self.request.user)",
], ids=["staff", "not_superuser", "role_else"])
def test_queryset_open_to_a_role_is_review(tmp_path, body):
    source = "permission_classes = [permissions.IsAuthenticated]\ndef get_queryset(self):\n    " + body
    _flags(tmp_path, "django", _viewset(source), "low", "REVIEW")


@pytest.mark.parametrize("body", [
    "if self.request.user.is_staff or self.request.GET.get('all'):\n        return Order.objects.all()\n"
    "    return Order.objects.filter(owner=self.request.user)",
    "if self.request.user.is_staff:\n        return Order.objects.all()\n    return Order.objects.all()",
], ids=["client_operand", "nothing_scoped"])
def test_queryset_open_beyond_a_role_stays_sure(tmp_path, body):
    source = "permission_classes = [permissions.IsAuthenticated]\ndef get_queryset(self):\n    " + body
    _flags(tmp_path, "django", _viewset(source))


_READ_OPEN = ("if request.method in permissions.SAFE_METHODS:\n    return True\n"
              "return obj.owner == request.user")


def test_read_only_open_permission_is_review_on_reads_and_owned_on_writes(tmp_path):
    files = _viewset(_VS, extra=_perm(_READ_OPEN))
    _flags(tmp_path, "django", files, "low", "REVIEW")
    files["urls.py"] = files["urls.py"].replace("'get': 'retrieve'", "'put': 'update'")
    _clean(tmp_path / "w", "django", files)


def test_read_only_open_permission_checked_by_hand_is_review(tmp_path):
    files = {"urls.py": "from django.urls import path\nimport views\n"
                        "urlpatterns = [path('o/<int:pk>/', views.V.as_view())]\n", "models.py": _MODELS,
             "views.py": _DRF + _perm(_READ_OPEN) +
             "class V(APIView):\n    permission_classes = [permissions.IsAuthenticated, IsOwner]\n"
             "    def get(self, request, pk):\n        o = get_object_or_404(Order, pk=pk)\n"
             "        self.check_object_permissions(request, o)\n        return Response(o.data)\n"}
    _flags(tmp_path, "django", files, "low", "REVIEW")


# -- fix round 1: rows reached through an owned object are owned (P47) ------------

_PARENTS = {
    "scoped_parent": "order = get_object_or_404(Order, pk=order_id, owner=request.user)\n",
    "checked_parent": "order = get_object_or_404(Order, pk=order_id)\n"
                      "if order.owner != request.user:\n    raise PermissionDenied\n",
}


def _child(body):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return _django(_DJ + "from models import Item\n@login_required\ndef h(request, order_id, item_id):\n" + lines,
                   "path('o/<int:order_id>/i/<int:item_id>/', views.h)")


@pytest.mark.parametrize("parent", _PARENTS.values(), ids=_PARENTS)
def test_child_of_an_owned_object_is_owned(tmp_path, parent):
    _clean(tmp_path, "django", _child(
        parent + "item = get_object_or_404(order.items, pk=item_id)\nreturn JsonResponse(item.data)"))


def test_load_beside_an_owned_object_is_judged_alone(tmp_path):
    f = _check(tmp_path, "django", _child(
        _PARENTS["scoped_parent"] + "item = Item.objects.get(pk=item_id)\nreturn JsonResponse(item.data)"))
    assert [(x.severity, x.confidence) for x in _authz(f)] == [("high", None)] and "Item" in _authz(f)[0].title


@pytest.mark.parametrize("body", [
    "order = get_object_or_404(Order, pk=order_id)\nitem = get_object_or_404(order.items, pk=item_id)\n",
    _PARENTS["scoped_parent"] + "order = get_object_or_404(Order, pk=order_id)\n"
    "item = get_object_or_404(order.items, pk=item_id)\n",
    _PARENTS["scoped_parent"] + "item = get_object_or_404(order.items.model.objects, pk=item_id)\n",
    _PARENTS["scoped_parent"] + "item = get_object_or_404(order.shop.orders, pk=item_id)\n",
    _PARENTS["checked_parent"] + "item = get_object_or_404(order.shop.orders, pk=item_id)\n",
], ids=["unowned_parent", "parent_rebound", "back_to_the_model", "through_a_shared_parent",
        "through_a_shared_parent_after_a_check"])
def test_child_of_an_object_not_shown_to_be_owned_is_reported(tmp_path, body):
    files = _child(body + "return JsonResponse(item.data)")
    line = 1 + next(i for i, text in enumerate(files["views.py"].splitlines()) if "item = " in text)
    f = _check(tmp_path, "django", files)
    assert line in [x.line for x in _authz(f)], [(x.line, x.title) for x in _authz(f)]


# -- fix round 1: lookups keyed by a login or reset credential --------------------


def test_login_lookup_on_an_open_route_is_not_reported(tmp_path):
    _clean(tmp_path, "flask", _flask(
        "form = request.form\nu = User.query.filter_by(email=form['email']).first()\nreturn jsonify(ok=bool(u))",
        path="/login", params="", methods="'POST'", decorator="", extra="from models import User\n"))


def test_reset_token_lookup_on_an_open_route_is_not_reported(tmp_path):
    _clean(tmp_path, "flask", _flask(
        "u = User.query.filter_by(reset_token=token).first()\nreturn jsonify(ok=bool(u))",
        path="/reset/<token>", params="token", decorator="", extra="from models import User\n"))


@pytest.mark.parametrize("body,path,params", [
    ("return jsonify(User.query.get(uid).to_dict())", "/users/<int:uid>", "uid"),
    ("return jsonify(User.query.filter_by(email=request.args['email'], id=request.args['id']).first())",
     "/users", ""),
    ("return jsonify(User.query.filter_by(email=request.args['email'], **request.args).first())", "/users", ""),
    ("return jsonify(Order.query.filter_by(order_code=code).first())", "/orders/<code>", "code"),
], ids=["by_id", "email_and_id", "spread", "object_code"])
def test_other_open_lookups_are_still_reported(tmp_path, body, path, params):
    f = _check(tmp_path, "flask", _flask(body, path=path, params=params, decorator="",
                                         extra="from models import User\n"))
    assert [(x.severity, x.confidence) for x in _authz(f)] == [("low", "REVIEW")]


def test_token_that_is_an_id_column_is_still_reported(tmp_path):
    f = _check(tmp_path, "flask", _flask("return jsonify(Order.query.filter_by(id=token).first())",
                                         path="/o/<token>", params="token", decorator=""))
    assert len(_authz(f)) == 1


def test_login_lookup_on_a_protected_route_is_still_reported(tmp_path):
    _flags(tmp_path, "flask", _flask("return jsonify(User.query.filter_by(email=email).first().to_dict())",
                                     path="/u/<email>", params="email", extra="from models import User\n"))


# -- fix round 1: a failure after the flows keeps IDOR-001 ------------------------


@pytest.mark.parametrize("target", ["_Sites.findings", "idor_checks.check_id_param_routes"],
                         ids=["findings", "fallback"])
def test_failure_outside_the_route_loop_keeps_idor(tmp_path, monkeypatch, target):
    from checks.py import rules_object

    owner, name = target.split(".")
    real = getattr(getattr(rules_object, owner), name)

    def boom(arg):
        if owner == "idor_checks" and not any("boom" in r.path for r in arg):
            return real(arg)
        raise RuntimeError("boom")

    monkeypatch.setattr(getattr(rules_object, owner), name, boom)
    files = _flask(_LOAD + _RET, path="/o/<int:order_id>")
    files["app.py"] += ("@app.route('/boom/<int:item_id>')\n@login_required\ndef b(item_id):\n"
                        "    return jsonify(Item.query.get(item_id))\n")
    f = _check(tmp_path, "flask", files)
    paths = sorted(x.route.path for x in _idor(f))
    assert paths == (["/boom/<int:item_id>", "/o/<int:order_id>"] if owner == "_Sites" else [])
    assert bool(_authz(f)) == (owner == "idor_checks")


# -- fix round 2: only the key itself or a verifier's output is the credential -----

_DECODE_HEAD = ("import base64\nimport json\nimport hashlib\nfrom jose import jwt as jose_jwt\n"
                "def dep(token: str = Depends(oauth2), s=Depends(get_db)):\n")


def _cred_dependency(load):
    files = _fastapi("return {'n': acct.name}", params="page: int = 0, acct=Depends(dep)", path="/billing",
                     extra=_TENANT_HEAD + _DECODE_HEAD +
                     f"    {load}\n    if a is None:\n        raise HTTPException(403)\n    return a\n")
    return files


@pytest.mark.parametrize("load", [
    "claims = jwt.decode(token, options={'verify_signature': False})\n    a = s.get(User, claims['sub'])",
    "claims = jwt.decode(token, verify=False)\n    a = s.get(User, claims['sub'])",
    "claims = jose_jwt.get_unverified_claims(token)\n    a = s.get(User, claims['sub'])",
    "a = s.get(User, jwt.get_unverified_header(token)['kid'])",
    "claims = json.loads(base64.urlsafe_b64decode(token.split('.')[1]))\n    a = s.get(User, claims['sub'])",
    "uid = token.split(':')[0]\n    a = s.get(User, uid)",
], ids=["options", "verify_false", "unverified_claims", "unverified_header", "manual_b64", "split_id"])
def test_unverified_or_manual_decode_is_not_the_credential(tmp_path, load):
    _flags(tmp_path, "fastapi", _cred_dependency(load))


def test_unknown_decoder_is_reported(tmp_path):
    _flags(tmp_path, "fastapi", _cred_dependency("a = s.query(User).filter_by(id=decode(token)).first()"),
           "low", "REVIEW")


def test_project_decoder_that_verifies_nothing_is_not_trusted_by_name(tmp_path):
    files = _cred_dependency("a = s.get(User, decode_token(token)['sub'])")
    files["main.py"] = files["main.py"].replace(
        "def dep(", "def decode_token(t):\n    return json.loads(base64.urlsafe_b64decode(t))\ndef dep(", 1)
    _flags(tmp_path, "fastapi", files)


@pytest.mark.parametrize("load", [
    "a = s.query(User).filter_by(api_key=token.split()[1]).first()",
    "key = token.removeprefix('Bearer ')\n    a = s.query(User).filter(User.api_key == key).first()",
    "a = s.query(User).filter_by(token_hash=hashlib.sha256(token.encode()).hexdigest()).first()",
    "a = s.query(User).filter_by(api_key=token[7:]).first()",
    "a = s.query(User).filter_by(api_key=str(token)).first()",
], ids=["split", "removeprefix", "hashed", "sliced", "cast"])
def test_cleaned_up_secret_matched_to_a_secret_column_is_the_credential(tmp_path, load):
    _clean(tmp_path, "fastapi", _cred_dependency(load))


# -- fix round 2: inserts and conditional writes are not open keyed access (P52) --

_SUB_BODY = ("sub = event['requestContext']['authorizer']['claims']['sub']\n"
             "body = json.loads(event['body'])\n")


@pytest.mark.parametrize("call", [
    "cur.execute('INSERT INTO comments (post_id, text) VALUES (%s, %s)', (body['post'], body['text']))",
    "cur.execute('INSERT INTO contact (email, msg) VALUES (%s, %s)', (body['email'], body['msg']))",
    "cur.executemany('INSERT INTO t (a) VALUES (%s)', [(x,) for x in body['xs']])",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression=Attr('owner').eq(sub))",
    "table.update_item(Key={'id': body['id']}, UpdateExpression='SET t = :t', "
    "ConditionExpression=Attr('owner').eq(sub) & Attr('open').eq(True))",
    "table.update_item(Key={'id': body['id']}, UpdateExpression='SET t = :t', ConditionExpression='owner = :o', "
    "ExpressionAttributeValues={':t': body['t'], ':o': sub})",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression='attribute_exists(id) AND #o = :o', "
    "ExpressionAttributeValues={':o': sub})",
    "item = body\nitem['id'] = str(uuid.uuid4())\nitem['owner'] = sub\ntable.put_item(Item=item)",
    "table.put_item(Item={**body, 'id': str(uuid.uuid4()), 'owner': sub})",
], ids=["insert_comment", "insert_contact", "executemany", "attr_delete", "attr_update", "string_condition",
        "string_and", "put_mutated", "put_spread"])
def test_lambda_insert_or_conditional_write_is_clean(tmp_path, call):
    assert not _authz(run(tmp_path, _lambda(_SUB_BODY + call + "\nreturn {'statusCode': 204}"), "lambda"))


@pytest.mark.parametrize("call", [
    "table.delete_item(Key={'id': body['id']})",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression=Attr('id').exists())",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression=Attr('owner').ne(sub))",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression=Attr('owner').eq(body['owner']))",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression=Attr('owner').eq(sub) | Attr('x').eq(1))",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression='owner <> :o', "
    "ExpressionAttributeValues={':o': sub})",
    "table.delete_item(Key={'id': body['id']}, ConditionExpression='owner = :o OR x = :x', "
    "ExpressionAttributeValues={':o': sub, ':x': 1})",
    "table.update_item(Key={'id': body['id']}, UpdateExpression='SET by = :o', "
    "ExpressionAttributeValues={':o': sub})",
    "cur.execute('INSERT INTO t (id) VALUES (%s) ON DUPLICATE KEY UPDATE v=%s', (body['id'], body['v']))",
    "cur.execute('INSERT INTO t SELECT * FROM o WHERE id=%s', (body['id'],))",
    "item = body\nitem['owner'] = sub\ntable.put_item(Item=item)",
    "item = body\nif body.get('new'):\n    item['id'] = str(uuid.uuid4())\ntable.put_item(Item=item)",
    "item = body\nitem['id'] = str(uuid.uuid4())\nitem.update(body)\ntable.put_item(Item=item)",
    "item = body\nitem['id'] = body['id']\nitem['owner'] = sub\ntable.put_item(Item=item)",
    "table.put_item(Item={'id': str(uuid.uuid4()), **body})",
], ids=["bare", "exists", "ne", "client_value", "or", "string_ne", "string_or", "set_only", "upsert",
        "insert_select", "put_no_id", "put_conditional_id", "put_overwritten", "put_client_id",
        "put_spread_last"])
def test_lambda_access_the_condition_does_not_scope_is_review(tmp_path, call):
    f = _authz(run(tmp_path, _lambda(_SUB_BODY + call + "\nreturn {'statusCode': 204}"), "lambda"))
    assert [x.confidence for x in f] == ["REVIEW"]


# -- fix round 2: the login skip needs a named column on an identity model --------


@pytest.mark.parametrize("body,params", [
    ("return jsonify(Order.query.get(token).to_dict())", "token"),
    ("return jsonify(db.session.get(Order, token).to_dict())", "token"),
    ("return jsonify(Order.query.get_or_404(access_token).to_dict())", "access_token"),
    ("return jsonify(User.query.get(token).to_dict())", "token"),
    ("return jsonify(db.session.get(User, token).to_dict())", "token"),
    ("return jsonify(Order.query.filter_by(code=code).first().to_dict())", "code"),
    ("return jsonify(Order.query.filter(Order.token == token).first().to_dict())", "token"),
    ("return jsonify(Order.query.filter_by(email=email).first().to_dict())", "email"),
], ids=["get", "session_get", "get_or_404", "user_get", "user_session_get", "code", "token_column",
        "email_of_an_order"])
def test_open_positional_or_non_identity_lookups_are_reported(tmp_path, body, params):
    f = _check(tmp_path, "flask", _flask(body, path=f"/o/<{params}>", params=params, decorator="",
                                         extra="from models import User\n"))
    assert [(x.severity, x.confidence) for x in _authz(f)] == [("low", "REVIEW")]


@pytest.mark.parametrize("load", [
    "u = User.query.filter(User.email == email).first()",
    "u = User.query.filter_by(reset_token=email).first()",
    "u = db.session.query(User).filter(func.lower(User.email) == email.lower()).first()",
], ids=["compare", "reset_column", "lowered"])
def test_named_login_column_on_an_identity_model_stays_clean(tmp_path, load):
    _clean(tmp_path, "flask", _flask(f"{load}\nreturn jsonify(ok=bool(u))", path="/login/<email>",
                                     params="email", decorator="",
                                     extra="from models import User\nfrom sqlalchemy import func\n"))


# -- fix round 2: a check behind every return of a callee covers its callers (P60) --


def _checked_dependency(dep, params="account_id: int, a=Depends(valid_account)", path="/a/{account_id}",
                        use="return {'n': a.name}", head=""):
    files = _fastapi(use, params=params, path=path,
                     extra="from fastapi import Header\nimport jwt\nimport logging\nfrom fastapi.security import "
                           "OAuth2PasswordBearer\nfrom models import User, Account\n"
                           "oauth2 = OAuth2PasswordBearer('t')\nlog = logging.getLogger()\n" + head + dep)
    files["models.py"] = _MODELS + "class Account:\n    pass\n"
    return files


def _dep(body, params="account_id: int, user=Depends(get_current_user), s=Depends(get_db)"):
    return f"def valid_account({params}):\n" + "".join(f"    {line}\n" for line in body.splitlines())


_A = "a = s.get(Account, account_id)\n"
_DENY = "    raise HTTPException(403)\n"


@pytest.mark.parametrize("body", [
    _A + "if a is None:\n    raise HTTPException(404)\nif a.owner_id != user.id:\n" + _DENY + "return a",
    _A + "if a is None or a.owner_id != user.id:\n" + _DENY + "return a",
    _A + "if a.owner_id == user.id:\n    return a\nraise HTTPException(403)",
    "a = s.query(Account).filter(Account.id == account_id, Account.owner_id == user.id).first()\n"
    "if a is None:\n" + _DENY + "return a",
], ids=["two_checks", "one_check", "allow", "scoped"])
def test_check_inside_a_dependency_covers_the_route(tmp_path, body):
    _clean(tmp_path, "fastapi", _checked_dependency(_dep(body)))


def test_check_inside_a_helper_covers_the_route(tmp_path):
    helper = ("def owned(s, account_id, user):\n    a = s.get(Account, account_id)\n"
              "    if a.owner_id != user.id:\n        raise HTTPException(403)\n    return a\n")
    _clean(tmp_path, "fastapi", _checked_dependency(
        helper, params="account_id: int", use="a = owned(s, account_id, user)\nreturn {'n': a.name}"))


def test_check_around_a_loading_helper_covers_the_route(tmp_path):
    _clean(tmp_path, "fastapi", _checked_dependency(_dep(
        "a = fetch(s, account_id)\nif a.owner_id != user.id:\n" + _DENY + "return a"),
        head="def fetch(s, i):\n    return s.get(Account, i)\n"))


@pytest.mark.parametrize("body", [
    _A + "if account_id > 10:\n    return a\nif a.owner_id != user.id:\n" + _DENY + "return a",
    _A + "if a.owner_id != user.id:\n    log.warning('x')\nreturn a",
    _A + "s.delete(a)\nif a.owner_id != user.id:\n" + _DENY + "return a",
], ids=["unchecked_return", "only_logs", "write_before"])
def test_dependency_with_an_unchecked_path_is_reported(tmp_path, body):
    _flags(tmp_path, "fastapi", _checked_dependency(_dep(body)))


def test_a_second_unchecked_caller_of_the_loading_helper_is_reported(tmp_path):
    _flags(tmp_path, "fastapi", _checked_dependency(_dep(
        "a = fetch(s, account_id)\nif a.owner_id != user.id:\n" + _DENY + "return a"),
        head="def fetch(s, i):\n    return s.get(Account, i)\n",
        params="account_id: int, other: int, a=Depends(valid_account), s2=Depends(get_db)",
        use="b = fetch(s2, other)\nreturn {'n': b.name}"))


# -- fix round 2: a check against a verified claim (P57) --------------------------

_TOKEN = "x_account_id: int = Header(...), token: str = Depends(oauth2), s=Depends(get_db)"
_CLAIMS = "claims = jwt.decode(token, 'k', algorithms=['HS256'])\n"
_LOADX = "a = s.get(Account, x_account_id)\n"


def _claim_dependency(body, head=""):
    return _checked_dependency(_dep(body, _TOKEN), params="page: int = 0, a=Depends(valid_account)",
                               path="/billing", head=head)


@pytest.mark.parametrize("body", [
    _CLAIMS + _LOADX + "if a is None or a.owner_id != claims['sub']:\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "if a.id not in claims['accounts']:\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "sub = int(claims.get('sub'))\nif a.owner_id != sub:\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "if a.owner_id != claims['sub'] and not claims['admin']:\n" + _DENY + "return a",
    _CLAIMS + "if x_account_id != claims['account_id']:\n" + _DENY + _LOADX + "return a",
    _CLAIMS + _LOADX + "if x_account_id not in claims['accounts']:\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "if a.owner_id != claims['sub']:\n    return None\nreturn a",
    "a = s.query(Account).filter(Account.id == x_account_id, Account.owner_id == " +
    "jwt.decode(token, 'k', algorithms=['HS256'])['sub']).first()\nif a is None:\n" + _DENY + "return a",
], ids=["object", "membership", "converted", "claim_bypass", "id_before", "id_after", "reject_none",
        "scoped"])
def test_dependency_check_against_a_verified_claim_is_clean(tmp_path, body):
    _clean(tmp_path, "fastapi", _claim_dependency(body))


@pytest.mark.parametrize("body", [
    _CLAIMS + _LOADX + "if a.owner_id != claims['sub']:\n    log.warning('mismatch')\nreturn a",
    _CLAIMS + _LOADX + "if a.owner_id != x_owner:\n" + _DENY + "return a",
    "claims = jwt.decode(token, verify=False)\n" + _LOADX + "if a.owner_id != claims['sub']:\n" + _DENY +
    "return a",
    _CLAIMS + "claims['sub'] = x_owner\n" + _LOADX + "if a.owner_id != claims['sub']:\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "if a.owner_id != (x_owner or claims['sub']):\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "if x_owner != claims['sub']:\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "if x_account_id == claims['account_id']:\n" + _DENY + "return a",
], ids=["only_logs", "client_value", "unverified", "overwritten", "or_client", "other_header",
        "wrong_polarity"])
def test_dependency_check_that_proves_nothing_is_reported(tmp_path, body):
    files = _claim_dependency(body)
    files["main.py"] = files["main.py"].replace("def valid_account(", "def valid_account(x_owner: str = "
                                                "Header(None), ", 1)
    found = _authz(_check(tmp_path, "fastapi", files))
    assert len(found) == 1 and found[0].severity in ("medium", "low"), found


@pytest.mark.parametrize("body", [
    _CLAIMS + _LOADX + "if a.owner_id != normalize(claims['sub']):\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "ensure(a, claims)\nreturn a",
    _CLAIMS + _LOADX + "if not may(a, claims):\n" + _DENY + "return a",
    _CLAIMS + _LOADX + "if a.owner_id != claims.sub_of(x_account_id):\n" + _DENY + "return a",
], ids=["transformed", "raising_helper", "bool_helper", "method"])
def test_unreadable_claim_check_is_review(tmp_path, body):
    _flags(tmp_path, "fastapi", _claim_dependency(body, head="from acl import normalize, ensure, may\n"),
           "low", "REVIEW")


# -- fix round 2: a filter equal to an owned parent (P60) -------------------------


@pytest.mark.parametrize("parent", _PARENTS.values(), ids=_PARENTS)
@pytest.mark.parametrize("load", [
    "item = Item.objects.get(pk=item_id, order=order)",
    "item = get_object_or_404(Item, pk=item_id, order=order)",
    "item = Item.objects.filter(pk=item_id, order_id=order.id).first()",
    "item = Item.objects.filter(pk=item_id).filter(order=order.pk).first()",
], ids=["object", "shortcut", "id", "pk"])
def test_filter_by_an_owned_parent_is_owned(tmp_path, parent, load):
    _clean(tmp_path, "django", _child(parent + load + "\nreturn JsonResponse(item.data)"))


@pytest.mark.parametrize("body", [
    "order = get_object_or_404(Order, pk=order_id)\nitem = Item.objects.get(pk=item_id, order=order)\n",
    _PARENTS["scoped_parent"] + "item = Item.objects.get(pk=item_id, shop_id=order.shop_id)\n",
    _PARENTS["scoped_parent"] + "item = Item.objects.get(pk=item_id, created_by=order.id)\n",
    _PARENTS["scoped_parent"] + "item = Item.objects.exclude(order=order).get(pk=item_id)\n",
    _PARENTS["scoped_parent"] + "item = Item.objects.get(Q(pk=item_id) | Q(order=order))\n",
    "item = Item.objects.get(pk=item_id, order=order_id)\n",
], ids=["unowned_parent", "shared_field", "unrelated_column", "excluded", "or", "client_id"])
def test_filter_that_is_not_an_owned_parent_is_reported(tmp_path, body):
    files = _child(body + "return JsonResponse(item.data)")
    line = 1 + next(i for i, text in enumerate(files["views.py"].splitlines()) if "item = " in text)
    f = _check(tmp_path, "django", files)
    assert line in [x.line for x in _authz(f)], [(x.line, x.title) for x in _authz(f)]


# -- fix round 3: put_item replaces whatever item holds the key ------------------


def _write(tmp_path, call):
    return _authz(run(tmp_path, _lambda(_SUB_BODY + call + "\nreturn {'statusCode': 204}"), "lambda"))


@pytest.mark.parametrize("call", [
    "table.put_item(Item={'id': body['id'], 'owner': sub})",
    "table.put_item(Item={'id': body['id'], 'user_id': sub})",
    "item = {'id': body['id'], 'owner': sub}\ntable.put_item(Item=item)",
    "table.put_item(Item={'id': body['id'], 'owner': sub}, ConditionExpression='attribute_not_exists(owner)')",
    "table.put_item(Item={'id': body['id'], 'owner_id': sub}, "
    "ConditionExpression='attribute_not_exists(owner_id)')",
    "table.put_item(Item={'id': body['id'], 'owner': sub}, "
    "ConditionExpression='attribute_not_exists(id) OR v = :v', ExpressionAttributeValues={':v': 1})",
], ids=["owner", "user_id", "via_name", "not_exists_other", "not_exists_owner_id", "not_exists_or"])
def test_lambda_put_item_under_a_client_key_is_review(tmp_path, call):
    assert [(x.severity, x.confidence) for x in _write(tmp_path, call)] == [("medium", "REVIEW")]


@pytest.mark.parametrize("call", [
    "table.put_item(Item={'pk': sub, 'sk': body['id'], 't': body['t']})",
    "table.put_item(Item={'id': body['id'], 'owner': sub}, ConditionExpression='attribute_not_exists(id)')",
    "table.put_item(Item={'note_id': body['id'], 'owner': sub}, "
    "ConditionExpression='attribute_not_exists(#k)', ExpressionAttributeNames={'#k': 'note_id'})",
    "table.put_item(Item={'id': body['id'], 'owner': sub}, ConditionExpression=Attr('id').not_exists())",
    "table.put_item(Item={'id': body['id'], 't': body['t']}, ConditionExpression=Attr('owner').eq(sub))",
    "table.put_item(Item={'id': str(uuid.uuid4()), 'owner': sub, 't': body['t']})",
], ids=["partition_is_user", "not_exists", "not_exists_named", "attr_not_exists", "owner_condition",
        "server_id"])
def test_lambda_put_item_that_cannot_take_another_item_is_clean(tmp_path, call):
    assert not _write(tmp_path, call)


# -- fix round 3: only an owner column scopes a condition ------------------------

_UPDATE = "table.update_item(Key={'id': body['id']}, UpdateExpression='SET t = :t', "


@pytest.mark.parametrize("call", [
    _UPDATE + "ConditionExpression='last_editor = :o', ExpressionAttributeValues={':t': 1, ':o': sub})",
    _UPDATE + "ConditionExpression=Attr('last_editor').eq(sub))",
    _UPDATE + "ConditionExpression='#o = :o', ExpressionAttributeNames={'#o': 'last_editor'}, "
    "ExpressionAttributeValues={':t': 1, ':o': sub})",
    _UPDATE + "ConditionExpression='meta.owner = :o', ExpressionAttributeValues={':t': 1, ':o': sub})",
    "table.query(KeyConditionExpression=Key('pk').eq(body['id']) & Key('editor').eq(sub))",
], ids=["string", "attr", "named", "nested", "key"])
def test_lambda_condition_on_another_column_is_review(tmp_path, call):
    assert [x.confidence for x in _write(tmp_path, call)] == ["REVIEW"]


@pytest.mark.parametrize("call", [
    _UPDATE + "ConditionExpression='#o = :o', ExpressionAttributeNames={'#o': 'owner'}, "
    "ExpressionAttributeValues={':t': 1, ':o': sub})",
    _UPDATE + "ConditionExpression=':o = userId', ExpressionAttributeValues={':t': 1, ':o': sub})",
    _UPDATE + "ConditionExpression=Attr('tenant_id').eq(sub))",
], ids=["named", "reversed", "attr"])
def test_lambda_condition_on_an_owner_column_is_clean(tmp_path, call):
    assert not _write(tmp_path, call)


# -- fix round 3: the id that loaded an owned parent -----------------------------

_BY_PARENT_ID = "item = Item.objects.get(pk=item_id, order_id=order_id)\n"


@pytest.mark.parametrize("parent", [
    *_PARENTS.values(),
    "order = Order.objects.get(pk=order_id, owner=request.user)\n",
], ids=[*_PARENTS, "manager_get"])
def test_filter_by_the_id_of_an_owned_parent_is_owned(tmp_path, parent):
    _clean(tmp_path, "django", _child(parent + _BY_PARENT_ID + "return JsonResponse(item.data)"))


@pytest.mark.parametrize("body", [
    "order = get_object_or_404(Order, pk=order_id)\n" + _BY_PARENT_ID,
    "order = Order.objects.filter(pk=order_id, owner=request.user).first()\n" + _BY_PARENT_ID,
    "if request.GET.get('x'):\n    order = get_object_or_404(Order, pk=order_id, owner=request.user)\n"
    + _BY_PARENT_ID,
    "try:\n    order = get_object_or_404(Order, pk=order_id, owner=request.user)\nexcept Exception:\n"
    "    pass\n" + _BY_PARENT_ID,
    _PARENTS["scoped_parent"] + "order_id = request.GET['o']\n" + _BY_PARENT_ID,
    _PARENTS["scoped_parent"] + "for order_id in request.GET.getlist('o'):\n    " + _BY_PARENT_ID,
    "order = get_object_or_404(Order, number=order_id, owner=request.user)\n" + _BY_PARENT_ID,
    _PARENTS["scoped_parent"] + "item = Item.objects.get(pk=item_id, shop_id=order_id)\n",
    "line = get_object_or_404(OrderLine, pk=order_id, owner=request.user)\n" + _BY_PARENT_ID,
    "order = get_object_or_404(Order, pk=order_id)\n" + _BY_PARENT_ID +
    "if order.owner != request.user:\n    raise PermissionDenied\n",
], ids=["unowned", "may_be_none", "branch", "swallowed", "rebound", "loop", "other_key", "other_column",
        "other_model", "checked_after"])
def test_filter_by_an_id_that_owns_nothing_is_reported(tmp_path, body):
    files = _child(body + "return JsonResponse(item.data)")
    line = 1 + next(i for i, text in enumerate(files["views.py"].splitlines()) if "item = " in text)
    f = _check(tmp_path, "django", files)
    assert line in [x.line for x in _authz(f)], [(x.line, x.title) for x in _authz(f)]


# -- fix round 4: the foreign key named without `_id` ----------------------------


@pytest.mark.parametrize("lookup", ["order=order_id", "order__pk=order_id", "order__id=order_id"])
@pytest.mark.parametrize("load", ["item = Item.objects.get(pk=item_id, {})\n",
                                  "item = Item.objects.filter(pk=item_id).filter({}).first()\n"],
                         ids=["get", "filter"])
def test_foreign_key_filter_by_the_id_of_an_owned_parent_is_owned(tmp_path, lookup, load):
    _clean(tmp_path, "django", _child(_PARENTS["scoped_parent"] + load.format(lookup)
                                      + "return JsonResponse(item.data)"))


@pytest.mark.parametrize("lookup", ["order=order_id", "order__pk=order_id", "order__id=order_id"])
def test_foreign_key_filter_by_the_id_of_an_unowned_parent_is_reported(tmp_path, lookup):
    files = _child("order = get_object_or_404(Order, pk=order_id)\n"
                   f"item = Item.objects.get(pk=item_id, {lookup})\nreturn JsonResponse(item.data)")
    line = 1 + next(i for i, text in enumerate(files["views.py"].splitlines()) if "item = " in text)
    f = _check(tmp_path, "django", files)
    assert line in [x.line for x in _authz(f)], [(x.line, x.title) for x in _authz(f)]


# -- fix round 4: a parent loaded by `.first()` and a None check -----------------

_FIRST = "order = Order.query.filter_by(id=order_id, owner_id=current_user.id).first()\n"
_NONE = "if order is None:\n    abort(404)\n"
_ITEM = "item = Item.query.filter_by(id=iid, order_id={}).first_or_404()\n"


def _flask_child(body):
    return _flask(body + "return jsonify(item.name)", path="/o/<int:order_id>/<int:iid>", params="order_id, iid")


@pytest.mark.parametrize("body", [
    _FIRST + _NONE + _ITEM.format("order.id"),
    _FIRST + _ITEM.format("order.id"),
    _FIRST + _NONE + _ITEM.format("order_id"),
    _FIRST + "if not order:\n    raise NotFound()\n" + _ITEM.format("order_id"),
    _FIRST.replace(".first()", ".one_or_none()") + _NONE + _ITEM.format("order_id"),
    _FIRST.replace(".first()", ".scalar()") + "if order == None:\n    return 'no', 404\n" + _ITEM.format("order_id"),
    _FIRST + "if order is None or order.closed:\n    abort(404)\n" + _ITEM.format("order_id"),
], ids=["object_id", "unguarded_object_id", "client_id", "not", "one_or_none", "scalar", "or"])
def test_child_of_a_first_parent_is_owned(tmp_path, body):
    _clean(tmp_path, "flask", _flask_child(body))


_UNSCOPED = _FIRST.replace(", owner_id=current_user.id", "")


@pytest.mark.parametrize("body", [
    _UNSCOPED + _NONE + _ITEM.format("order.id"),
    _UNSCOPED + _NONE + _ITEM.format("order_id"),
    _FIRST + _ITEM.format("order_id"),
    _FIRST + "if order is None:\n    log()\n" + _ITEM.format("order_id"),
    _FIRST + "if order is not None:\n    abort(404)\n" + _ITEM.format("order_id"),
    _FIRST + "if order is None and iid:\n    abort(404)\n" + _ITEM.format("order_id"),
    _FIRST + "if iid:\n    if order is None:\n        abort(404)\n" + _ITEM.format("order_id"),
    _FIRST + "order = order or Order()\n" + _NONE + _ITEM.format("order_id"),
    _FIRST + _ITEM.format("order_id") + _NONE,
], ids=["unowned_object", "unowned_id", "unguarded_id", "only_logs", "inverted", "and", "branch",
        "rebound", "checked_after"])
def test_child_of_a_first_parent_that_proves_nothing_is_reported(tmp_path, body):
    files = _flask_child(body)
    line = 1 + next(i for i, text in enumerate(files["app.py"].splitlines()) if "item = " in text)
    f = _check(tmp_path, "flask", files)
    assert line in [x.line for x in _authz(f)], [(x.line, x.title) for x in _authz(f)]


# -- fix round 4: the user as the sort key only ----------------------------------


@pytest.mark.parametrize("call", [
    "item = body\nitem['sk'] = sub\ntable.put_item(Item=item)",
    "item = dict(body)\nitem['sk'] = sub\ntable.put_item(Item=item)",
    "table.put_item(Item={**body, 'sk': sub})",
    "table.put_item(Item={'pk': body['id'], 'sk': sub})",
    "table.put_item(Item={'id': body['id'], 'sk': sub})",
    "item = {'sk': sub}\nitem['pk'] = body['id']\ntable.put_item(Item=item)",
    "item = body\nitem['sk'] = sub\nif body['x']:\n    item['pk'] = sub\ntable.put_item(Item=item)",
], ids=["copied", "dict_call", "spread", "literal", "id_partition", "added", "partition_sometimes"])
def test_lambda_put_item_with_the_user_only_as_sort_key_is_review(tmp_path, call):
    assert [(x.severity, x.confidence) for x in _write(tmp_path, call)] == [("medium", "REVIEW")]


@pytest.mark.parametrize("call", [
    "item = body\nitem['pk'] = sub\ntable.put_item(Item=item)",
    "item = body\nitem['pk'] = sub\nitem['sk'] = body['id']\ntable.put_item(Item=item)",
    "item = body\nitem['sk'] = sub\ntable.put_item(Item=item, ConditionExpression='attribute_not_exists(pk)')",
    "table.put_item(Item={**body, 'pk': sub})",
    "table.put_item(Item={'pk': str(uuid.uuid4()), 'sk': sub, 't': body['t']})",
], ids=["partition_copied", "partition_and_sort", "new_only", "partition_spread", "server_partition"])
def test_lambda_put_item_with_the_user_as_partition_is_clean(tmp_path, call):
    assert not _write(tmp_path, call)


# -- the user as the sort key only, under a partition key the client chooses -----

_SORT_KEY = {
    "get_item": "table.get_item(Key={'pk': oid, 'sk': sub})",
    "get_item_id": "table.get_item(Key={'id': oid, 'sk': f'USER#{sub}'})",
    "get_item_name": "key = {'pk': oid, 'sk': sub}\ntable.get_item(Key=key)",
    "update_item": "table.update_item(Key={'pk': oid, 'sk': sub}, UpdateExpression='SET s = :s')",
    "delete_item": "table.delete_item(Key={'pk': oid, 'sk': sub})",
    "query": "table.query(KeyConditionExpression=Key('pk').eq(oid) & Key('sk').eq(sub))",
    "query_prefix": "table.query(KeyConditionExpression=Key('sk').begins_with(sub) & Key('pk').eq(oid))",
    "query_string": "table.query(KeyConditionExpression='pk = :p AND sk = :s', "
                    "ExpressionAttributeValues={':p': oid, ':s': sub})",
}
_SUB = "sub = event['requestContext']['authorizer']['claims']['sub']\n"


@pytest.mark.parametrize("call", _SORT_KEY.values(), ids=_SORT_KEY)
def test_lambda_user_as_sort_key_only_is_review(tmp_path, call):
    f = _authz(run(tmp_path, _lambda(_OID + _SUB + call + "\nreturn {'statusCode': 204}"), "lambda"))
    assert [(x.severity, x.confidence) for x in f] == [("medium", "REVIEW")]


@pytest.mark.parametrize("call", _SORT_KEY.values(), ids=_SORT_KEY)
def test_lambda_user_as_partition_key_is_clean(tmp_path, call):
    swapped = call.replace("oid", "@").replace("sub", "oid").replace("@", "sub")
    assert not _authz(run(tmp_path, _lambda(_OID + _SUB + swapped + "\nreturn {'statusCode': 204}"), "lambda"))
