"""MASS-001 (over-posting), PY-AUTHZ-002 (excessive exposure) and PY-AUTHZ-003 (function level)."""
import pytest

from pytaint import run
from checks.py.project import clear_project_cache, get_project
from pyfix import make_tree

MASS, EXPOSE, FUNC = "MASS-001", "PY-AUTHZ-002", "PY-AUTHZ-003"


def _check(tmp_path, framework, files):
    return run(tmp_path, {"requirements.txt": framework + "\n", **files}, framework)


def _got(tmp_path, framework, files, rule):
    return [f for f in _check(tmp_path, framework, files) if f.check_id == rule]


def _expect(tmp_path, framework, files, rule, *wanted):
    """`wanted`: (severity, confidence) per finding."""
    got = _got(tmp_path, framework, files, rule)
    assert sorted((f.severity, f.confidence or "") for f in got) == sorted((s, c or "") for s, c in wanted), \
        [(f.line, f.description) for f in got]
    return got


HIGH, MEDIUM = ("high", None), ("medium", None)
REVIEW_MEDIUM, REVIEW_LOW = ("medium", "REVIEW"), ("low", "REVIEW")


# -- fixtures --------------------------------------------------------------------------

_SA = ("from flask_sqlalchemy import SQLAlchemy\n"
       "db = SQLAlchemy()\n"
       "class User(db.Model):\n"
       "    id = db.Column(db.Integer, primary_key=True)\n"
       "    name = db.Column(db.String)\n"
       "    is_admin = db.Column(db.Boolean)\n"
       "    password_hash = db.Column(db.String)\n"
       "class Note(db.Model):\n"
       "    id = db.Column(db.Integer, primary_key=True)\n"
       "    text = db.Column(db.String)\n")


def _flask(body, extra="", decorator="", path="/u", methods="'POST'", params="", models=_SA):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    head = ("from flask import Flask, request, jsonify, abort\n"
            "from flask_login import current_user, login_required\n"
            "from models import User, Note, db\n"
            "app = Flask(__name__)\n")
    return {"models.py": models,
            "app.py": head + extra + f"@app.route('{path}', methods=[{methods}])\n{decorator}def h({params}):\n{lines}"}


# -- models() --------------------------------------------------------------------------


def _models(tmp_path, source):
    from checks.py.rules_property import models
    clear_project_cache()
    make_tree(tmp_path, {"models.py": source})
    return models(get_project(tmp_path))


def test_models_kinds_fields_and_completeness(tmp_path):
    got = _models(tmp_path, (
        "from django.db import models\n"
        "from django.contrib.auth.models import AbstractUser\n"
        "from pydantic import BaseModel\n"
        "from sqlmodel import SQLModel, Field\n"
        "from elsewhere import Mixin\n"
        "class A(models.Model):\n    title = models.CharField(max_length=1)\n"
        "class U(AbstractUser):\n    bio = models.TextField()\n"
        "class P(BaseModel):\n    name: str\n"
        "class S(SQLModel, table=True):\n    id: int = Field(primary_key=True)\n"
        "class T(SQLModel):\n    name: str\n"
        "class M(Mixin, models.Model):\n    x = models.IntegerField()\n"))
    assert {k.split(":")[1]: (v.kind, v.complete) for k, v in got.items()} == {
        "A": ("django", True), "U": ("django", True), "P": ("pydantic", True), "S": ("sqlalchemy", True),
        "T": ("pydantic", True), "M": ("django", False)}
    assert {"password", "is_staff", "is_superuser", "groups", "user_permissions", "bio"} <= got["models:U"].fields


def test_inherited_sensitive_field(tmp_path):
    got = _models(tmp_path, ("from django.db import models\n"
                             "class Base(models.Model):\n    owner = models.IntegerField()\n"
                             "class Doc(Base):\n    title = models.CharField()\n"))
    assert {"owner", "title"} <= got["models:Doc"].fields and got["models:Doc"].complete


@pytest.mark.parametrize("name,write,read", [
    ("is_admin", True, True), ("is_staff", True, False), ("role_id", True, True), ("owner_id", True, False),
    ("permissions", True, False), ("balance", True, False), ("password_hash", False, True),
    ("api_key", False, True), ("ssn", False, True), ("reset_token", False, True), ("isAdmin", True, True),
    ("title", False, False), ("controller", False, False), ("tokenizer", False, False), ("priced", False, False)])
def test_sensitive_names(name, write, read):
    from checks.py.rules_property import read_sensitive, write_sensitive
    assert (write_sensitive(name), read_sensitive(name)) == (write, read)


# -- MASS-001: direct forms ------------------------------------------------------------


@pytest.mark.parametrize("body,sev", [
    ("User(**request.json)", "high"),
    ("data = request.get_json()\nUser(**data)", "high"),
    ("Note(**request.form)", "medium"),
    ("User.query.filter_by(id=1).update(request.json)", "high"),
    ("db.session.query(Note).filter(Note.id == 1).update(request.json)", "medium"),
    ("data = request.json\ndata.pop('is_admin', None)\nUser(**data)", "high"),
    ("User(**{**request.json, 'name': 'x'})", "high"),
    ("make(request.json)", "high"),
])
def test_direct_forms_flagged(tmp_path, body, sev):
    extra = "def make(d):\n    return User(**d)\n"
    _expect(tmp_path, "flask", _flask(body, extra=extra), MASS, (sev, None))


@pytest.mark.parametrize("body", [
    "User(name=request.json['name'])",
    "data = load()\nUser(**data)",
    "data = {'name': request.json['name']}\nUser(**data)",
    "d = {}\nd.update(**request.json)",
])
def test_direct_forms_clean(tmp_path, body):
    _expect(tmp_path, "flask", _flask(body), MASS)


def test_unresolved_model_is_review(tmp_path):
    files = _flask("Thing(**request.json)", extra="from vendor.orm import Thing\n")
    _expect(tmp_path, "flask", files, MASS, REVIEW_MEDIUM)


def test_dict_literal_with_constant_keys_is_safe(tmp_path):
    _expect(tmp_path, "flask", _flask("User(**{'name': request.json['name']})"), MASS)


def test_allowlist_comprehension_is_safe(tmp_path):
    body = ("data = {k: v for k, v in request.json.items() if k in ALLOWED}\nUser(**data)\n"
            "User(**{k: v for k, v in request.json.items() if k in ('name',) and v})\n"
            "User(**{k: request.json[k] for k in ALLOWED if k in request.json})")
    _expect(tmp_path, "flask", _flask(body, extra="ALLOWED = {'name'}\n"), MASS)


@pytest.mark.parametrize("cond", [
    "k in request.json['fields']", "k not in ('is_admin',)", "k in ('name',) or v", "v in ('name',)",
    "k in allowed()"])
def test_filtered_by_request_supplied_list_is_flagged(tmp_path, cond):
    body = f"User(**{{k: v for k, v in request.json.items() if {cond}}})"
    _expect(tmp_path, "flask", _flask(body), MASS, HIGH)


@pytest.mark.parametrize("body", [
    "u = User()\nfor k, v in request.json.items():\n    setattr(u, k, v)",
    "u = User()\nfor k in request.json:\n    setattr(u, k, request.json[k])",
    "u = User()\nu.__dict__.update(request.json)",
    "u = User()\nvars(u).update(request.form)",
    "u = User()\nsetattr(u, request.json['field'], request.json['value'])",
    "u = User()\nfor k, v in request.json.items():\n    if k != 'id':\n        setattr(u, k, v)",
])
def test_setattr_and_dict_update_flagged(tmp_path, body):
    _expect(tmp_path, "flask", _flask(body), MASS, HIGH)


@pytest.mark.parametrize("body", [
    "u = User()\nfor k, v in request.json.items():\n    if k in ('name',):\n        setattr(u, k, v)",
    "u = User()\nfor k, v in request.json.items():\n    if k not in ('name',):\n        continue\n"
    "    setattr(u, k, v)",
    "u = User()\nfor k in ('name',):\n    if k in request.json:\n        setattr(u, k, request.json[k])",
    "u = User()\nfor k, v in load().items():\n    setattr(u, k, v)",
    "u = User()\nsetattr(u, 'name', request.json['name'])",
])
def test_setattr_clean(tmp_path, body):
    _expect(tmp_path, "flask", _flask(body), MASS)


# -- MASS-001: Django and Pydantic ------------------------------------------------------

_DJ_MODELS = ("from django.db import models\n"
              "class Profile(models.Model):\n"
              "    name = models.CharField()\n"
              "    role = models.CharField()\n"
              "    created = models.DateTimeField(auto_now_add=True)\n"
              "class Note(models.Model):\n"
              "    text = models.TextField()\n")


def _django(views, urls="path('p/', views.h)", extra=None):
    return {"urls.py": "from django.urls import path\nimport views\nurlpatterns = [" + urls + "]\n",
            "models.py": _DJ_MODELS, "views.py": views, **(extra or {})}


@pytest.mark.parametrize("line,sev", [
    ("Profile.objects.create(**request.POST)", "high"),
    ("Note.objects.create(**request.POST)", "medium"),
    ("Profile.objects.filter(pk=1).update(**request.POST)", "high"),
    ("Profile.objects.update_or_create(pk=1, defaults=request.POST)", "high"),
    ("Note.objects.update_or_create(pk=1, defaults=request.POST.dict())", "medium"),
])
def test_django_queryset_forms(tmp_path, line, sev):
    views = f"from models import Profile, Note\ndef h(request):\n    {line}\n"
    _expect(tmp_path, "django", _django(views), MASS, (sev, None))


_DRF_HEAD = ("from rest_framework import serializers, viewsets, generics\n"
             "from django import forms\n"
             "from models import Profile, Note\n")


def _drf(serializer, view="class V(viewsets.ModelViewSet):\n    serializer_class = S\n"):
    return _django(_DRF_HEAD + serializer + view, urls="path('p/', views.V.as_view({'post': 'create'}))")


def _serializer(meta, body="", model="Profile"):
    lines = "".join(f"        {line}\n" for line in meta.splitlines())
    return f"class S(serializers.ModelSerializer):\n{body}    class Meta:\n        model = {model}\n{lines}"


@pytest.mark.parametrize("meta,model,wanted", [
    ("fields = '__all__'", "Profile", [HIGH]),
    ("exclude = ['id']", "Profile", [HIGH]),
    ("fields = '__all__'", "Note", [MEDIUM]),
    ("fields = ['name', 'role']", "Profile", [HIGH]),
    ("fields = ['name']", "Profile", []),
    ("exclude = ['role']", "Profile", [MEDIUM]),
    ("fields = '__all__'", "Missing", [REVIEW_MEDIUM]),
    ("fields = make_fields()", "Profile", [REVIEW_MEDIUM]),
])
def test_drf_serializer(tmp_path, meta, model, wanted):
    _expect(tmp_path, "django", _drf(_serializer(meta, model=model)), MASS, *wanted)


@pytest.mark.parametrize("meta,body", [
    ("fields = ['name', 'role']\nread_only_fields = ['role']", ""),
    ("fields = ('name', 'role')\nread_only_fields = ('role',)", ""),
    ("fields = ['name', 'role']\nextra_kwargs = {'role': {'read_only': True}}", ""),
    ("fields = ['name', 'role']", "    role = serializers.CharField(read_only=True)\n"),
    ("fields = ['name', 'created']", ""),
])
def test_read_only_fields_forms(tmp_path, meta, body):
    _expect(tmp_path, "django", _drf(_serializer(meta, body)), MASS)


def test_get_serializer_class_branches_all_judged(tmp_path):
    serializer = (_serializer("fields = ['name']")
                  + _serializer("fields = '__all__'").replace("class S(", "class Wide("))
    view = ("class V(viewsets.ModelViewSet):\n    def get_serializer_class(self):\n"
            "        if self.action == 'create':\n            return Wide\n        return S\n")
    _expect(tmp_path, "django", _drf(serializer, view), MASS, HIGH)


def test_serializer_constructed_with_data(tmp_path):
    views = (_DRF_HEAD + _serializer("fields = '__all__'")
             + "from rest_framework.decorators import api_view\n@api_view(['POST'])\ndef h(request):\n"
               "    s = S(data=request.data)\n    s.is_valid()\n    Profile.objects.create(**s.validated_data)\n")
    _expect(tmp_path, "django", _django(views), MASS, HIGH)


@pytest.mark.parametrize("fields,wanted", [("'__all__'", [HIGH]), ("['name']", [])])
def test_model_form(tmp_path, fields, wanted):
    views = (_DRF_HEAD + "class F(forms.ModelForm):\n    class Meta:\n        model = Profile\n"
             f"        fields = {fields}\n"
             "def h(request):\n    form = F(request.POST)\n    if form.is_valid():\n"
             "        Profile.objects.create(**form.cleaned_data)\n")
    _expect(tmp_path, "django", _django(views), MASS, *wanted)


def test_update_view_fields_all(tmp_path):
    views = ("from django.views.generic import UpdateView\nfrom models import Profile\n"
             "class V(UpdateView):\n    model = Profile\n    fields = '__all__'\n")
    _expect(tmp_path, "django", _django(views, urls="path('p/<int:pk>/', views.V.as_view())"), MASS, HIGH)


def test_plain_serializer_with_writable_role(tmp_path):
    views = (_DRF_HEAD + "class S(serializers.Serializer):\n    role = serializers.CharField()\n"
             "from rest_framework.decorators import api_view\n@api_view(['POST'])\ndef h(request):\n"
             "    s = S(data=request.data)\n    s.is_valid()\n    Profile.objects.create(**s.validated_data)\n")
    _expect(tmp_path, "django", _django(views), MASS, HIGH)


_SCHEMA = ("from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column\n"
           "from pydantic import BaseModel, ConfigDict, Field\n"
           "class Base(DeclarativeBase):\n    pass\n"
           "class Item(Base):\n    __tablename__ = 'i'\n    id: Mapped[int] = mapped_column(primary_key=True)\n"
           "    name: Mapped[str]\n    price: Mapped[int]\n")


def _fastapi(body, schema="", params="p: In", deco="", method="post", ret="", extra=""):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    head = ("from fastapi import FastAPI, Depends, HTTPException, Security\n"
            "from models import *\n"
            "from models import Item\n"
            "app = FastAPI()\n")
    return {"models.py": _SCHEMA + schema,
            "main.py": head + extra + f"@app.{method}('/x'{deco})\ndef h({params}, s=Depends(get_db)){ret}:\n{lines}"}


_IN = "class In(BaseModel):\n    name: str\n"


@pytest.mark.parametrize("body", [
    "Item(**p.model_dump())", "Item(**p.dict())",
    "o = s.get(Item, 1)\nfor k, v in p.model_dump(exclude_unset=True).items():\n    setattr(o, k, v)",
    "d = p.model_dump()\nItem(**d)",
])
def test_pydantic_dump_without_privileged_fields_is_safe(tmp_path, body):
    _expect(tmp_path, "fastapi", _fastapi(body, _IN), MASS)


def test_pydantic_dump_with_privileged_field(tmp_path):
    _expect(tmp_path, "fastapi", _fastapi("Item(**p.model_dump())", _IN + "    price: int\n"), MASS, HIGH)


@pytest.mark.parametrize("config", [
    "    model_config = ConfigDict(extra='allow')\n",
    "    model_config = {'extra': 'allow'}\n",
    "    class Config:\n        extra = 'allow'\n",
])
def test_extra_allow_never_safe(tmp_path, config):
    _expect(tmp_path, "fastapi", _fastapi("Item(**p.model_dump())", _IN + config), MASS, HIGH)


def test_extra_allow_without_privileged_target(tmp_path):
    schema = ("class Tag(Base):\n    __tablename__ = 't'\n    id: Mapped[int] = mapped_column(primary_key=True)\n"
              + _IN + "    model_config = ConfigDict(extra='allow')\n")
    _expect(tmp_path, "fastapi", _fastapi("Tag(**p.dict())", schema), MASS, MEDIUM)


def test_extra_allow_with_privileged_field_is_high(tmp_path):
    schema = ("class Tag(Base):\n    __tablename__ = 't'\n    id: Mapped[int] = mapped_column(primary_key=True)\n"
              + _IN + "    role: str\n    model_config = ConfigDict(extra='allow')\n")
    _expect(tmp_path, "fastapi", _fastapi("Tag(**p.dict())", schema), MASS, HIGH)


# -- PY-AUTHZ-002: FastAPI ---------------------------------------------------------------

_USERS = ("class User(Base):\n    __tablename__ = 'u'\n    id: Mapped[int] = mapped_column(primary_key=True)\n"
          "    name: Mapped[str]\n    password_hash: Mapped[str]\n"
          "class Out(BaseModel):\n    name: str\n"
          "class Leaky(BaseModel):\n    name: str\n    password_hash: str\n"
          "class Hidden(BaseModel):\n    name: str\n    password_hash: str = Field(exclude=True)\n"
          "class Wrap(BaseModel):\n    user: Leaky\n")


def _get(body, deco="", ret="", extra=""):
    return _fastapi(body, _USERS, params="uid: int", method="get", deco=deco, ret=ret,
                    extra="from models import User, Out, Leaky\n" + extra)


@pytest.mark.parametrize("body", [
    "return s.get(User, uid)",
    "u = s.query(User).filter(User.id == uid).first()\nreturn u",
    "return s.query(User).all()",
    "return {'user': s.get(User, uid)}",
    "return [s.get(User, uid)]",
    "return find(s, uid)",
    "u = s.get(User, uid)\nreturn jsonable_encoder(u)",
])
def test_fastapi_returns_model_without_filter(tmp_path, body):
    extra = "def find(s, uid):\n    return s.get(User, uid)\n"
    _expect(tmp_path, "fastapi", _get(body, extra=extra), EXPOSE, HIGH)


@pytest.mark.parametrize("body", [
    "return {'ok': True}",
    "u = s.get(User, uid)\nreturn u.name",
    "u = s.get(User, uid)\nreturn {'name': u.name}",
    "return s.get(Item, uid)",
    "u = s.get(User, uid)\nreturn Out(name=u.name)",
    "u = s.get(User, uid)\nreturn Out.model_validate(u)",
    "return s.query(User).count()",
])
def test_fastapi_returns_clean(tmp_path, body):
    _expect(tmp_path, "fastapi", _get(body), EXPOSE)


def test_fastapi_unresolved_returned_object_is_review(tmp_path):
    _expect(tmp_path, "fastapi", _get("return crud.get_user(s, uid)", extra="from vendor import crud\n"),
            EXPOSE, REVIEW_LOW)


def test_response_model_exposing_hash(tmp_path):
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", deco=", response_model=Leaky"), EXPOSE, HIGH)
    _expect(tmp_path, "fastapi", _get("return s.query(User).all()", deco=", response_model=list[Wrap]"),
            EXPOSE, HIGH)


@pytest.mark.parametrize("deco", [
    ", response_model=Out", ", response_model=list[Out]", ", response_model=Hidden",
    ", response_model=Leaky, response_model_exclude={'password_hash'}", ", response_model=Leaky, "
    "response_model_include={'name'}"])
def test_response_model_filters(tmp_path, deco):
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", deco=deco), EXPOSE)


def test_return_annotation_filters(tmp_path):
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", ret=" -> Out"), EXPOSE)
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", ret=" -> Leaky"), EXPOSE, HIGH)
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", ret=" -> dict"), EXPOSE, HIGH)
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", deco=", response_model=None", ret=" -> Out"),
            EXPOSE, HIGH)


def test_current_user_dependency_returned(tmp_path):
    extra = ("def current(token: str, s=Depends(get_db)):\n    return s.query(User).filter(User.name == token)"
             ".first()\n")
    files = _fastapi("return me", _USERS, params="me=Depends(current)", method="get",
                     extra="from models import User\n" + extra)
    _expect(tmp_path, "fastapi", files, EXPOSE, HIGH)


# -- PY-AUTHZ-002: Flask and Django --------------------------------------------------------


@pytest.mark.parametrize("body", [
    "u = User.query.get(1)\nreturn jsonify(u.__dict__)",
    "u = User.query.get(1)\nreturn jsonify(vars(u))",
    "u = db.session.get(User, 1)\nreturn u.__dict__",
])
def test_flask_dict_dumps(tmp_path, body):
    _expect(tmp_path, "flask", _flask(body, methods="'GET'"), EXPOSE, HIGH)


@pytest.mark.parametrize("body,wanted", [
    ("return jsonify(vars(Note.query.get(1)))", []),
    ("return jsonify(name=User.query.get(1).name)", []),
    ("return jsonify(load().__dict__)", [REVIEW_LOW]),
])
def test_flask_dict_dump_other(tmp_path, body, wanted):
    _expect(tmp_path, "flask", _flask(body, methods="'GET'"), EXPOSE, *wanted)


_ACCOUNT = ("from django.db import models\nfrom django.contrib.auth.models import AbstractUser\n"
            "class Account(AbstractUser):\n    bio = models.TextField()\n")


def _dj_read(views, urls="path('a/', views.h)"):
    head = ("from django.forms.models import model_to_dict\nfrom django.core import serializers as core\n"
            "from django.http import JsonResponse\nfrom rest_framework import serializers, generics\n"
            "from models import Account\n")
    return {"urls.py": "from django.urls import path\nimport views\nurlpatterns = [" + urls + "]\n",
            "models.py": _ACCOUNT, "views.py": head + views}


@pytest.mark.parametrize("line,wanted", [
    ("return JsonResponse(model_to_dict(Account.objects.get(pk=1)))", [HIGH]),
    ("return JsonResponse(model_to_dict(Account.objects.get(pk=1), fields=['bio']))", []),
    ("return JsonResponse(model_to_dict(Account.objects.get(pk=1), fields=['password']))", [HIGH]),
    ("return JsonResponse(model_to_dict(Account.objects.get(pk=1), exclude=['password']))", []),
    ("return core.serialize('json', Account.objects.all())", [HIGH]),
    ("return core.serialize('json', Account.objects.all(), fields=['bio'])", []),
])
def test_django_model_dumps(tmp_path, line, wanted):
    _expect(tmp_path, "django", _dj_read(f"def h(request):\n    {line}\n"), EXPOSE, *wanted)


@pytest.mark.parametrize("meta,wanted", [
    ("fields = '__all__'", [HIGH]),
    ("fields = ['bio', 'password']", [HIGH]),
    ("fields = ['bio']", []),
    ("fields = ['bio', 'password']\nextra_kwargs = {'password': {'write_only': True}}", []),
    ("exclude = ['password']", []),
])
def test_drf_readable_serializer(tmp_path, meta, wanted):
    lines = "".join(f"        {line}\n" for line in meta.splitlines())
    views = ("class S(serializers.ModelSerializer):\n    class Meta:\n        model = Account\n" + lines
             + "class V(generics.RetrieveAPIView):\n    serializer_class = S\n")
    _expect(tmp_path, "django", _dj_read(views, urls="path('a/<int:pk>/', views.V.as_view())"), EXPOSE, *wanted)


# -- PY-AUTHZ-003 -------------------------------------------------------------------------


def _admin(body="return 'ok'", path="/admin/x", decorator="@login_required\n", extra="", methods="'GET'",
           params=""):
    return _flask(body, extra=extra, decorator=decorator, path=path, methods=methods, params=params)


@pytest.mark.parametrize("path,methods", [
    ("/admin/x", "'GET'"), ("/manage/x", "'GET'"), ("/internal/x", "'GET'"), ("/api/staff", "'GET'"),
    ("/users/delete", "'POST'"), ("/users/x", "'DELETE'"), ("/roles/grant", "'POST'")])
def test_admin_route_with_only_authentication(tmp_path, path, methods):
    _expect(tmp_path, "flask", _admin(path=path, methods=methods), FUNC, REVIEW_MEDIUM)


@pytest.mark.parametrize("path,methods", [
    ("/administrator/x", "'GET'"), ("/users/x", "'GET'"), ("/users/delete", "'GET'"), ("/notes/x", "'DELETE'"),
    ("/users/x", "'POST'")])
def test_administrator_segment_is_not_substring(tmp_path, path, methods):
    _expect(tmp_path, "flask", _admin(path=path, methods=methods), FUNC)


@pytest.mark.parametrize("body", [
    "if not current_user.is_admin:\n    abort(403)\nreturn 'ok'",
    "if current_user.role != 'admin':\n    abort(403)\nreturn 'ok'",
    "if 'admin' not in current_user.roles:\n    return 'no', 403\nreturn 'ok'",
    "if current_user.is_admin:\n    return 'ok'\nabort(403)",
    "if not current_user.has_role('admin'):\n    abort(403)\nreturn 'ok'",
    "if not (current_user.is_admin or current_user.is_staff):\n    abort(403)\nreturn 'ok'",
    "check()\nreturn 'ok'",
])
def test_role_check_in_body_is_clean(tmp_path, body):
    extra = "def check():\n    if not current_user.is_admin:\n        abort(403)\n"
    _expect(tmp_path, "flask", _admin(body, extra=extra), FUNC)


@pytest.mark.parametrize("body", [
    "if not current_user.is_admin and not request.args.get('debug'):\n    abort(403)\nreturn 'ok'",
    "if current_user.is_admin:\n    abort(403)\nreturn 'ok'",
    "if not current_user.is_active:\n    abort(403)\nreturn 'ok'",
    "if not (current_user.is_admin or current_user.is_active):\n    abort(403)\nreturn 'ok'",
    "if request.args.get('role') != 'admin':\n    abort(403)\nreturn 'ok'",
    "db.session.delete(Note.query.get(1))\nif not current_user.is_admin:\n    abort(403)\nreturn 'ok'",
    "try:\n    if not current_user.is_admin:\n        abort(403)\nexcept Exception:\n    pass\nreturn 'ok'",
    "if not current_user.is_admin:\n    log()\nreturn 'ok'",
])
def test_role_check_with_request_bypass_does_not_count(tmp_path, body):
    _expect(tmp_path, "flask", _admin(body), FUNC, REVIEW_MEDIUM)


def test_role_decorators_count(tmp_path):
    own = ("def admin_required(f):\n    def inner(*a, **k):\n        if not current_user.is_admin:\n"
           "            abort(403)\n        return f(*a, **k)\n    return inner\n")
    _expect(tmp_path, "flask", _admin(decorator="@admin_required\n", extra=own), FUNC)
    lib = "from flask_security import roles_required\n"
    _expect(tmp_path, "flask", _admin(decorator="@roles_required('admin')\n", extra=lib), FUNC)


def test_role_decorator_that_does_not_check(tmp_path):
    own = ("def admin_required(f):\n    def inner(*a, **k):\n        if not current_user.is_authenticated:\n"
           "            abort(401)\n        return f(*a, **k)\n    return inner\n")
    _expect(tmp_path, "flask", _admin(decorator="@login_required\n@admin_required\n", extra=own), FUNC,
            REVIEW_MEDIUM)


def test_blueprint_before_request_role_check(tmp_path):
    def files(check):
        return {"app.py": "from flask import Flask\nfrom views import bp\napp = Flask(__name__)\n"
                          "app.register_blueprint(bp)\n",
                "views.py": "from flask import Blueprint, abort\nfrom flask_login import current_user, "
                            "login_required\nbp = Blueprint('a', __name__)\n@bp.before_request\ndef guard():\n"
                            f"    if not current_user.{check}:\n        abort(403)\n"
                            "@bp.route('/admin/x')\n@login_required\ndef h():\n    return 'ok'\n"}
    _expect(tmp_path, "flask", files("is_admin"), FUNC)
    _expect(tmp_path / "b", "flask", files("is_authenticated"), FUNC, REVIEW_MEDIUM)


_DEPS = ("from fastapi.security import OAuth2PasswordBearer\nimport jwt\n"
         "oauth = OAuth2PasswordBearer('t')\n"
         "def get_current_user(token: str = Depends(oauth)):\n"
         "    try:\n        return jwt.decode(token, 'k', algorithms=['HS256'])\n"
         "    except Exception:\n        raise HTTPException(401)\n"
         "def require_admin(user=Depends(get_current_user)):\n"
         "    if user.get('role') != 'admin':\n        raise HTTPException(403)\n    return user\n")


def _fa_admin(params="user=Depends(get_current_user)", deco="", extra=""):
    return {"main.py": "from fastapi import FastAPI, Depends, HTTPException, Security, APIRouter\n"
                       "app = FastAPI()\n" + _DEPS + extra +
                       f"@app.get('/admin/x'{deco})\ndef h({params}):\n    return 1\n"}


def test_scope_dependency_counts(tmp_path):
    _expect(tmp_path, "fastapi", _fa_admin(), FUNC, REVIEW_MEDIUM)
    _expect(tmp_path / "a", "fastapi", _fa_admin("user=Security(get_current_user, scopes=['admin'])"), FUNC)
    _expect(tmp_path / "b", "fastapi", _fa_admin("user=Depends(require_admin)"), FUNC)
    _expect(tmp_path / "c", "fastapi", _fa_admin(deco=", dependencies=[Depends(require_admin)]"), FUNC)


def test_other_router_dependency_does_not_count(tmp_path):
    extra = "other = APIRouter(dependencies=[Depends(require_admin)])\n"
    _expect(tmp_path, "fastapi", _fa_admin(extra=extra), FUNC, REVIEW_MEDIUM)


@pytest.mark.parametrize("decorator,wanted", [
    ("@login_required\n", [REVIEW_MEDIUM]),
    ("@staff_member_required\n", []),
    ("@permission_required('x.y')\n", []),
    ("@login_required\n@user_passes_test(lambda u: u.is_superuser)\n", []),
    ("@login_required\n@user_passes_test(lambda u: u.is_active)\n", [REVIEW_MEDIUM]),
])
def test_django_role_guards(tmp_path, decorator, wanted):
    views = ("from django.contrib.auth.decorators import login_required, permission_required, user_passes_test\n"
             "from django.contrib.admin.views.decorators import staff_member_required\n"
             f"{decorator}def h(request):\n    return 1\n")
    _expect(tmp_path, "django", _django(views, urls="path('admin-tools/', views.h)"), FUNC, *wanted)


@pytest.mark.parametrize("perms,wanted", [
    ("[IsAuthenticated]", [REVIEW_MEDIUM]), ("[IsAdminUser]", []), ("[IsBoss]", []),
    ("[IsAuthenticated | IsAdminUser]", [REVIEW_MEDIUM])])
def test_drf_permission_classes(tmp_path, perms, wanted):
    views = ("from rest_framework.views import APIView\n"
             "from rest_framework.permissions import IsAuthenticated, IsAdminUser, BasePermission\n"
             "class IsBoss(BasePermission):\n    def has_permission(self, request, view):\n"
             "        return bool(request.user and request.user.is_staff)\n"
             f"class V(APIView):\n    permission_classes = {perms}\n    def get(self, request):\n        return 1\n")
    _expect(tmp_path, "django", _django(views, urls="path('internal/', views.V.as_view())"), FUNC, *wanted)


def test_self_service_path_skipped_only_when_owned(tmp_path):
    _expect(tmp_path, "flask", _admin("db.session.delete(current_user)", path="/users/me", methods="'DELETE'"),
            FUNC)
    _expect(tmp_path / "b", "flask",
            _admin("db.session.delete(User.query.get(request.args['id']))", path="/users/me", methods="'DELETE'"),
            FUNC, REVIEW_MEDIUM)


# -- Lambda --------------------------------------------------------------------------------

_TEMPLATE = ("Resources:\n  F:\n    Type: AWS::Serverless::Function\n    Properties:\n"
             "      Handler: app.{name}\n      Events:\n        Api:\n          Type: Api\n"
             "          Properties:\n            Path: /x\n            Method: post\n")


def _lambda(body, name="lambda_handler"):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return {"template.yaml": _TEMPLATE.format(name=name), "models.py": _DJ_MODELS,
            "app.py": f"import json\nfrom models import Profile\ndef {name}(event, context):\n{lines}"}


def _lam(tmp_path, files, rule, *wanted):
    got = [f for f in run(tmp_path, files, "lambda") if f.check_id == rule]
    assert sorted((f.severity, f.confidence or "") for f in got) == sorted((s, c or "") for s, c in wanted), \
        [f.description for f in got]


def test_lambda_body_into_orm_constructor(tmp_path):
    _lam(tmp_path, _lambda("Profile.objects.create(**json.loads(event['body']))"), MASS, HIGH)
    _lam(tmp_path / "b", _lambda("data = json.loads(event['body'])\nProfile(name=data['name'])"), MASS)


@pytest.mark.parametrize("name", ["admin_handler", "delete_user", "grant_role_handler"])
def test_lambda_admin_handler_without_group_check(tmp_path, name):
    _lam(tmp_path, _lambda("return {'statusCode': 200}", name), FUNC, REVIEW_MEDIUM)


@pytest.mark.parametrize("name", ["administrator_handler", "get_user", "delete_note"])
def test_lambda_other_names_are_clean(tmp_path, name):
    _lam(tmp_path, _lambda("return {'statusCode': 200}", name), FUNC)


def test_lambda_group_check_is_clean(tmp_path):
    body = ("claims = event['requestContext']['authorizer']['claims']\n"
            "if 'admin' not in claims.get('cognito:groups', ''):\n    return {'statusCode': 403}\n"
            "return {'statusCode': 200}")
    _lam(tmp_path, _lambda(body, "delete_user"), FUNC)


def test_lambda_group_from_body_does_not_count(tmp_path):
    body = ("data = json.loads(event['body'])\nif data.get('role') != 'admin':\n    return {'statusCode': 403}\n"
            "return {'statusCode': 200}")
    _lam(tmp_path, _lambda(body, "delete_user"), FUNC, REVIEW_MEDIUM)


# -- bypass probes -------------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "u = User()\nfor c in User.__table__.columns.keys():\n    if c in request.json:\n"
    "        setattr(u, c, request.json[c])",
    "u = User()\ndata = request.json\nfor f in vars(u):\n    if f in data:\n        setattr(u, f, data.get(f))",
    "u = User()\nu.sqlmodel_update(request.json)",
    "svc.create(request.get_json() or {})",
])
def test_probe_mass_assignment(tmp_path, body):
    extra = ("class Service:\n    def create(self, d):\n        return User(**d)\n"
             "svc = Service()\n")
    _expect(tmp_path, "flask", _flask(body, extra=extra), MASS, HIGH)


@pytest.mark.parametrize("body,wanted", [
    ("return repo.fetch(s, uid)", [REVIEW_LOW]),
    ("return Envelope(user=s.get(User, uid))", [HIGH]),
])
def test_probe_exposure(tmp_path, body, wanted):
    extra = ("class Repo:\n    def __init__(self, model):\n        self.model = model\n"
             "    def fetch(self, s, uid):\n        return s.query(self.model).filter_by(id=uid).first()\n"
             "repo = Repo(User)\n"
             "from pydantic import BaseModel\n"
             "class Envelope(BaseModel):\n    user: Leaky\n")
    _expect(tmp_path, "fastapi", _get(body, extra=extra), EXPOSE, *wanted)


@pytest.mark.parametrize("body", [
    "wanted = request.args.get('role')\nif current_user.role != wanted:\n    abort(403)\nreturn 'ok'",
    "x = request.args.get('x') and check()\nreturn 'ok'",
    "if request.method == 'POST':\n    check()\nreturn 'ok'",
])
def test_probe_role_check(tmp_path, body):
    extra = "def check():\n    if not current_user.is_admin:\n        abort(403)\n"
    _expect(tmp_path, "flask", _admin(body, extra=extra), FUNC, REVIEW_MEDIUM)


# -- fix round 1 ---------------------------------------------------------------------------


def test_getattr_role_flag_counts(tmp_path):
    body = "if not getattr(current_user, 'is_admin', False):\n    abort(403)\nreturn 'ok'"
    _expect(tmp_path, "flask", _admin(body), FUNC)
    dep = ("def require_super(me=Depends(get_current_user)):\n"
           "    if not getattr(me, 'is_superuser', False):\n        raise HTTPException(403)\n")
    _expect(tmp_path / "a", "fastapi", _fa_admin("me=Depends(require_super)", extra=dep), FUNC)


@pytest.mark.parametrize("default,name", [("True", "is_admin"), ("False", "is_active")])
def test_getattr_that_does_not_gate(tmp_path, default, name):
    body = f"if not getattr(current_user, '{name}', {default}):\n    abort(403)\nreturn 'ok'"
    _expect(tmp_path, "flask", _admin(body), FUNC, REVIEW_MEDIUM)


@pytest.mark.parametrize("name,body,wanted", [
    ("user_detail", "u = Account.objects.get(pk=pk)\n    return u.bio", []),
    ("delete_user", "Account.objects.get(pk=pk).delete()", [REVIEW_MEDIUM]),
    ("user_detail", "Account.objects.get(pk=pk).delete()", [REVIEW_MEDIUM]),
    ("ban_user", "return 1", [REVIEW_MEDIUM]),
])
def test_unknown_method_needs_evidence_of_delete(tmp_path, name, body, wanted):
    views = ("from django.contrib.auth.decorators import login_required\nfrom models import Account\n"
             f"@login_required\ndef {name}(request, pk):\n    {body}\n")
    _expect(tmp_path, "django", _django(views, urls=f"path('users/<int:pk>/', views.{name})"), FUNC, *wanted)


_RESP = ("from fastapi.encoders import jsonable_encoder\n"
         "from fastapi.responses import JSONResponse\n"
         "class Envelope(JSONResponse):\n    pass\n"
         "def ok(obj):\n    return JSONResponse(content=jsonable_encoder(obj))\n")


@pytest.mark.parametrize("body", [
    "return JSONResponse(content=jsonable_encoder(s.query(User).get(uid)))",
    "u = s.get(User, uid)\nresp = JSONResponse(content=jsonable_encoder(u))\nreturn resp",
    "return Envelope(content=jsonable_encoder(s.get(User, uid)))",
    "return ok(s.get(User, uid))",
])
def test_returned_response_bypasses_response_model(tmp_path, body):
    _expect(tmp_path, "fastapi", _get(body, deco=", response_model=Out", extra=_RESP), EXPOSE, HIGH)


@pytest.mark.parametrize("body", [
    "return s.get(User, uid)",
    "return JSONResponse(status_code=404, content={'detail': 'no'})",
    "return JSONResponse(content=jsonable_encoder(Out(name='x')))",
])
def test_response_model_still_filters(tmp_path, body):
    _expect(tmp_path, "fastapi", _get(body, deco=", response_model=Out", extra=_RESP), EXPOSE)


@pytest.mark.parametrize("body", [
    "u = s.get(User, uid)\nreturn u.__dict__",
    "u = s.get(User, uid)\nreturn vars(u)",
])
def test_one_exposure_per_return_line(tmp_path, body):
    _expect(tmp_path, "fastapi", _get(body), EXPOSE, HIGH)


# P54: a privileged name in an explicit list filled from the request is REVIEW, not clean.
@pytest.mark.parametrize("body,sev", [
    ("u = User()\nfor k in ('name', 'is_admin'):\n    setattr(u, k, request.json[k])", "medium"),
    ("u = User()\nfor k, v in request.json.items():\n    if k in ('name', 'is_admin'):\n        setattr(u, k, v)",
     "medium"),
    ("u = User()\nfor k, v in request.json.items():\n    if k not in ('name', 'is_admin'):\n        continue\n"
     "    setattr(u, k, v)", "medium"),
    ("data = request.json\nUser(name=data['name'], role=data['role'])", "medium"),
    ("data = request.json\nUser(**{'name': data['name'], 'is_admin': data['a']})", "medium"),
    ("User(**{k: v for k, v in request.json.items() if k in ('name', 'role')})", "medium"),
    ("d = {'name': 'x'}\nd['role'] = request.json['role']\nUser(**d)", "medium"),
    ("data = request.json\nNote(owner_id=data['owner'])", "low"),
])
def test_privileged_name_in_allowlist_is_review(tmp_path, body, sev):
    _expect(tmp_path, "flask", _flask(body), MASS, (sev, "REVIEW"))


@pytest.mark.parametrize("body", [
    "u = User()\nfor k in ('name', 'email'):\n    setattr(u, k, request.json[k])",
    "User(name=request.json['name'], email=request.json['email'])",
    "User(name=request.json['name'], role='user')",
    "User.query.filter_by(role=request.args['role'])",
    "u = User()\nfor k in ('name', 'is_admin'):\n    setattr(u, k, load()[k])",
    "d = dict(role=request.json['role'])",
])
def test_explicit_list_without_privileged_name_is_clean(tmp_path, body):
    _expect(tmp_path, "flask", _flask(body), MASS)


_METHODS = _SA.replace("    password_hash = db.Column(db.String)\n", "    password_hash = db.Column(db.String)\n"
                       "    FIELDS = ('name',)\n"
                       "    def update_from(self, data):\n"
                       "        for k, v in data.items():\n            setattr(self, k, v)\n"
                       "    def merge(self, **kw):\n        self.__dict__.update(kw)\n"
                       "    def forward(self, data):\n        self.update_from(data)\n"
                       "    def helped(self, data):\n        apply(self, data)\n"
                       "    def safe(self, data):\n"
                       "        for k, v in data.items():\n"
                       "            if k in self.FIELDS:\n                setattr(self, k, v)\n"
                       "    def rename(self, data):\n        self.name = data['name']\n") \
    + "def apply(obj, data):\n    for k, v in data.items():\n        setattr(obj, k, v)\n"


def _method(body):
    return _flask(body, models=_METHODS, path="/u/<int:id>", methods="'PUT'", params="id")


@pytest.mark.parametrize("load", [
    "User.query.get(id)", "db.session.get(User, id)", "User.query.filter_by(id=id).first_or_404()"])
def test_model_method_on_loaded_instance(tmp_path, load):
    _expect(tmp_path, "flask", _method(f"u = {load}\nu.update_from(request.json)\nreturn 'ok'"), MASS, HIGH)


@pytest.mark.parametrize("call", [
    "u.merge(**request.json)", "u.forward(request.json)", "u.helped(request.get_json())",
    "data = request.json\nu.update_from(data)"])
def test_model_method_shapes(tmp_path, call):
    _expect(tmp_path, "flask", _method(f"u = User.query.get(id)\n{call}\nreturn 'ok'"), MASS, HIGH)


@pytest.mark.parametrize("call", [
    "u.safe(request.json)", "u.rename(request.json)", "u.update_from(load())",
    "u.set_password(request.json['password'])", "u.check(request.args.get('q'))", "u.can_view(id)"])
def test_model_method_clean(tmp_path, call):
    _expect(tmp_path, "flask", _method(f"u = User.query.get(id)\n{call}\nreturn 'ok'"), MASS)


@pytest.mark.parametrize("call", ["u.populate(request.json)", "u.populate(**request.get_json())"])
def test_unreadable_model_method_is_review(tmp_path, call):
    _expect(tmp_path, "flask", _method(f"u = User.query.get(id)\n{call}\nreturn 'ok'"), MASS, REVIEW_MEDIUM)


def _to_dict(body):
    return _SA.replace("    password_hash = db.Column(db.String)\n", "    password_hash = db.Column(db.String)\n"
                       "    def to_dict(self):\n" + "".join(f"        {line}\n" for line in body.splitlines()))


def _returns_to_dict(body, call="return jsonify(u.to_dict())"):
    return _flask(f"u = User.query.get(1)\n{call}", models=_to_dict(body), methods="'GET'")


@pytest.mark.parametrize("body", [
    "return {c.name: getattr(self, c.name) for c in self.__table__.columns}",
    "return {c.key: getattr(self, c.key) for c in self.__mapper__.column_attrs}",
    "return {f.name: getattr(self, f.name) for f in self._meta.fields}",
    "return {f.name: getattr(self, f.name) for f in self._meta.get_fields()}",
    "return dict(self.__dict__)",
    "d = {c.name: getattr(self, c.name) for c in self.__table__.columns}\nreturn d",
    "return {'name': self.name, 'pw': self.password_hash}",
])
def test_to_dict_over_all_columns(tmp_path, body):
    _expect(tmp_path, "flask", _returns_to_dict(body), EXPOSE, HIGH)


@pytest.mark.parametrize("call", [
    "return u.to_dict()", "return jsonify([x.to_dict() for x in User.query.all()])"])
def test_to_dict_call_shapes(tmp_path, call):
    body = "return {c.name: getattr(self, c.name) for c in self.__table__.columns}"
    got = _got(tmp_path, "flask", _returns_to_dict(body, call), EXPOSE)
    assert [f.severity for f in got] == ["high"]


@pytest.mark.parametrize("body", [
    "return {'id': self.id, 'name': self.name}",
    "return {c: getattr(self, c) for c in ('id', 'name')}",
    "return {c.name: getattr(self, c.name) for c in self.__table__.columns "
    "if c.name not in ('password_hash', 'is_admin')}",
    "d = {c.name: getattr(self, c.name) for c in self.__table__.columns}\nd.pop('password_hash')\n"
    "del d['is_admin']\nreturn d",
    "return f'{self.name}'",
    "return str(self.id)",
])
def test_to_dict_explicit_fields_is_clean(tmp_path, body):
    _expect(tmp_path, "flask", _returns_to_dict(body), EXPOSE)


@pytest.mark.parametrize("body", [
    "return serialize(self)", "out = {}\nfor c in columns():\n    out[c] = getattr(self, c)\nreturn out"])
def test_unreadable_to_dict_is_review(tmp_path, body):
    _expect(tmp_path, "flask", _returns_to_dict(body), EXPOSE, REVIEW_LOW)


# P55
_TABLE = ("from sqlmodel import SQLModel\n"
          "class Member(SQLModel, table=True):\n    id: int\n    name: str\n    is_admin: bool\n"
          "class In(BaseModel):\n    name: str\n"
          "class Wide(BaseModel):\n    name: str\n    is_admin: bool\n")


@pytest.mark.parametrize("body,params", [
    ("Member.model_validate(p)", "p: dict"),
    ("Member.from_orm(p)", "p: dict"),
    ("Member.parse_obj(p)", "p: dict"),
    ("Member.model_validate(p)", "p: Wide"),
    ("Member.model_validate(p, update={'name': 'x'})", "p: dict"),
])
def test_validate_into_table_model(tmp_path, body, params):
    _expect(tmp_path, "fastapi", _fastapi(body, _TABLE, params=params), MASS, HIGH)


@pytest.mark.parametrize("body,params", [
    ("Member.model_validate(p)", "p: In"),
    ("In.model_validate(p)", "p: dict"),
    ("Member.model_validate(s.get(Member, 1))", "p: In"),
])
def test_validate_closed_schema_is_clean(tmp_path, body, params):
    _expect(tmp_path, "fastapi", _fastapi(body, _TABLE, params=params), MASS)


_SAVE = ("from rest_framework import serializers, generics\nfrom rest_framework.views import APIView\n"
         "from models import Profile, Note\n"
         "class S(serializers.ModelSerializer):\n    class Meta:\n        model = Profile\n"
         "        fields = ['name']\n")


@pytest.mark.parametrize("view", [
    "class V(APIView):\n    def post(self, request):\n        s = S(data=request.data)\n"
    "        s.is_valid()\n        s.save(**request.data)\n",
    "class V(APIView):\n    def post(self, request):\n        s = S(data=request.data)\n"
    "        s.is_valid()\n        s.save(**request.POST)\n",
    "class V(generics.CreateAPIView):\n    serializer_class = S\n"
    "    def perform_create(self, serializer):\n        serializer.save(**self.request.data)\n",
])
def test_serializer_save_with_request_kwargs(tmp_path, view):
    _expect(tmp_path, "django", _django(_SAVE + view, urls="path('p/', views.V.as_view())"), MASS, HIGH)


def test_serializer_save_with_server_values_is_clean(tmp_path):
    view = ("class V(generics.CreateAPIView):\n    serializer_class = S\n"
            "    def perform_create(self, serializer):\n        serializer.save(name=self.request.user.username)\n")
    _expect(tmp_path, "django", _django(_SAVE + view, urls="path('p/', views.V.as_view())"), MASS)


@pytest.mark.parametrize("line,wanted", [
    ("return JsonResponse(list(Account.objects.values()), safe=False)", [HIGH]),
    ("return JsonResponse({'a': list(Account.objects.filter(pk=1).values())})", [HIGH]),
    ("rows = Account.objects.all().values_list()\n    return JsonResponse(list(rows), safe=False)", [HIGH]),
    ("return JsonResponse(list(Account.objects.values('bio', 'password')), safe=False)", [HIGH]),
    ("return JsonResponse(list(Account.objects.values('bio')), safe=False)", []),
    ("return JsonResponse(list(Account.objects.values_list('bio', flat=True)), safe=False)", []),
    ("return JsonResponse({'n': Account.objects.values('bio').count()})", []),
    ("return JsonResponse({'n': Account.objects.values().count()})", []),
])
def test_returned_values_rows(tmp_path, line, wanted):
    _expect(tmp_path, "django", _dj_read(f"def h(request):\n    {line}\n"), EXPOSE, *wanted)


def test_model_method_on_current_user(tmp_path):
    _expect(tmp_path, "flask", _method("current_user.update_from(request.form)\nreturn 'ok'"), MASS, HIGH)


def test_counted_method_result_is_not_returned(tmp_path):
    body = "return User.query.filter_by(user=self.id).all()"
    _expect(tmp_path, "flask", _returns_to_dict(body, "return jsonify(n=len(u.to_dict()))"), EXPOSE)


# -- fix round 2 ---------------------------------------------------------------------------


def _users_view(tmp_path, name, body, wanted, extra=""):
    views = ("from django.contrib.auth.decorators import login_required\nfrom models import Account\n" + extra
             + f"@login_required\ndef {name}(request, pk):\n" + "".join(f"    {x}\n" for x in body.splitlines()))
    _expect(tmp_path, "django", _django(views, urls=f"path('users/<int:pk>/', views.{name})"), FUNC, *wanted)


@pytest.mark.parametrize("name,body", [
    ("user_detail", "u = Account.objects.get(pk=pk)\nif request.method == 'POST':\n"
                    "    u.is_staff = request.POST.get('is_staff') == 'on'\n    u.save()\nreturn u.bio"),
    ("user_edit", "u = Account.objects.get(pk=pk)\nu.bio = request.POST['bio']\nu.save()\nreturn 'ok'"),
    ("create_user", "Account.objects.create(bio=request.POST['u'])\nreturn 'ok'"),
    ("user_detail", "Account.objects.filter(pk=pk).update(is_staff=True)\nreturn 'ok'"),
    ("user_detail", "Account.objects.bulk_update(rows(), ['bio'])\nreturn 'ok'"),
    ("user_detail", "u = Account.objects.get(pk=pk)\nu.set_password(request.POST['p'])\nreturn 'ok'"),
    ("user_detail", "u = Account.objects.get(pk=pk)\nu.is_staff = True\nreturn 'ok'"),
    ("user_detail", "u = Account.objects.get(pk=pk)\nsetattr(u, 'is_staff', True)\nreturn 'ok'"),
    ("user_detail", "u = Account.objects.get(pk=pk)\nu.groups.add(1)\nreturn 'ok'"),
    ("user_detail", "u = Account.objects.get(pk=pk)\nstore(u)\nreturn 'ok'"),
])
def test_writing_function_view_under_users(tmp_path, name, body):
    _users_view(tmp_path, name, body, [REVIEW_LOW], extra="def store(o):\n    o.save()\n")


@pytest.mark.parametrize("body", [
    "u = Account.objects.get(pk=pk)\nreturn u.bio",
    "ctx = {}\nctx.update({'a': 1})\nrequest.session.clear()\nseen = set()\nseen.add(pk)\nreturn ctx",
    "resp = HttpResponse('x')\nresp.status_code = 201\nreturn resp",
])
def test_read_only_function_view_under_users_is_clean(tmp_path, body):
    _users_view(tmp_path, "user_detail", body, [], extra="from django.http import HttpResponse\n")


def test_model_method_that_saves_under_users(tmp_path):
    models = _DJ_MODELS + ("class Member(models.Model):\n    is_staff = models.BooleanField()\n"
                           "    def elevate(self):\n        self.is_staff = True\n        self.save()\n"
                           "    def label(self):\n        return str(self.pk)\n")
    for sub, call, wanted in (("a", "elevate", [REVIEW_LOW]), ("b", "label", [])):
        views = ("from django.contrib.auth.decorators import login_required\nfrom models import Member\n"
                 f"@login_required\ndef user_detail(request, pk):\n    u = Member.objects.get(pk=pk)\n"
                 f"    u.{call}()\n    return 'ok'\n")
        _expect(tmp_path / sub, "django", _django(views, urls="path('users/<int:pk>/', views.user_detail)",
                                                  extra={"models.py": models}), FUNC, *wanted)


_MEMBER_MODELS = _DJ_MODELS + ("class Member(models.Model):\n    name = models.CharField()\n"
                            "    is_admin = models.BooleanField()\n"
                            "    def update_from(self, data):\n        for k, v in data.items():\n"
                            "            setattr(self, k, v)\n")
_MEMBER_HEAD = ("from rest_framework import generics, serializers\nfrom rest_framework.response import Response\n"
             "from models import Member\n"
             "class S(serializers.ModelSerializer):\n    class Meta:\n        model = Member\n"
             "        fields = ['name']\n")


def _drf_member(attrs, body):
    view = ("class V(generics.RetrieveUpdateAPIView):\n" + "".join(f"    {x}\n" for x in attrs.splitlines())
            + "    def update(self, request, *args, **kwargs):\n"
            + "".join(f"        {x}\n" for x in body.splitlines()) + "        return Response({})\n")
    return _django(_MEMBER_HEAD + view, urls="path('m/<int:pk>/', views.V.as_view())",
                   extra={"models.py": _MEMBER_MODELS})


@pytest.mark.parametrize("attrs", [
    "queryset = Member.objects.all()\nserializer_class = S", "queryset = Member.objects.all()",
    "serializer_class = S",
    "def get_queryset(self):\n    return Member.objects.filter(pk=1)"])
@pytest.mark.parametrize("body", [
    "self.get_object().update_from(request.data)", "u = self.get_object()\nu.update_from(request.data)",
    "u = self.get_queryset().get(pk=1)\nu.update_from(request.data)",
    "u = super().get_object()\nu.update_from(request.data)"])
def test_drf_get_object_is_typed(tmp_path, attrs, body):
    _expect(tmp_path, "django", _drf_member(attrs, body), MASS, HIGH)


@pytest.mark.parametrize("expr", [
    "list(db.query(User))", "list(db.query(User).all())", "tuple(db.query(User).all())",
    "sorted(db.query(User).all(), key=len)", "db.query(User).all()"])
def test_wrapped_query_is_exposed(tmp_path, expr):
    _expect(tmp_path, "fastapi", _get(f"db = s\nreturn {expr}"), EXPOSE, HIGH)


@pytest.mark.parametrize("body,wanted", [
    ("request.user.is_staff = True\nrequest.user.save()\nreturn 'ok'", [REVIEW_LOW]),
    ("cursor.execute('UPDATE u SET is_staff = 1 WHERE id = %s', [pk])\nreturn 'ok'", [REVIEW_LOW]),
    ("cursor.execute(build(pk))\nreturn 'ok'", [REVIEW_LOW]),
    ("cursor.execute('SELECT bio FROM u')\nreturn 'ok'", []),
    # request data handed to code the value flow cannot follow: not readable
    ("lib.promote(request.POST['id'])\nreturn 'ok'", [REVIEW_LOW]),
    ("request.session['seen'] = pk\nrequest.session.modified = True\nreturn 'ok'", []),
])
def test_other_write_shapes_under_users(tmp_path, body, wanted):
    _users_view(tmp_path, "user_detail", body, wanted, extra="from django.db import connection\n"
                                                             "cursor = connection.cursor()\n")


@pytest.mark.parametrize("body", [
    "u = get_object_or_404(Account, pk=pk)\nreturn render(request, 't.html', {'u': u})",
    "u = get_object_or_404(Account, pk=pk)\nreturn JsonResponse({'bio': u.bio, 'q': request.GET.get('q')})",
    "logger.info('seen %s', pk)\nreturn HttpResponse(str(Account.objects.filter(pk=pk).count()))",
    "rows = list(Account.objects.filter(bio=request.GET['q']))\nreturn render(request, 't.html', {'r': rows})",
])
def test_common_read_only_view_under_users_is_clean(tmp_path, body):
    _users_view(tmp_path, "user_detail", body, [], extra=(
        "import logging\nfrom django.shortcuts import get_object_or_404, render\n"
        "from django.http import HttpResponse, JsonResponse\nlogger = logging.getLogger(__name__)\n"))


@pytest.mark.parametrize("deco,ret", [
    (", response_model=Optional[Out]", ""), ("", " -> Optional[Out]"), (", response_model=Union[Out, None]", ""),
    (", response_model=Sequence[Out]", ""), (", response_model=Optional[List[Out]]", "")])
def test_typing_wrapped_response_models_filter(tmp_path, deco, ret):
    typing = "from typing import List, Optional, Sequence, Union\n"
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", deco=deco, ret=ret, extra=typing), EXPOSE)


def test_typing_wrapped_leaky_response_model_still_reports(tmp_path):
    typing = "from typing import Optional\n"
    _expect(tmp_path, "fastapi", _get("return s.get(User, uid)", deco=", response_model=Optional[Leaky]",
                                      extra=typing), EXPOSE, HIGH)
