"""A role or "is active" check is not an ownership check: ownership is shown only by what
identifies the user or their tenant, and only a privilege excuses an owner check."""
import pytest

from pytaint import run

_MODELS = {
    "flask": "class Doc:\n    pass\n",
    "fastapi": "class Doc:\n    pass\nclass User:\n    pass\n",
    "django": ("from django.db import models\nclass Doc(models.Model):\n"
               "    owner = models.ForeignKey('auth.User', on_delete=models.CASCADE)\n"),
}
_ROLES = "ADMIN_ROLE = 'admin'\nUSER_ROLE = 'user'\nclass Role:\n    ADMIN = 'a'\n    MEMBER = 'user'\n"
_DENY = {"flask": "abort(403)", "fastapi": "raise HTTPException(403)", "django": "raise PermissionDenied()"}
_FRAMEWORKS = ["flask", "fastapi", "django"]


def _app(fw, body):
    """A handler that loads document `i`; `cu` is the signed-in user, `o` the document."""
    body = "".join(f"    {line}\n" for line in body.replace("DENY", _DENY[fw]).splitlines())
    if fw == "flask":
        app = ("from flask import Flask, abort, jsonify\n"
               "from flask_login import login_required, current_user as cu\n"
               "from flask_jwt_extended import get_jwt_identity, get_jwt\n"
               "from models import Doc\nfrom roles import Role, ADMIN_ROLE, USER_ROLE\napp = Flask(__name__)\n"
               "@app.route('/d/<int:i>')\n@login_required\ndef d(i):\n" + body)
        return {"app.py": app, "models.py": _MODELS[fw], "roles.py": _ROLES}
    if fw == "fastapi":
        app = ("import jwt\nfrom fastapi import FastAPI, Depends, HTTPException\n"
               "from fastapi.security import OAuth2PasswordBearer\nfrom models import Doc, User\n"
               "from roles import Role, ADMIN_ROLE, USER_ROLE\napp = FastAPI()\n"
               "s = OAuth2PasswordBearer(tokenUrl='t')\n"
               "def user(t=Depends(s), db=Depends(get_db)):\n"
               "    p = jwt.decode(t, KEY, algorithms=['HS256'])\n"
               "    u = db.get(User, p['sub'])\n    if not u:\n        raise HTTPException(401)\n    return u\n"
               "@app.get('/d/{i}')\ndef d(i: int, db=Depends(get_db), cu: User = Depends(user)):\n" + body)
        return {"app.py": app, "models.py": _MODELS[fw], "roles.py": _ROLES}
    views = ("from django.contrib.auth.decorators import login_required\n"
             "from django.http import HttpResponse\nfrom django.core.exceptions import PermissionDenied\n"
             "from models import Doc\nfrom roles import Role, ADMIN_ROLE, USER_ROLE\n"
             "@login_required\ndef d(request, i):\n    cu = request.user\n" + body)
    return {"manage.py": "import django\n", "requirements.txt": "django\n", "models.py": _MODELS[fw],
            "roles.py": _ROLES, "views.py": views,
            "urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('d/<int:i>', views.d)]\n"}


_LOAD = {"flask": "o = Doc.query.get_or_404(i)", "fastapi": "o = db.get(Doc, i)",
         "django": "o = Doc.objects.get(pk=i)"}
_RETURN = {"flask": "return o.text", "fastapi": "return o", "django": "return HttpResponse(o.text)"}


def _got(tmp_path, fw, body):
    return [f.confidence for f in run(tmp_path, _app(fw, body), fw) if f.check_id == "PY-AUTHZ-001"]


def _guard(tmp_path, fw, test, before=""):
    return _got(tmp_path, fw, f"{before}{_LOAD[fw]}\nif {test}:\n    DENY\n{_RETURN[fw]}")


@pytest.mark.parametrize("test", [
    "cu.role != o.role", "o.role != cu.role", "o.owner.role != cu.role", "o.status != cu.status",
    "o.role_id != cu.role_id", "o.kind != cu.user_type", "o.region != cu.region", "o.name != cu.name",
    "o.owner_id != cu.manager.id", "o.role_id != cu.role.id", "o.role != cu.get_role()",
    "o.role != getattr(cu, 'role')", "o.role not in cu.roles", "o.level != cu.clearance",
    "o.role_id not in [r.id for r in cu.roles]", "o.owner_id != cu.id and o.owner_id != cu.role",
], ids=["role", "reversed", "owner_role", "status", "role_id", "type", "region", "other_field", "manager_id",
        "role_pk", "role_method", "getattr", "in_roles", "level", "comprehension", "or_role"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_comparing_a_field_that_is_not_identity_is_review(tmp_path, fw, test):
    assert _guard(tmp_path, fw, test) == ["REVIEW"]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_local_bound_to_a_role_is_review(tmp_path, fw):
    assert _guard(tmp_path, fw, "o.role != mine", before="mine = cu.role\n") == ["REVIEW"]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_an_unpacked_role_is_review(tmp_path, fw):
    assert _guard(tmp_path, fw, "o.role != x", before="x, y = cu.role, 1\n") == ["REVIEW"]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_role_passed_to_a_helper_is_review(tmp_path, fw):
    files = _app(fw, f"{_LOAD[fw]}\nif not same(o.role, cu.role):\n    DENY\n{_RETURN[fw]}")
    name = "views.py" if fw == "django" else "app.py"
    files[name] = "def same(a, b):\n    return a == b\n" + files[name]
    got = [f.confidence for f in run(tmp_path, files, fw) if f.check_id == "PY-AUTHZ-001"]
    assert got == ["REVIEW"]


@pytest.mark.parametrize("test", [
    "o.owner_id != cu.id", "o.owner != cu", "o.user_id != cu.id", "o.org_id != cu.org_id",
    "o.tenant_id != cu.tenant.id", "o.team_id not in [t.id for t in cu.teams]", "o.team_id not in cu.team_ids",
    "o.owner_email != cu.email", "o.owner_name != cu.username", "str(o.owner_id) != str(cu.id)",
    "o.owner_id != cu.get_id()", "o.owner != cu.profile", "o not in cu.documents", "o.organization != cu.organization",
], ids=["id", "object", "user_id", "org", "tenant", "teams", "team_ids", "email", "username", "str", "get_id",
        "profile", "relation", "tenant_object"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_comparing_identity_is_clean(tmp_path, fw, test):
    assert _guard(tmp_path, fw, test) == []


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_local_bound_to_the_user_id_is_clean(tmp_path, fw):
    assert _guard(tmp_path, fw, "o.owner_id != uid", before="uid = cu.id\n") == []


def test_jwt_identity_is_clean(tmp_path):
    assert _guard(tmp_path, "flask", "o.owner_id != uid", before="uid = get_jwt_identity()\n") == []


_CLAIMS = ("def claims(t=Depends(s)):\n    return jwt.decode(t, KEY, algorithms=['HS256'])\n"
           "def mine(c=Depends(claims)):\n    return c['FIELD']\n"
           "@app.get('/d/{i}')\ndef d(i: int, db=Depends(get_db), v=Depends(mine)):\n")


@pytest.mark.parametrize("field,expected", [("sub", []), ("tenant_id", []), ("custom:org_id", []),
                                            ("role", ["REVIEW"]), ("scope", ["REVIEW"])])
def test_value_of_a_claim_dependency(tmp_path, field, expected):
    files = _app("fastapi", f"{_LOAD['fastapi']}\nif o.owner_id != v:\n    DENY\nreturn o")
    head, _, body = files["app.py"].partition("@app.get('/d/{i}')\n")
    body = body.partition("\n")[2]
    files["app.py"] = head + _CLAIMS.replace("FIELD", field) + body
    assert [f.confidence for f in run(tmp_path, files, "fastapi") if f.check_id == "PY-AUTHZ-001"] == expected


_QUERIES = {
    "flask": "o = Doc.query.filter_by(id=i, FIELD=VALUE).first_or_404()",
    "fastapi": "o = db.query(Doc).filter_by(id=i, FIELD=VALUE).first()",
    "django": "o = Doc.objects.get(pk=i, FIELD=VALUE)",
}


@pytest.mark.parametrize("field,value", [("role", "cu.role"), ("status", "cu.status"), ("role_id", "cu.role_id"),
                                         ("owner", "cu.name")])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_query_on_a_field_that_is_not_identity_is_review(tmp_path, fw, field, value):
    query = _QUERIES[fw].replace("FIELD", field).replace("VALUE", value)
    assert _got(tmp_path, fw, f"{query}\n{_RETURN[fw]}") == ["REVIEW"]


@pytest.mark.parametrize("field,value", [("owner_id", "cu.id"), ("owner", "cu"), ("org_id", "cu.org_id")])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_query_on_identity_is_clean(tmp_path, fw, field, value):
    query = _QUERIES[fw].replace("FIELD", field).replace("VALUE", value)
    assert _got(tmp_path, fw, f"{query}\n{_RETURN[fw]}") == []


@pytest.mark.parametrize("fw,query", [
    ("flask", "o = Doc.query.filter(Doc.id == i, Doc.role == cu.role).first()"),
    ("fastapi", "o = db.query(Doc).filter(Doc.id == i, Doc.role == cu.role).first()"),
    ("django", "o = cu.role.documents.get(pk=i)"),
], ids=["filter_flask", "filter_fastapi", "role_relation"])
def test_other_query_forms_on_a_role_are_review(tmp_path, fw, query):
    assert _got(tmp_path, fw, f"{query}\n{_RETURN[fw]}") == ["REVIEW"]


_OWNER = "o.owner_id != cu.id"


@pytest.mark.parametrize("bypass", [
    "not cu.is_active", "not cu.is_authenticated", "not cu.is_verified", "cu.role != 'user'", "cu.role == 'user'",
    "cu.is_admin", "cu.is_active", "not cu.manager", "cu.role not in ('admin', 'user')", "cu.role != USER_ROLE",
    "cu.role != Role.MEMBER", "not cu.has_role('user')", "cu.id == 1", "not (cu.is_admin or cu.is_active)",
], ids=["active", "authenticated", "verified", "not_user", "is_user", "not_admin_passes", "inactive_passes",
        "has_a_manager", "role_list", "user_constant", "member_enum", "has_user_role", "one_id", "either"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_bypass_that_is_not_a_privilege_is_review(tmp_path, fw, bypass):
    assert _guard(tmp_path, fw, f"{_OWNER} and {bypass}") == ["REVIEW"]


@pytest.mark.parametrize("bypass", [
    "not cu.is_admin", "not cu.is_superuser", "not cu.is_staff", "cu.role != 'admin'",
    "cu.role not in ('admin', 'support')", "'admin' not in cu.roles", "cu.role != ADMIN_ROLE",
    "cu.role != Role.ADMIN", "not cu.has_role('admin')", "not cu.has_perm('docs.view_all')", "not cu.is_owner",
    "not (cu.is_admin or cu.is_staff)", "not (cu.is_active and cu.is_admin)", "cu.is_admin is False",
], ids=["admin", "superuser", "staff", "role", "role_list", "in_roles", "constant", "enum", "has_role", "has_perm",
        "owner_flag", "either", "active_admin", "is_false"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_privilege_beside_an_owner_check_is_clean(tmp_path, fw, bypass):
    assert _guard(tmp_path, fw, f"{_OWNER} and {bypass}") == []


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_early_return_for_every_active_user_is_review(tmp_path, fw):
    files = _app(fw, f"{_LOAD[fw]}\nif not allowed(o, cu):\n    DENY\n{_RETURN[fw]}")
    name = "views.py" if fw == "django" else "app.py"
    files[name] = ("def allowed(doc, who):\n    if who.is_active:\n        return True\n"
                   "    return doc.owner_id == who.id\n") + files[name]
    got = [f.confidence for f in run(tmp_path, files, fw) if f.check_id == "PY-AUTHZ-001"]
    assert got == ["REVIEW"]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_raising_helper_with_an_active_bypass_is_review(tmp_path, fw):
    files = _app(fw, f"{_LOAD[fw]}\nverify(o, cu)\n{_RETURN[fw]}")
    name = "views.py" if fw == "django" else "app.py"
    files[name] = ("def verify(doc, who):\n    if doc.owner_id != who.id and not who.is_active:\n"
                   "        raise ValueError()\n") + files[name]
    got = [f.confidence for f in run(tmp_path, files, fw) if f.check_id == "PY-AUTHZ-001"]
    assert got == ["REVIEW"]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_no_check_stays_certain(tmp_path, fw):
    assert _got(tmp_path, fw, f"{_LOAD[fw]}\n{_RETURN[fw]}") == [None]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_bypass_without_an_owner_check_stays_certain(tmp_path, fw):
    assert _guard(tmp_path, fw, "not cu.is_active") == [None]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_denying_the_owner_stays_certain(tmp_path, fw):
    assert _guard(tmp_path, fw, "not cu.is_superuser or o.owner_id == cu.id") == [None]


@pytest.mark.parametrize("step", ["v{p} + v{p} + v{p}", "v{p}"], ids=["doubling", "chain"])
def test_long_chains_of_names_end(tmp_path, step):
    before = "v0 = cu.id\n" + "".join(f"v{n} = {step.format(p=n - 1)}\n" for n in range(1, 120))
    assert _guard(tmp_path, "flask", "o.owner_id != v119", before=before) in ([], ["REVIEW"])
