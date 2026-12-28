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
    "cu.role != Role.ADMIN", "not cu.has_role('admin')", "not cu.has_perm('docs.view_all')", "not cu.is_support",
    "not (cu.is_admin or cu.is_staff)", "not (cu.is_active and cu.is_admin)", "cu.is_admin is False",
], ids=["admin", "superuser", "staff", "role", "role_list", "in_roles", "constant", "enum", "has_role", "has_perm",
        "support_flag", "either", "active_admin", "is_false"])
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


# -- a call identifies only by what is read or proven -----------------------------------


def _with(tmp_path, fw, body, pre="", models=None):
    files = _app(fw, body)
    name = "views.py" if fw == "django" else "app.py"
    files[name] = pre + files[name]
    if models is not None:
        files["models.py"] = models
    return [f.confidence for f in run(tmp_path, files, fw) if f.check_id == "PY-AUTHZ-001"]


def _denies(fw, test, before=""):
    return f"{before}{_LOAD[fw]}\nif {test}:\n    DENY\n{_RETURN[fw]}"


_IMPORTS = ("import json\nimport unicodedata\nfrom slugify import slugify\n"
            "from svc import get_department, norm, ctx, get_level\nRANK = {'a': 1}\n")


@pytest.mark.parametrize("test,before", [
    ("o.department != get_department(cu)", ""), ("o.dept != slugify(cu.department)", ""),
    ("o.role != norm(cu.role)", ""), ("o.role != r", "r = norm(cu.role)\n"), ("o.rank != RANK.get(cu.role)", ""),
    ("o.r not in sorted(cu.roles)", ""), ("o.d != json.dumps(cu.department)", ""),
    ("o.d != '{}'.format(cu.department)", ""), ("o.d != '%s' % cu.department", ""),
    ("o.shard != cu.id % 4", ""), ("o.level != get_level(cu)", ""), ("o.x != v.id", "v = Box(id=cu.role)\n"),
    ("o.x != v['id']", "v = {'id': cu.role}\n"), ("o.x != v['r']", "v = {'r': cu.role}\n"),
    ("o.level_id != c.id", "c = Level.query.filter_by(role=cu.role).first()\n"),
    ("o.city_id != c.id", "c = City.query.get(cu.city)\n"),
], ids=["unread_on_user", "slugify", "norm", "norm_local", "table_get", "sorted", "dumps", "format", "percent",
        "modulo", "get_level", "constructed", "dict_id", "dict_role", "lookup_by_role", "lookup_by_city"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_call_that_is_not_read_does_not_identify(tmp_path, fw, test, before):
    assert _with(tmp_path, fw, _denies(fw, test, before), _IMPORTS) == ["REVIEW"]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_cast_of_identity_is_clean(tmp_path, fw):
    test = "o.a != str(cu.id) or o.b != uuid.UUID(cu.id) or o.c != ObjectId(cu.id) or o.d != 'u-{}'.format(cu.id)"
    assert _with(tmp_path, fw, _denies(fw, test), "import uuid\nfrom bson import ObjectId\n") == []


@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_read_helper_that_returns_identity_is_clean(tmp_path, fw):
    pre = "def uid_of(u):\n    return str(u.id)\n"
    assert _with(tmp_path, fw, _denies(fw, "o.owner_id != uid_of(cu)"), pre) == []


# -- only a user word or a tenant word makes `<word>_id` an identity --------------------


@pytest.mark.parametrize("field", [
    "manager_id", "parent_id", "invited_by_id", "city_id", "country_id", "theme_id", "job_title_id", "grade_id",
    "privilege_id", "department_id", "subscription_id", "access_group_id", "client_id", "event_id",
    "follower_ids", "friend_ids", "last_viewed_user_id", "last_viewed_user", "assigned_user",
])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_an_id_of_something_else_is_review(tmp_path, fw, field):
    assert _guard(tmp_path, fw, f"o.owner_id != cu.{field}") == ["REVIEW"]


@pytest.mark.parametrize("field", [
    "user_id", "owner_id", "account_id", "customer_id", "member_id", "employee_id",
    "person_id", "profile_id", "org_id", "organisation_id", "tenant_id", "company_id", "workspace_id", "team_id",
    "school_id", "business_id", "user_uuid", "public_id", "current_user_id",
])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_an_id_of_the_user_or_tenant_is_clean(tmp_path, fw, field):
    assert _guard(tmp_path, fw, f"o.owner_id != cu.{field}") == []


# -- every step of a query that starts at the user --------------------------------------


@pytest.mark.parametrize("chain", [
    "cu.manager.documents", "cu.department.documents", "cu.manager.team.documents", "cu.country.documents",
    "cu.group_set.documents", "cu.assigned_role.documents",
])
def test_a_relation_of_someone_else_is_review(tmp_path, chain):
    assert _got(tmp_path, "django", f"o = {chain}.get(pk=i)\n{_RETURN['django']}") == ["REVIEW"]


@pytest.mark.parametrize("chain", ["cu.documents", "cu.organization.documents", "cu.profile.documents",
                                   "cu.team.documents"])
def test_a_relation_of_the_user_or_tenant_is_clean(tmp_path, chain):
    assert _got(tmp_path, "django", f"o = {chain}.get(pk=i)\n{_RETURN['django']}") == []


# -- the whole name and the whole literal show a privilege ------------------------------


@pytest.mark.parametrize("bypass", [
    "not cu.requested_admin", "not cu.is_admin_pending", "not cu.was_admin", "not cu.created_by_admin",
    "not cu.admin_notifications", "not cu.staff_discount", "not cu.is_support_subscriber",
    "not cu.is_account_owner", "cu.role != 'property_manager'", "cu.role != 'store-owner'",
    "cu.type != 'premium_support'", "not cu.has_permission('user')", "not cu.has_permission(USER_ROLE)",
    "not cu.has_perm('docs.view_own_doc')", "not cu.has_permission('owner')", "cu.role != 'owner'",
    "not cu.is_owner", "not cu.has_role('owner')", "cu.role not in ('owner', 'manager')",
    "not cu.is_org_admin", "not cu.is_manager", "not cu.is_supervisor", "cu.role != 'org_admin'",
])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_word_inside_a_longer_name_is_not_a_privilege(tmp_path, fw, bypass):
    assert _guard(tmp_path, fw, f"{_OWNER} and {bypass}") == ["REVIEW"]


@pytest.mark.parametrize("bypass", [
    "not cu.is_super_admin", "not cu.isAdmin", "not cu.is_admin_user", "not cu.has_admin_role",
    "not cu.is_moderator", "cu.role != 'super_admin'", "cu.role != 'ROLE_ADMIN'", "cu.role != 'sysadmin'",
    "not cu.has_permission('admin')", "not cu.has_perm('docs.view_doc')", "not cu.has_permission('view_reports')",
])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_whole_privilege_name_is_clean(tmp_path, fw, bypass):
    assert _guard(tmp_path, fw, f"{_OWNER} and {bypass}") == []


# -- correct code -----------------------------------------------------------------------


@pytest.mark.parametrize("lookup", [
    "User.query.filter_by(email=get_jwt_identity()).first()", "User.query.filter_by(id=get_jwt_identity()).one()",
    "User.query.filter(User.id == get_jwt_identity()).first()",
    "User.query.filter_by(username=get_jwt_identity()).first_or_404()",
    "db.session.execute(select(User).where(User.id == get_jwt_identity())).scalar_one()",
    "db.session.scalar(select(User).filter_by(email=get_jwt_identity()))", "User.query.get(get_jwt_identity())",
    "db.session.get(User, get_jwt_identity())",
])
def test_the_user_looked_up_by_identity_is_clean(tmp_path, lookup):
    pre = "from sqlalchemy import select\nfrom models import User, db\n"
    assert _with(tmp_path, "flask", _denies("flask", "o.owner_id != u.id", f"u = {lookup}\n"), pre) == []


def test_the_user_looked_up_by_a_role_is_review(tmp_path):
    before = "u = User.query.filter_by(role=cu.role).first()\n"
    assert _with(tmp_path, "flask", _denies("flask", "o.owner_id != u.id", before),
                 "from models import User\n") == ["REVIEW"]


@pytest.mark.parametrize("fw", ["flask", "django"])
def test_a_statement_kept_in_a_local_is_clean(tmp_path, fw):
    before = "q = select(User).where(User.id == cu.id)\nu = db.session.execute(q).scalar_one()\n"
    assert _with(tmp_path, fw, _denies(fw, "o.owner_id != u.id", before),
                 "from sqlalchemy import select\nfrom models import User\n") == []


_DICT_USER = ("def who(t=Depends(s)):\n    p = jwt.decode(t, KEY, algorithms=['HS256'])\n"
              "    return {'username': p.get('sub'), 'id': p.get('id'), 'role': p.get('role')}\n")


@pytest.mark.parametrize("test,expected", [
    ("o.owner_id != me.get('id')", []), ("o.owner_id != me['id']", []),
    ("o.owner_id != me['id'] and me['role'] != 'admin'", []), ("o.role != me.get('role')", ["REVIEW"]),
    ("o.role != me['role']", ["REVIEW"]),
], ids=["get", "item", "or_admin", "role_get", "role_item"])
def test_a_current_user_returned_as_a_dict(tmp_path, test, expected):
    files = _app("fastapi", _denies("fastapi", test))
    files["app.py"] = files["app.py"].replace("@app.get", _DICT_USER + "@app.get").replace(
        "cu: User = Depends(user)", "me: dict = Depends(who)")
    assert [f.confidence for f in run(tmp_path, files, "fastapi") if f.check_id == "PY-AUTHZ-001"] == expected


def _one_to_one(field):
    return ("from django.db import models\nfrom django.contrib.auth.models import User\n"
            f"class Customer(models.Model):\n    user = models.{field}(User, on_delete=models.CASCADE)\n"
            "class Doc(models.Model):\n    customer = models.ForeignKey(Customer, on_delete=models.CASCADE)\n")


_RECORD = ["o.customer != cu.customer", "o.customer_id != cu.customer.id"]


@pytest.mark.parametrize("test", _RECORD, ids=["object", "id"])
def test_the_users_one_to_one_record_is_clean(tmp_path, test):
    assert _with(tmp_path, "django", _denies("django", test), models=_one_to_one("OneToOneField")) == []


def test_a_query_on_the_users_one_to_one_record_is_clean(tmp_path):
    body = f"o = Doc.objects.get(pk=i, customer=cu.customer)\n{_RETURN['django']}"
    assert _with(tmp_path, "django", body, models=_one_to_one("OneToOneField")) == []


@pytest.mark.parametrize("test", _RECORD, ids=["object", "id"])
def test_a_record_shared_by_many_users_is_review(tmp_path, test):
    assert _with(tmp_path, "django", _denies("django", test), models=_one_to_one("ForeignKey")) == ["REVIEW"]


@pytest.mark.parametrize("test", [
    "o.org_id not in [m.org_id for m in cu.memberships]",
    "o.org_id not in {m.organization_id for m in cu.memberships}",
    "o.team not in cu.team_set.all()", "o.org_id not in cu.memberships.values_list('org_id', flat=True)",
    "o.org_id != cu.memberships.first().org_id",
], ids=["list", "set", "team_set", "values_list", "first"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_tenants_through_a_membership_are_clean(tmp_path, fw, test):
    assert _guard(tmp_path, fw, test) == []


@pytest.mark.parametrize("returned", ["u.clearance", "u.role"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_read_helper_that_returns_no_identity_is_review(tmp_path, fw, returned):
    pre = f"def lvl(u):\n    return {returned}\ndef ok(d, u):\n    return d.level == lvl(u)\n"
    assert _with(tmp_path, fw, _denies(fw, "not ok(o, cu)"), pre) == ["REVIEW"]


@pytest.mark.parametrize("test,lookup", [
    ("o.team_id != c.id", "Team.objects.exclude(owner=cu).first()"),
    ("o.team_id != c.id", "Team.query.filter(Team.owner_id != cu.id).first()"),
    ("o.role != c", "db.session.query(User.role).filter(User.id == cu.id).scalar()"),
    ("o.role != c", "db.session.execute(select(User.role).where(User.id == cu.id)).scalar_one()"),
    ("o.role != c", "User.objects.filter(pk=cu.pk).values_list('role', flat=True).first()"),
    ("o.role != c", "User.query.with_entities(User.role).filter_by(id=cu.id).scalar()"),
    ("o.rank != c", "RANK.get(cu, Role.MEMBER)"),
    ("o.role != c", "cu.get(field)"),
], ids=["exclude", "not_equal", "column", "select_column", "values_list", "entities", "table", "own_get"])
@pytest.mark.parametrize("fw", _FRAMEWORKS)
def test_a_lookup_that_does_not_give_the_users_own_is_review(tmp_path, fw, test, lookup):
    pre = "from sqlalchemy import select\nfrom models import Team, User, db\nRANK = {}\n"
    assert _with(tmp_path, fw, _denies(fw, test, f"c = {lookup}\n"), pre) in (["REVIEW"], [None])  # reported either way


@pytest.mark.parametrize("fw", ["flask", "django"])
def test_a_lookup_of_an_identity_column_is_clean(tmp_path, fw):
    before = "c = db.session.query(User.org_id).filter(User.id == cu.id).scalar()\n"
    assert _with(tmp_path, fw, _denies(fw, "o.org_id != c", before), "from models import User, db\n") == []


@pytest.mark.parametrize("query", [
    "cu.documents.get(pk=i).data", "cu.documents.active().get(pk=i)", "cu.documents.select_related('a').get(pk=i).b.c",
    "cu.profile.documents.filter(a=1).first().parent",
])
def test_what_is_read_from_the_result_is_not_a_step_from_the_user(tmp_path, query):
    assert _got(tmp_path, "django", f"o = {query}\nreturn HttpResponse(o)") == []


@pytest.mark.parametrize("query", ["cu.get_manager().documents.get(pk=i)", "cu.manager.active().documents.get(pk=i)"])
def test_a_method_step_to_someone_else_is_review(tmp_path, query):
    assert _got(tmp_path, "django", f"o = {query}\nreturn HttpResponse(o)") == ["REVIEW"]


# -- a lookup judges the column and the model, not only the value ------------------------

_SQL = ("from sqlalchemy import select, func, and_, or_\n"
        "from models import (User, Role, UserRole, Group, Department, Follow, Team, Membership, Customer, Profile,\n"
        "                    Organization, db)\n")
_DJ = ("from django.db.models import Q\nfrom django.contrib.auth.models import Group, User\n"
       "from models import Department, Team, Membership, Customer, Profile\n")


def _lookup(tmp_path, fw, test, lookup, pre):
    return _with(tmp_path, fw, _denies(fw, test, f"v = {lookup}\n"), pre)


@pytest.mark.parametrize("test,lookup", [
    ("o.role_id != v.id", "Role.query.join(UserRole).filter(UserRole.user_id == cu.id).first()"),
    ("o.role_id != v.id", "db.query(Role).filter(Role.user_id == cu.id).first()"),
    ("o.role_id != v.id", "Role.query.filter_by(user_id=cu.id).first()"),
    ("o.owner_id not in [f.id for f in v]", "[f.user_id for f in Follow.query.filter_by(follower_id=cu.id)]"),
    ("o.owner_id not in v", "[f.user_id for f in Follow.query.filter_by(follower_id=cu.id)]"),
    ("o.owner_id != v.id", "User.query.filter_by(manager_id=cu.id).first()"),
    ("o.owner_id != v.id", "User.query.filter_by(invited_by_id=cu.id).first()"),
    ("o.owner_id != v.id", "User.query.filter_by(creator_id=cu.id).first()"),
    ("o.owner_id != v.id", "User.query.join(Follow).filter(Follow.user_id == cu.id).first()"),
    ("o.department_id != v.id", "Department.query.get(cu.id)"),
    ("o.role_id != v.id", "db.session.get(Role, cu.id)"),
    ("o.role_id != v.id", "Role.query.get(cu.id).id and Role.query.get(cu.id)"),
    ("o.owner_id not in [u.id for u in v]", "User.query.filter(User.id > cu.id).all()"),
    ("o.team_id not in [t.id for t in v]", "Team.query.filter((Team.owner_id == cu.id) | (Team.public == True)).all()"),
    ("o.owner_id != v.id", "User.query.filter(or_(User.id == cu.id, User.id == request.args['u'])).first()"),
    ("o.role != v", "db.session.scalar(select(func.lower(User.role)).where(User.id == cu.id))"),
    ("o.role != v", "db.session.scalar(select(User.role.label('r')).where(User.id == cu.id))"),
    ("o.role != v", "db.session.query(User.id, User.role).filter(User.id == cu.id).first()[1]"),
    ("o.x != v", "cu.profile.get(key)"),
], ids=["role_join", "role_column", "role_filter_by", "follow_ids", "follow_ids_plain", "manager_id", "invited_by",
        "creator_id", "join_on_other", "wrong_pk", "wrong_get", "wrong_get_twice", "id_gt", "or_public", "or_arg",
        "select_func", "label", "index_role", "get_variable"])
def test_a_lookup_on_another_column_or_model_is_review(tmp_path, test, lookup):
    got = _lookup(tmp_path, "flask", test, lookup, "from flask import request\n" + _SQL)
    assert got and set(got) <= {"REVIEW", None}  # reported either way


@pytest.mark.parametrize("test,lookup", [
    ("o.group_id != v.id", "Group.objects.filter(user=cu).first()"),
    ("o.group not in v", "Group.objects.filter(user=cu)"),
    ("o.owner not in v", "User.objects.filter(followers=cu)"),
    ("o.owner not in v", "User.objects.filter(followers__user=cu)"),
    ("o.owner not in v", "User.objects.filter(manager=cu)"),
    ("o.owner not in v", "User.objects.filter(groups__user=cu)"),
    ("o.owner not in v", "User.objects.filter(department__user=cu)"),
    ("o.department != v", "Department.objects.get(pk=cu.id)"),
    ("o.department != v", "Department.objects.get(user=cu)"),
    ("o.owner not in v", "User.objects.filter(id__gt=cu.id)"),
    ("o.owner not in v", "User.objects.filter(Q(id=cu.id) | Q(is_active=True))"),
    ("o.owner not in v", "User.objects.filter(~Q(id=cu.id))"),
], ids=["group", "group_in", "followers", "followers_user", "manager", "groups_user", "department_user",
        "wrong_pk", "department", "id_gt", "q_or", "q_not"])
def test_a_django_lookup_on_another_column_or_model_is_review(tmp_path, test, lookup):
    assert _lookup(tmp_path, "django", test, lookup, _DJ) in (["REVIEW"], [None])


@pytest.mark.parametrize("lookup", [
    "o.owner not in User.objects.filter(followers=cu)", "o.group not in Group.objects.filter(user=cu)",
])
def test_a_shared_collection_written_in_the_test_is_review(tmp_path, lookup):
    assert _with(tmp_path, "django", _denies("django", lookup), _DJ) == ["REVIEW"]


@pytest.mark.parametrize("test,lookup", [
    ("o.owner_id != v.id", "User.query.filter_by(id=cu.id, region=cu.region).first()"),
    ("o.customer_id != v.id", "Customer.query.filter_by(user_id=cu.id, is_active=True).first()"),
    ("o.org_id not in [m.org_id for m in v]", "Membership.query.filter_by(user_id=cu.id).all()"),
    ("o.team_id not in [t.id for t in v]", "Team.query.filter(Team.members.contains(cu)).all()"),
    ("o.team_id not in [t.id for t in v]", "Team.query.filter(Team.members.any(User.id == cu.id)).all()"),
    ("o.team_id not in [t.id for t in v]",
     "Team.query.join(Membership).filter(Membership.user_id == cu.id).all()"),
    ("o.owner_id != v.id", "User.query.filter(and_(User.id == cu.id, User.active == True)).first()"),
    ("o.owner_id != v.id", "User.query.filter((User.id == cu.id) & (User.active == True)).first()"),
    ("o.owner_id != v.id", "User.query.filter(User.id.in_([cu.id])).first()"),
    ("o.owner_id != v.id", "User.query.filter(func.lower(User.email) == cu.email.lower()).first()"),
    ("o.team_id not in v",
     "db.session.query(Membership.team_id).filter(Membership.user_id == cu.id).subquery()"),
    ("o.owner_id != v.id", "db.session.query(User.id).filter(User.id == cu.id).first()"),
    ("o.owner_id != v", "db.session.query(User.id).filter(User.id == cu.id).first()[0]"),
    ("o.team_id != v.id", "cu.teams[0]"),
    ("o.team_id != v", "cu.team_ids[0]"),
], ids=["second_field", "customer", "membership", "contains", "any", "join_membership", "and_", "ampersand", "in_",
        "lower", "subquery", "id_column", "index_row", "index_relation", "index_ids"])
def test_a_lookup_of_the_users_own_is_clean(tmp_path, test, lookup):
    assert _lookup(tmp_path, "flask", test, lookup, _SQL) == []


@pytest.mark.parametrize("lookup", [
    "Profile.objects.filter(Q(user=cu)).first()", "Profile.objects.filter(Q(user=cu) & Q(active=True)).first()",
    "Customer.objects.get(user=cu)", "Team.objects.filter(members=cu).first()",
    "Team.objects.filter(membership__user=cu).first()", "User.objects.get(pk=cu.pk)",
    "Membership.objects.get(user__id=cu.id)",
])
def test_a_django_lookup_of_the_users_own_is_clean(tmp_path, lookup):
    assert _lookup(tmp_path, "django", "o.owner_id != v.id", lookup, _DJ) == []


@pytest.mark.parametrize("fw", _FRAMEWORKS)
@pytest.mark.parametrize("field", ["creator_id", "author_id"])
def test_who_created_the_account_does_not_identify(tmp_path, fw, field):
    assert _guard(tmp_path, fw, f"o.owner_id != cu.{field}") == ["REVIEW"]


# -- class methods and generic repositories ---------------------------------------------


@pytest.mark.parametrize("body", [
    "return cls.query.get(uid)", "return db.session.get(cls, uid)", "return cls.objects.get(id=uid)",
    "return cls.query.filter_by(id=uid).first()",
])
def test_a_class_method_of_the_user_model_is_clean(tmp_path, body):
    files = _app("flask", _denies("flask", "o.owner_id != u.id", "u = User.by_id(get_jwt_identity())\n"))
    files["app.py"] = "from models import User\n" + files["app.py"]
    files["models.py"] += ("class User:\n    @classmethod\n    def by_id(cls, uid):\n        " + body + "\n")
    assert [f.confidence for f in run(tmp_path, files, "flask") if f.check_id == "PY-AUTHZ-001"] == []


def test_a_class_method_of_another_model_is_review(tmp_path):
    files = _app("flask", _denies("flask", "o.role_id != u.id", "u = Role.by_id(get_jwt_identity())\n"))
    files["app.py"] = "from models import Role\n" + files["app.py"]
    files["models.py"] += ("class Role:\n    @classmethod\n    def by_id(cls, uid):\n"
                           "        return cls.query.get(uid)\n")
    assert [f.confidence for f in run(tmp_path, files, "flask") if f.check_id == "PY-AUTHZ-001"] == ["REVIEW"]


@pytest.mark.parametrize("model,expected", [("User", []), ("Role", ["REVIEW"])])
def test_a_model_passed_to_a_repository(tmp_path, model, expected):
    pre = (f"from models import {model}, db\n"
           "def get_one(model, uid):\n    return db.session.query(model).filter(model.id == uid).first()\n")
    before = f"u = get_one({model}, get_jwt_identity())\n"
    assert _with(tmp_path, "flask", _denies("flask", "o.owner_id != u.id", before), pre) == expected


# -- a mapping as the user store --------------------------------------------------------


@pytest.mark.parametrize("body", [
    "    if key in db:\n        d = db[key]\n        return Rec(**d)\n",
    "    return Rec(**db[key])\n",
    "    return db.get(key)\n",
], ids=["tutorial", "direct", "get"])
def test_the_user_from_a_mapping_is_clean(tmp_path, body):
    pre = "from models import Rec\nUSERS = {}\ndef get_user(db, key):\n" + body
    before = "u = get_user(USERS, get_jwt_identity())\n"
    assert _with(tmp_path, "flask", _denies("flask", "o.owner != u.username", before), pre) == []


@pytest.mark.parametrize("test,entry", [
    ("o.department != v", "DEPARTMENTS[cu.id]"), ("o.department != v", "DEPARTMENTS.get(cu.id)"),
    ("o.department != v.name", "DEPARTMENTS[cu.id]"), ("o.department != v.id", "DEPARTMENTS[cu.role]"),
])
def test_a_mapping_entry_is_not_a_value(tmp_path, test, entry):
    assert _lookup(tmp_path, "flask", test, entry, "DEPARTMENTS = {}\n") == ["REVIEW"]


# -- DynamoDB ----------------------------------------------------------------------------


def _lambda(tmp_path, load, test, table="Table('users')"):
    files = {
        "template.yaml": "Resources:\n  F:\n    Type: AWS::Serverless::Function\n    Properties:\n"
                         "      Handler: app.handler\n      Runtime: python3.12\n      Events:\n        A:\n"
                         "          Type: Api\n          Properties:\n            Path: /d/{i}\n"
                         "            Method: get\n",
        "app.py": "import os\nimport boto3\nfrom boto3.dynamodb.conditions import Key\n"
                  "t = boto3.resource('dynamodb').Table('docs')\n"
                  f"users = boto3.resource('dynamodb').{table}\n"
                  "def handler(event, context):\n    c = event['requestContext']['authorizer']['claims']\n"
                  f"    u = {load}\n"
                  "    o = t.get_item(Key={'id': event['pathParameters']['i']})['Item']\n"
                  f"    if {test}:\n        return {{'statusCode': 403}}\n"
                  "    return {'statusCode': 200, 'body': o['text']}\n",
    }
    return [f.confidence for f in run(tmp_path, files, "lambda") if f.check_id == "PY-AUTHZ-001"]


@pytest.mark.parametrize("load", [
    "users.get_item(Key={'id': c['sub']})['Item']", "users.get_item(Key={'id': c['sub']}).get('Item')",
    "users.query(KeyConditionExpression=Key('id').eq(c['sub']))['Items'][0]",
])
def test_the_users_row_in_dynamodb_is_clean(tmp_path, load):
    assert _lambda(tmp_path, load, "o['org_id'] != u['org_id']") == []


@pytest.mark.parametrize("load,table", [
    ("users.get_item(Key={'id': c['sub']})['Item']", "Table('departments')"),
    ("users.get_item(Key={'id': c['sub']})['Item']", "Table(os.environ['T'])"),
    ("users.get_item(Key={'follower': c['sub']})['Item']", "Table('users')"),
    ("users.query(KeyConditionExpression=Key('manager').eq(c['sub']))['Items'][0]", "Table('users')"),
])
def test_another_row_in_dynamodb_is_review(tmp_path, load, table):
    assert _lambda(tmp_path, load, "o['org_id'] != u['org_id']", table) == ["REVIEW"]


# -- a one-to-one name, a number, a verifier, a built object -----------------------------

_PATIENT = ("from django.db import models\nfrom django.contrib.auth.models import User\n"
            "class Doctor(models.Model):\n    user = models.OneToOneField(User, on_delete=models.CASCADE)\n"
            "class Patient(models.Model):\n    user = models.OneToOneField(User, on_delete=models.CASCADE)\n"
            "    doctor = models.ForeignKey(Doctor, on_delete=models.CASCADE)\n"
            "class Doc(models.Model):\n    doctor = models.ForeignKey(Doctor, on_delete=models.CASCADE)\n")


@pytest.mark.parametrize("test,before", [
    ("o.doctor != cu.patient.doctor", ""), ("o.doctor_id != cu.patient.doctor.id", ""),
    ("o.doctor != p.doctor", "p = cu.patient\n"), ("o.doctor != p.doctor", "p = Patient.objects.get(user=cu)\n"),
], ids=["object", "id", "local", "lookup"])
def test_another_persons_record_is_review(tmp_path, test, before):
    assert _with(tmp_path, "django", _denies("django", test, before), "from models import Patient\n",
                 models=_PATIENT) == ["REVIEW"]


def test_a_query_on_another_persons_record_is_review(tmp_path):
    body = f"o = cu.patient.doctor.doc_set.get(pk=i)\n{_RETURN['django']}"
    assert _with(tmp_path, "django", body, models=_PATIENT) == ["REVIEW"]


@pytest.mark.parametrize("value", [
    "session['user'][2]", "get_jwt_identity()[1]", "cu[2]", "cu.username[0]", "pair[1]", "cu.as_tuple()[2]",
])
def test_a_number_picks_no_field(tmp_path, value):
    pre = "from flask import session\n"
    assert _with(tmp_path, "flask", _denies("flask", f"o.role != {value}", "pair = get_jwt_identity()\n"), pre) \
        == ["REVIEW"]


@pytest.mark.parametrize("fw", _FRAMEWORKS)
@pytest.mark.parametrize("value", ["verify_user(cu.role)", "authenticate(cu.role)", "Team(cu)", "Level(cu)"])
def test_a_name_does_not_make_a_role_identify(tmp_path, fw, value):
    pre = "from svc import verify_user, authenticate, Team, Level\n"
    assert _with(tmp_path, fw, _denies(fw, f"o.level != {value}"), pre) == ["REVIEW"]


@pytest.mark.parametrize("receiver", ["role_repo", "roles"])
def test_get_on_an_object_is_not_a_mapping_entry(tmp_path, receiver):
    pre = "from svc import RoleRepo, roles\nrole_repo = RoleRepo()\n"
    got = _lookup(tmp_path, "flask", "o.role_id != v.id", f"{receiver}.get(cu.id)", pre)
    assert got and set(got) <= {"REVIEW", None}


def test_an_update_document_is_not_a_filter(tmp_path):
    got = _lookup(tmp_path, "flask", "o.owner_id != v.id",
                  "User.find_one_and_update({'name': cu.name}, {'id': cu.id})", "from models import User\n")
    assert got and set(got) <= {"REVIEW", None}
