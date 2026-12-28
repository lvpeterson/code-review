"""Object-level authorization (BOLA / IDOR): PY-AUTHZ-001 and the IDOR-001 fallback.

  object_authz          (project, routes, framework) -> PY-AUTHZ-001 and IDOR-001
  lambda_object_authz   (project, entry_points)      -> PY-AUTHZ-001

A load is "owned" only on positive evidence about that load or the object it returned: a
scoped query, a comparison of the object with the current user that gates every use of it,
a DRF object permission, or a project helper doing one of these. Evidence that cannot be
read is "unclear" (REVIEW); everything else is "unowned". `valueflow` supplies who is the
user and which value is which loaded object; the structure of the code is checked here.
"""
from __future__ import annotations

import ast
import builtins
import functools
import re
from types import SimpleNamespace
from typing import Optional

from checks import idor as idor_checks
from checks.py import auth as pyauth
from checks.py import dynamo_bulk, dynamo_escape, dynamo_keys, dynamo_object, dynamo_schema, dynamo_user
from checks.py import entry as pyentry
from checks.py import rulebase
from checks.py import valueflow as vf
from checks.py.callgraph import callees, enclosing_class, class_bases, find_method
from checks.py.guards import _suppresses
from checks.py.lambda_util import dotted
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import py_finding
from checks.py.rules_taint import _is_test_module, caller_text, dedupe_routes, pick_route, with_callers
from core.models import Finding
from core.paths import extract_path_param_names

RULE = "PY-AUTHZ-001"
OWNED, UNCLEAR, UNOWNED = "owned", "unclear", "unowned"
YES, MAYBE = "yes", "unclear"
USER, UNSURE, REQ, OBJ = vf.USER, vf.USER_UNSURE, vf.REQUEST, "obj"

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SAFE = frozenset({"GET", "HEAD", "OPTIONS"})
# Steps of a query chain whose arguments can narrow the rows to the user's own.
_CONDITION_STEPS = frozenset({
    "get", "filter", "filter_by", "where", "having", "get_or_404", "get_or_create", "update_or_create",
    "first_or_404", "one_or_404", "find_one", "get_item", "get_object_or_404", "get_list_or_404",
    "find_one_and_update", "find_one_and_delete",
})
# Attributes that lead from a user object back to every row of a model.
_UNSCOPING_ATTRS = frozenset({"query", "objects", "__class__", "_default_manager", "_base_manager", "model",
                              "db", "session"})
_BAD_LOOKUPS = frozenset({
    "gt", "gte", "lt", "lte", "ne", "isnull", "contains", "icontains", "startswith", "istartswith",
    "endswith", "iendswith", "range", "regex", "iregex", "year", "month", "day", "search",
})
_NOT_KEY_KW = frozenset({"default", "type", "timeout", "defaults", "description"})
# Calls on (or with) a loaded object that only read it.
_READ_CALLS = (vf._QUERY_METHODS | vf._SERIALIZERS | frozenset({
    "execute", "scalar", "scalars", "fetchone", "fetchall", "mappings", "isinstance", "len", "str",
    "int", "bool", "repr", "hasattr", "getattr", "type", "id", "get", "items", "keys", "values",
    "isoformat", "strftime", "lower", "upper", "strip", "split", "format",
})) - {"delete", "update"}
_WRITES = frozenset({"save", "delete", "commit", "update_item", "delete_item", "put_item"})
_ITEM_WRITES = frozenset({"update_item", "delete_item", "put_item"})
_ROLE_SEGMENTS = frozenset({"admin", "admins", "staff", "superuser", "role", "roles", "scope", "scopes"})
# A role or a flag that only some accounts have.
_PRIVILEGED = frozenset({"admin", "admins", "administrator", "administrators", "superuser", "superusers",
                         "superadmin", "staff"})
# Names that identify a user or a tenant: ownership is shown by these and by nothing else.
_IDENTITY_NAMES = frozenset({"id", "pk", "uuid", "guid", "sub", "uid", "oid", "tid", "userid", "username",
                             "email", "login", "emailaddress", "preferredusername", "useremail",
                             "primaryemail"})
_ID_WORDS = frozenset({"id", "ids", "uuid", "uuids"})
# Whose id `<word>_id` is, when it is the user's or their tenant's: the whole of what stands
# before `id`. Any other `_id` names something else, often shared or another person's.
_ID_OWNERS = frozenset({
    "user", "owner", "account", "customer", "member", "sub", "employee", "person", "profile", "userprofile",
    "principal", "authuser", "cognitoidentity", "public",
    "org", "organization", "organisation", "tenant", "company", "workspace", "team", "school", "business",
})
# A model whose rows are the user, their tenant, or (both, or `Membership`) the record joining
# the two: the words of its name, less those that only say it is a model or a table.
_USER_ROWS = frozenset({"user", "owner", "account", "customer", "member", "employee", "person", "profile",
                        "principal"})
_TENANT_ROWS = frozenset({"org", "organization", "organisation", "tenant", "company", "workspace", "team",
                          "school", "business"})
_ROW_WORDS = _USER_ROWS | _TENANT_ROWS | {"membership"}
_NAME_FILLER = frozenset({"model", "in", "db", "orm", "entity", "record", "data", "schema", "base", "app",
                          "custom", "my", "auth", "table", "collection", "prod", "dev", "staging", "test"})
# Lists of rows: a number as index picks one of them, not a field.
_ROW_LISTS = frozenset({"ids", "memberships", "teams", "accounts", "tenants", "orgs", "organizations",
                        "organisations", "companies", "workspaces"})
# What holds the user, their claims or their tenant: it may stand before an identifying field.
_IDENTITY_HOLDERS = frozenset({
    "self", "request", "g", "auth", "session", "token", "jwt", "claims", "payload", "identity", "profile",
    "userprofile", "me", "account", "accounts", "tenant", "tenants", "org", "orgs", "organization",
    "organizations", "organisation", "organisations", "company", "companies", "workspace", "workspaces", "team",
    "teams", "membership", "memberships", "context", "requestcontext", "authorizer", "event", "lambda",
})
_PERSON_WORDS = frozenset({"user", "principal", "identity", "currentuser", "authuser"})
# The whole of a field that holds the user; `last_viewed_user` is somebody else.
_SELF_NAMES = _PERSON_WORDS | {"dbuser", "jwtuser", "loggedinuser", "requestuser"}
# A name with one of these says what kind of user or object, or in what state: never whose.
_KIND_WORDS = frozenset({
    "role", "roles", "type", "types", "kind", "status", "state", "level", "tier", "plan", "scope", "scopes",
    "permission", "permissions", "perm", "perms", "active", "inactive", "region", "country", "language", "lang",
    "locale", "currency", "timezone", "group", "groups", "category", "rank", "flag", "enabled", "disabled",
    "verified",
})
_ROLE_FIELDS = frozenset({"role", "roles", "type", "kind", "level", "tier", "scope", "scopes", "group", "groups",
                          "permission", "permissions", "perm", "perms", "authorities", "privileges"})
_MAX_NAMES = 40  # names followed to find where one value came from
_SAME_VALUE = frozenset({"all", "distinct", "strip", "lower", "upper", "casefold", "encode", "decode", "dict",
                         "model_dump", "_get_current_object"})
_CONVERSIONS = frozenset({"hex", "int", "value"})
# Calls that give back the value they are given in another type.
_VALUE_CASTS = frozenset({"str", "int", "float", "bytes", "UUID", "ObjectId", "PydanticObjectId", "list", "set",
                          "tuple", "frozenset"})
# Methods that only narrow or pick from what the user already has: `user.memberships.filter(...)`.
_NARROWING = frozenset({"filter", "filter_by", "exclude", "order_by", "where", "first", "get"})
# Steps of a query on a model, after which the result is what the arguments ask for.
_LOOKUP_STEPS = frozenset({
    "get", "aget", "get_or_404", "get_or_none", "get_object_or_404", "get_or_create", "aget_or_create", "first",
    "afirst", "first_or_404", "one", "one_or_none", "one_or_404", "scalar", "scalar_one", "scalar_one_or_none",
    "scalars", "all", "unique", "filter", "filter_by", "where", "select", "query", "execute", "exec", "find_one",
    "get_item", "select_related", "prefetch_related", "only", "defer", "options", "join", "order_by", "limit",
    "objects", "subquery", "scalar_subquery",
})
_ITEM_LOOKUPS = frozenset({"find_one", "get_item"})  # document stores: there is no model class
_KEY_STEPS = frozenset({"get", "aget", "get_or_404", "get_object_or_404", "find_one"})
_ENTITY_STEPS = _KEY_STEPS | {"query", "select", "get_list_or_404", "one_or_404", "first_or_404", "scalars",
                              "scalar", "execute", "exec", "exists"}
_FILTER_STEPS = _CONDITION_STEPS | {"aget", "get_or_none", "aget_or_create", "objects", "query"}
_OTHER_ROWS = frozenset({"exclude", "union", "difference", "except_"})  # not what the arguments ask for
# Steps that say which columns come back.
_PROJECTIONS = frozenset({"values", "values_list", "with_entities", "query", "select"})
_IDENTITY_CALLS = vf._USER_CALLS | {"flask_jwt_extended.get_jwt", "django.contrib.auth.get_user"}
_USER_MODEL_BASES = frozenset({"django.contrib.auth.models.AbstractUser",
                               "django.contrib.auth.models.AbstractBaseUser",
                               "django.contrib.auth.base_user.AbstractBaseUser"})
# The whole of a role or flag that only the people who run the application have. An owner or a
# manager is one in their own tenant only, so neither is here.
_ADMIN_WORDS = frozenset(_PRIVILEGED | {"superadmins", "root", "sysadmin", "moderator", "moderators", "support"})
# A permission string without a dot or a colon that ends in one of these names a role.
_ROLE_NOUNS = frozenset({"owner", "manager", "supervisor", "admin", "administrator", "user", "member", "role"})
_VERBS = frozenset({"view", "add", "change", "delete", "edit", "manage", "create", "update", "read", "write",
                    "list", "access", "can"})
_PERMISSION_CALLS = frozenset({"has_perm", "has_perms", "has_permission", "has_permissions", "has_module_perms"})
_ROLE_CALLS = frozenset({"has_role", "has_roles", "has_any_role", "has_all_roles", "is_in_role", "in_role",
                         "in_group", "has_group"})
# What a name says when it holds the current user, and when it holds what the client sent instead.
_USER_WORDS = frozenset({"user", "principal", "account", "identity", "actor", "member", "me", "admin", "caller",
                         "viewer", "requester", "operator", "auth", "login"})
_BODY_WORDS = frozenset({"in", "input", "create", "update", "patch", "data", "body", "payload", "new", "request",
                         "schema", "form"})
_COMPARISONS = (ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot)
_PLAIN_PERMS = frozenset({
    "IsAuthenticated", "IsAdminUser", "AllowAny", "IsAuthenticatedOrReadOnly", "DjangoModelPermissions",
    "DjangoModelPermissionsOrAnonReadOnly", "TokenHasReadWriteScope", "HasAPIKey",
})
_IDENTITY_MODELS = frozenset({"user", "users", "account", "principal", "token", "session", "apikey", "key",
                              "credential", "member", "identity"})
_GUARDIAN_LOOKUPS = frozenset({"guardian.shortcuts.get_objects_for_user", "guardian.shortcuts.get_object_or_403",
                               "guardian.utils.get_object_or_403"})
# Calls that reach an item by key without the value flow recording a load.
_DYNAMO_KEYS = {"get_item": "Key", "update_item": "Key", "delete_item": "Key", "put_item": "Item"}
_EXECUTE = frozenset({"execute", "executemany"})
_PLACEHOLDER = re.compile(r"%s|\?|%\((\w+)\)s|(?<![:\w]):([A-Za-z_]\w*)")
# A key that is itself the proof: what a login, reset or verification form sends.
_LOGIN_KEYS = frozenset({"email", "username", "login", "password"})
_SECRET_KEYS = frozenset({"token", "code"})
_SECRET_QUALIFIERS = frozenset({"reset", "verify", "verification", "activation", "confirm", "confirmation",
                                "password", "email", "invite", "auth", "access", "refresh"})
# How far a value in a lookup key is from the client's own choice (`_from_credential`).
_NO, _RAW, _CLEAN = 0, 1, 2
_CASTS = frozenset({"int", "str", "UUID"})
# Steps that trim or re-encode a secret without making it name anyone else's.
_SECRET_STEPS = frozenset({"split", "rsplit", "partition", "replace", "removeprefix", "removesuffix", "strip",
                           "lstrip", "rstrip", "lower", "upper", "encode", "decode", "hexdigest", "digest",
                           "sha1", "sha256", "sha512", "blake2b", "new", "pbkdf2_hmac"})
_PRIMARY_KEYS = frozenset({"id", "pk", "sk"})
# `Key(...)` conditions only a sort key takes, and the parts of a condition written as a string.
_SORT_OPERATORS = frozenset({"begins_with", "between", "lt", "lte", "gt", "gte"})
_EXPRESSION_TOKEN = re.compile(r"[:#]?[\w.]+|<=|>=|<>|[=<>(),]")
# Item attributes that say whose it is, compared without case or underscores.
_OWNER_COLUMNS = frozenset({"owner", "ownerid", "user", "userid", "tenant", "tenantid", "accountid",
                            "createdby", "pk", "sk"})
# The columns of a DynamoDB key whose name says they hold the owner. `pk` and `sk` say nothing.
_OWNER_KEY_COLUMNS = (_OWNER_COLUMNS - {"pk", "sk"}) | {"customerid"}
# A call that does not come back when there is no such row.
_MUST_FIND = frozenset({"get_object_or_404", "get_list_or_404", "get_or_404", "first_or_404", "one_or_404",
                        "one", "scalar_one"})
# A call that returns None when there is no such row.
_MAY_FIND = frozenset({"first", "one_or_none", "scalar", "scalar_one_or_none"})
_EVENT_TRIGGERS = ("s3 event", "sns", "sqs", "eventbridge", "dynamodb stream", "schedule")
_HTTP_EVENT_KEYS = frozenset({"headers", "body", "queryStringParameters", "pathParameters", "requestContext",
                              "httpMethod", "rawPath"})


# -- AST helpers -------------------------------------------------------------------


class _Shape:
    """Parents and statement blocks of one function."""

    def __init__(self, fn: ast.AST):
        self.fn = fn
        self.parent: dict = {}
        self.block: dict = {}  # statement id -> (list of statements, index)
        for node in ast.walk(fn):
            for _name, value in ast.iter_fields(node):
                if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                    for i, st in enumerate(value):
                        self.block[id(st)] = (value, i)
            for child in ast.iter_child_nodes(node):
                self.parent[id(child)] = node

    def up(self, node):
        n = self.parent.get(id(node))
        while n is not None:
            yield n
            n = self.parent.get(id(n))

    def statement(self, node):
        if isinstance(node, ast.stmt):
            return node
        return next((n for n in self.up(node) if isinstance(n, ast.stmt)), None)

    def following(self, st) -> list:
        block, i = self.block.get(id(st), ([], 0))
        return block[i + 1:]

    def own(self, node) -> bool:
        """`node` is not inside a nested def or lambda."""
        for n in self.up(node):
            if n is self.fn:
                return True
            if isinstance(n, _FUNC + (ast.Lambda,)):
                return False
        return False

    @functools.cached_property
    def bindings(self) -> dict:
        """name -> its `_bindings_of`, for every name of the function, in one walk."""
        out: dict = {}
        for n in ast.walk(self.fn):
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        out.setdefault(t.id, []).append((n, n.value))
                        continue
                    for name in {x.id for x in ast.walk(t) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}:
                        out.setdefault(name, []).append((n, None))
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and isinstance(n.target, ast.Name):
                out.setdefault(n.target.id, []).append((n, None if isinstance(n, ast.AugAssign) else n.value))
        return out

    @functools.cached_property
    def changed(self) -> frozenset:
        """Names that hold more than what they were bound to: `name[k] = v`, `name.a = v`,
        `name.update(v)`."""
        out: set = set()
        for n in ast.walk(self.fn):
            if isinstance(n, (ast.Subscript, ast.Attribute)) and isinstance(n.ctx, (ast.Store, ast.Del)):
                out.add(dotted(n.value))
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in vf._MUTATORS:
                out.add(dotted(n.func.value))
        return frozenset(out)


def _shape(project: PyProject, fn: ast.AST) -> _Shape:
    cache = project.__dict__.setdefault("_shapes", {})
    hit = cache.get(id(fn))
    if hit is None or hit.fn is not fn:
        hit = cache[id(fn)] = _Shape(fn)
    return hit


def _segments(name: str) -> set:
    return {s.lower() for s in pyauth._NAME_SEGMENT.findall(name)}


def _privileged(name: str) -> bool:
    """The name of a role or flag says admin, superuser or staff (and not the opposite)."""
    words = _segments(name)
    return not words & {"non", "not", "no"} and bool((words | {"".join(
        s.lower() for s in pyauth._NAME_SEGMENT.findall(name))}) & _PRIVILEGED or {"super", "user"} <= words)


def _names_only_privileged(node) -> bool:
    """A literal, a container of literals or an enum member, every one of which names a privileged role."""
    values = node.elts if isinstance(node, (ast.Tuple, ast.List, ast.Set)) else [node]
    names = [v.value if isinstance(v, ast.Constant) else
             v.attr if isinstance(v, ast.Attribute) and v.attr.isupper() else None for v in values]
    return bool(names) and all(isinstance(n, str) and _privileged(n) for n in names)


def _words(name: str) -> list:
    """The words of a field, key or function name; of `custom:tenant_id`, the part after the prefix."""
    return [w.lower() for w in pyauth._NAME_SEGMENT.findall(re.split(r"[:/]", name)[-1])]


def _plain_name(name: str) -> bool:
    """A name that does not say a kind or a state: it may hold the user."""
    words = _words(name)
    return bool(words) and (words[-1] in _PERSON_WORDS or not set(words) & _KIND_WORDS)


def _identity_field(name: str, relation: bool = False) -> bool:
    """A field, key or method of the user that identifies the user or their tenant. `relation` is a
    collection the object itself is looked for in, which any plainly named one of the user's is."""
    words = _words(name)
    if words[:1] in (["get"], ["current"]) and len(words) > 1:
        words = words[1:]
    if words[-1:] == ["set"] and len(words) > 1:  # `team_set`
        words = words[:-1]
    if not words:
        return False
    if "".join(words) in _IDENTITY_NAMES | _SELF_NAMES:
        return True
    if set(words) & _KIND_WORDS:
        return False
    if not relation and len(words) > 1 and words[-1] in _ID_WORDS:
        return "".join(words[:-1]) in _ID_OWNERS
    return relation or words[-1] in _IDENTITY_HOLDERS


def _privilege_name(words: list) -> bool:
    """The whole name, less `is_` / `has_` / `role_` before it or `_role` / `_user` after it."""
    if words[:1] in (["is"], ["has"], ["role"]):
        words = words[1:]
    tail = words[:-1] if words[-1:] in (["role"], ["user"]) else words
    return "".join(words) in _ADMIN_WORDS or "".join(tail) in _ADMIN_WORDS


def _privilege_flag(name: str) -> bool:
    """A flag or method whose truth only a privileged account has."""
    return _privilege_name(_words(name))


def _privilege_word(value: str) -> bool:
    return _privilege_name([w.lower() for w in pyauth._NAME_SEGMENT.findall(value)])


def _one_to_one_records(project: PyProject) -> frozenset:
    """What the user model calls the records that belong to one user alone: the reverse name of
    every `OneToOneField` of the project that points at it."""
    hit = project.__dict__.get("_one_to_one")
    if hit is not None:
        return hit
    classes = [sym for mod in project.iter_modules() for sym in project.symbols(mod.name).values()
               if sym.kind == "class"]

    def qualified(module: str, node) -> str:
        name = dotted(node)
        return project.qualify(module, name) if name else ""

    custom = {sym.qualname.rpartition(".")[2] for sym in classes
              if any(qualified(c.module, b) in _USER_MODEL_BASES
                     for c in [sym, *class_bases(project, sym)] for b in c.node.bases)}

    def is_user_model(module: str, node) -> bool:
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str) and (
                node.value.lower() == "auth.user" or node.value.rpartition(".")[2] in custom)
        if isinstance(node, ast.Call):
            return _leaf(node) == "get_user_model"
        if dotted(node).endswith("AUTH_USER_MODEL") \
                or qualified(module, node) == "django.contrib.auth.models.User":
            return True
        sym = project.resolve(module, dotted(node)) if dotted(node) else None
        if sym is None:
            return False
        if sym.kind == "class":
            return sym.qualname.rpartition(".")[2] in custom
        value = getattr(sym.node, "value", None)
        return isinstance(value, ast.Call) and _leaf(value) == "get_user_model"

    found, records = set(), set()
    for sym in classes:
        for st in sym.node.body:
            call = getattr(st, "value", None)
            if not (isinstance(st, (ast.Assign, ast.AnnAssign)) and isinstance(call, ast.Call)
                    and _leaf(call) == "OneToOneField"):
                continue
            kw = {k.arg: k.value for k in call.keywords}
            to = call.args[0] if call.args else kw.get("to")
            if to is None or not is_user_model(sym.module, to):
                continue
            related = kw.get("related_name")
            name = sym.qualname.rpartition(".")[2].lower() if related is None \
                else related.value if isinstance(related, ast.Constant) else ""
            records.add(sym.qualname.rpartition(".")[2])
            if isinstance(name, str) and name.isidentifier():
                found.add(name)
    hit = project.__dict__["_one_to_one"] = frozenset(found)
    project.__dict__["_user_rows"] = (frozenset(custom), frozenset(records))
    return hit


def _row_kind(project: PyProject, name: str) -> str:
    """"user", "tenant" or "member" (a record of one user) for a model or table; "" for any other."""
    _one_to_one_records(project)
    custom, records = project.__dict__["_user_rows"]
    words = set()
    for w in _words(name):
        words.add(next((k for k in (w, w[:-1], w[:-2], w[:-3] + "y") if k in _ROW_WORDS), w))
    words -= _NAME_FILLER
    if words & _KIND_WORDS:
        return ""
    if name in custom or words and words <= _USER_ROWS:
        return "user"
    if words and words <= _TENANT_ROWS:
        return "tenant"
    return "member" if name in records or words and words <= _ROW_WORDS else ""


def _column_holds_user(path: list, kind: str) -> bool:
    """A column (`a__b` as a path) that, on a row of this kind, can hold the user or their tenant."""
    if path[-1:] in (["exact"], ["iexact"], ["in"]):
        path = path[:-1]
    if not kind or not path or set(path) & _BAD_LOOKUPS:
        return False
    if len(path) == 1 and path[0].strip("_") in _PRIMARY_KEYS:
        return kind == "user"
    return kind == "tenant" or all(_identity_field(step) for step in path)


def _unpacked(st: ast.Assign, name: str):
    """What an unpacking assignment gives `name`: the matching element, or all of what is unpacked."""
    for target in st.targets:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(st.value, (ast.Tuple, ast.List)) \
                and len(target.elts) == len(st.value.elts):
            for t, v in zip(target.elts, st.value.elts):
                if isinstance(t, ast.Name) and t.id == name:
                    return v
    return st.value


def _walk_all(nodes) -> set:
    return {id(n) for root in nodes for n in ast.walk(root)}


def _leaf(call: ast.Call) -> str:
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")


def _strip_await(node):
    return node.value if isinstance(node, ast.Await) else node


def _bindings_of(shape: _Shape, name: str) -> list:
    """(statement, value) for every plain binding of `name`; None for any other kind of binding."""
    return list(shape.bindings.get(name, ()))


class _Query:
    """What `_read_query` finds in a query chain."""

    def __init__(self):
        self.models: list = []      # named in `query(...)`, `select(...)`, `get(Model, key)`
        self.base: list = []        # the model the chain starts at
        self.inner: list = []       # of the statements it is built from
        self.sources: list = []     # those statements
        self.conditions: list = []  # (step, argument)
        self.keywords: list = []    # (step, keyword argument)
        self.bad = self.joined = False

    def rows(self) -> list:
        return self.models or self.base or self.inner


# -- evidence contexts -------------------------------------------------------------


class _Ctx:
    """One function body in which ownership evidence is read. `marks(node)` returns a set of
    OBJ (carries the loaded object), USER, UNSURE and REQ."""

    def __init__(self, project: PyProject, module: str, fn: ast.AST, unsafe_only: bool):
        self.project, self.module, self.fn = project, module, fn
        self.shape = _shape(project, fn)
        self.unsafe_only = unsafe_only  # the route only has mutating methods
        self.gate_nodes: set = set()    # nodes that are part of a check, not uses of the object
        self._regions = None
        self.run = None

    def marks(self, node) -> frozenset:
        raise NotImplementedError

    # -- what a value says about who the user is ---------------------------------

    def identifies(self, node, relation: bool = False) -> bool:
        """`node`, a value of the user's, names the user or their tenant, so that what equals it is
        theirs. A role, a state or any other field of the user is shared with other users."""
        return self._decided(self._identifies(node, relation, set()))

    def admits(self, node, holds: bool) -> bool:
        """`node` evaluating to `holds` shows a privilege that only some accounts have."""
        return self._decided(self._admits(node, holds, set()))

    def _decided(self, shown: bool) -> bool:
        if shown or self.run is None:
            return shown
        self.run.refused = True
        return self.run.lenient  # see `_Run.ownership`

    def _literal_key(self, node) -> str:
        """The string a key or attribute name is written as, directly or through a constant."""
        value = node
        if not isinstance(value, ast.Constant) and dotted(value):
            sym = self.project.resolve(self.module, dotted(value))
            if sym is not None and sym.kind == "assign":
                value = getattr(sym.node, "value", None)
        return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else ""

    def _parameter(self, name: str) -> list:
        """(context, value) for what fills a parameter, where that can be followed."""
        return []

    def _identifies(self, node, relation: bool, seen: set) -> bool:
        def same(*values) -> bool:
            return all(self._identifies(v, relation, seen) for v in values)

        def holder(value) -> bool:  # `relation` None: a record is wanted, so a mapping entry will do
            return self._identifies(value, None, seen)

        node = _strip_await(node)
        if relation is None and self._is_entry(node, seen):
            return True
        if isinstance(node, ast.Constant) or self._constant_name(node):
            return True
        if isinstance(node, ast.Name):
            return self._name_identifies(node.id, relation, seen)
        if isinstance(node, ast.Attribute):
            if node.attr in _CONVERSIONS:
                return same(node.value)
            return self._step(node.attr, node.value, relation) and holder(node.value)
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int):
                return self._is_row_list(node.value, set()) and same(node.value)
            key = self._literal_key(node.slice)
            if key in ("Item", "Items") and self._is_item_result(node.value):
                return same(node.value)  # the row itself
            return _identity_field(key, relation) and holder(node.value)
        if isinstance(node, ast.Dict):
            keys = [self._literal_key(k) if k is not None else "" for k in node.keys]
            return all(keys) and self._holds(list(zip(keys, node.values)), [], seen)
        if isinstance(node, (ast.NamedExpr, ast.Starred)):
            return same(node.value)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return same(*node.elts)
        if isinstance(node, ast.BoolOp):
            return same(*node.values)
        if isinstance(node, ast.IfExp):
            return same(node.body, node.orelse)
        if isinstance(node, ast.BinOp):
            text = isinstance(node.left, ast.JoinedStr) \
                or isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)
            return (isinstance(node.op, ast.Add) or isinstance(node.op, ast.Mod) and text) \
                and same(node.left, node.right)
        if isinstance(node, ast.JoinedStr):
            return same(*(v.value for v in node.values if isinstance(v, ast.FormattedValue)))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return same(node.elt)
        if isinstance(node, ast.Call):
            return self._call_identifies(node, relation, seen)
        return False

    def _step(self, name: str, value, relation: bool = False) -> bool:
        """`value.name` is a field that identifies, or the one record that is the user's alone."""
        return _identity_field(name, relation) \
            or name in _one_to_one_records(self.project) and self._is_user_itself(value)

    def _is_user_itself(self, node, depth: int = 0) -> bool:
        """The signed-in user as a whole, not something read from them."""
        node = _strip_await(node)
        if depth > 5 or not self.is_user(node):
            return False
        if isinstance(node, ast.Name):
            got = [(self, v) for v in self._values(node.id) if v is not None] + self._parameter(node.id)
            return all(ctx._is_user_itself(v, depth + 1) if v is not None else ctx._returns_whole() for ctx, v in got)
        if isinstance(node, ast.Attribute):
            return "".join(_words(node.attr)) in _SELF_NAMES and not self.is_user(node.value)
        if not isinstance(node, ast.Call):
            return False
        method = node.func if isinstance(node.func, ast.Attribute) else None
        if _leaf(node) == "_get_current_object" and method:
            return self._is_user_itself(method.value, depth + 1)
        name = dotted(node.func)
        if method and self.is_user(method.value) \
                or name and self.project.qualify(self.module, name).startswith("flask_jwt_extended.get_jwt"):
            return False
        return all(_row_kind(self.project, m) == "user" for m in self._read_query(node, set()).rows())

    def _returns_whole(self) -> bool:
        """A dependency that returns no field or relation of what it loaded."""
        values = [n.value for n in ast.walk(self.fn) if isinstance(n, ast.Return) and self.shape.own(n)]
        values += [v for r in values if isinstance(r, ast.Name) for v in self._values(r.id)]
        return not any(isinstance(v, (ast.Attribute, ast.Subscript)) for v in values)

    def _is_row_list(self, node, followed: set) -> bool:
        """A lookup result or a list, of which a number picks one element."""
        node = _strip_await(node)
        if isinstance(node, ast.Name):
            values = [v for _s, v in _bindings_of(self.shape, node.id)]
            if node.id in followed or not values:
                return False
            followed.add(node.id)
            return all(v is not None and self._is_row_list(v, followed) for v in values)
        if isinstance(node, ast.Attribute):
            return bool(set(_words(node.attr)[-1:]) & _ROW_LISTS)
        if isinstance(node, ast.Call):
            return _leaf(node) in _LOOKUP_STEPS | {"values_list", "list", "sorted"}
        if isinstance(node, ast.Subscript):
            return self._literal_key(node.slice) == "Items"
        return isinstance(node, (ast.List, ast.Tuple, ast.ListComp, ast.GeneratorExp))

    def _is_item_result(self, node) -> bool:
        """What `get_item` or `query` of a DynamoDB table returns."""
        node = _strip_await(node)
        if isinstance(node, ast.Name):
            values = [_strip_await(v) for _s, v in _bindings_of(self.shape, node.id)]
            return bool(values) and all(isinstance(v, ast.Call) and _leaf(v) in ("get_item", "query")
                                        for v in values)
        return isinstance(node, ast.Call) and _leaf(node) in ("get_item", "query")

    def _is_entry(self, node, seen: set) -> bool:
        """An entry of a mapping under a key that identifies the user: their record, not a value."""
        base = key = None
        if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Constant) \
                and not self._literal_key(node.slice):
            base, key = node.value, node.slice
        elif isinstance(node, ast.Call) and _leaf(node) == "get" and isinstance(node.func, ast.Attribute) \
                and len(node.args) == 1 and not node.keywords and not self._literal_key(node.args[0]) \
                and self._is_mapping(node.func.value, set()):  # not the `get` of a repository
            base, key = node.func.value, node.args[0]
        if not isinstance(base, (ast.Name, ast.Attribute)) or self.is_user(base) or not self._carries(key):
            return False
        sources = [base] + ([v for v in self._values(base.id) if v is not None]
                            if isinstance(base, ast.Name) else [])
        if any(self._model_names(n) for source in sources for n in ast.walk(source)
               if isinstance(n, (ast.Name, ast.Attribute))):
            return False  # a query on a model, not a mapping
        return self._identifies(key, False, seen)

    def _is_mapping(self, node, followed: set) -> bool:
        """A dict: written as one, or a name that only dicts fill."""
        if isinstance(node, ast.Call):
            return _leaf(node) == "dict"
        if not isinstance(node, ast.Name) or (id(self.fn), node.id) in followed:
            return isinstance(node, (ast.Dict, ast.DictComp))
        followed.add((id(self.fn), node.id))
        got = [(self, v) for _s, v in _bindings_of(self.shape, node.id)] or self._parameter(node.id)
        if not got:
            sym = self.project.resolve(self.module, node.id)
            got = [(self, getattr(sym.node, "value", None))] if sym is not None and sym.kind == "assign" else []
        return bool(got) and all(v is not None and ctx._is_mapping(v, followed) for ctx, v in got)

    def _carries(self, node) -> bool:
        return any(self.marks(n) & {USER, UNSURE} for n in ast.walk(node)
                   if isinstance(n, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)))

    def _holds(self, named: list, positional: list, seen: set) -> bool:
        """A dict or object built here: what is read back from it under an identifying name is one
        of the values stored under such a name, so each of those has to identify."""
        held = [v for k, v in named if _identity_field(k)]
        return bool(held or positional) and all(self._identifies(v, False, seen) for v in held) \
            and all(self._identifies(v, None, seen) for v in positional)

    def _call_identifies(self, call: ast.Call, relation: bool, seen: set) -> bool:
        """A call identifies when it is read and every return does, when it is an identity function,
        or a cast or a model lookup of what identifies. Its name alone says nothing."""
        f, leaf = call.func, _leaf(call)
        method = isinstance(f, ast.Attribute)
        given = [*call.args, *(k.value for k in call.keywords)]
        kids = [k for k in self.helper(call) if getattr(k.fn, "name", "") != "__init__"]
        if kids:
            return all(k._returns_identify(relation, seen) for k in kids)
        if leaf in ("values_list", "values") and method:
            return all(_identity_field(self._literal_key(a)) for a in call.args) \
                and self._identifies(f.value, False, seen)
        if leaf == "get" and method and call.args and self._literal_key(call.args[0]):
            key = self._literal_key(call.args[0])
            if key in ("Item", "Items") and self._is_item_result(f.value):
                return self._identifies(f.value, relation, seen)
            return _identity_field(key, relation) and self._identifies(f.value, None, seen)
        if leaf == "getattr" and len(call.args) > 1:
            name = self._literal_key(call.args[1])
            return self._step(name, call.args[0], relation) and self._identifies(call.args[0], None, seen)
        name = dotted(f)
        qualified = self.project.qualify(self.module, name) if name else ""
        if qualified in _IDENTITY_CALLS or not pyauth._is_unverified(call) \
                and (pyauth._VERIFY_LEAF.match(leaf) or qualified in pyauth._VERIFY_QUALIFIED):
            # a verifier given a field of the user is judged by that field
            return all(self._identifies(a, False, seen) for a in given
                       if isinstance(a, ast.Attribute) and self.is_user(a.value))
        if method and leaf in _SAME_VALUE:
            return self._identifies(f.value, relation, seen)
        if leaf in _VALUE_CASTS or leaf == "format" and method and isinstance(f.value, ast.Constant):
            return bool(given) and all(self._identifies(a, relation, seen) for a in given)
        # `user.get(x)` reads whatever field `x` names; only a collection of the user's is narrowed
        narrows = method and leaf in _NARROWING and isinstance(f.value, (ast.Attribute, ast.Call)) \
            and "".join(_words(getattr(f.value, "attr", ""))) not in _SELF_NAMES \
            and not (leaf == "get" and call.args)
        if method and (narrows or _identity_field(leaf, relation)) and self.is_user(f.value) \
                and self._identifies(f.value, False, seen):
            return True  # a method of the user, or of something of theirs
        if leaf == "dict" and not method or self._is_model_name(f):
            return self._holds([(k.arg, k.value) for k in call.keywords if k.arg],
                               [*(a for a in call.args if not self._is_user_itself(a)),  # says nothing
                                *(k.value for k in call.keywords if not k.arg)], seen)
        return leaf in _LOOKUP_STEPS and self._lookup_identifies(call, seen)

    def _is_model_name(self, node) -> bool:
        return bool(self._model_names(node))

    def _model_names(self, node, depth: int = 0) -> list:
        """The models `node` stands for: a class (by the rule of `valueflow._is_model`),
        `get_user_model()`, `cls` in its class, or a parameter that every read call fills with one."""
        if isinstance(node, ast.Call):
            return ["User"] if _leaf(node) == "get_user_model" else []
        name = dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
        if not name or depth > 3:
            return []
        head = name.split(".")[0]
        args = getattr(self.fn, "args", None)
        params = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs] if args else []
        if name == "cls" and params[:1] == ["cls"]:
            return [s.qualname.rpartition(".")[2] for s in self.project.symbols(self.module).values()
                    if s.kind == "class" and self.fn in s.node.body]
        if head == "self" or _bindings_of(self.shape, head):
            return []
        if head in params:
            got = [ctx._model_names(v, depth + 1) if v is not None else []
                   for ctx, v in (self._parameter(head) if head == name else [])]
            return [n for names in got for n in names] if all(got) else []
        sym = self.project.resolve(self.module, name)
        if sym is not None:
            value = getattr(sym.node, "value", None)
            if sym.kind == "class":
                return [sym.qualname.rpartition(".")[2]]
            return ["User"] if isinstance(value, ast.Call) and _leaf(value) == "get_user_model" else []
        leaf = name.rpartition(".")[2]
        return [leaf] if leaf[:1].isupper() and not leaf.isupper() else []

    def _table_names(self, node, followed: set) -> list:
        """The name of the table or collection a document lookup is made on, where it is written."""
        node = _strip_await(node)
        if isinstance(node, ast.Call):
            node = node.args[0] if _leaf(node) in ("Table", "get_collection", "Collection") and node.args else None
            return [self._literal_key(node)] if node is not None and self._literal_key(node) else []
        if isinstance(node, ast.Attribute):
            return [node.attr]
        if isinstance(node, ast.Subscript):
            return [self._literal_key(node.slice)] if self._literal_key(node.slice) else []
        if not isinstance(node, ast.Name) or node.id in followed:
            return []
        followed.add(node.id)
        values = [v for _s, v in _bindings_of(self.shape, node.id)]
        if not values:
            sym = self.project.resolve(self.module, node.id)
            values = [getattr(sym.node, "value", None)] if sym is not None and sym.kind == "assign" else []
        got = [self._table_names(v, followed) if v is not None else [] for v in values]
        return [n for names in got for n in names] if all(got) else []

    def _whole_or_identity(self, node) -> bool:
        """What a query is asked to give back: whole rows, or an identifying column."""
        if isinstance(node, ast.Constant):
            return not isinstance(node.value, str) or _identity_field(node.value)
        if isinstance(node, ast.Attribute) and self._is_model_name(node.value) and not self._is_model_name(node):
            return _identity_field(node.attr)
        if isinstance(node, ast.Call):  # `func.lower(User.role)`, `User.role.label("r")`
            return all(self._whole_or_identity(n) for n in ast.walk(node) if isinstance(n, ast.Attribute)
                       and self._is_model_name(n.value))
        return True

    def _read_query(self, node, followed: set) -> "_Query":
        """A query chain, and the locals it is built from: whose rows, under which conditions."""
        q = _Query()
        node = _strip_await(node)
        while isinstance(node, (ast.Call, ast.Attribute, ast.Subscript, ast.Await)) \
                and not self._model_names(node):
            if not isinstance(node, ast.Call):
                node = node.value
                continue
            leaf, rest = _leaf(node), list(node.args)
            if leaf in _OTHER_ROWS or leaf in _PROJECTIONS \
                    and not all(self._whole_or_identity(a) for a in node.args):
                q.bad = True
            q.joined |= leaf in ("join", "outerjoin")
            if leaf in _ENTITY_STEPS:
                for a in node.args if leaf in ("query", "select") else node.args[:1]:
                    named = self._model_names(a.value if isinstance(a, ast.Attribute) else a)
                    if named:
                        q.models += named
                    elif isinstance(a, ast.Name) or isinstance(a, ast.Call) and _leaf(a) not in _VALUE_CASTS \
                            and (isinstance(a.func, ast.Attribute) or _leaf(a) in ("select", "query")):
                        inner = self._read_query(a, followed)
                        if not inner.rows():
                            continue
                        q.inner += inner.rows()
                        q.sources.append(a)
                    else:
                        continue
                    rest.remove(a)
            if leaf in _FILTER_STEPS:
                q.conditions += [(leaf, a) for a in (rest[:1] if leaf.startswith("find_one") else rest)]
                q.keywords += [(leaf, k) for k in node.keywords]
            node = node.func
        q.base = self._model_names(node)
        if not q.base and isinstance(node, ast.Name) and node.id not in followed and len(followed) < 8:
            followed.add(node.id)
            values = [_strip_await(v) for _s, v in _bindings_of(self.shape, node.id) if v is not None]
            if values and all(isinstance(v, ast.Call) or self.is_user(v) for v in values) \
                    and not self._is_user_itself(node):
                q.sources.append(node)  # `result = db.execute(select(User)...); result.scalar_one()`
            for v in values:
                q.inner += self._read_query(v, followed).rows()
        return q

    def _column(self, node) -> Optional[tuple]:
        """(models, column path) of what a condition matches: `User.id`, `Key("id")`."""
        if isinstance(node, ast.Call):
            if dotted(node.func) in ("func.lower", "func.upper", "db.func.lower", "db.func.upper") and node.args:
                return self._column(node.args[0])
            key = self._literal_key(node.args[0]) if _leaf(node) in ("Key", "Attr") and node.args else ""
            return ([], [key]) if key else None
        path: list = []
        while isinstance(node, ast.Attribute):
            path.insert(0, node.attr)
            node = node.value
            names = self._model_names(node)
            if names:
                return names, path[1:] if path[:1] == ["c"] else path
        return None

    def _lookup_identifies(self, call: ast.Call, seen: set) -> bool:
        """The rows of a query are the user's: they are of a model that is the user, their tenant
        or a record of theirs, and one condition joined by "and" matches such a column against
        what identifies the user. `or` needs that of every branch. What cannot be read fails."""
        leaf, f = _leaf(call), call.func
        item = isinstance(f, ast.Attribute) and (
            leaf in _ITEM_LOOKUPS or leaf == "query" and any(k.arg == "KeyConditionExpression"
                                                             for k in call.keywords))
        q = self._read_query(call, set())
        rows = q.rows()
        if item:
            table = [self._literal_key(k.value) for k in call.keywords if k.arg == "TableName"]
            rows = table or self._model_names(f.value) or self._table_names(f.value, set())
        kinds = {_row_kind(self.project, r) for r in rows}
        if q.bad or "" in kinds:
            return False
        if any(self._identifies(s, False, seen) for s in q.sources):
            return True
        if not rows:
            return False
        kind = "user" if "user" in kinds else sorted(kinds)[0]
        carried = any(self._carries(v) for v in [*q.sources, *(a for _s, a in q.conditions),
                                                 *(k.value for _s, k in q.keywords)])

        def pair(path: list, value, on: str) -> bool:
            if isinstance(value, ast.Dict) and len(value.keys) == 1 \
                    and self._literal_key(value.keys[0]) in ("$in", "$eq", "S", "N"):
                value = value.values[0]
            # where nothing is seen to carry the user, a value that comes from a name is judged
            if not (self._carries(value) if carried else not self._constant_name(value) and any(
                    isinstance(n, ast.Name) and not self._is_model_name(n) for n in ast.walk(value))):
                return False
            return _column_holds_user(path, on) and self._identifies(value, False, seen)

        def matched(column: tuple, value, inner: bool) -> bool:
            models, path = column
            if not models:
                return pair(path, value, kind)
            # a column of a joined model does not say whose a returned user is
            if kind == "user" and not inner and not set(models) <= set(rows):
                return False
            return all(pair(path, value, _row_kind(self.project, m)) for m in models)

        def holds(node, inner: bool = False) -> bool:
            if isinstance(node, ast.Compare):
                if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.Is, ast.In)):
                    return False
                a, b = node.left, node.comparators[0]
                return any(column is not None and matched(column, value, inner)
                           for column, value in ((self._column(a), b), (self._column(b), a)))
            if isinstance(node, ast.BinOp):
                if isinstance(node.op, ast.BitAnd):
                    return holds(node.left, inner) or holds(node.right, inner)
                return isinstance(node.op, ast.BitOr) and holds(node.left, inner) and holds(node.right, inner)
            if isinstance(node, ast.Dict):  # a document filter or key
                entries = [(self._literal_key(k) if k is not None else "", v)
                           for k, v in zip(node.keys, node.values)]
                return any(
                    isinstance(v, ast.List) and bool(v.elts) and (all if k == "$or" else any)(
                        holds(x, inner) for x in v.elts) if k in ("$or", "$and")
                    else pair(k.split("."), v, kind) for k, v in entries if k)
            if not isinstance(node, ast.Call):
                return False
            name = _leaf(node)
            if name in ("and_", "Q"):
                return any(holds(a, inner) for a in node.args) \
                    or any(k.arg and pair(k.arg.split("__"), k.value, kind) for k in node.keywords)
            if name == "or_":
                return bool(node.args) and all(holds(a, inner) for a in node.args)
            column = self._column(node.func.value) if isinstance(node.func, ast.Attribute) else None
            if column is None:
                return False
            if name in ("any", "has"):  # the relationship, then what is asked of its rows
                models, path = column
                if not all(_column_holds_user(path, _row_kind(self.project, m)) for m in models):
                    return False
                return any(holds(a, True) for a in node.args) \
                    or any(k.arg and pair([*path, k.arg], k.value, kind) for k in node.keywords)
            if len(node.args) != 1 or name not in ("in_", "eq", "contains") \
                    or name == "contains" and not self._is_user_itself(node.args[0]):
                return False
            return matched(column, node.args[0], inner)

        def positional(step: str, node) -> bool:
            if step in _KEY_STEPS and not isinstance(node, (ast.Dict, ast.Compare, ast.BinOp)) \
                    and not (isinstance(node, ast.Call) and _leaf(node) in ("Q", "and_", "or_")):
                return pair(["id"], node, kind)
            return holds(node)

        def keyword(step: str, k: ast.keyword) -> bool:
            if k.arg in ("Key", "KeyConditionExpression", "filter"):
                return holds(k.value)
            if k.arg is None or k.arg in _NOT_KEY_KW or item or q.joined and kind == "user":
                return False
            return pair(k.arg.split("__"), k.value, kind)

        return any(positional(s, a) for s, a in q.conditions) or any(keyword(s, k) for s, k in q.keywords)

    def _returns_identify(self, relation: bool, seen: set) -> bool:
        key = (id(self.fn), None, relation)
        if key in seen:  # see `_name_identifies`
            return True
        seen.add(key)
        values = [n.value for n in ast.walk(self.fn) if isinstance(n, (ast.Return, ast.Yield))
                  and self.shape.own(n) and n.value is not None and not isinstance(n.value, ast.Constant)]
        return all(self._identifies(v, relation, seen) for v in values)

    def _name_identifies(self, name: str, relation: bool, seen: set) -> bool:
        # A name is read once. Every rule here needs all of its parts to identify, so one met again
        # (`uid = str(uid)`, a name used twice) is answered True: its own reading decides.
        key = (id(self.fn), name, relation)
        if key in seen:
            return True
        if len(seen) > _MAX_NAMES:
            return False
        seen.add(key)
        args = getattr(self.fn, "args", None)
        param = args is not None and name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
        got: list = []
        plain = False  # some value of it cannot be read
        for st, value in _bindings_of(self.shape, name):
            if value is None and isinstance(st, ast.Assign):  # `a, b = x, y`, or unpacked from one value
                value = _unpacked(st, name)
            if value is None:
                plain = True
            elif not isinstance(value, ast.Constant):
                got.append((self, value))
        if param:
            filled = self._parameter(name)
            got += filled
            plain = plain or not filled
        elif not got:
            loops = [n.iter for n in ast.walk(self.fn)
                     if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension))
                     and any(isinstance(t, ast.Name) and t.id == name for t in ast.walk(n.target))]
            got = [(self, v) for v in loops]
            plain = not loops
        if plain and not _plain_name(name):
            return False
        return all(ctx._identifies(v, relation, seen) if v is not None else ctx._returns_identify(relation, seen)
                   for ctx, v in got)

    def _admits(self, node, holds: bool, seen: set) -> bool:
        node = _strip_await(node)
        if isinstance(node, ast.NamedExpr):
            node = node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return self._admits(node.operand, not holds, seen)
        if isinstance(node, ast.BoolOp):
            # where all operands hold, one that shows it is enough; where one of them does, each must
            every = isinstance(node.op, ast.And) == holds
            return (any if every else all)(self._admits(v, holds, seen) for v in node.values)
        if isinstance(node, ast.Name):
            binds = _bindings_of(self.shape, node.id)
            if len(binds) == 1 and isinstance(binds[0][1], (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call,
                                                           ast.Attribute)) \
                    and node.id not in seen and len(seen) < 8:
                return self._admits(binds[0][1], holds, seen | {node.id})
            return holds and _privilege_flag(node.id)
        if isinstance(node, ast.Attribute):
            return holds and _privilege_flag(node.attr)
        if isinstance(node, ast.Subscript):
            return holds and _privilege_flag(self._literal_key(node.slice))
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1 or not isinstance(node.ops[0], _COMPARISONS):
                return False
            if isinstance(node.ops[0], (ast.NotEq, ast.IsNot, ast.NotIn)):
                holds = not holds
            sides = (node.left, node.comparators[0])
            for flag, value in (sides, sides[::-1]):
                if isinstance(value, ast.Constant) and isinstance(value.value, (bool, int)):
                    return self._admits(flag, holds == bool(value.value), seen)
            return holds and any(self._role_field(flag) and self._privileged_value(value, seen)
                                 for flag, value in (sides, sides[::-1]))
        if isinstance(node, ast.Call):
            return self._call_admits(node, holds, seen)
        return False

    def _call_admits(self, call: ast.Call, holds: bool, seen: set) -> bool:
        leaf = _leaf(call)
        given = [*call.args, *(k.value for k in call.keywords)]
        if leaf == "bool" and len(call.args) == 1:
            return self._admits(call.args[0], holds, seen)
        if not holds:
            return False
        if leaf in _PERMISSION_CALLS:
            return all(self._shows_permission(a) for a in given)
        if leaf in _ROLE_CALLS:
            return bool(given) and all(self._privileged_value(a, seen) for a in given)
        if leaf == "getattr" and len(call.args) > 1:
            return _privilege_flag(self._literal_key(call.args[1]))
        if leaf == "get" and call.args and self._literal_key(call.args[0]):
            return _privilege_flag(self._literal_key(call.args[0]))
        if leaf == "exists":  # `groups.filter(name='admin').exists()`
            named = [a for c in ast.walk(call) if isinstance(c, ast.Call)
                     for a in [*c.args, *(k.value for k in c.keywords)]]
            return bool(named) and self._role_field(call) and all(self._privileged_value(a, seen) for a in named)
        if _privilege_flag(leaf):
            return True
        kids = self.helper(call)
        return bool(kids) and all(k._returns_admit(seen) for k in kids)

    def _shows_permission(self, node) -> bool:
        """An argument of a permission call: not a bare role that is no privilege, nor a
        permission over one's own things. A value that cannot be read is left alone."""
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return all(self._shows_permission(e) for e in node.elts)
        text = self._literal_key(node)
        name = dotted(node)
        if not text and name:
            head, _, attr = name.rpartition(".")
            cls = self.project.resolve(self.module, head) if head else None
            if cls is not None and cls.kind == "class":
                text = next((st.value.value for st in cls.node.body
                             if isinstance(st, ast.Assign) and isinstance(st.value, ast.Constant)
                             and isinstance(st.value.value, str)
                             and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets)), attr)
            elif head and attr.isupper():
                text = attr
        if not text:
            return True
        words = [w.lower() for w in pyauth._NAME_SEGMENT.findall(text)]
        if not words or {"own", "self"} & set(words):
            return False
        if _privilege_word(text) or "." in text or ":" in text:
            return True
        return len(words) > 1 and (words[0] in _VERBS or words[-1].rstrip("s") not in _ROLE_NOUNS)

    def _returns_admit(self, seen: set) -> bool:
        if id(self.fn) in seen:
            return False
        values = [n.value for n in ast.walk(self.fn)
                  if isinstance(n, ast.Return) and self.shape.own(n) and n.value is not None
                  and not (isinstance(n.value, ast.Constant) and not n.value.value)]
        return bool(values) and all(self._admits(v, True, seen | {id(self.fn)}) for v in values)

    def _role_field(self, node) -> bool:
        """`node` reads a role, group or scope of someone."""
        if self._constant_name(node):
            return False
        names = [n.attr if isinstance(n, ast.Attribute) else n.id if isinstance(n, ast.Name) else
                 n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else ""
                 for n in ast.walk(node)]
        return any(set(_words(name)) & _ROLE_FIELDS for name in names)

    def _privileged_value(self, node, seen: set, module: str = "") -> bool:
        """A literal, constant or enum member that names privileged roles only."""
        module = module or self.module
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return bool(node.elts) and all(self._privileged_value(e, seen, module) for e in node.elts)
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str) and _privilege_word(node.value)
        if isinstance(node, ast.Call):
            return _leaf(node) in ("set", "frozenset", "tuple", "list") and len(node.args) == 1 \
                and self._privileged_value(node.args[0], seen, module)
        if isinstance(node, ast.Attribute) and node.attr == "value":
            return self._privileged_value(node.value, seen, module)
        name = dotted(node)
        if not name or (module, name) in seen:
            return False
        seen = seen | {(module, name)}
        head, _, attr = name.rpartition(".")
        cls = self.project.resolve(module, head) if head else None
        if cls is not None and cls.kind == "class":
            if _privilege_word(attr):
                return True
            return any(isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets)
                       and self._privileged_value(st.value, seen, cls.module) for st in cls.node.body)
        sym = self.project.resolve(module, name)
        if sym is not None and sym.kind == "assign":
            value = getattr(sym.node, "value", None)
            return value is not None and self._privileged_value(value, seen, sym.module)
        # an enum of a library, or of a file that was not read
        return isinstance(node, ast.Attribute) and node.attr.isupper() and _privilege_word(node.attr)

    def helper(self, call: ast.Call) -> list:
        return []

    def is_user(self, node) -> bool:
        m = self.marks(node)
        return USER in m and REQ not in m and OBJ not in m

    # -- which object a name stands for ------------------------------------------

    def _values(self, name: str) -> list:
        """The values `name` is bound to, leaving out constants and rebindings of itself."""
        return [v for _s, v in _bindings_of(self.shape, name)
                if not isinstance(v, ast.Constant)
                and not (v is not None and any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(v)))]

    def stable(self, node) -> bool:
        """Every name in `node` that carries the object is that object: bound once (names are
        read flow-insensitively) and not itself looked up from the object's fields."""
        args = getattr(self.fn, "args", None)
        params = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs} if args else set()
        for n in ast.walk(node):
            if not isinstance(n, ast.Name) or OBJ not in self.marks(n):
                continue
            values = self._values(n.id)
            if len(values) + (n.id in params) > 1:
                return False
            for v in values:
                if v is not None and any(
                        OBJ in self.marks(a) for c in ast.walk(v) if isinstance(c, ast.Call) and not self.helper(c)
                        for a in [*c.args, *(k.value for k in c.keywords)]):
                    return False
        return True

    def _absent(self, node, polarity: bool) -> bool:
        """`node` evaluating to `polarity` means there is no object to protect."""
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return self._absent(node.operand, not polarity)
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.comparators[0], ast.Constant) \
                and node.comparators[0].value is None:
            want = isinstance(node.ops[0], (ast.Is, ast.Eq))
            return polarity is want and self._is_object(node.left)
        return not polarity and self._is_object(node)

    def _is_object(self, node) -> bool:
        """The loaded object itself, not one of its fields."""
        return (isinstance(node, ast.Name) and OBJ in self.marks(node) and self.stable(node)
                and not any(isinstance(v, ast.Attribute) for v in self._values(node.id)))

    # -- conditions ------------------------------------------------------------

    def const(self, node) -> Optional[bool]:
        """The value of a test that cannot vary on this route."""
        if isinstance(node, ast.Constant):
            return bool(node.value)
        if (self.unsafe_only and isinstance(node, ast.Compare) and len(node.ops) == 1
                and dotted(node.left).endswith("request.method")):
            right = node.comparators[0]
            if dotted(right).rpartition(".")[2] == "SAFE_METHODS":
                safe = True
            else:
                elts = right.elts if isinstance(right, (ast.Tuple, ast.List, ast.Set)) else [right]
                safe = all(isinstance(e, ast.Constant) and e.value in _SAFE for e in elts)
            if safe:
                if isinstance(node.ops[0], (ast.In, ast.Eq)):
                    return False
                if isinstance(node.ops[0], (ast.NotIn, ast.NotEq)):
                    return True
        return None

    def _constant_name(self, node) -> bool:
        """A name bound to a literal in the project, or a literal class attribute (an enum)."""
        name = dotted(node)
        if not name:
            return False
        sym = self.project.resolve(self.module, name)
        if sym is not None and sym.kind == "assign":
            return isinstance(getattr(sym.node, "value", None), ast.Constant)
        head, _, attr = name.rpartition(".")
        cls = self.project.resolve(self.module, head) if head else None
        if cls is None or cls.kind != "class":
            return False
        return any(isinstance(st, ast.Assign) and isinstance(st.value, ast.Constant)
                   and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets)
                   for st in cls.node.body)

    def user_only(self, node) -> bool:
        """Built from the current user and constants alone."""
        node = _strip_await(node)
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.BoolOp):
            return all(self.user_only(v) for v in node.values)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return self.user_only(node.operand)
        if isinstance(node, ast.Compare):
            return all(self.user_only(v) for v in [node.left, *node.comparators])
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return all(self.user_only(v) for v in node.elts)
        if isinstance(node, ast.Call):
            args = list(node.args) + [k.value for k in node.keywords]
            if not all(self.user_only(a) for a in args):
                return False
            if isinstance(node.func, ast.Attribute) and self.is_user(node.func.value):
                return True
            return any(self.is_user(a) for a in args) and self.is_user(node)
        if self._constant_name(node):
            return True
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
            return self.is_user(node)
        return False

    def unsure_user_only(self, node) -> bool:
        """Built from the current user and constants alone, where who the user is could not be
        established. Read on the parts: a negation takes the marks off the whole."""
        parts: list = []
        return self._user_parts(node, parts, 0) and any(UNSURE in m for m in parts)

    def _user_parts(self, node, parts: list, depth: int) -> bool:
        """True when every leaf of `node` is the user or a constant; the user leaves' marks go to
        `parts`."""
        node = _strip_await(node)
        if isinstance(node, ast.Constant) or self._constant_name(node):
            return True
        if depth > 6:
            return False
        if isinstance(node, ast.BoolOp):
            inner = node.values
        elif isinstance(node, ast.UnaryOp):
            inner = [node.operand]
        elif isinstance(node, ast.Compare):
            inner = [node.left, *node.comparators]
        elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            inner = node.elts
        elif isinstance(node, ast.Subscript):
            inner = [node.value, node.slice]
        elif isinstance(node, ast.Attribute):
            inner = [node.value]
        elif isinstance(node, ast.Call):
            inner = [*node.args, *(k.value for k in node.keywords)]
            if isinstance(node.func, ast.Attribute):
                inner = [node.func.value, *inner]  # only a method of the user, not of anything else
            elif not inner:
                return False
        elif isinstance(node, ast.Name):
            binds = _bindings_of(self.shape, node.id)
            if len(binds) == 1 and isinstance(binds[0][1], (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call)):
                return self._user_parts(binds[0][1], parts, depth + 1)
            m = self.marks(node)
            parts.append(m)
            return bool(m & {USER, UNSURE}) and REQ not in m and OBJ not in m
        else:
            return False
        return all(self._user_parts(v, parts, depth + 1) for v in inner)

    def implies(self, test, polarity: bool, depth: int = 0) -> Optional[str]:
        """YES when `test` evaluating to `polarity` shows that the user owns the object."""
        if depth > 4:
            return MAYBE
        test = _strip_await(test)
        if isinstance(test, ast.NamedExpr):
            test = test.value
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.implies(test.operand, not polarity, depth)
        if isinstance(test, ast.BoolOp):
            return self._bool(test, polarity, depth)
        if isinstance(test, ast.Compare):
            return self._compare(test, polarity)
        if isinstance(test, ast.Call):
            return self._call_implies(test, polarity, depth)
        if isinstance(test, ast.Name):
            binds = _bindings_of(self.shape, test.id)
            if len(binds) == 1 and isinstance(binds[0][1], (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call)):
                return self.implies(binds[0][1], polarity, depth + 1)
        return None

    def _bool(self, test: ast.BoolOp, polarity: bool, depth: int) -> Optional[str]:
        # "all operands hold" (`and` true, `or` false): any one of them may show ownership.
        if isinstance(test.op, ast.And) == polarity:
            got = [self.implies(v, polarity, depth) for v in test.values]
            return YES if YES in got else (MAYBE if MAYBE in got else None)
        # "one of them holds": each must show ownership, or be a bypass only the user decides.
        found = unsure = bypass = False
        for v in test.values:
            fixed = self.const(v)
            if fixed is not None:
                if fixed == polarity:
                    return None
                continue
            if self._absent(v, polarity):
                continue
            got = self.implies(v, polarity, depth)
            if got == YES:
                found = True
            elif got == MAYBE:
                unsure = True
            elif not self.user_only(v):
                if UNSURE in self.marks(v):
                    return MAYBE
                if not self.unsure_user_only(v):
                    return None
                bypass = True  # only the user decides it, but who that is was not established
            elif not self.admits(v, polarity):
                bypass = True  # every active or signed-in user may pass it
        if unsure or (bypass and found):
            return MAYBE
        return YES if found else None

    def _compare(self, test: ast.Compare, polarity: bool) -> Optional[str]:
        if len(test.ops) != 1:
            return None
        op = test.ops[0]
        if isinstance(op, (ast.Eq, ast.Is, ast.In)):
            if not polarity:
                return None
        elif isinstance(op, (ast.NotEq, ast.IsNot, ast.NotIn)):
            if polarity:
                return None
        else:
            return None
        left, right = test.left, test.comparators[0]
        unread = False
        for obj, user in ((left, right), (right, left)):
            om, um = self.marks(obj), self.marks(user)
            if self.restates(obj):
                continue  # it holds for whatever item the key reaches
            if OBJ not in om and not self.is_key(obj, user):
                continue
            if OBJ not in um and REQ not in um:
                if USER in um:
                    # `obj in user.documents`: the object itself in a collection of the user's
                    relation = isinstance(op, (ast.In, ast.NotIn)) and user is right and self._is_object(obj)
                    return YES if self.stable(obj) and self.identifies(user, relation) else MAYBE
                if UNSURE in um:
                    return MAYBE
            unread = unread or self.touches_claim(user)
        return MAYBE if unread else None

    def restates(self, node) -> bool:
        """`node` is a field of the loaded object that the load's own key gave the user."""
        return False

    def is_key(self, node, other) -> bool:
        """`node` is the client's id this load is keyed by, and `other` a verified claim."""
        return False

    def touches_claim(self, node) -> bool:
        """`node` is computed from a verified claim in a way that is not followed."""
        return False

    def both(self, call: ast.Call) -> bool:
        """The call is given the object and the user."""
        parts = list(call.args) + [k.value for k in call.keywords]
        if isinstance(call.func, ast.Attribute):
            parts.append(call.func.value)
        got: frozenset = frozenset()
        for p in parts:
            got |= self.marks(p)
        return OBJ in got and bool(got & {USER, UNSURE})

    def external(self, call: ast.Call) -> bool:
        """A builtin, library or logging call: not a helper that could be checking access."""
        f = call.func
        if isinstance(f, ast.Name):
            if self.project.binding(self.module, f.id) is None:
                return hasattr(builtins, f.id)
        elif isinstance(f, ast.Attribute):
            if f.attr in vf._LOG_METHODS and dotted(f.value).rpartition(".")[2].lower() in vf._LOGGERS:
                return True
            root = f
            while isinstance(root, (ast.Attribute, ast.Call, ast.Subscript)):
                root = root.func if isinstance(root, ast.Call) else root.value
            if not isinstance(root, ast.Name) or self.project.binding(self.module, root.id) is None:
                return False
        q = self.project.qualify(self.module, dotted(f))
        head = q.partition(".")[0]
        return head in vf._LIBS and self.project.module(head) is None

    def _call_implies(self, call: ast.Call, polarity: bool, depth: int) -> Optional[str]:
        if (_leaf(call) == "has_perm" and isinstance(call.func, ast.Attribute) and len(call.args) == 2
                and self.is_user(call.func.value) and OBJ in self.marks(call.args[1])):
            if not polarity:
                return None
            return YES if self.stable(call.args[1]) else MAYBE
        kids = self.helper(call)
        if kids:
            if not polarity:
                return None
            got = [k.bool_sound(depth + 1) for k in kids]
            if all(g == YES for g in got):
                return YES if self.stable(call) else MAYBE
            return MAYBE if MAYBE in got else None
        if self.both(call) and not self.external(call):
            return MAYBE
        return None

    # -- gates -------------------------------------------------------------------

    def _terminates(self, body: list, raising: bool) -> bool:
        """No path runs off the end of `body` (and, with `raising`, each one raises or aborts)."""
        if not body:
            return False
        last = body[-1]
        if isinstance(last, ast.Raise):
            return True
        if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and _leaf(last.value) == "abort":
            return True
        if isinstance(last, ast.If):
            return self._terminates(last.body, raising) and self._terminates(last.orelse, raising)
        if isinstance(last, (ast.Return, ast.Continue, ast.Break)):
            return not raising
        return False

    def regions(self, raising: bool = False) -> tuple:
        """(ids of the nodes only reached after an ownership check, whether some check is unsure)."""
        owned: set = set()
        unsure = False
        self.gates = 0
        for node in ast.walk(self.fn):
            if isinstance(node, (ast.If, ast.IfExp)):
                for polarity in (True, False):
                    got = self.implies(node.test, polarity)
                    if got == MAYBE:
                        unsure = True
                    if got != YES:
                        continue
                    self.gate_nodes |= _walk_all([node.test])
                    self.gates += 1
                    body = node.body if isinstance(node, ast.If) else [node.body]
                    other = node.orelse if isinstance(node, ast.If) else [node.orelse]
                    mine, deny = (body, other) if polarity else (other, body)
                    owned |= _walk_all(mine)
                    if isinstance(node, ast.If) and self._terminates(deny, raising):
                        owned |= _walk_all(self.shape.following(node))
            elif isinstance(node, (ast.Expr, ast.Assign, ast.AnnAssign)) and node.value is not None:
                call = _strip_await(node.value)
                if isinstance(call, ast.Call) and self._checker_call(call):
                    self.gate_nodes |= _walk_all([call])
                    self.gates += 1
                    owned |= _walk_all(self.shape.following(node))
        return owned, unsure

    def _checker_call(self, call: ast.Call) -> bool:
        kids = self.helper(call)
        return bool(kids) and self.stable(call) and all(k.raise_sound() for k in kids)

    def _role_test(self, test) -> bool:
        """A test of the user's role or staff flags and nothing else."""
        return self.user_only(test) and any(
            isinstance(n, ast.Attribute) and {x.lower() for x in pyauth._NAME_SEGMENT.findall(n.attr)}
            & (_ROLE_SEGMENTS | {"superuser", "groups"}) for n in ast.walk(test))

    def _privileged_test(self, test, holds: bool) -> bool:
        """`test` evaluating to `holds` shows that the user has a role only some accounts have: a flag
        named for one, or a comparison in which every literal names one. Having some role, scope or
        group, or not the ordinary one, is what every account does."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._privileged_test(test.operand, not holds)
        if isinstance(test, ast.BoolOp):
            return all(self._privileged_test(v, holds) for v in test.values)  # every operand, never just one
        if not self._role_test(test):
            return False
        if isinstance(test, ast.Attribute):
            return holds and _privileged(test.attr)
        if isinstance(test, ast.Call):  # `has_role('admin')`, `groups.filter(name='admin').exists()`
            given = [a for c in ast.walk(test) if isinstance(c, ast.Call)
                     for a in [*c.args, *(k.value for k in c.keywords)]]
            if given:
                return holds and all(map(_names_only_privileged, given))
            return holds and isinstance(test.func, ast.Attribute) and _privileged(test.func.attr)
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], _COMPARISONS)):
            return False
        if isinstance(test.ops[0], (ast.NotEq, ast.IsNot, ast.NotIn)):
            holds = not holds
        left, right = test.left, test.comparators[0]
        for flag, value in ((left, right), (right, left)):
            if isinstance(value, ast.Constant) and isinstance(value.value, bool):
                return self._privileged_test(flag, holds is value.value)
        return holds and any(map(_names_only_privileged, (left, right)))

    def role_gated(self, node, strict: bool = False) -> bool:
        """`node` is only reached by a user who passes a role test. `strict` takes only a test that shows
        a privileged role, on the side of it that admits."""
        def role(test, holds: bool) -> bool:
            if strict:
                return self._privileged_test(test, holds)
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                return role(test.operand, not holds)
            return holds and self._role_test(test)

        child = node
        for up in self.shape.up(node):
            if isinstance(up, ast.If) and role(up.test, any(child is st for st in up.body)):
                return True
            if isinstance(child, ast.stmt):
                block, i = self.shape.block.get(id(child), ([], 0))
                if any(isinstance(st, ast.If) and self._terminates(st.body, False) and role(st.test, False)
                       for st in block[:i]):
                    return True
            if up is self.fn:
                break
            child = up
        return False

    def _bypass(self, node, owned: set) -> bool:
        """An exit that is owned, unreachable, or taken on the user's own standing."""
        if id(node) in owned:
            return True
        child = node
        for up in self.shape.up(node):
            if up is self.fn:
                return False
            if isinstance(up, ast.If):
                in_body = any(child is st for st in up.body)
                if self.const(up.test) is (not in_body) \
                        or (in_body and self.user_only(up.test) and self.admits(up.test, True)):
                    return True
            child = up
        return False

    def _exits(self) -> list:
        return [n for n in ast.walk(self.fn) if isinstance(n, ast.Return) and self.shape.own(n)]

    def bool_sound(self, depth: int = 0) -> Optional[str]:
        """YES when the function can only return something truthy to the object's owner."""
        if depth > 4:
            return MAYBE
        owned, unsure = self.regions()
        found = bool(owned)
        for ret in self._exits():
            v = ret.value
            if v is None or self.const(v) is False:
                continue
            if self.const(v) is True:
                if self._bypass(ret, owned):
                    continue
                return MAYBE if unsure else None
            got = self.implies(v, True, depth)
            if got == YES:
                found = True
                continue
            if self.user_only(v) and self.admits(v, True) or self._bypass(ret, owned):
                continue
            return MAYBE if unsure or got == MAYBE else None
        if found:
            return YES
        return MAYBE if unsure else None

    def raise_sound(self) -> bool:
        """Every normal exit is owned, and the denial is a raise or an abort."""
        if not isinstance(self.fn, _FUNC) or getattr(self, "_raising", False):
            return False
        self._raising = True  # recursion guard
        try:
            owned, _unsure = self.regions(raising=True)
            if not self.gates or not all(self._bypass(r, owned) for r in self._exits()):
                return False
            last = self.fn.body[-1]
            return isinstance(last, (ast.Return, ast.Raise)) or id(last) in owned \
                or any(isinstance(st, ast.If) and self._terminates(st.body, True)
                       and self.implies(st.test, False) == YES
                       or isinstance(st, ast.If) and self._terminates(st.orelse, True)
                       and self.implies(st.test, True) == YES for st in self.fn.body)
        finally:
            self._raising = False


class _FlowCtx(_Ctx):
    """A frame of a value flow; the object is one load mark."""

    def __init__(self, run: "_Run", frame):
        super().__init__(run.project, frame.fn.module, frame.fn.node, run.unsafe_only)
        self.run, self.frame = run, frame

    def _parameter(self, name: str) -> list:
        frame = self.frame
        calls = _dependency_calls(self.project, frame.fn, name)
        if calls:  # the value a dependency returns
            return [(self.run.ctx(k), None) for c in calls
                    for k in self.run.children.get((id(frame), id(c)), ()) if isinstance(k.fn.node, _FUNC)]
        if frame.call is None or frame.caller is None or pyentry._is_depends(frame.call):
            return []
        return [(self.run.ctx(frame.caller), v) for v in _passed(frame, name)]

    def marks(self, node) -> frozenset:
        if self.run.claim(self.frame, node, set()):
            return frozenset({USER})
        got = self.run.marks(self.frame, node)
        return frozenset(OBJ if m == self.run.mark else m for m in got if m in (USER, UNSURE, REQ, self.run.mark))

    def restates(self, node) -> bool:
        columns = self.run.restated.get(self.run.mark)
        if not columns:
            return False
        if isinstance(node, ast.Name):
            binds = _bindings_of(self.shape, node.id)
            node = binds[0][1] if len(binds) == 1 else node
        key = None
        if isinstance(node, ast.Subscript):
            key = node.slice
        elif isinstance(node, ast.Call) and _leaf(node) == "get" and node.args:
            key = node.args[0]
        return _key_name(key) != "" and bool(columns & {_key_name(key), "*"})

    def is_key(self, node, other) -> bool:
        return ast.dump(node) in self.run.load_keys().get(id(self.frame), ()) \
            and self.run.claim(self.frame, other, set())

    def touches_claim(self, node) -> bool:
        return any(isinstance(n, ast.Name) and self.run.claim(self.frame, n, set()) for n in ast.walk(node))

    def helper(self, call: ast.Call) -> list:
        return [self.run.ctx(f) for f in self.run.children.get((id(self.frame), id(call)), ())
                if isinstance(f.fn.node, _FUNC)]


class _PermCtx(_Ctx):
    """A permission method, read on its own: `request.user` is the user, `obj` the object."""

    def __init__(self, project, module, fn, unsafe_only, request: str, obj: str):
        super().__init__(project, module, fn, unsafe_only)
        self.request, self.obj = request, obj
        self._names: dict = {}

    def marks(self, node) -> frozenset:
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.value.id == self.request and node.attr == "user":
            return frozenset({USER})
        if isinstance(node, ast.Name):
            if node.id == self.obj:
                return frozenset({OBJ})
            if node.id == self.request:
                return frozenset({REQ})
            if node.id not in self._names:
                self._names[node.id] = frozenset()
                values = [v for _s, v in _bindings_of(self.shape, node.id) if v is not None]
                got = [self.marks(v) for v in values]
                if got:
                    merged = frozenset().union(*got)
                    if not all(USER in g for g in got):
                        merged -= {USER}
                    self._names[node.id] = merged
            return self._names[node.id]
        got = frozenset()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.expr, ast.keyword)):
                got |= self.marks(child)
        return got - {USER} if got & {REQ, OBJ} else got


# -- one route or handler ------------------------------------------------------------


class _Run:
    """One value flow with what the route says about it, evaluated load by load."""

    def __init__(self, project: PyProject, flow, unsafe_only: bool = False, guards: tuple = (),
                 methods: frozenset = frozenset()):
        self.project, self.flow = project, flow
        self.unsafe_only, self.guards, self.methods = unsafe_only, guards, methods
        self.children: dict = {}
        self.doubted_login: set = set()  # sign-in lookups whose dependency has more than one definition
        for f in flow.frames:
            if f.caller is not None and f.call is not None:
                self.children.setdefault((id(f.caller), id(f.call)), []).append(f)
        self._marks: dict = {}
        self._claims: dict = {}
        self.mark = ""
        self._ctxs: dict = {}
        self._keys: dict = {}  # load mark -> `load_keys`
        self.guarded: dict = {}  # load site number -> frame id -> nodes behind a check on it
        self.restated: dict = {}  # load mark -> columns its DynamoDB key was given the user in
        self.writes = self.identity = None  # for DynamoDB keys; set for Lambda handlers
        self._rewritten: dict = {}
        self._client_data = None
        self._anchors: dict = {}  # id of a call a batch stands for -> (that call, the batch)
        self.read_open = self.perm_unsure = False  # a permission that lets every object be read
        self.lenient = self.refused = False  # see `ownership`
        self._judging: set = set()  # load sites whose verdict is being worked out (cycle guard)

    def marks(self, frame, node) -> frozenset:
        key = (id(frame), id(node))
        got = self._marks.get(key)
        if got is None:
            got = self._marks[key] = (vf.expr_marks(self.project, self.flow, frame, node), node)
        return got[0]

    def ctx(self, frame) -> _FlowCtx:
        key = (id(frame), self.mark)
        hit = self._ctxs.get(key)
        if hit is None:
            hit = self._ctxs[key] = _FlowCtx(self, frame)
        return hit

    def _qualify(self, frame, call: ast.Call) -> str:
        name = dotted(call.func)
        return self.project.qualify(frame.fn.module, name) if name else ""

    # -- verified claims (P57) -------------------------------------------------

    def claim(self, frame, node, seen: set) -> bool:
        """`node` is what a verifier returned, or is read from it: nothing the client can choose."""
        if seen:  # inside another claim: a name met again counts, so the answer is not kept
            return self._claim(frame, node, seen)
        key = (id(frame), id(node))
        hit = self._claims.get(key)
        if hit is None:
            hit = self._claims[key] = (self._claim(frame, node, seen), node)
        return hit[0]

    def _claim(self, frame, node, seen: set) -> bool:
        node = _strip_await(node)
        if isinstance(node, ast.Name):
            key = (id(frame), node.id)
            if key in seen:
                return True
            seen.add(key)
            args = getattr(frame.fn.node, "args", None)
            if args is None or node.id in _shape(self.project, frame.fn.node).changed:
                return False
            binds = [v for _s, v in _bindings_of(_shape(self.project, frame.fn.node), node.id)
                     if not isinstance(v, ast.Constant)]
            if node.id in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
                return not binds and self._claim_param(frame, node.id, seen)
            return bool(binds) and all(v is not None and self.claim(frame, v, seen) for v in binds)
        if isinstance(node, ast.Attribute):
            return self.claim(frame, node.value, seen)
        if isinstance(node, ast.Subscript):
            return isinstance(node.slice, ast.Constant) and self.claim(frame, node.value, seen)
        if not isinstance(node, ast.Call):
            return False
        leaf, func = _leaf(node), node.func
        if pyauth._is_unverified(node) or "unverified" in leaf.lower():
            return False
        kids = [k for k in self.children.get((id(frame), id(node)), ())
                if isinstance(k.fn.node, _FUNC) and k.fn.node.name != "__init__"]
        if pyauth._VERIFY_LEAF.match(leaf) or self._qualify(frame, node) in pyauth._VERIFY_QUALIFIED:
            if not kids or all(_verifies(k.fn.node) for k in kids):
                return True
        parts = [*node.args, *(k.value for k in node.keywords)]
        if leaf == "query" and any(k.arg == "KeyConditionExpression" for k in node.keywords):
            return self.ctx(frame)._lookup_identifies(node, set())  # the user's own rows
        if leaf == "get" and isinstance(func, ast.Attribute) and node.args:
            return isinstance(node.args[0], ast.Constant) and self.claim(frame, func.value, seen) \
                and all(isinstance(a, ast.Constant) or self.claim(frame, a, seen) for a in parts[1:])
        if kids:
            return all(self._claim_returns(k, seen) for k in kids)
        model = leaf[:1].isupper() and self.flow.engine._is_model(frame, func)
        return (leaf in _CASTS or model) and bool(parts) and all(self.claim(frame, a, seen) for a in parts)

    def _claim_returns(self, frame, seen: set) -> bool:
        key = (id(frame), None)
        if key in seen:
            return True
        seen.add(key)
        fn = frame.fn.node
        shape = _shape(self.project, fn)
        values = [n.value for n in ast.walk(fn) if isinstance(n, (ast.Return, ast.Yield)) and shape.own(n)
                  and n.value is not None and not isinstance(n.value, ast.Constant)]
        return bool(values) and all(self.claim(frame, v, seen) for v in values)

    def _claim_param(self, frame, name: str, seen: set) -> bool:
        if frame.call is None or frame.caller is None:
            return False
        if not pyentry._is_depends(frame.call):
            passed = _passed(frame, name)
            return bool(passed) and all(self.claim(frame.caller, v, seen) for v in passed)
        calls = _dependency_calls(self.project, frame.fn, name)
        kids = [self.children.get((id(frame), id(c)), ()) for c in calls]
        return bool(kids) and all(group and all(self._claim_returns(k, seen) for k in group) for group in kids)

    def load_keys(self) -> dict:
        """frame id -> the client values the current load is keyed by (as AST dumps), in its own
        frame and in the callers that passed them in."""
        hit = self._keys.get(self.mark)
        if hit is not None:
            return hit
        out = self._keys[self.mark] = {}
        site = next((s for s in self.flow.loads if f"load:{s.id}" == self.mark), None)
        if site is None or site.implicit or not isinstance(site.node, ast.Call):
            return out
        top = self.chain_top(_shape(self.project, site.frame.fn.node), site.node)
        nodes = list(ast.walk(top))
        if any(isinstance(n, ast.Call) and _leaf(n) in ("or_", "not_", "exclude", "union")
               or isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr) for n in nodes):
            return out
        exprs: list = []
        for call in nodes:
            if not isinstance(call, ast.Call) or _leaf(call) not in _CONDITION_STEPS:
                continue
            for _column, v in self._key_values(call):
                if isinstance(v, ast.Compare):
                    if len(v.ops) == 1 and isinstance(v.ops[0], ast.Eq):
                        exprs += [v.left, v.comparators[0]]
                else:
                    exprs.append(v)
        frame = site.frame
        while exprs and frame is not None:
            up: list = []
            args = frame.fn.node.args
            params = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
            for e in exprs:
                if isinstance(e, ast.Call) and _leaf(e) in _CASTS and len(e.args) == 1:
                    e = e.args[0]
                if REQ not in self.marks(frame, e):
                    continue
                if isinstance(e, ast.Name):
                    bound = len(_bindings_of(_shape(self.project, frame.fn.node), e.id)) + (e.id in params)
                    if bound > 1 or e.id in _shape(self.project, frame.fn.node).changed:
                        continue
                    if e.id in params and frame.call is not None and not pyentry._is_depends(frame.call):
                        up += _passed(frame, e.id)
                out.setdefault(id(frame), set()).add(ast.dump(e))
            exprs, frame = up, frame.caller
        return out

    # -- form 1: scoped queries ------------------------------------------------

    def chain_top(self, shape: _Shape, node):
        cur = node
        while True:
            up = shape.parent.get(id(cur))
            if isinstance(up, ast.Attribute) and up.value is cur:
                cur = up
            elif isinstance(up, ast.Call) and up.func is cur:
                cur = up
            else:
                return cur

    def user_value(self, frame, node) -> Optional[str]:
        """YES when `node` is the user or something of the user's."""
        if isinstance(node, ast.Attribute) and node.attr.startswith(("is_", "has_", "can_")):
            return None  # a flag, not an identity
        got = self.marks(frame, node)
        if REQ in got:
            return None
        return YES if USER in got else (MAYBE if UNSURE in got else None)

    def owner_value(self, frame, node) -> Optional[str]:
        """`user_value`, for a column that is matched against it: YES only for what identifies the user."""
        got = self.user_value(frame, node)
        return MAYBE if got == YES and not self.ctx(frame).identifies(node) else got

    def _condition(self, frame, node, seen: set) -> Optional[str]:
        """Is this query condition an AND-ed equality between a field and the user?"""
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1 or not isinstance(node.ops[0], ast.Eq):
                return None
            left, right = node.left, node.comparators[0]
            for column, value in ((left, right), (right, left)):
                if isinstance(column, ast.Attribute) and not self.marks(frame, column) & {USER, UNSURE, REQ}:
                    got = self.owner_value(frame, value)
                    if got:
                        model = self.flow.engine._is_model(frame, column.value) or ".c." in dotted(column)
                        return got if model else MAYBE  # not recognisably a column
            return None
        if isinstance(node, ast.BinOp):
            if not isinstance(node.op, ast.BitAnd):
                return None
            return _best([self._condition(frame, node.left, seen), self._condition(frame, node.right, seen)])
        if isinstance(node, ast.UnaryOp):
            return None
        if isinstance(node, ast.Call):
            leaf = _leaf(node)
            if leaf in ("or_", "not_"):
                return None
            if leaf == "in_" and isinstance(node.func, ast.Attribute) and len(node.args) == 1:
                return self.owner_value(frame, node.args[0])
            if leaf in ("Q", "and_", "has", "any"):
                return _best([self._condition(frame, a, seen) for a in node.args]
                             + [self._keyword(frame, k) for k in node.keywords])
        if isinstance(node, ast.Name) and node.id not in seen:
            binds = _bindings_of(_shape(self.project, frame.fn.node), node.id)
            if len(binds) == 1 and binds[0][1] is not None:
                return self._condition(frame, binds[0][1], seen | {node.id})
        return MAYBE if self.marks(frame, node) & {USER, UNSURE} else None

    def _keyword(self, frame, kw: ast.keyword, call: Optional[ast.Call] = None) -> Optional[str]:
        if kw.arg is None:
            return MAYBE if self.marks(frame, kw.value) & {USER, UNSURE} else None
        if kw.arg in _NOT_KEY_KW or kw.arg.rpartition("__")[2] in _BAD_LOOKUPS:
            return None
        if kw.arg in ("Key", "filter"):
            return self._document(frame, kw.value, set(), kw.arg == "Key")
        return self.owner_value(frame, kw.value)

    def _document(self, frame, node, seen: set, key_of_item: bool = False) -> Optional[str]:
        """A Mongo filter or DynamoDB key: does one AND-ed entry pin a field to the user?"""
        pinned_by = self.user_value if key_of_item else self.owner_value
        if isinstance(node, ast.Name) and node.id not in seen:
            binds = _bindings_of(_shape(self.project, frame.fn.node), node.id)
            if len(binds) == 1 and isinstance(binds[0][1], ast.Dict):
                changed = any(isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del))
                              and dotted(n.value) == node.id for n in ast.walk(frame.fn.node))
                if not changed:
                    return self._document(frame, binds[0][1], seen | {node.id}, key_of_item)
        if not isinstance(node, ast.Dict):
            return MAYBE if self.marks(frame, node) & {USER, UNSURE} else None
        out: list = []
        for k, v in zip(node.keys, node.values):
            if k is None:
                out.append(MAYBE if self.marks(frame, v) & {USER, UNSURE} else None)
                continue
            key = k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else ""
            if key.startswith("$"):
                if key == "$and" and isinstance(v, (ast.List, ast.Tuple)):
                    out += [self._document(frame, e, seen, key_of_item) for e in v.elts]
                continue
            if isinstance(v, ast.Dict):
                out += [pinned_by(frame, x) for op, x in zip(v.keys, v.values)
                        if isinstance(op, ast.Constant) and op.value in ("$eq", "$in")]
                continue
            out.append(pinned_by(frame, v))
        return _best(out)

    def _step_conditions(self, frame, call: ast.Call) -> Optional[str]:
        leaf = _leaf(call)
        if leaf not in _CONDITION_STEPS:
            return None
        if leaf == "get_item" and any(k.arg == "Key" for k in call.keywords):
            pinned, held = self._get_item(frame, call)
            return YES if pinned else MAYBE if held else None
        out = [self._keyword(frame, k, call) for k in call.keywords]
        for i, a in enumerate(call.args):
            if leaf in ("find_one", "find_one_and_update", "find_one_and_delete"):
                out.append(self._document(frame, a, set()) if i == 0 else None)
            elif isinstance(a, ast.Starred):
                out.append(MAYBE if self.marks(frame, a.value) & {USER, UNSURE} else None)
            elif not (leaf in ("get", "get_or_404", "get_object_or_404", "get_list_or_404") and
                      not isinstance(a, (ast.Compare, ast.BinOp, ast.UnaryOp))
                      and not (isinstance(a, ast.Call) and _leaf(a) in ("Q", "and_", "or_", "not_"))):
                out.append(self._condition(frame, a, set()))
        return _best(out)

    def returns_scope(self, frame, seen: set) -> Optional[str]:
        """The scope of what a function returns: every return must be scoped."""
        fn = frame.fn.node
        if not isinstance(fn, _FUNC) or id(fn) in seen:
            return None
        shape = _shape(self.project, fn)
        out = []
        role_open = False
        for n in ast.walk(fn):
            if not isinstance(n, ast.Return) or n.value is None or not shape.own(n):
                continue
            v = n.value
            if vf._is_empty_literal(v) or isinstance(v, ast.Call) and _leaf(v) == "none" and not v.args:
                continue
            got = self.scope(frame, v, seen | {id(fn)})
            if got != YES and fn.name == "get_queryset" and self.ctx(frame).role_gated(n):
                role_open = True  # staff see every object: for the reviewer to judge
                continue
            out.append(got)
        if role_open:
            return MAYBE if out and all(o in (YES, MAYBE) for o in out) else None
        if out and all(o == YES for o in out):
            return YES
        return MAYBE if out and all(o in (YES, MAYBE) for o in out) else None

    def scope(self, frame, expr, seen: set) -> Optional[str]:
        """YES when the query chain `expr` can only yield the user's own rows."""
        shape = _shape(self.project, frame.fn.node)
        spine: list = []
        cur = _strip_await(expr)
        while True:
            spine.append(cur)
            if isinstance(cur, ast.Call):
                if not isinstance(cur.func, ast.Attribute):
                    break
                cur = cur.func.value
            elif isinstance(cur, (ast.Attribute, ast.Subscript)):
                cur = cur.value
            elif isinstance(cur, ast.Await):
                cur = cur.value
            else:
                break
        calls = [c for c in spine if isinstance(c, ast.Call)]
        if any(_leaf(c) == "union" for c in calls):
            return None
        results = [self._step_conditions(frame, c) for c in calls]
        results += [self.scope(frame, c.args[0], seen) for c in calls
                    if _leaf(c) in ("get_object_or_404", "get_list_or_404") and c.args]
        if YES in results:
            return YES
        for call in calls:
            if self._qualify(frame, call) in _GUARDIAN_LOOKUPS:
                return YES
            kids = self.children.get((id(frame), id(call)), ())
            if kids:
                got = [self.returns_scope(k, seen) for k in kids]
                if all(g == YES for g in got):
                    return YES
                results += got
        # A chain that starts from the user: `current_user.orders`, `request.user.orders`.
        for i in range(len(spine) - 1, -1, -1):
            node = spine[i]
            if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)) and self.user_value(frame, node) == YES:
                above = {n.attr for n in spine[:i] if isinstance(n, ast.Attribute)}
                relation = any(isinstance(spine[j], ast.Attribute)
                               and not (j and isinstance(spine[j - 1], ast.Call) and spine[j - 1].func is spine[j])
                               for j in range(i))
                models = any(self.flow.engine._is_model(frame, a) for c in calls for a in c.args)
                if relation and not models and not above & _UNSCOPING_ATTRS:
                    # `current_user.role.documents` is every document of the role: each step from
                    # the user to the last relation is read as in a comparison.
                    ctx = self.ctx(frame)
                    hops: list = []  # from the user outwards, up to the query that is run
                    for n in reversed(spine[:i]):
                        if isinstance(n, ast.Attribute):
                            hops.append((n.attr, n.value))
                        elif isinstance(n, ast.Call) and n.func.value is node:  # a method of the user
                            hops.append((n.func.attr, node))
                        elif isinstance(n, ast.Call) and n.func.attr in _LOOKUP_STEPS | _CONDITION_STEPS:
                            break  # what is read after it is of the row, not a way to it
                    if ctx._decided(all(ctx._step(attr, value, k == len(hops) - 1)
                                        for k, (attr, value) in enumerate(hops))
                                    and ctx._identifies(node, False, set())):
                        return YES
                break
        root = spine[-1]
        # `qs.model.objects` is every row again, and `order.shop.orders` is everyone's in that
        # shop, whatever `qs` or `order` was limited to.
        hops = [n for j, n in enumerate(spine) if isinstance(n, ast.Attribute)
                and not (j and isinstance(spine[j - 1], ast.Call) and spine[j - 1].func is n)]
        if isinstance(root, ast.Name) and len(hops) <= 1 and not any(
                isinstance(n, ast.Attribute) and n.attr in _UNSCOPING_ATTRS for n in spine):
            results.append(self._name_scope(frame, shape, root, seen))
        if isinstance(root, ast.BinOp) and isinstance(root.op, ast.BitAnd):
            results.append(_best([self.scope(frame, root.left, seen), self.scope(frame, root.right, seen)]))
        return _best(results)

    def _name_scope(self, frame, shape: _Shape, root: ast.Name, seen: set) -> Optional[str]:
        """`q = Order.query.filter_by(user_id=me); q.filter_by(id=oid)`."""
        key = (id(frame.fn.node), root.id)
        if key in seen:
            return None
        seen = seen | {key}
        base: list = []
        added = unconditional = False
        for st, value in _bindings_of(shape, root.id):
            if value is None:
                base.append(None)
                continue
            if not any(isinstance(n, ast.Name) and n.id == root.id for n in ast.walk(value)):
                base.append(self.scope(frame, value, seen))
                continue
            got = self.scope(frame, value, seen)
            if isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitOr) \
                    or any(isinstance(n, ast.Call) and _leaf(n) == "union" for n in ast.walk(value)):
                return None
            if got:
                added = True
                if got == YES and shape.parent.get(id(st)) is shape.fn and st.lineno < root.lineno:
                    unconditional = True
        if not base:
            return MAYBE if added else None
        if all(b == YES for b in base) or unconditional:
            return YES
        return MAYBE if added or any(base) else None

    def _added_later(self, frame, shape: _Shape, top) -> bool:
        """`q = <load>; q = q.filter(owner=user)`: scoping added in another statement."""
        st = shape.statement(top)
        if not isinstance(st, ast.Assign) or st.value is not top:
            return False
        names = {t.id for t in st.targets if isinstance(t, ast.Name)}
        for n in ast.walk(frame.fn.node):
            if isinstance(n, ast.Call) and n.lineno > st.lineno and isinstance(n.func, ast.Attribute):
                base = n.func.value
                while isinstance(base, (ast.Call, ast.Attribute)):
                    base = base.func if isinstance(base, ast.Call) else base.value
                if isinstance(base, ast.Name) and base.id in names and self._step_conditions(frame, n):
                    return True
        return False

    # -- form 3: framework object checks -----------------------------------------

    def _view(self, frame) -> Optional[Symbol]:
        f = frame
        while f is not None:
            cls = self.flow.engine.self_classes.get(id(f))
            if cls is not None:
                return cls
            f = f.caller
        return self.flow.engine.view

    def _is_drf(self, cls: Optional[Symbol]) -> bool:
        if cls is None:
            return False
        return any(b.endswith(("APIView", "ViewSet", "ModelMixin")) for b in vf._base_names(self.project, cls))

    def object_permission(self) -> Optional[str]:
        """What the route's permission classes do in `check_object_permissions`."""
        unsure = False
        for g in self.guards:
            sym = g.symbol
            if g.twice:
                unsure = True
                continue
            if sym is None or sym.kind != "class":
                if g.verdict == "unknown" or g.name in ("DjangoObjectPermissions", "permission OR"):
                    unsure = True
                continue
            method = find_method(self.project, sym, "has_object_permission")
            if method is None:
                ext = vf._base_names(self.project, sym) - {sym.qualname}
                local = {c.qualname.rpartition(".")[2] for c in class_bases(self.project, sym)}
                if ext - local - _PLAIN_PERMS - {"BasePermission", "object"}:
                    unsure = True
                continue
            args = method.node.args.posonlyargs + method.node.args.args
            if len(args) < 4:
                unsure = True
                continue
            ctx = _PermCtx(self.project, method.module, method.node, self.unsafe_only, args[1].arg, args[3].arg)
            ctx.run = self
            got = ctx.bool_sound()
            if got != YES and ctx.raise_sound():
                got = YES
            if got == YES:
                return YES
            if self._open_to_reads(method, args[1].arg, args[3].arg):
                self.read_open = unsure = True
            # `super().has_object_permission` or a helper given the object and the user
            if got == MAYBE or any(isinstance(n, ast.Call) and ctx.both(n) for n in ast.walk(method.node)) \
                    or any(isinstance(n, ast.Attribute) and n.attr == "has_object_permission"
                           for n in ast.walk(method.node)):
                unsure = True
        return MAYBE if unsure else None

    def _open_to_reads(self, method: Symbol, request: str, obj: str) -> bool:
        """`IsOwnerOrReadOnly`: sound for writes, and SAFE_METHODS let every object be read."""
        if not self.methods & _SAFE or not any(
                isinstance(n, ast.Attribute) and n.attr == "SAFE_METHODS" or
                isinstance(n, ast.Name) and n.id == "SAFE_METHODS" for n in ast.walk(method.node)):
            return False
        writes = _PermCtx(self.project, method.module, method.node, True, request, obj)
        writes.run = self
        return writes.bool_sound() == YES or writes.raise_sound()

    def _permission_gates(self, frame) -> set:
        """Nodes after `self.check_object_permissions(request, obj)` when the check is sound."""
        ctx = self.ctx(frame)
        owned: set = set()
        for n in ast.walk(frame.fn.node):
            if (isinstance(n, ast.Call) and _leaf(n) == "check_object_permissions" and len(n.args) == 2
                    and OBJ in ctx.marks(n.args[1])):
                st = ctx.shape.statement(n)
                got = self.object_permission() if st is not None else None
                if got == YES:
                    ctx.gate_nodes |= _walk_all([n])
                    owned |= _walk_all(ctx.shape.following(st))
                elif self.read_open:
                    self.perm_unsure = True
        return owned

    # -- forms 2 and 4: the object is checked before it is used -------------------

    def checked(self, site) -> str:
        frames = [f for f in self.flow.frames if isinstance(f.fn.node, _FUNC)]
        if not site.implicit:
            near: set = set()
            for f in frames:
                if f is site.frame or any(self.mark in v for v in f.marks.values()):
                    while f is not None:
                        near.add(id(f))
                        f = f.caller
            frames = [f for f in frames if id(f) in near or f.caller is not None and id(f.caller) in near]
        owned: dict = {}
        unsure = any(self._unread_check(f) or self._unread_user_test(f, site) for f in frames)
        self.perm_unsure = False
        for f in frames:
            ctx = self.ctx(f)
            region, maybe = ctx.regions()
            owned[id(f)] = region | self._permission_gates(f)
            unsure = unsure or maybe or self.perm_unsure

        self.guarded[site.id] = owned

        def covered(frame, node) -> bool:
            return _behind(owned, frame, node)

        bare: list = []  # (frame, node) of each use of the object that is not behind a check
        returns: dict = {}  # frame id -> whether each return of the object is behind one
        for f in frames:
            for use, node in self._uses(f, site):
                if use == "pass" and self.ctx(f).both(node) and not self.ctx(f).external(node) \
                        and not self.children.get((id(f), id(node))):
                    unsure = unsure or not covered(f, node)
                if use == "return":
                    returns[id(f)] = returns.get(id(f), True) and covered(f, node)
                if covered(f, node):
                    continue
                if use == "return" and f.caller is not None:
                    continue
                if use == "pass" and self.children.get((id(f), id(node))):
                    continue
                bare.append((f, node))
        seal = self._seal(site, owned, returns)
        if seal is not None:  # outside it, the object is only what it returned: already checked
            bare = [(f, node) for f, node in bare if _within(f, seal)]
        if any(owned.values()) and not bare:
            return OWNED
        # Owner OR admin in separate statements: what is not owned is reached by a role holder only. The role
        # does not show whose object it is, so this is for review, never cleared.
        if bare and all(self._admitted(f, node) for f, node in bare):
            return UNCLEAR
        return UNCLEAR if unsure else UNOWNED

    def _admitted(self, frame, node, hops: int = 0) -> bool:
        """`node`, or the call that led to its frame, is only reached by a user who passes a role test."""
        if self.ctx(frame).role_gated(node, strict=True):
            return True
        up = frame.caller
        return up is not None and hops <= vf.MAX_DEPTH and self._admitted(up, frame.call, hops + 1)

    def _unread_check(self, frame) -> bool:
        """The frame calls something that reads like an access check, in a file that could not be parsed."""
        module = frame.fn.module
        return any(isinstance(n, ast.Call) and _is_check_name(dotted(n.func))
                   and self.project.unparsed_origin(module, dotted(n.func)) for n in ast.walk(frame.fn.node))

    def _unread_user(self, frame, node, followed: Optional[set] = None) -> bool:
        """`node` may be the user, coming from a file that could not be parsed: nothing says what it is, only
        what it is called. It keeps its request mark, as it may as well be a body the client sent.
        `followed` holds the names already read; calls that share it read each name once between them, so
        it must be shared only while none of them has answered True."""
        followed = set() if followed is None else followed
        todo = [(frame, node)]  # any one of these being the user is enough
        while todo:
            frame, node = todo.pop()
            node = _strip_await(node)
            module = frame.fn.module
            name = dotted(node)
            words = _segments(name)
            if "current" in words and words & _USER_WORDS and self.project.unparsed_origin(module, name):
                return True
            if isinstance(node, (ast.Attribute, ast.Subscript)):
                todo.append((frame, node.value))
            elif isinstance(node, ast.Call):
                func = dotted(node.func)
                leaf = func.rpartition(".")[2]
                named = _segments(leaf)
                if leaf[:1].islower() and named & _USER_WORDS and self.project.unparsed_origin(module, func) \
                        and ("current" in named or not any(  # not someone looked up
                            isinstance(x, ast.Name) and _is_id(x.id)
                            for a in [*node.args, *(k.value for k in node.keywords)] for x in ast.walk(a))):
                    return True
                if isinstance(node.func, ast.Attribute):
                    todo.append((frame, node.func.value))
            elif isinstance(node, ast.Name) and (id(frame), node.id) not in followed:
                followed.add((id(frame), node.id))
                shape = _shape(self.project, frame.fn.node)
                todo += [(frame, v) for _s, v in _bindings_of(shape, node.id) if v is not None]
                args = frame.fn.node.args
                param = next((a for a in [*args.posonlyargs, *args.args, *args.kwonlyargs] if a.arg == node.id), None)
                if param is None:
                    continue
                if frame.caller is not None:
                    todo += [(frame.caller, v) for v in _passed(frame, node.id)]
                    continue
                types = [dotted(m) for m in pyentry._members(param.annotation)] if param.annotation is not None else []
                words = set().union(_segments(node.id), *(_segments(t.rpartition(".")[2]) for t in types))
                if words & _USER_WORDS and not words & _BODY_WORDS \
                        and any(t and self.project.unparsed_origin(module, t) for t in types):
                    return True
        return False

    def _unread_user_test(self, frame, site) -> bool:
        """The object is compared with what may be the user, or that user's privileged role is tested."""
        if not self.project.unparsed:
            return False
        ctx = self.ctx(frame)
        model = site.model.rpartition(".")[2]
        chain: set = set()  # the load's own query, whose `filter_by` names the model's columns
        if frame is site.frame and not site.implicit and isinstance(site.node, ast.Call):
            chain = _walk_all([self.chain_top(ctx.shape, site.node)])

        def of_object(x) -> bool:
            return OBJ in ctx.marks(x) \
                or bool(model) and isinstance(x, ast.Attribute) and dotted(x.value).rpartition(".")[2] == model

        tests: list = []
        followed: set = set()  # shared: the first True ends this function
        for n in ast.walk(frame.fn.node):
            if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], _COMPARISONS):
                sides = [n.left, n.comparators[0]]
                if any(of_object(a) and self._unread_user(frame, b, followed) for a, b in (sides, sides[::-1])):
                    return True
            elif isinstance(n, (ast.If, ast.IfExp, ast.While, ast.Assert)):
                tests.append(n.test)
            elif isinstance(n, ast.Call) and id(n) in chain and _leaf(n) == "filter_by":
                if any(self._unread_user(frame, k.value, followed) for k in n.keywords):
                    return True
        # The tests, and what the names in them are bound to: each node and each name is read once.
        names = {x.id for t in tests for x in ast.walk(t) if isinstance(x, ast.Name)}
        todo = tests + [v for name in names for _s, v in _bindings_of(ctx.shape, name) if v is not None]
        read: set = set()
        followed = set()  # the comparisons above found nothing; these are different questions
        while todo:
            n = todo.pop()
            if n in read:
                continue
            read.add(n)
            todo += ast.iter_child_nodes(n)
            if isinstance(n, ast.Attribute) and _privileged(n.attr) and self._unread_user(frame, n.value, followed):
                return True
            if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], _COMPARISONS):
                sides = [n.left, n.comparators[0]]
                if any(_names_only_privileged(a) and self._unread_user(frame, b, followed)
                       for a, b in (sides, sides[::-1])):
                    return True
        return False

    def _seal(self, site, owned: dict, returns: dict):
        """The innermost frame, from the load's up to the route's, that has a check and returns
        the object only behind it."""
        frame = site.frame
        while frame is not None and frame.caller is not None:
            if returns.get(id(frame)) and owned.get(id(frame)):
                again = any(f.fn.node is site.frame.fn.node and not _within(f, frame) for f in self.flow.frames)
                return None if again else frame
            frame = frame.caller
        return None

    def _uses(self, frame, site) -> list:
        """(kind, node) for every place where the object leaves, changes or is passed on."""
        ctx = self.ctx(frame)
        shape = ctx.shape
        skip = set(ctx.gate_nodes)
        out: list = []
        if frame is site.frame and isinstance(site.node, ast.Call):
            top = self.chain_top(shape, site.node)
            skip |= _walk_all([top])
            writes = [n for n in ast.walk(top) if isinstance(n, ast.Call) and _leaf(n) in ("delete", "update")]
            out += [("write", n) for n in writes]

        def has(node) -> bool:
            return node is not None and OBJ in ctx.marks(node)

        for n in ast.walk(frame.fn.node):
            if id(n) in skip:
                continue
            if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)):
                if has(n.value):
                    out.append(("return", n))
            elif isinstance(n, ast.Call):
                leaf = _leaf(n)
                if leaf in _READ_CALLS or leaf == "check_object_permissions" \
                        or leaf in vf._LOG_METHODS and ctx.external(n):
                    continue
                if isinstance(n.func, ast.Attribute) and has(n.func.value):
                    out.append(("call", n))
                elif leaf in ("delete", "update") and has(self.chain_top(shape, n)):
                    out.append(("write", n))  # `delete(Item).where(Item.order_id == obj.id)`
                elif any(has(a) for a in n.args) or any(has(k.value) for k in n.keywords):
                    out.append(("pass", n))
            elif isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    if isinstance(t, (ast.Attribute, ast.Subscript)) and has(t.value):
                        out.append(("write", n))
                    elif isinstance(t, ast.Attribute) and has(n.value):
                        out.append(("store", n))
            elif isinstance(n, ast.Delete):
                if any(has(t) for t in n.targets):
                    out.append(("write", n))
        return out

    def _leaves(self, site) -> bool:
        """In a truncated flow: the object or the id is handed to code that was not followed."""
        for f in self.flow.frames:
            if not isinstance(f.fn.node, _FUNC):
                continue
            ctx = self.ctx(f)
            for n in ast.walk(f.fn.node):
                if not isinstance(n, ast.Call) or n is site.node or self.children.get((id(f), id(n))) \
                        or _leaf(n) in _READ_CALLS | _ITEM_WRITES or ctx.external(n):
                    continue
                for a in [*n.args, *(k.value for k in n.keywords)]:
                    if OBJ in ctx.marks(a) or vf.expr_origins(self.project, self.flow, f, a) & site.param_names:
                        return True
        return False

    # -- Lambda calls that reach an item by key without a load site ------------------

    def _bound(self, frame, node):
        """`node`, or what the name `node` was bound to when that is one thing, unchanged."""
        if isinstance(node, ast.Name):
            binds = _bindings_of(_shape(self.project, frame.fn.node), node.id)
            if len(binds) == 1 and binds[0][1] is not None \
                    and node.id not in _shape(self.project, frame.fn.node).changed:
                return binds[0][1]
        return node

    def key_arguments(self, frame, call: ast.Call) -> list:
        leaf = _leaf(call)
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        if not isinstance(call.func, ast.Attribute):
            return []
        if leaf in _DYNAMO_KEYS:
            doc = kw.get(_DYNAMO_KEYS[leaf])
            if doc is None:
                return [k.value for k in call.keywords if k.arg is None]
            return [doc]
        if leaf == "query" and "KeyConditionExpression" in kw:
            return [kw["KeyConditionExpression"]] + [v for k, v in kw.items() if k == "ExpressionAttributeValues"]
        if leaf == "query" and not call.args:
            return [k.value for k in call.keywords if k.arg is None]  # `table.query(**params)`
        if leaf in _EXECUTE:
            if call.args and self._insert_only(frame, call.args[0]):
                return []  # a new row: no existing one is reached by a key
            return [*call.args[:2], *(kw[k] for k in ("parameters", "params", "vars") if k in kw)]
        return []

    def client_key(self, frame, call: ast.Call, args: list) -> list:
        """The key arguments the client chooses part of."""
        if self._params_written(frame, call) or self._written_out_of_sight(frame, call, args):
            return args
        put = _leaf(call) == "put_item"
        doc = self._reader(frame, call).doc(args[0]) if put else None
        # A name something unread may have written over: the whole item is the client's to choose.
        overwritten = doc is not None and bool(doc.unsure)
        if put and not overwritten and not self._open_partition(frame, call, args[0]):
            args = self._written_keys(frame, call, args[0]) or args
        if put and doc is not None:
            schema = self._schema(frame, call)
            args = [*args, *(v for n, nodes in doc.values.items() for v in nodes.values()
                             if _sort_like(n) and self.user_value(frame, v) == YES
                             for v in self._key_like_values(frame, doc)),
                    *(v for n, nodes in doc.values.items() if schema and n == schema[0] for v in nodes.values())]
        # A claim-keyed query whose filter alone takes the client's choice of person.
        if _leaf(call) == "query" and any(p.client and (p.prefixed or dynamo_user.person(p.name))
                                          for p in self._filter_parts(frame, call)):
            args = [*args, *(k.value for k in call.keywords if k.arg == "FilterExpression")]
        return [a for a in args if REQ in self.marks(frame, a)]

    def _written_out_of_sight(self, frame, call: ast.Call, args: list) -> bool:
        """The client may have put something in the key or item that its display does not show."""
        if self.writes is None:
            return False
        dicts = list(args)
        for k in call.keywords:
            if k.arg is None:  # `**params`: the dicts it holds are sent too
                inner = self._bound(frame, k.value)
                if isinstance(inner, ast.Dict):
                    dicts += inner.values
            elif k.arg in ("ExpressionAttributeValues", "ExpressionAttributeNames"):
                dicts.append(k.value)
        return any(self._sent_writes(frame, call, d) for d in dicts) \
            or any(self._overwritten(frame, n) for d in dicts for n in ast.walk(d))

    def _sent_writes(self, frame, call: ast.Call, node) -> bool:
        """Something else wrote client data into the dict `node` that the call sends. Of an item
        that comes from an object, a name that no key has does not count."""
        anchor = self._anchor(call)
        made, writes = dynamo_object.Objects(self.writes).of(frame, node, anchor)
        writes = [w for w in [*writes, *self.writes.of(frame, node, anchor)] if w.client and w.hidden]
        if made and _leaf(call) == "put_item" and writes:
            schema = self._schema(frame, call) or ()
            writes = [w for w in writes if w.name is None or w.name in schema or _key_like(w.name)]
        return bool(writes)

    def _params_written(self, frame, call: ast.Call) -> bool:
        """The client may write into a dict inside `**params`: `params['Key'].update(body)`."""
        return self.writes is not None and any(
            k.arg is None and any(w.client for w in self.writes.nested(frame, k.value, self._anchor(call)))
            for k in call.keywords)

    def _anchor(self, call: ast.Call) -> ast.Call:
        """The call in the source: itself, or the batch a single-item call stands for."""
        got = self._anchors.get(id(call))
        return got[1] if got else call

    def _bulk_access(self, frame, call: ast.Call) -> str:
        """The worst severity of the entries of a batch or transaction, "" when each is the user's."""
        if self.writes is None:
            return ""
        requests = dynamo_bulk.Requests(self.writes, frame, lambda fn: _shape(self.project, fn), call)
        found = [""]
        if requests.given is not None and self._entries_changed(frame, call, requests):
            found.append("medium")
        for single, node, home, anchor in requests.entries:
            self._anchors[id(single)] = (single, anchor)  # kept: `dynamo_schema` caches by id
            self.project.__dict__.setdefault("_dynamo_singles", []).append(single)
            if self.client_key(home, single, [node]):
                found.append(self.access(home, single, [node]))
        if requests.built and self._has_client_data() \
                or any(self._client_chosen(*at) or any(w.client and w.hidden for w in self.writes.of(*at, call))
                       for at in ((requests.home.get(id(n), (frame,))[0], n) for n in requests.unread)):
            found.append("medium")
        return max(found, key=("", "low", "medium", "high").index)

    def _entries_changed(self, frame, call: ast.Call, requests) -> bool:
        """The client may have changed an entry of the request after it was listed. A key holds key
        names only; of an item that is put, only a name a key can have counts."""
        puts = [(home, single) for single, _node, home, _anchor in requests.entries
                if _leaf(single) == "put_item"]
        schema = {n for at in puts for n in self._schema(*at) or ()}
        return any(w.client and w.hidden and (not puts or w.name is None or w.name in schema or _key_like(w.name))
                   for w in self.writes.entries(frame, requests.given, call, requests.depth, requests.listed))

    def _has_client_data(self) -> bool:
        """Something in the flow is the client's: a request filled in place may hold it."""
        if self._client_data is None:
            self._client_data = any(
                isinstance(n, (ast.Name, ast.Subscript)) and self._client_chosen(f, n)
                for f in self.flow.frames if isinstance(f.fn.node, _FUNC) for n in ast.walk(f.fn.node))
        return self._client_data

    def _overwritten(self, frame, node, seen: Optional[set] = None) -> bool:
        """`node` is read from a dict (the verified claims) under a name the client may write."""
        if self.writes is None:
            return False
        seen = set() if seen is None else seen
        todo = [node]  # not by recursion: a value may pass through very many names
        while todo:
            node = todo.pop()
            if isinstance(node, ast.Name):
                if (id(frame), node.id) not in seen:
                    seen.add((id(frame), node.id))
                    todo += [v for _s, v in _bindings_of(_shape(self.project, frame.fn.node), node.id)
                             if v is not None]
            elif self._rewrites(frame, node):
                return True
        return False

    def _rewrites(self, frame, node) -> bool:
        key = base = None
        if isinstance(node, ast.Subscript):
            base, key = node.value, node.slice
        elif isinstance(node, ast.Call) and _leaf(node) == "get" and isinstance(node.func, ast.Attribute) \
                and node.args:
            base, key = node.func.value, node.args[0]
        name = _key_name(key)
        if not name or not isinstance(base, ast.Name):
            return False
        memo = (id(frame), base.id)
        if memo not in self._rewritten:
            self._rewritten[memo] = (set(), frame)  # a name read while its own writes are collected
            self._rewritten[memo] = ({w.name for w in self.writes.through(frame, base.id)
                                      if w.client and not w.unread}, frame)
        got = self._rewritten[memo][0]
        return name in got or None in got

    def _user(self, frame, node) -> Optional[str]:
        """`user_value`, for a DynamoDB key: what the client can write over is not the user, and a
        claim the handler verified itself is."""
        if any(self._overwritten(frame, n) for n in ast.walk(node)):
            return None
        if self.identity is not None and self.identity.verified(frame, node):
            return YES
        return self.user_value(frame, node)

    def _claim_names(self, frame, nodes) -> frozenset:
        """The claims the values are read from; empty outside a Lambda handler."""
        if self.identity is None:
            return frozenset()
        return frozenset().union(*(self.identity.claims(frame, v) for v in nodes))

    def _part(self, frame, name: str, nodes, proven: bool = True, client: Optional[bool] = None,
              op: str = "eq") -> dynamo_keys.Part:
        user = proven and self._is_the_user(frame, nodes)
        if client is None:
            client = not proven or any(self._client_chosen(frame, v) for v in nodes)
        claims = self._claim_names(frame, nodes) if user else frozenset()
        text = lambda n: dynamo_schema.literal(self.project, frame.fn, n)
        prefixed = any(_person_prefix(self._bound(frame, v), text) for v in nodes)
        return dynamo_keys.Part(name, user, client, proven, op, claims, prefixed)

    def _open_partition(self, frame, call: ast.Call, item) -> bool:
        """The item is copied from elsewhere and a sort key is written over it, but not always a
        partition key: that one is whatever the source holds."""
        entries = self._written_entries(frame, call, item)
        if not any(n == "sk" for n, _v, _s in entries) or any(n in ("pk", "id") and s for n, _v, s in entries):
            return False
        if isinstance(item, ast.Name):
            binds = _bindings_of(_shape(self.project, frame.fn.node), item.id)
            item = binds[0][1] if len(binds) == 1 else item
        return not isinstance(item, ast.Dict) or None in item.keys

    def _written_keys(self, frame, call: ast.Call, item) -> list:
        return [v for _name, v, _sure in self._written_entries(frame, call, item)]

    def _written_entries(self, frame, call: ast.Call, item) -> list:
        """(name, value, always written) for the id entries of the item a `put_item` writes; empty
        when they cannot all be read."""
        doc = self._bound(frame, item)
        if isinstance(doc, ast.Dict):
            entries = list(zip(doc.keys, doc.values))
            spread = max((i + 1 for i, (k, _v) in enumerate(entries) if k is None), default=0)
            keys = [(k.value.lower(), v, True) for k, v in entries[spread:]
                    if _key_name(k) and (_is_id(k.value) or k.value.lower() in ("pk", "sk", "key"))]
            # After a `**spread`, only a primary key written over it says which item this is.
            if spread and not any(_key_name(k).lower() in _PRIMARY_KEYS for k, _v in entries[spread:] if k):
                return []
            return keys
        if not isinstance(doc, ast.Name):
            return []
        # `item = body; item['id'] = new_id(); item['owner'] = sub`
        binds = _bindings_of(_shape(self.project, frame.fn.node), doc.id)
        if len(binds) != 1 or binds[0][1] is None:
            return []
        shape = _shape(self.project, frame.fn.node)
        written: dict = {}
        sure: set = set()
        for n in ast.walk(frame.fn.node):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in vf._MUTATORS \
                    and dotted(n.func.value) == doc.id:
                return []
            if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    if not (isinstance(t, ast.Subscript) and dotted(t.value) == doc.id):
                        continue
                    name = _key_name(t.slice).lower()
                    if not name or isinstance(n, ast.AugAssign):
                        return []
                    if name not in _PRIMARY_KEYS:
                        continue
                    written.setdefault(name, []).append(n.value)
                    if id(call) in _walk_all(shape.following(n)):
                        sure.add(name)
        literal = binds[0][1]
        if isinstance(literal, ast.Dict) and None not in literal.keys:
            for k, v in zip(literal.keys, literal.values):
                name = _key_name(k).lower()
                if name in _PRIMARY_KEYS and name not in sure:
                    written.setdefault(name, []).append(v)
                    sure.add(name)
        return [(name, v, name in sure) for name, values in written.items() for v in values] if sure else []

    def _insert_only(self, frame, statement) -> bool:
        sql = self._sql_text(frame, statement)
        return sql is not None and sql.lstrip().startswith("insert") \
            and not re.search(r"\b(select|update|delete|replace)\b", sql)

    def _sql_text(self, frame, statement) -> Optional[str]:
        """A literal statement, in lower case."""
        statement = self._bound(frame, statement)
        if isinstance(statement, ast.Call) and _leaf(statement) == "text" and len(statement.args) == 1:
            statement = self._bound(frame, statement.args[0])
        if isinstance(statement, ast.Constant) and isinstance(statement.value, str):
            return statement.value.lower()
        return None

    def _reader(self, frame, call: ast.Call) -> dynamo_keys.Reader:
        call = self._anchor(call)
        other = None if self.writes is None else lambda use: self.writes.of_use(frame, use, call)
        return dynamo_keys.Reader(self.project, frame.fn, _shape(self.project, frame.fn.node), call, other)

    def _is_the_user(self, frame, nodes) -> bool:
        return all(self._user(frame, v) == YES for v in nodes)

    def _holds_user(self, frame, node) -> bool:
        """Some part of `node` is the user."""
        return any(isinstance(n, (ast.Name, ast.Attribute, ast.Subscript, ast.Call))
                   and self._user(frame, n) == YES for n in ast.walk(node))

    def _restated(self, frame, call: ast.Call) -> frozenset:
        """The columns the call's key or item is given the user in: a condition that says the same
        of one of them holds for whatever item the key reaches, so it restricts nothing. "*" when a
        part that cannot be read may hold the user."""
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        node = kw.get("Item" if _leaf(call) == "put_item" else "Key")
        if node is None:
            return frozenset()
        doc = self._reader(frame, call).doc(node)
        if doc is None:
            node = self._bound(frame, node)
            made = any(isinstance(n, ast.Call) and not self.ctx(frame).external(n) for n in ast.walk(node))
            return frozenset({"*"}) if made or self._holds_user(frame, node) else frozenset()
        names = {n for n, nodes in doc.values.items()
                 if any(self.user_value(frame, v) == YES for v in nodes.values())}
        if any(self._holds_user(frame, v) for v in doc.opaque.values()):
            names.add("*")
        if _leaf(call) == "put_item":  # only what is part of the key restates
            schema = self._schema(frame, call)
            names = {n for n in names if n == "*" or _sort_like(n) or schema and n in schema}
        return frozenset(names)

    def _condition_scoped(self, frame, call: ast.Call) -> bool:
        """A `ConditionExpression` that lets the write through only on the user's own item."""
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        condition = kw.get("ConditionExpression")
        if condition is None:
            return False
        condition = self._bound(frame, condition)
        restated = self._restated(frame, call)
        if "*" in restated:
            return False
        key = kw.get("Item" if _leaf(call) == "put_item" else "Key")
        doc = None if key is None else self._reader(frame, call).doc(key)
        # A tenant's condition says nothing of which person's row a client-chosen key reaches.
        chosen = [] if doc is None else [p for p in self._parts(frame, doc) if p.client]
        if not isinstance(condition, (ast.Constant, ast.JoinedStr)):
            return self._key_condition(frame, condition, restated, chosen)
        if not (isinstance(condition, ast.Constant) and isinstance(condition.value, str)
                and "ExpressionAttributeValues" in kw) or re.search(r"(?i)\b(or|not)\b", condition.value):
            return False
        values = self._reader(frame, call).doc(kw["ExpressionAttributeValues"])
        if values is None or any(p not in values.values or p in values.unsure
                                 for p in re.findall(r":\w+", condition.value)):
            return False
        users = {n for n, nodes in values.values.items() if self._is_the_user(frame, nodes.values())
                 and not dynamo_keys.foreign([self._part(frame, n, list(nodes.values())), *chosen])}
        for m in re.finditer(r"([#\w.]+)\s*(?<![<>!=])=\s*(:\w+)|(:\w+)\s*=\s*([#\w.]+)", condition.value):
            column, value = (m.group(1), m.group(2)) if m.group(1) else (m.group(4), m.group(3))
            column = self._column(frame, call, column)
            if value in users and (column is None or self._owner_column(column) and column not in restated):
                return True
        return False

    def _column(self, frame, call: ast.Call, name: str) -> Optional[str]:
        """The attribute an expression string names; "" when it cannot be read, None for a `#name`
        the call never defines, which the service rejects, so nothing is written."""
        if not name.startswith("#"):
            return name
        kw = {k.arg: k.value for k in call.keywords}
        if None in kw:
            return ""
        if "ExpressionAttributeNames" not in kw:
            return None
        names = self._reader(frame, call).doc(kw["ExpressionAttributeNames"])
        if names is None or name in names.unsure:
            return ""
        nodes = list(names.values.get(name, {}).values())
        return _key_name(nodes[0]) if len(nodes) == 1 else ""

    def _owner_column(self, column: str) -> bool:
        return column.replace("_", "").lower() in _OWNER_COLUMNS

    def _new_item_only(self, frame, call: ast.Call, item) -> bool:
        """`attribute_not_exists(<key>)`: the put is refused when the key is already taken."""
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        condition = kw.get("ConditionExpression")
        if condition is None:
            return False
        condition = self._bound(frame, condition)
        columns: list = []
        if isinstance(condition, ast.Constant) and isinstance(condition.value, str):
            if re.search(r"(?i)\b(or|not)\b", condition.value):
                return False
            columns = [self._column(frame, call, n)
                       for n in re.findall(r"\battribute_not_exists\s*\(\s*([#\w.]+)\s*\)", condition.value)]
        elif isinstance(condition, ast.Call) and _leaf(condition) == "not_exists" \
                and isinstance(condition.func, ast.Attribute):
            columns = [_attr_name(condition.func.value)]
        ids = [_key_name(k) for k in getattr(self._bound(frame, item), "keys", ()) if _is_id(_key_name(k))]
        # A column that is not the key is absent from other items too.
        return any(c.lower() in _PRIMARY_KEYS or ids == [c] for c in columns if c)

    def _schema(self, frame, call: ast.Call) -> Optional[tuple]:
        return dynamo_schema.schema_for(self.project, frame.fn, call)

    def _key_like_values(self, frame, doc: dynamo_keys.Doc) -> list:
        """What an item gives the attributes that look like a key other than the sort key."""
        return [v for n, nodes in doc.values.items() if not _sort_like(n)
                and (_is_id(n) or n.lower().endswith(("key", "pk", "hash", "partition"))) for v in nodes.values()]

    def _parts(self, frame, doc: dynamo_keys.Doc) -> list:
        return [self._part(frame, name, list(nodes.values()), name not in doc.unsure)
                for name, nodes in doc.values.items()]

    def _loose(self, frame, doc: dynamo_keys.Doc) -> bool:
        """The client has a say in a part of the key whose names are not read."""
        return not doc.closed and any(self._client_chosen(frame, v) for v in doc.opaque.values())

    def _foreign(self, frame, doc: Optional[dynamo_keys.Doc]) -> bool:
        return doc is not None and dynamo_keys.foreign(self._parts(frame, doc), self._loose(frame, doc))

    def _argument(self, frame, call: ast.Call, node) -> Optional[tuple]:
        """(frame, call, value) where the key `node` of `call` is built: a parameter's is the
        caller's argument. None for a parameter whose argument cannot be read."""
        while isinstance(node, ast.Name) and frame.call is not None and frame.caller is not None:
            args = frame.fn.node.args
            if node.id not in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
                break
            shape, passed = _shape(self.project, frame.fn.node), _passed(frame, node.id)
            if len(passed) != 1 or node.id in shape.bindings or self.writes is None \
                    or any(w.client for w in self.writes.own(frame, node.id, self._anchor(call))):
                return None
            frame, call, node = frame.caller, frame.call, passed[0]
        return frame, call, node

    def _key_pins(self, frame, call: ast.Call, node) -> tuple:
        """(why the key `node` reaches only the user's items or None, whether the user is in it)."""
        schema = self._schema(frame, call)
        frame, call, node = self._argument(frame, call, node) or (frame, call, node)
        doc = self._reader(frame, call).doc(node)
        if doc is None:
            held = bool(self.marks(frame, node) & {USER, UNSURE}) or self._holds_user(frame, self._bound(frame, node))
            if not held and isinstance(node, ast.Name):  # bound twice, with the user in each
                values = [v for _s, v in _bindings_of(_shape(self.project, frame.fn.node), node.id)]
                held = bool(values) and all(v is not None and self._holds_user(frame, v) for v in values)
            return None, held
        why = dynamo_keys.pins(self._parts(frame, doc), not doc.closed, schema,
                               _OWNER_KEY_COLUMNS, self._loose(frame, doc))
        return why, any(self._holds_user(frame, v) for v in doc.every.values())

    def _get_item(self, frame, call: ast.Call) -> tuple:
        return self._key_pins(frame, call, next(k.value for k in call.keywords if k.arg == "Key"))

    def _query_entries(self, frame, call: ast.Call, node) -> Optional[list]:
        """(column, values, operator) of a `Key(...)` condition; None when part of it is not read."""
        node = self._bound(frame, node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitAnd):
            left = self._query_entries(frame, call, node.left)
            right = self._query_entries(frame, call, node.right)
            return None if left is None or right is None else left + right
        if isinstance(node, ast.Call) and node.args and isinstance(node.func, ast.Attribute):
            made = node.func.value
            op = "eq" if node.func.attr == "eq" else "range" if node.func.attr in _SORT_OPERATORS else ""
            if op and isinstance(made, ast.Call) and len(made.args) == 1:
                return [(self._reader(frame, call).name(made.args[0]) or "", [a], op) for a in node.args]
        return None

    def _string_entries(self, frame, call: ast.Call, text, values) -> Optional[list]:
        """The same for a condition written as a string: every placeholder must have one value."""
        text = self._bound(frame, text)
        if not (isinstance(text, ast.Constant) and isinstance(text.value, str) and values is not None):
            return None
        read = dynamo_keys.atoms(text.value)
        doc = self._reader(frame, call).doc(values)
        if read is None or doc is None or any(p not in doc.values or p in doc.unsure for _c, p, _o in read):
            return None
        return [(self._column(frame, call, c) or "", list(doc.values[p].values()), op) for c, p, op in read]

    def _filter_parts(self, frame, call: ast.Call) -> list:
        """What a query's `FilterExpression` compares: a string, or `Attr(...)` read as `Key(...)` is."""
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        if "FilterExpression" not in kw:
            return []
        condition = self._bound(frame, kw["FilterExpression"])
        entries = self._string_entries(frame, call, condition, kw.get("ExpressionAttributeValues")) \
            if isinstance(condition, ast.Constant) else self._query_entries(frame, call, condition)
        return [self._part(frame, name, nodes, op=op) for name, nodes, op in entries or ()]

    def _query_pins(self, frame, call: ast.Call, args: list) -> Optional[str]:
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        condition = self._bound(frame, args[0])
        schema = self._schema(frame, call)
        text = isinstance(condition, ast.Constant)
        values = kw.get("ExpressionAttributeValues")
        entries = self._string_entries(frame, call, condition, values) if text \
            else self._query_entries(frame, call, condition)
        if entries is None:
            return None
        parts = [self._part(frame, name, nodes, True, any(self._client_chosen(frame, v) for v in nodes), op)
                 for name, nodes, op in entries]
        chosen = self._filter_parts(frame, call)
        if dynamo_keys.foreign(parts + [p for p in chosen if p.client]):
            return None
        why = dynamo_keys.pins(parts, False, schema, _OWNER_KEY_COLUMNS)
        if why or schema or not text:
            return why
        # A filter on the owner's column returns only the rows that name the user.
        for p in chosen:
            if p.op == "eq" and p.user and (p.name.replace("_", "").lower() in _OWNER_KEY_COLUMNS
                                            or dynamo_user.claimed(p.name, p.claims)):
                return "column"
        return None

    def _put_access(self, frame, call: ast.Call, item) -> str:
        """A put replaces whatever holds the key: the key itself must be the user's, or the
        condition must keep it off another user's item."""
        doc = self._reader(frame, call).doc(item)
        schema = self._schema(frame, call)

        def user(name: str) -> bool:
            return doc is not None and name in doc.values and name not in doc.unsure \
                and self._is_the_user(frame, doc.values[name].values())

        def client(name: str) -> bool:
            return name in doc.unsure or any(self._client_chosen(frame, v) for v in doc.values[name].values())

        foreign = self._foreign(frame, doc)  # a tenant's partition, a person the client chooses
        if doc is not None and schema and not foreign:
            partition, sort = schema
            if user(partition) or partition in doc.values and not client(partition) and sort and user(sort):
                return ""
        elif doc is not None and not foreign:
            names = {n.lower(): n for n in doc.values}
            if "pk" in names and user(names["pk"]) or "id" in names and user(names["id"]) \
                    and not ("pk" in names and client(names["pk"])):
                return ""
            # The user as the sort key alone, in an item with nothing that looks like another key.
            if "sk" in names and user(names["sk"]) and doc.closed and not {"pk", "id"} & names.keys() \
                    and not any(REQ in self.marks(frame, v) for v in self._key_like_values(frame, doc)):
                return ""
        if self._condition_scoped(frame, call) or self._new_item_only(frame, call, item):
            return ""
        if doc is None or schema or not doc.closed:  # an unread part may supply the key
            return "medium"
        owned = not foreign and any(
            user(n) and (n.replace("_", "").lower() in _OWNER_KEY_COLUMNS
                         or dynamo_user.claimed(n, self._claim_names(frame, doc.values[n].values())))
            for n in doc.values)
        # A client-chosen `id` or `pk` is likely the whole key: the put then replaces another's item.
        whole = any(n.lower() in ("id", "pk") and client(n) for n in doc.values)
        return "low" if owned and not whole else "medium"

    def _by_column(self, frame, call: ast.Call) -> None:
        """Count a call cleared only by the name of its column, for the scan note."""
        mod = self.project.module(frame.fn.module)
        if mod is not None and not mod.is_test and self._schema(frame, call) is None:
            self.project.__dict__.setdefault("_dynamo_by_column", set()).add(
                (mod.pf.rel.replace("\\", "/"), call.lineno, call.col_offset))

    def access(self, frame, call: ast.Call, args: list) -> str:
        """"" when the key or condition of the call pins it to the user's own items, else the
        severity of the finding."""
        leaf = _leaf(call)
        if self._params_written(frame, call):
            return "medium"
        if leaf == "put_item":
            return self._put_access(frame, call, args[0])
        if leaf in _DYNAMO_KEYS:
            why = self._key_pins(frame, call, args[0])[0]
            if why == "proven" or leaf != "get_item" and self._condition_scoped(frame, call):
                return ""
            if why == "column" and leaf == "update_item":
                return "low"  # it can create an item under a partition the client chose
        elif leaf == "query":
            why = self._query_pins(frame, call, args)
        else:
            return "" if len(args) > 1 and self._sql_scoped(frame, args[0], args[1]) else "medium"
        if why == "column":
            self._by_column(frame, call)
        return "" if why else "medium"

    def _client_chosen(self, frame, node) -> bool:
        """The client has, or may have, a say in the value: not shown to be the user's or the server's."""
        if any(self._overwritten(frame, n) for n in ast.walk(node)):
            return True
        return bool(self.marks(frame, node) & {REQ, UNSURE}) and self._user(frame, node) != YES

    def sort_keyed_load(self, site) -> bool:
        """A `get_item` whose key holds the user and does not pin the item."""
        if not (isinstance(site.node, ast.Call) and any(k.arg == "Key" for k in site.node.keywords)
                and _leaf(site.node) == "get_item"):
            return False
        pinned, held = self._get_item(site.frame, site.node)
        return not pinned and held

    def _key_condition(self, frame, node, restated: frozenset = frozenset(), chosen: list = ()) -> bool:
        node = self._bound(frame, node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitAnd):
            return self._key_condition(frame, node.left, restated, chosen) \
                or self._key_condition(frame, node.right, restated, chosen)
        return isinstance(node, ast.Call) and _leaf(node) == "eq" and len(node.args) == 1 \
            and isinstance(node.func, ast.Attribute) and self._owner_column(_attr_name(node.func.value)) \
            and _attr_name(node.func.value) not in restated and self._user(frame, node.args[0]) == YES \
            and not dynamo_keys.foreign([self._part(frame, _attr_name(node.func.value), [node.args[0]]), *chosen])

    def _sql_scoped(self, frame, statement, parameters) -> bool:
        """A literal statement whose `column = <user>` is in its WHERE clause, or an INSERT of the user."""
        sql, parameters = self._sql_text(frame, statement), self._bound(frame, parameters)
        if sql is None:
            return False
        if isinstance(parameters, (ast.Tuple, ast.List)):
            users = {i for i, v in enumerate(parameters.elts) if self.owner_value(frame, v) == YES}
        elif isinstance(parameters, ast.Dict):
            users = {k.value.lower() for k, v in zip(parameters.keys, parameters.values)
                     if isinstance(k, ast.Constant) and isinstance(k.value, str)
                     and self.owner_value(frame, v) == YES}
        else:
            return False
        if not users:
            return False
        if sql.lstrip().startswith("insert"):
            return not re.search(r"\b(select|update|replace)\b", sql)
        where = re.search(r"\bwhere\b", sql)
        if where is None or re.search(r"\b(or|not|union)\b", sql):
            return False
        for i, m in enumerate(_PLACEHOLDER.finditer(sql)):
            name = m.group(1) or m.group(2)
            if (name or i) in users and m.start() > where.end() and re.search(r"(?<![!<>])=\s*$", sql[:m.start()]):
                return True
        return False

    def _loaded(self, frame, node) -> bool:
        return any(m.startswith("load:") for m in vf.expr_marks(self.project, self.flow, frame, node))

    def _key_replaced(self, frame, call: ast.Call, args: list) -> bool:
        """What the client chose was written over a key attribute of the loaded row the call sends.
        Where the row was loaded by the user's own id, that column is the one that matters."""
        if self.writes is None:
            return False
        put = _leaf(call) == "put_item"
        schema = (self._schema(frame, call) or ()) if put else ()
        keys, owners, loaded_by = set(), set(), set()
        for site in self.flow.loads:
            sent = next((k.value for k in getattr(site.node, "keywords", ()) if k.arg == "Key"), None)
            if sent is None or not any(f"load:{site.id}" in self.marks(frame, a) for a in args):
                continue
            doc = self._reader(site.frame, site.node).doc(sent)
            for name, nodes in (doc.values.items() if doc is not None else ()):
                keys.add(name)
                loaded_by |= {(name, ast.dump(v)) for v in nodes.values()}
                if name not in doc.unsure and (dynamo_user.person(name) or name.lower() == "pk"
                                               or name in schema[:1]) \
                        and self._is_the_user(site.frame, nodes.values()):
                    owners.add(name)
        matter = owners | set(schema[:1]) if owners else keys | set(schema)

        def matters(name: str) -> bool:
            """A column written by its name."""
            if name in keys | set(schema) | matter:
                return True
            if owners:
                return False
            return dynamo_user.person(name) if keys else _key_like(name)

        def kept(frame, node, name: str) -> bool:
            return (name, ast.dump(node)) in loaded_by or self._kept(frame, node)

        def settled(names) -> bool:
            """Where which names were written is not known: the owner's columns are written after."""
            if owners or keys:
                return matter <= set(names)
            return matter <= set(names) and any(
                n.replace("_", "").lower() in _OWNER_KEY_COLUMNS or dynamo_user.person(n) for n in names)

        def replaced(writes: list, name: Optional[str] = None) -> bool:
            for w in writes:
                if not w.client:
                    continue
                if w.name is None:
                    if not (w.but and (settled(w.but) if name is None else name in w.but)):
                        return True
                elif w.name == name if name is not None else matters(w.name):
                    return True
            return False

        if not put:  # a key read from the row: only what was written over that name
            if any(self._overwritten(frame, n) for a in args for n in ast.walk(a)):
                return True
            for a in args:
                for n in ast.walk(self._bound(frame, a)):
                    if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and _key_name(n.slice) \
                            and self._loaded(frame, n.value) and replaced(
                                self.writes.row(frame, n.value, call, settled, kept), _key_name(n.slice)):
                        return True
            return False
        for a in args:
            if replaced(self.writes.row(frame, a, call, settled, kept)) \
                    and not (isinstance(a, ast.Name) and settled(self._reset(frame, call, a.id, matters, kept))):
                return True
        return False

    def _kept(self, frame, node) -> bool:
        """The user's value, or the loaded row's own that nothing has written over."""
        if self._user(frame, node) == YES:
            return True
        return self._loaded(frame, node) and not self._overwritten(frame, node) \
            and not self._client_chosen(frame, node)

    def _reset(self, frame, call: ast.Call, name: str, matters, kept) -> set:
        """The columns written with the user's value after everything else that changes the dict
        `name`, on every way to `call`."""
        shape = _shape(self.project, frame.fn.node)
        uses = dynamo_keys.index(shape)[0].get(name, ())
        done: dict = {}
        for n in uses:
            up = shape.parent.get(id(n))
            if isinstance(up, ast.Subscript) and up.value is n and isinstance(up.ctx, ast.Store) \
                    and _key_name(up.slice):
                st = shape.statement(up)
                if isinstance(st, ast.Assign) and up in st.targets and id(call) in _walk_all(shape.following(st)) \
                        and kept(frame, st.value, _key_name(up.slice)):
                    done[_key_name(up.slice)] = st
        if not done:
            return set()
        first = min(st.lineno for st in done.values())
        if any(st.lineno > first for st, _v in _bindings_of(shape, name)) \
                or any(isinstance(v, ast.Name) for _s, v in _bindings_of(shape, name)):
            return set()
        for n in uses:
            if n.lineno <= first:
                continue
            up = shape.parent.get(id(n))
            if isinstance(up, ast.Subscript) and up.value is n:
                above = shape.parent.get(id(up))
                if isinstance(up.ctx, ast.Load):
                    if not isinstance(above, (ast.Attribute, ast.Subscript)):
                        continue
                    return set()
                key = _key_name(up.slice)
                if key and (key in done or not matters(key)):
                    continue
                return set()
            if isinstance(up, ast.keyword):
                above = shape.parent.get(id(up))
                if up.arg is not None and isinstance(getattr(above, "func", None), ast.Attribute) \
                        and above.func.attr in dynamo_keys.BOTO_CALLS:
                    continue
                return set()
            if isinstance(up, ast.Call) and dynamo_keys.pure(up.func) or isinstance(up, (ast.Return, ast.Compare)):
                continue
            return set()
        return set(done)

    def unrecorded_access(self, verdicts: dict) -> list:
        """(frame, call, severity) for each keyed call by a client id that no load site answers for."""
        loads = {id(site.node) for site in self.flow.loads}
        out = []
        for f in self.flow.frames:
            if not isinstance(f.fn.node, _FUNC):
                continue
            for n in ast.walk(f.fn.node):
                if not isinstance(n, ast.Call) or id(n) in loads:
                    continue
                if _leaf(n) in dynamo_bulk.CALLS and isinstance(n.func, ast.Attribute):
                    severity = self._bulk_access(f, n)
                    if severity:
                        out.append((f, n, severity))
                    continue
                args = self.key_arguments(f, n)
                if not args:
                    continue
                loaded = any(self._loaded(f, a) for a in args)
                # A loaded row is the handler's own, unless the client can write over its key.
                if loaded and not self._key_replaced(f, n, args):
                    continue
                client = args if loaded else self.client_key(f, n, args)
                severity = self.access(f, n, args) if client else ""
                if not severity:
                    continue
                origins = frozenset().union(*(vf.expr_origins(self.project, self.flow, f, a) for a in client))
                # A load of the same ids is already reported, or its check covers this call.
                if origins and not loaded and any(origins <= site.param_names
                                   and (verdicts.get(site.id) != OWNED
                                        or _behind(self.guarded.get(site.id, {}), f, n))
                                   for site in self.flow.loads):
                    continue
                out.append((f, n, severity))
        return out

    # -- verdict -----------------------------------------------------------------

    def ownership(self, site) -> str:
        """The verdict on one load. Where evidence was refused only for what it says of the user (a
        role compared, an active-account bypass), the load is judged again with such evidence
        admitted. That decides which way it errs: a load it leaves UNOWNED is a sure finding, and
        one it would have cleared, or left unclear, is for review."""
        self.refused = False
        got = self._ownership(site)
        if got == OWNED and self._rests_on_redefined(site):
            return UNCLEAR
        if got == OWNED or not self.refused:
            return got
        kept = self.guarded, self.restated, self._ctxs
        self.guarded, self.restated, self._ctxs, self.lenient = {}, {}, {}, True
        try:
            again = self._ownership(site)
        finally:
            self.guarded, self.restated, self._ctxs = kept
            self.lenient = False
        return UNOWNED if again == UNOWNED else UNCLEAR

    def _rests_on_redefined(self, site) -> bool:
        """A function that takes part in clearing this load has more than one definition: one on the way to
        the load, one the object is given to, one whose result is the user, or one the framework calls."""
        chain: set = set()
        f = site.frame
        while f is not None:
            chain.add(id(f))
            f = f.caller
        mark = f"load:{site.id}"
        for f in self.flow.frames:
            if not _frame_redefined(self.project, f):
                continue
            if id(f) in chain or f.call is None or any(mark in v for v in f.marks.values()) \
                    or f.caller is not None and USER in self.marks(f.caller, f.call):
                return True
        return False

    def _ownership(self, site) -> str:
        self.mark = f"load:{site.id}"
        frame = site.frame
        results: list = []
        if UNSURE in site.key_marks:
            results.append(MAYBE)
        if site.implicit:
            cls = self._view(frame)
            own = self.flow.engine.querysets.get(site.id)
            if own is None and cls is not None:
                own = next((f for f in self.flow.frames if f.fn.node.__class__ in _FUNC
                            and f.fn.node is getattr(find_method(self.project, cls, "get_queryset"), "node", 0)), None)
            if own is not None:
                got = self.returns_scope(own, set())
                if got == YES:
                    return OWNED
                results.append(got)
            elif cls is not None and find_method(self.project, cls, "get_queryset") is not None:
                results.append(MAYBE)
            if self._is_drf(cls):
                got = self.object_permission()
                if got == YES:
                    return OWNED
                results.append(got)
            elif cls is not None and find_method(self.project, cls, "test_func") is not None:
                results.append(MAYBE)  # a `UserPassesTestMixin` check is not read
        elif isinstance(site.node, ast.Call):
            shape = _shape(self.project, frame.fn.node)
            top = self.chain_top(shape, site.node)
            dynamo = _leaf(site.node) == "get_item" and any(k.arg == "Key" for k in site.node.keywords)
            why = None
            if dynamo:
                why = self._get_item(frame, site.node)[0]
                sent = next(k.value for k in site.node.keywords if k.arg == "Key")
                if self._argument(frame, site.node, sent) is None:
                    results.append(MAYBE)  # a parameter key that cannot be read
                if why != "proven":
                    self.restated[self.mark] = self._restated(frame, site.node)
            got = self.scope(frame, top, set())
            if got == YES:
                if why == "column":
                    self._noted(site)
                return OWNED
            results.append(got or (MAYBE if self._added_later(frame, shape, top) else None))
            if self._from_owned(site, top) or self._pinned(site, top):
                return OWNED
            self.mark = f"load:{site.id}"
        got = self.checked(site)
        if got == OWNED:
            return OWNED
        if got == UNCLEAR or MAYBE in results or self.flow.truncated and self._leaves(site):
            return UNCLEAR
        return UNOWNED

    def _noted(self, site) -> None:
        """A load cleared by its column's name alone, not by a check of the object as well."""
        had = site.id in self.guarded
        checked = self.checked(site)
        if not had:
            self.guarded.pop(site.id, None)
        if checked != OWNED:
            self._by_column(site.frame, site.node)

    def _from_owned(self, site, top) -> bool:
        """The query starts from an object the user was shown to own: `order.items`."""
        frame = site.frame
        cur = _strip_await(top)
        if isinstance(cur, ast.Call) and _leaf(cur) in ("get_object_or_404", "get_list_or_404") and cur.args:
            cur = cur.args[0]
        attrs: list = []
        models = False
        while not isinstance(cur, ast.Name):
            if isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
                models = models or any(self.flow.engine._is_model(frame, a) for a in cur.args)
                cur = cur.func.value
            elif isinstance(cur, ast.Attribute):
                attrs.append(cur.attr)
                cur = cur.value
            elif isinstance(cur, (ast.Subscript, ast.Await)):
                cur = cur.value
            else:
                return False
        # One relation only: further hops can lead back out to other users' rows.
        if len(attrs) != 1 or attrs[0] in _UNSCOPING_ATTRS or models:
            return False
        return self._owned_object(site, cur)

    def _owned_object(self, site, cur) -> bool:
        """`cur` is another load, shown to be the user's before `site` runs."""
        frame = site.frame
        self.mark = f"load:{site.id}"
        marks = {m for m in self.marks(frame, cur) if m.startswith("load:")} - {f"load:{site.id}"}
        parents = [s for s in self.flow.loads if f"load:{s.id}" in marks]
        if not marks or len(parents) != len(marks):
            return False
        self._judging.add(site.id)
        try:
            for parent in parents:
                if parent.id in self._judging or self._ownership(parent) != OWNED \
                        or not self.ctx(frame).stable(cur):
                    return False
                # Owned by a check, not by its query: the child must come after that check.
                if parent.id in self.guarded and not _behind(self.guarded[parent.id], frame, site.node):
                    return False
            return True
        finally:
            self._judging.discard(site.id)

    def _equalities(self, frame, node):
        """(column, value) for each equality AND-ed into one condition."""
        if isinstance(node, ast.Compare):
            if len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
                sides = (node.left, node.comparators[0])
                for column, value in (sides, sides[::-1]):
                    if isinstance(column, ast.Attribute) and self.flow.engine._is_model(frame, column.value):
                        yield column.attr, value
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitAnd):
            yield from self._equalities(frame, node.left)
            yield from self._equalities(frame, node.right)
        elif isinstance(node, ast.Call) and _leaf(node) in ("and_", "Q"):
            for a in node.args:
                yield from self._equalities(frame, a)
            for k in node.keywords:
                if k.arg:
                    yield k.arg, k.value

    def _pinned(self, site, top) -> bool:
        """The load's own query also requires a verified claim, or an owned parent:
        `filter(Order.owner == claims['sub'])`, `get(pk=pk, order=order)`."""
        frame = site.frame
        calls = [n for n in ast.walk(top) if isinstance(n, ast.Call)]
        if any(_leaf(c) == "union" for c in calls):
            return False
        spine, cur = [], _strip_await(top)
        while isinstance(cur, (ast.Call, ast.Attribute, ast.Subscript, ast.Await)):
            if isinstance(cur, ast.Call):
                spine.append(cur)
                if _leaf(cur) in ("get_object_or_404", "scalar", "scalars", "execute") and cur.args:
                    spine += [n for n in ast.walk(cur.args[0]) if isinstance(n, ast.Call)]
                cur = cur.func
            else:
                cur = cur.value
        # A query kept and built on in a later statement is judged by the rules for scoping alone.
        shape = _shape(self.project, frame.fn.node)
        st = shape.statement(top)
        names = {t.id for t in st.targets if isinstance(t, ast.Name)} \
            if isinstance(st, ast.Assign) and st.value is top else set()
        extended = any(isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in names
                       and isinstance(shape.parent.get(id(n)), ast.Call) and n.attr in _CONDITION_STEPS
                       for n in ast.walk(frame.fn.node))
        for call in spine:
            if _leaf(call) not in _CONDITION_STEPS:
                continue
            pairs = [(k.arg, k.value) for k in call.keywords if k.arg and k.arg not in _NOT_KEY_KW]
            pairs += [p for a in call.args for p in self._equalities(frame, a)]
            for column, value in pairs:
                if not extended and self.claim(frame, value, set()) and self.ctx(frame).identifies(value) \
                        or self._parent_key(site, column, value) \
                        or self._parent_id(site, column, value):
                    return True
        return False

    def _parent_key(self, site, column: str, value) -> bool:
        """`order=order` or `order_id=order.id`, where `order` is the user's."""
        if isinstance(value, ast.Attribute) and value.attr in ("id", "pk"):
            value = value.value
        if not isinstance(value, ast.Name):
            return False
        name = re.sub(r"_{1,2}(id|pk)$", "", column)
        self.mark = f"load:{site.id}"
        models = {s.model for s in self.flow.loads
                  if f"load:{s.id}" in self.marks(site.frame, value) and s.id != site.id}
        words = {w.lower() for n in [value.id, *models] for w in pyauth._NAME_SEGMENT.findall(n)}
        relation = {w.lower() for w in pyauth._NAME_SEGMENT.findall(name)}
        return bool(relation) and (relation <= words or relation == {"parent"}) \
            and self._owned_object(site, value)

    def _parent_id(self, site, column: str, value) -> bool:
        """`order_id=order_id` or `order=order_id`, where that id already loaded an `Order` of the
        user's and the request could not go on without it."""
        rel = re.fullmatch(r"(\w+?)(?:_{1,2}(?:id|pk))?", column)
        if rel is None or not isinstance(value, ast.Name):
            return False
        frame, fn = site.frame, site.frame.fn.node
        shape = _shape(self.project, fn)
        args = fn.args
        param = value.id in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
        stores = sum(isinstance(n, ast.Name) and n.id == value.id and not isinstance(n.ctx, ast.Load)
                     for n in ast.walk(fn))
        if stores + param > 1 or value.id in shape.changed:  # not one value for both queries
            return False
        relation = [w.lower() for w in pyauth._NAME_SEGMENT.findall(rel.group(1))]
        for parent in self.flow.loads:
            if parent.frame is not frame or parent.id == site.id or parent.implicit \
                    or not isinstance(parent.node, ast.Call) or parent.id in self._judging \
                    or [w.lower() for w in pyauth._NAME_SEGMENT.findall(parent.model)] != relation:
                continue
            top = self.chain_top(shape, parent.node)
            st = shape.statement(top)
            if not isinstance(st, (ast.Assign, ast.AnnAssign, ast.Expr)) or st.value is not top \
                    or id(site.node) not in _walk_all(shape.following(st)) \
                    or not (self._must_find(top) or self._none_rejected(frame, st, site.node)) \
                    or not self._loads_by_id(parent, top, value.id):
                continue
            self._judging.add(site.id)
            try:
                owned = self._ownership(parent) == OWNED
            finally:
                self._judging.discard(site.id)
                self.mark = f"load:{site.id}"
            if owned and (parent.id not in self.guarded or _behind(self.guarded[parent.id], frame, site.node)):
                return True
        return False

    def _must_find(self, top) -> bool:
        call = _strip_await(top)
        if not isinstance(call, ast.Call):
            return False
        return _leaf(call) in _MUST_FIND or _leaf(call) == "get" and any(
            isinstance(n, ast.Attribute) and n.attr == "objects" for n in ast.walk(call.func))

    def _none_rejected(self, frame, st, node) -> bool:
        """`order = q.first()`, then `if order is None: abort(404)` before `node` is reached.
        Unguarded is not enough here: the child is keyed by the client's id, not by `order.id`."""
        top = _strip_await(getattr(st, "value", None))
        target = getattr(st, "target", None) or (st.targets[0] if len(getattr(st, "targets", ())) == 1 else None)
        if not (isinstance(top, ast.Call) and _leaf(top) in _MAY_FIND and isinstance(target, ast.Name)):
            return False
        name, fn = target.id, frame.fn.node
        shape, terminates = _shape(self.project, fn), self.ctx(frame)._terminates
        if sum(isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load)
               for n in ast.walk(fn)) != 1:
            return False

        def absent(test) -> bool:  # true whenever `name` is None
            if isinstance(test, ast.BoolOp):
                return isinstance(test.op, ast.Or) and any(map(absent, test.values))
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                return isinstance(test.operand, ast.Name) and test.operand.id == name
            return isinstance(test, ast.Compare) and len(test.ops) == 1 \
                and isinstance(test.ops[0], (ast.Is, ast.Eq)) and dotted(test.left) == name \
                and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None

        return any(isinstance(g, ast.If) and absent(g.test) and terminates(g.body, False)
                   and id(node) in _walk_all(shape.following(g)) for g in shape.following(st))

    def _loads_by_id(self, parent, top, name: str) -> bool:
        """The parent's query asks for the row whose own id is `name`."""
        def named(v) -> bool:
            return isinstance(v, ast.Name) and v.id == name

        for call in ast.walk(top):
            if not isinstance(call, ast.Call) or _leaf(call) not in _CONDITION_STEPS:
                continue
            if _leaf(call) == "get_or_404" and len(call.args) == 1 and named(call.args[0]):
                return True
            if any(k.arg in ("pk", "id") and named(k.value) for k in call.keywords):
                return True
            for n in (x for a in call.args for x in ast.walk(a) if isinstance(x, ast.Compare)):
                for column, v in ((n.left, n.comparators[0]), (n.comparators[0], n.left)):
                    if isinstance(column, ast.Attribute) and column.attr in ("id", "pk") and named(v) \
                            and dotted(column.value).rpartition(".")[2] == parent.model \
                            and len(n.ops) == 1 and isinstance(n.ops[0], ast.Eq) \
                            and any(x is n for _c, x in self._key_values(call)):
                        return True
        return False

    def login_lookup(self, site) -> bool:
        """Every value the client puts in this key is a login or reset credential, matched against
        a named column of a user or account model."""
        if site.implicit or not site.param_names or not all(map(_is_login_name, site.param_names)) \
                or not {s.lower() for s in pyauth._NAME_SEGMENT.findall(site.model)} & _IDENTITY_MODELS:
            return False
        self.mark = f"load:{site.id}"
        frame = site.frame
        for n in ast.walk(frame.fn.node):
            if not isinstance(n, ast.Call) or not (
                    n is site.node or _leaf(n) in _CONDITION_STEPS and self.mark in self.marks(frame, n)):
                continue
            columns = [k.arg for k in n.keywords if k.arg not in _NOT_KEY_KW]
            for a in n.args:
                if isinstance(a, ast.Dict):
                    columns += [k.value if isinstance(k, ast.Constant) else None for k in a.keys]
                elif isinstance(a, ast.Compare):
                    sides = [x.args[0] if isinstance(x, ast.Call) and _leaf(x) in ("lower", "upper")
                             and len(x.args) == 1 else x for x in [a.left, *a.comparators]]
                    found = [x.attr for x in sides if isinstance(x, ast.Attribute)
                             and self.flow.engine._is_model(frame, x.value)]
                    columns += found or [None]
                elif not self.flow.engine._is_model(frame, a):
                    return False  # a positional key: `get(token)` is matched against the primary key
            # The column it is matched against says what it is: `filter_by(id=token)` is not a login.
            if not all(isinstance(c, str) and _is_login_name(c) for c in columns):
                return False
        return True

    def user_lookups(self) -> frozenset:
        """Request parameters that reach a lookup inside the user's own rows which the value
        flow does not record as a load (`current_user.orders.filter_by(id=oid)`)."""
        names: set = set()
        for f in self.flow.frames:
            if not isinstance(f.fn.node, _FUNC):
                continue
            shape = _shape(self.project, f.fn.node)
            for n in ast.walk(f.fn.node):
                if not isinstance(n, ast.Call):
                    continue
                if _leaf(n) not in _CONDITION_STEPS and self._qualify(f, n) not in _GUARDIAN_LOOKUPS:
                    continue
                if self.scope(f, self.chain_top(shape, n), set()) != YES:
                    continue
                for a in [*n.args, *(k.value for k in n.keywords)]:
                    names |= vf.expr_origins(self.project, self.flow, f, a)
        return frozenset(names)

    def authentication(self, site, route_params: frozenset) -> bool:
        """The load is the auth dependency's own lookup of the user: it loads a user, token or
        session, under a `Depends(...)` whose dependency protects, every value in its key comes
        from a credential or from what a verifier returned, and no function on the way receives
        a parameter the route takes from the client as an object id."""
        if not {s.lower() for s in pyauth._NAME_SEGMENT.findall(site.model)} & _IDENTITY_MODELS:
            return False
        f = site.frame
        while f is not None and f.caller is not None:
            args = f.fn.node.args
            names = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
            if names & route_params or any(isinstance(n, ast.Attribute) and n.attr in ("path_params", "query_params")
                                           for n in ast.walk(f.fn.node)):
                return False
            if f.call is not None and pyentry._is_depends(f.call):
                sym = f.fn
                dep = sym.qualname.rpartition(".")[0] if sym.kind == "method" else sym.qualname
                if not self._credential_key(site):
                    return False
                got = pyauth.classify_guard(self.project, sym.module, dep, set(), None)
                if got.twice or got.lowered and got.verdict != "protects" or got.verdict == "unknown":
                    self.doubted_login.add(site.id)
                return got.verdict == "protects"
            f = f.caller
        return False

    def _credential_key(self, site) -> bool:
        """Every argument of every keyed step of this load is built from the credential."""
        self.mark = f"load:{site.id}"
        frame = site.frame
        calls = [n for n in ast.walk(frame.fn.node) if isinstance(n, ast.Call)
                 and (n is site.node or _leaf(n) in _CONDITION_STEPS and self.mark in self.marks(frame, n))]
        values = [pair for c in calls for pair in self._key_values(c)]
        return bool(values) and all(self._from_credential(frame, v, set(), _is_secret_column(column))
                                    for column, v in values)

    def _key_values(self, call: ast.Call) -> list:
        """(column, expression) for every argument of one keyed step; "" when no column is named."""
        out = [(k.arg or "", k.value) for k in call.keywords if k.arg not in _NOT_KEY_KW]
        for a in call.args:
            sides = [a.left, *a.comparators] if isinstance(a, ast.Compare) else []
            out.append((next((x.attr for x in sides if isinstance(x, ast.Attribute)), ""), a))
        return out

    def _from_credential(self, frame, node, seen: set, secret: bool = False) -> int:
        """_CLEAN when `node` holds nothing the client chose (constants, the user, verified data),
        _RAW when it is the credential the client sent, _NO otherwise. With `secret` the value is
        matched against a secret column, so trimming or hashing the credential keeps it one."""
        def least(values) -> int:
            return min((self._from_credential(frame, v, seen, secret) for v in values), default=_NO)

        def whole(values) -> int:
            """A value built from several: a credential mixed into it is not the key itself."""
            got = least(values)
            return got if got == _CLEAN or secret else _NO

        if isinstance(node, ast.Constant):
            return _CLEAN
        got = self.marks(frame, node)
        if USER in got and REQ not in got:
            return _CLEAN
        if isinstance(node, ast.Name):
            return self._name_from_credential(frame, node, seen, secret)
        if isinstance(node, ast.Attribute):
            if self.flow.engine._is_model(frame, node.value):
                return _CLEAN
            return self._from_credential(frame, node.value, seen, secret)
        if isinstance(node, ast.Subscript):
            if _credential_item(node.value, node.slice):
                return _RAW
            if isinstance(node.slice, ast.Slice):
                return whole([node.value])
            if isinstance(node.slice, ast.Constant):
                return least([node.value])
            return least([node.value, node.slice])
        if isinstance(node, (ast.Await, ast.Starred, ast.NamedExpr)):
            return least([node.value])
        if isinstance(node, ast.BoolOp):
            return least(node.values)
        if isinstance(node, ast.Call):
            return self._call_from_credential(frame, node, seen, secret)
        parts = [c for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)]
        if isinstance(node, ast.Compare):
            return least(parts)  # a filter condition: each side as it stands
        return whole(parts) if parts else _NO

    def _call_from_credential(self, frame, node: ast.Call, seen: set, secret: bool) -> int:
        leaf, func = _leaf(node), node.func
        if pyauth._is_unverified(node) or "unverified" in leaf.lower():
            return _NO
        kids = [k for k in self.children.get((id(frame), id(node)), ())
                if isinstance(k.fn.node, _FUNC) and k.fn.node.name != "__init__"]
        if pyauth._VERIFY_LEAF.match(leaf) or self._qualify(frame, node) in pyauth._VERIFY_QUALIFIED:
            # Project code is judged by its body when nothing in it checks anything.
            if not kids or all(_verifies(k.fn.node) for k in kids):
                return _CLEAN
        if leaf == "get" and isinstance(func, ast.Attribute) and node.args \
                and _credential_item(func.value, node.args[0]):
            return _RAW
        if kids:
            return min(self._returns_credential(k, seen, secret) for k in kids)
        parts = [*node.args, *(k.value for k in node.keywords)]
        if isinstance(func, ast.Attribute) and not (isinstance(func.value, ast.Name)
                                                    and self.project.binding(frame.fn.module, func.value.id)):
            parts.append(func.value)
        got = min((self._from_credential(frame, v, seen, secret) for v in parts), default=_NO)
        if got != _RAW:
            return got
        if leaf in _CASTS or secret and (leaf in _SECRET_STEPS or "hash" in leaf.lower()):
            return _RAW
        return _NO

    def _returns_credential(self, frame, seen: set, secret: bool) -> int:
        fn = frame.fn.node
        if (id(frame), None) in seen:
            return _CLEAN
        seen.add((id(frame), None))
        shape = _shape(self.project, fn)
        values = [n.value for n in ast.walk(fn)
                  if isinstance(n, (ast.Return, ast.Yield)) and n.value is not None and shape.own(n)]
        return min((self._from_credential(frame, v, seen, secret) for v in values), default=_NO)

    def _name_from_credential(self, frame, node: ast.Name, seen: set, secret: bool) -> int:
        key = (id(frame), node.id)
        if key in seen:
            return _CLEAN
        seen.add(key)
        args = frame.fn.node.args
        param = node.id in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
        binds = _bindings_of(_shape(self.project, frame.fn.node), node.id)
        out = min((_NO if v is None else self._from_credential(frame, v, seen, secret) for _s, v in binds),
                  default=_CLEAN)
        if out == _NO or node.id in _shape(self.project, frame.fn.node).changed:
            return _NO
        if param:
            return min(out, self._param_from_credential(frame, node.id, seen, secret))
        return out if binds or self.project.binding(frame.fn.module, node.id) is not None \
            or hasattr(builtins, node.id) else _NO

    def _param_from_credential(self, frame, name: str, seen: set, secret: bool) -> int:
        if frame.call is None or frame.caller is None:
            return _NO
        if not pyentry._is_depends(frame.call):  # a helper: read what the caller passed
            passed = _passed(frame, name)
            return min((self._from_credential(frame.caller, v, seen, secret) for v in passed), default=_NO)
        calls = _dependency_calls(self.project, frame.fn, name)
        if not calls:
            return _RAW if vf._raw_label(name) == "cred" else _NO  # read from the request itself
        out = _CLEAN
        for call in calls:
            node = call.args[0] if call.args else None
            leaf = dotted(node).rpartition(".")[2] if node is not None else ""
            sym = self.project.resolve(frame.fn.module, dotted(node)) if node is not None and dotted(node) else None
            value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
            if leaf in vf._SCHEMES or isinstance(value, ast.Call) and _leaf(value) in vf._SCHEMES:
                out = min(out, _RAW)
                continue
            kids = self.children.get((id(frame), id(call)), ())
            if not kids:
                return _NO
            out = min(out, *(self._returns_credential(k, seen, secret) for k in kids))
        return out


def _key_like(name: str) -> bool:
    """A name a key attribute may well have."""
    return bool(_is_id(name) or _sort_like(name) or name.lower() in _PRIMARY_KEYS | _OWNER_KEY_COLUMNS
                or dynamo_user.person(name))


def _is_secret_column(name: str) -> bool:
    return bool({w.lower() for w in pyauth._NAME_SEGMENT.findall(name)}
                & {"token", "key", "apikey", "secret", "session", "sessionid", "hash", "digest"})


def _verifies(fn: ast.AST) -> bool:
    """The body of a project function named like a verifier does check something."""
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call):
            continue
        leaf, owner = _leaf(n).lower(), dotted(n.func).rpartition(".")[0].lower()
        if "unverified" in leaf or pyauth._is_unverified(n):
            continue
        if leaf == "compare_digest" or leaf.startswith(("verify", "check_")) \
                or leaf == "decode" and owner.endswith(("jwt", "jws")) \
                or leaf == "loads" and "serializer" in owner:
            return True
    return False


def _passed(frame, name: str) -> list:
    """What the caller of a helper passed for one of its parameters."""
    a = frame.fn.node.args
    pos = [p.arg for p in a.posonlyargs + a.args]
    if frame.fn.kind == "method":
        pos = pos[1:]
    passed = [k.value for k in frame.call.keywords if k.arg == name]
    if name in pos and pos.index(name) < len(frame.call.args):
        passed.append(frame.call.args[pos.index(name)])
    return passed


def _person_prefix(node, text) -> bool:
    """`f"USER#{x}"`, `"OWNER#" + x`, `"%s%s" % (PREFIX, x)`, `"USER#{}".format(x)`: the value names a
    person. `text(node)` is the string a node is known to be."""
    for _ in range(8):
        first = None
        if isinstance(node, ast.JoinedStr) and node.values:
            node = node.values[0]
            node = node.value if isinstance(node, ast.FormattedValue) else node
            continue
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            node = node.left
            continue
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            template, first = node.left, node.right
            if isinstance(first, ast.Tuple):
                first = first.elts[0] if first.elts else None
            opens = ("%s",)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            template, first = node.func.value, node.args[0] if node.args else None
            opens = ("{}", "{0}")
        else:
            break
        said = text(template)
        if first is None or not (isinstance(said, str) and said.startswith(opens)):
            node = template
            break
        node = first
    said = text(node)
    return isinstance(said, str) and said.upper().startswith(("USER#", "OWNER#", "MEMBER#"))


def _attr_name(node) -> str:
    """The column of `Attr('owner')` or `Key('pk')`."""
    return _key_name(node.args[0]) if isinstance(node, ast.Call) and len(node.args) == 1 else ""


def _key_name(node) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _credential_item(base: ast.AST, key: ast.AST) -> bool:
    """`request.headers['authorization']`, `request.cookies.get('session')`."""
    return isinstance(base, ast.Attribute) and base.attr in ("headers", "cookies") \
        and isinstance(key, ast.Constant) and isinstance(key.value, str) and vf._raw_label(key.value) == "cred"


def _frame_redefined(project: PyProject, frame) -> bool:
    """The function this frame runs may be another one: it, the name it was called by, or a base of its class."""
    fn, call = frame.fn, frame.call
    if project.redefined(fn.module, fn.qualname):
        return True
    if isinstance(call, ast.Call) and frame.caller is not None:
        target = call.args[0] if pyentry._is_depends(call) and call.args else call.func
        name = dotted(target)
        if name and project.redefined(project.at(frame.caller.fn.module, call, name), name):
            return True
    if fn.kind == "method":
        cls = enclosing_class(project, fn)
        return cls is not None and pyauth.doubtful_bases(project, cls)
    return False


def _dependency_calls(project: PyProject, fn: Symbol, param: str) -> list:
    """The `Depends(...)` calls that fill one parameter of a dependency."""
    for name, ann, default in pyentry._params(fn):
        if name != param:
            continue
        _base, meta = pyentry._ann_parts(ann)
        calls = pyentry._depends_calls(default) + [c for m in meta for c in pyentry._depends_calls(m)]
        if ann is not None and not calls:
            sym = project.resolve(fn.module, dotted(ann) or "?")
            if sym is not None and sym.kind == "assign":
                _b, m = pyentry._ann_parts(getattr(sym.node, "value", None))
                calls = [c for x in m for c in pyentry._depends_calls(x)]
        return calls
    return []


def _behind(owned: dict, frame, node, hops: int = 0) -> bool:
    """`node`, or the call that led to its frame, is only reached after a check."""
    if id(node) in owned.get(id(frame), ()):
        return True
    up = frame.caller
    return up is not None and hops <= vf.MAX_DEPTH and _behind(owned, up, frame.call, hops + 1)


def _within(frame, root) -> bool:
    """`frame` is `root` or something it called."""
    hops = 0
    while frame is not None and hops <= vf.MAX_DEPTH:
        if frame is root:
            return True
        frame, hops = frame.caller, hops + 1
    return False


def _is_login_name(name: str) -> bool:
    words = [w.lower() for w in pyauth._NAME_SEGMENT.findall(name)]
    if not words:
        return False
    if words[-1] in _LOGIN_KEYS or words in (["user", "name"], ["email", "address"]):
        return True
    return words[-1] in _SECRET_KEYS and set(words[:-1]) <= _SECRET_QUALIFIERS


def _best(results: list) -> Optional[str]:
    return YES if YES in results else (MAYBE if MAYBE in results else None)


def ownership(project: PyProject, flow, site) -> str:
    """"owned", "unclear" or "unowned" for one load site of a route or handler flow. Object
    permissions and request methods come from `flow.route_guards` and `flow.route_methods`."""
    methods = getattr(flow, "route_methods", frozenset())
    return _Run(project, flow, bool(methods) and methods <= _MUTATING,
                getattr(flow, "route_guards", ()), methods).ownership(site)


# -- findings ------------------------------------------------------------------------


class _Sites:
    """One finding per load node, over every route (or handler) that reaches it."""

    def __init__(self, project: PyProject):
        self.project = project
        self.rows: dict = {}

    def add(self, site, caller: str, route, severity: str, review: Optional[str], api: Optional[bool]) -> None:
        mod = self.project.module(site.frame.fn.module)
        if mod is None or _is_test_module(mod.pf.rel):
            return
        key = (mod.pf.rel.replace("\\", "/"), getattr(site.node, "lineno", 1), getattr(site.node, "col_offset", 0))
        row = self.rows.setdefault(key, {"model": site.model, "uses": []})
        row["model"] = row["model"] or site.model
        row["uses"].append((caller, route, severity, review, api))

    def findings(self) -> list:
        out: list = []
        for (file, line, col), row in sorted(self.rows.items()):
            uses = row["uses"]
            sure = [u for u in uses if u[3] is None]
            picked = sure or uses
            severity = "high" if any(u[2] == "high" for u in picked) else max(
                (u[2] for u in picked), key=("low", "medium", "high").index)
            what = f"a `{row['model']}` object" if row["model"] else "an object"
            base = (f"The request chooses which object is loaded ({what}), and nothing shows that the current "
                    "user may access that one. Scope the query to the user, or compare the loaded object with the "
                    "user and deny before it is returned or changed.")
            title = f"Object loaded by a client-chosen key without an ownership check: {row['model'] or 'object'}"
            if not sure:
                base += " Review: " + "; ".join(sorted({u[3] for u in uses})) + "."
                title = "Review: " + title
            routes = dedupe_routes([u[1] for u in uses if u[1] is not None])
            callers = list(dict.fromkeys(u[0] for u in uses))
            route = pick_route([u[1] for u in picked if u[1] is not None])
            api = True if any(u[4] for u in uses) else (route.meta.get("api_surface") if route else False)
            f = py_finding(RULE, severity, title, with_callers(base, callers), file, line, route=route,
                           confidence=None if sure else "REVIEW", api_surface=api)
            f._authz_col = col  # type: ignore[attr-defined]
            f._authz_base = base  # type: ignore[attr-defined]
            f._authz_callers = callers  # type: ignore[attr-defined]
            f._authz_routes = routes  # type: ignore[attr-defined]
            out.append(f)
        return out


_LOWER = {"high": "medium", "medium": "low", "low": "low"}


def _sort_like(name: str) -> bool:
    flat = name.lower().replace("_", "").replace("-", "")
    return flat == "sk" or name.lower().endswith("_sk") or flat.endswith(("sortkey", "rangekey"))


def _is_id(name: str) -> bool:
    return idor_checks._is_id_like(name)


_CHECK_WORDS = frozenset({"own", "owns", "owner", "ownership", "access", "permission", "permissions", "perm", "perms",
                          "check", "verify", "ensure", "require", "authorize", "authorise", "assert", "can"})


def _is_check_name(name: str) -> bool:
    return bool({s.lower() for s in pyauth._NAME_SEGMENT.findall(name.rpartition(".")[2])} & _CHECK_WORDS)


def _role_guarded(project: PyProject, route, guards: tuple) -> bool:
    """A resolved role, staff, superuser or scope check guards the route."""
    names = [a for a in route.auth_decorators] + [
        g.name for g in guards if g.verdict == "protects" or g.verdict == "unknown" and g.lowered]
    if route.meta.get("auth_lowered"):
        names += str(route.meta.get("auth_unresolved", "")).split(", ")
    for name in names:
        leaf = name.rpartition(".")[2]
        if {s.lower() for s in pyauth._NAME_SEGMENT.findall(leaf)} & _ROLE_SEGMENTS:
            return True
    sym = pyentry.handler_symbol(project, route)
    if sym is None or not isinstance(sym.node, _FUNC):
        return False
    decorators = [n for d in sym.node.decorator_list for n in ast.walk(d)]
    if any(isinstance(n, ast.Attribute) and n.attr in ("is_staff", "is_superuser") for n in decorators):
        return True
    a = sym.node.args
    params = [d for d in [*a.defaults, *a.kw_defaults] if d is not None]
    params += [p.annotation for p in a.posonlyargs + a.args + a.kwonlyargs if p.annotation is not None]
    return any(_leaf(c) == "Security" and any(k.arg == "scopes" for k in c.keywords)
               for x in [*params, *decorators] if isinstance(x, ast.AST)
               for c in ast.walk(x) if isinstance(c, ast.Call))


def _route_loads(project: PyProject, route, framework: str, sites: _Sites, hit) -> bool:
    """Record the route's loads that are not owned; True when every id it takes reaches a load."""
    flow = vf.route_flow(project, route, framework)
    guards = tuple(hit[1]) if hit is not None and hit[0] is route else ()
    methods = frozenset(m.upper() for m in route.methods)
    unknown = bool(route.meta.get("methods_unknown"))
    mutates = unknown or bool(methods & _MUTATING)
    run = _Run(project, flow, not unknown and bool(methods) and methods <= _MUTATING, guards, methods)
    ids = {n for n in list(extract_path_param_names(route.path)) + list(route.extra_param_names) if _is_id(n)}
    reached: set = set()
    for site in flow.loads:
        if run.authentication(site, frozenset(extract_path_param_names(route.path))
                              | frozenset(route.extra_param_names)):
            continue
        unread = route.meta.get("auth_unread", ())
        state = route.meta.get("auth_normal", route.meta.get("auth_state"))  # as for a direct registration
        login = (state == pyauth.UNPROTECTED or bool(unread)) and run.login_lookup(site)
        if login and state == pyauth.UNPROTECTED and not route.meta.get("auth_lowered"):
            continue  # AUTH-001 covers the open route; there is no user to own the row yet
        reached |= site.param_names
        verdict = run.ownership(site)
        if verdict == OWNED:
            continue
        severity = "high" if mutates else "medium"
        review = []
        if verdict == UNCLEAR:
            review.append("an access check is there but could not be read")
        if site.id in run.doubted_login:
            review.append("this looks like a sign-in lookup, and its dependency has more than one definition or file, or is not proven to deny")
        # A login dependency says nothing about whose object it is; only a guard named like a check may.
        elif any({s.lower() for s in pyauth._NAME_SEGMENT.findall(n.rpartition(".")[2])}
                 & {"own", "owns", "owner", "ownership", "access", "permission", "permissions"} for n in unread):
            review.append("an access check is in a file that could not be parsed")
        if login and unread:  # it may be the sign-in itself, or a route that only its users reach
            review.append("this looks like a login lookup, and the route's guard could not be read")
        if _role_guarded(project, route, guards):
            review.append("the route requires a role or scope, so its users may reach every object")
        if state == pyauth.UNPROTECTED:
            review.append("the route has no authentication (see AUTH-001), so the object may be public")
        if review:
            severity = _LOWER[severity]
        sites.add(site, caller_text(route), route, severity, "; ".join(review) or None,
                  route.meta.get("api_surface"))
    return bool(ids) and not flow.truncated and ids <= (reached | run.user_lookups())


def object_authz(project: PyProject, routes: list, framework: str) -> list[Finding]:
    """PY-AUTHZ-001 per load site, and IDOR-001 for the routes with an id that reaches no load."""
    def failed() -> None:
        project.__dict__.setdefault(rulebase._FAILED, set()).add("object_authz")

    fallback: list = []
    for route in routes:
        try:
            fallback += idor_checks.check_id_param_routes([route])
        except Exception:
            failed()
    for f in fallback:
        f.confidence = "REVIEW"
    sites = _Sites(project)
    covered: set = set()  # ids of routes whose every id reaches a seen load
    stored = project.__dict__.get("_route_guards", {})
    for route in routes:
        if route.meta.get("kind") == "static":
            continue
        try:
            if _route_loads(project, route, framework, sites, stored.get(id(route))):
                covered.add(id(route))
        except Exception:  # keep IDOR-001 for this route and say that the rule failed on it
            failed()
    try:
        found = sites.findings()
    except Exception:  # nothing was reported for the loads, so no route counts as covered
        failed()
        return fallback
    return found + [f for f in fallback if id(f.route) not in covered]


def _trigger(project: PyProject, entry_point) -> str:
    """"api", "event" (skipped) or "unknown"."""
    from languages.python.lambda_analyzer import _is_api_trigger
    if _is_api_trigger(entry_point):
        return "api"
    detail = (entry_point.detail or "").lower()
    if not detail.startswith(_EVENT_TRIGGERS):
        return "unknown"
    # The trigger is a guess from string keys: a handler that reads HTTP-shaped keys is not skipped.
    handler = vf._lambda_handler(project, entry_point)
    if handler is None:
        return "unknown"
    args = handler.node.args.args
    event = args[0].arg if args else ""
    for n in ast.walk(handler.node):
        key = None
        if isinstance(n, ast.Subscript) and dotted(n.value) == event:
            key = n.slice
        elif isinstance(n, ast.Call) and _leaf(n) == "get" and isinstance(n.func, ast.Attribute) \
                and dotted(n.func.value) == event and n.args:
            key = n.args[0]
        if isinstance(key, ast.Constant) and key.value in _HTTP_EVENT_KEYS:
            return "unknown"
    return "event"


def _writes(run: _Run, site) -> bool:
    for f in run.flow.frames:
        if not isinstance(f.fn.node, _FUNC):
            continue
        ctx = run.ctx(f)
        for n in ast.walk(f.fn.node):
            if not isinstance(n, ast.Call) or _leaf(n) not in _WRITES:
                continue
            leaf = _leaf(n)
            if leaf == "commit":
                return True
            values = [*n.args, *(k.value for k in n.keywords)]
            if leaf in _ITEM_WRITES:
                if any(OBJ in ctx.marks(a) or vf.expr_origins(run.project, run.flow, f, a) & site.param_names
                       for a in values):
                    return True
                continue
            if isinstance(n.func, ast.Attribute):
                values.append(n.func.value)
            if any(OBJ in ctx.marks(a) for a in values):
                return True
    return False


def lambda_object_authz(project: PyProject, entry_points: list) -> list[Finding]:
    """The same verdicts for handlers with an API or unknown trigger (unknown is REVIEW)."""
    sites = _Sites(project)
    for ep in entry_points:
        try:
            _judge_handler(project, ep, sites)
        except Exception as error:  # this handler only: the others keep their findings
            _handler_failed(project, ep, sites, error)
    return sites.findings()


def _handler_failed(project: PyProject, ep, sites: _Sites, error: Exception) -> None:
    """The rule raised on one handler: its DynamoDB calls, and those of what it calls, are for review."""
    file = str(ep.file).replace("\\", "/")
    project.__dict__.setdefault(rulebase._FAILED, set()).add(f"lambda_object_authz on {file}:{ep.line}")
    handler = vf._lambda_handler(project, ep)
    todo, done = [] if handler is None else [handler], set()
    while todo and len(done) < 500:
        symbol = todo.pop()
        if symbol in done or not isinstance(symbol.node, _FUNC):
            continue
        done.add(symbol)
        todo += callees(project, symbol)
        for n in ast.walk(symbol.node):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in dynamo_keys.BOTO_CALLS:
                sites.add(SimpleNamespace(frame=SimpleNamespace(fn=symbol), node=n, model=""),
                          f"Lambda handler {ep.handler_name} ({file}:{ep.line})", None, "medium",
                          "the handler could not be judged, so nothing shows this call is scoped to the user",
                          None)


def _judge_handler(project: PyProject, ep, sites: _Sites) -> None:
    trigger = _trigger(project, ep)
    if trigger == "event":
        return
    flow = vf.lambda_flow(project, ep)
    run = _Run(project, flow)
    run.writes = dynamo_escape.Writes(run, lambda fn: _shape(project, fn), run._client_chosen)
    run.identity = dynamo_user.Identity(run, lambda fn: _shape(project, fn),
                                        lambda f, v: run._user(f, v) == YES, _passed)
    verdicts: dict = {}
    file = str(ep.file).replace("\\", "/")
    caller = f"Lambda handler {ep.handler_name} ({file}:{ep.line})"
    for site in flow.loads:
        verdict = verdicts[site.id] = run.ownership(site)
        if verdict == OWNED:
            continue
        severity = "high" if _writes(run, site) else "medium"
        review = []
        sort_key = verdict == UNCLEAR and run.sort_keyed_load(site)
        if sort_key:
            review.append("the user is not shown to be the partition key, and the client chooses another "
                          "part of the key")
        elif verdict == UNCLEAR:
            review.append("an access check is there but could not be read")
        if trigger == "unknown":
            review.append("the handler's trigger is unknown, so whether clients can call it is too")
        if review and (not sort_key or trigger == "unknown"):
            severity = _LOWER[severity]
        sites.add(site, caller, None, severity, "; ".join(review) or None, trigger == "api")
    for frame, call, severity in run.unrecorded_access(verdicts):
        review = ["the call reaches an item by a client-chosen key and no scoping to the user is visible"]
        if trigger == "unknown":
            review.append("the handler's trigger is unknown, so whether clients can call it is too")
        sites.add(SimpleNamespace(frame=frame, node=call, model=""), caller, None, severity,
                  "; ".join(review), trigger == "api")
