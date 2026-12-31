"""The proofs that let the object rules (rules_object.py) say less.

Three questions, each answered "no" whenever something cannot be read:
  Permissions.proven     is the handler behind a specific permission that is enforced?
  People.link            can the class of an object be followed to a person?
  Statements.written     which values does the MyBatis statement of a mapper method write?

The library knowledge used here (the Shiro interceptor, what enables method security) is only read;
nothing in this file changes what the scan counts as a login."""
from __future__ import annotations

import re

from checks.javaengine import mybatis, security_spring, units
from checks.javaengine.ir import iter_types
from checks.javaengine.project import _is_test_path

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def words(name: str) -> list[str]:
    return [w.lower() for w in _CAMEL.sub("_", name).replace("-", "_").split("_") if w]


def _simple(name: str | None) -> str:
    return (name or "").split("<", 1)[0].replace("[]", "").replace("...", "").strip().rsplit(".", 1)[-1]


# -- enforced permissions -----------------------------------------------------

_SHIRO_ANNOTATION = "org.apache.shiro.authz.annotation.RequiresPermissions"
_SHIRO_ADVISOR = "org.apache.shiro.spring.security.interceptor.AuthorizationAttributeSourceAdvisor"
_ADVISOR_PROXY = "org.springframework.aop.framework.autoproxy.DefaultAdvisorAutoProxyCreator"
_ASPECTJ = "org.springframework.context.annotation.EnableAspectJAutoProxy"
_PRE_AUTHORIZE = "org.springframework.security.access.prepost.PreAuthorize"
_MAPPER_SCAN = "org.mybatis.spring.annotation.MapperScan"
_PLAIN_BEAN = {"Bean", "DependsOn", "Role", "Primary", "Override", "Autowired"}
_AUTHORITY = re.compile(r"hasAuthority\s*\(\s*'([^']*)'\s*\)|hasAnyAuthority\s*\(\s*('[^']*'(?:\s*,\s*'[^']*')*)\s*\)")


def _is(index, name: str, f, qualified: str) -> bool:
    """`name` written in `f` is the library type `qualified`, not a type of the project."""
    simple = qualified.rsplit(".", 1)[1]
    if _simple(name) != simple or index.resolve_type(name, f) is not None:
        return False
    if "." in name:
        return name == qualified
    return qualified in f.imports or qualified.rsplit(".", 1)[0] + ".*" in f.imports


def _specific(permission: str) -> bool:
    return bool(permission.strip()) and "*" not in permission


def _spel_specific(text: str) -> bool:
    """Every way through the expression asks for a named permission such as `user:edit`."""
    if re.search(r"\bor\b|\|\||!|\?", text):
        return False
    for one, many in _AUTHORITY.findall(text):
        names = re.findall(r"'([^']*)'", many) if many else [one]
        if names and all(":" in n and _specific(n) and not n.startswith(("ROLE_", "SCOPE_")) for n in names):
            return True
    return False


class Permissions:
    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self._shiro: dict[str, bool] = {}
        self._enabled: list | None = None

    def proven(self, t, m) -> bool:
        if "public" not in m.modifiers or {"static", "final"} & set(m.modifiers):
            return False
        f = self.index.file_of(t)
        for a in m.annotations:
            if _is(self.index, a.name, f, _SHIRO_ANNOTATION) and "value" in a.args:
                value = a.args["value"]
                got = [self.index.string_values(x, f, t, m)
                       for x in (value.get("items", []) if value.get("k") == "array" else [value])]
                if got and all(v and all(_specific(s) for s in v) for v in got) and self._shiro_enforced(f.path):
                    return True
        own = [a for a in m.annotations if _is(self.index, a.name, f, _PRE_AUTHORIZE)]
        for a in own or [a for a in t.annotations if _is(self.index, a.name, f, _PRE_AUTHORIZE)]:
            values = self.index.string_values(a.args["value"], f, t, m) if "value" in a.args else None
            if values and all(_spel_specific(v) for v in values) and self._pre_post(f.path):
                return True
        return False

    def _pre_post(self, path: str) -> bool:
        sec = security_spring.build(self.model)
        views = [v for _, v in security_spring.views(self.model, sec, path)]
        views += [v for _, _, v in security_spring.possible_views(self.model, sec, path)]
        return bool(views) and all(v.method_security.pre_post for v in views)

    def _shiro_enforced(self, path: str) -> bool:
        """Every application that may deploy `path` registers Shiro's advisor and a proxy creator
        that applies it."""
        got = self._shiro.get(path)
        if got is None:
            deployed = [*units.units_for(self.model, path), *(u for u, _ in units.possible_units(self.model, path))]
            got = self._shiro[path] = bool(deployed) and all(self._unit_enforces(u) for u in deployed)
        return got

    def _enablers(self) -> list:
        """(module dir, "advisor" | "proxy", enabler) for every class that registers one of the two."""
        if self._enabled is None:
            self._enabled = []
            builder = security_spring._Builder(self.model)
            for f in self.model.files:
                mod = self.model.module_of(f.path).dir
                if _is_test_path(f.path[len(mod) + 1:] if mod else f.path):
                    continue
                for t in iter_types(f):
                    if t.kind != "class" or "abstract" in t.modifiers:
                        continue
                    kinds = set()
                    if any(_is(self.index, a.name, f, _ASPECTJ) for a in t.annotations):
                        kinds.add("proxy")
                    for m in t.methods:
                        names = {a.name.rsplit(".", 1)[-1] for a in m.annotations}
                        if "Bean" not in names or names - _PLAIN_BEAN:
                            continue
                        if _is(self.index, m.return_type or "", f, _SHIRO_ADVISOR):
                            kinds.add("advisor")
                        if _is(self.index, m.return_type or "", f, _ADVISOR_PROXY):
                            kinds.add("proxy")
                    if not kinds:
                        continue
                    scanned = (t.outer is None or "static" in t.modifiers) and any(
                        a.name.rsplit(".", 1)[-1] == "Configuration" and builder._spring(a, f) for a in t.annotations)
                    enabler = security_spring._Enabler(None, "", id(t), t.package, scanned, t.name,
                                                       self._blocked(builder, t))
                    self._enabled += [(mod, kind, enabler) for kind in kinds]
        return self._enabled

    def _blocked(self, builder, t) -> str:
        """Why `t` may not be registered; only annotations known to set no condition are passed."""
        cur, seen = t, set()
        while cur is not None and id(cur) not in seen:
            seen.add(id(cur))
            f = self.index.file_of(cur)
            for a in cur.annotations:
                name = a.name.rsplit(".", 1)[-1]
                if _is(self.index, a.name, f, _ASPECTJ) or _is(self.index, a.name, f, _MAPPER_SCAN):
                    continue
                if name == "Profile" or name.startswith("Conditional") or not builder._spring(a, f):
                    return f"@{name} on {cur.name}"
            cur = self.index.resolve_type(cur.outer, f) if cur.outer else None
        return ""

    def _unit_enforces(self, unit: str) -> bool:
        sec = security_spring.build(self.model)
        mains = sec.modules[unit].mains if unit in sec.modules else []
        if not mains:
            return False
        reached = units.reach(self.model, unit).paths
        filtered = next((sec.modules[d].scan_filtered for d in reached
                         if d in sec.modules and sec.modules[d].scan_filtered), "")
        proven = {kind for d, kind, e in self._enablers()
                  if d in reached and all(not security_spring._unproven(e, m, filtered) for m in mains)}
        return proven >= {"advisor", "proxy"}


# -- people -------------------------------------------------------------------

_PERSON_CLASS = {"user", "users", "account", "customer", "member", "tenant", "owner", "order", "message",
                 "file", "profile", "session", "payment", "invoice", "person", "employee", "patient",
                 "document", "attachment"}
_PERSON_FIELD = {"user", "owner", "author", "account", "customer", "tenant", "member", "operator", "oper",
                 "principal", "person", "creator", "recipient", "sender", "receiver", "assignee", "login",
                 "leader", "uid", "email", "phone", "mobile", "password", "passwd", "secret", "salt"}
_AUDIT = {"createby", "createdby", "updateby", "updatedby"}
_PERSON_IDS = {"userid", "accountid", "customerid", "ownerid", "tenantid", "memberid"}
_PLAIN_BASES = {"Object", "Serializable", "Comparable", "Cloneable", "Record"}
_TYPE_NAME = re.compile(r"[A-Za-z_$][\w$.]*")


class People:
    """Whether a class leads to a person: "personal", "audit" (only a createBy text), "" (neither)."""

    def __init__(self, model) -> None:
        self.index = model.index
        self.classes = [t for f in model.files for t in iter_types(f) if t.kind in ("class", "record")]
        self.by_name: dict[str, list] = {}
        for t in self.classes:
            self.by_name.setdefault(t.name.lower(), []).append(t)
        self._own: dict[int, tuple] = {}
        # classes that a personal class has a field of; a bare id (noteIds) counts only in a class that
        # is itself a person, since a join record (who has read which notice) owns nothing
        self.held: set = set()
        for t in self.classes:
            personal, _, related, by_id = self.own(t)
            if personal:
                self.held |= {id(x) for x in related}
                if any(w in _PERSON_CLASS for w in words(t.name)):
                    self.held |= {id(x) for x in by_id}

    def types_in(self, text: str, f) -> list:
        got = [self.index.resolve_type(n, f) for n in _TYPE_NAME.findall(text or "")]
        return [t for t in got if t is not None and t.kind != "enum"]

    def own(self, t) -> tuple:
        """(the class itself or a field of it names a person, it has an audit text, the classes of
        its fields, the classes its other id fields are named after)."""
        got = self._own.get(id(t))
        if got is not None:
            return got
        personal = any(w in _PERSON_CLASS for w in words(t.name))
        audit, related, by_id = False, [], []
        chain = [t, *self.index.supertypes(t)]
        for x in chain:
            f = self.index.file_of(x)
            # a superclass whose source is not here may carry any field
            if x.kind == "class" and any(_simple(b) not in _PLAIN_BASES and self.index.resolve_type(
                    b.split("<", 1)[0], f) is None for b in x.extends):
                personal = True
            for fld in x.fields:
                if "static" in fld.modifiers:
                    continue
                flat = fld.name.replace("_", "").lower()
                if flat in _AUDIT and _simple(fld.type) == "String":
                    audit = True
                    continue
                parts = words(fld.name)
                if flat in _AUDIT or flat in _PERSON_IDS or any(w in _PERSON_FIELD or w.rstrip("s") in
                                                               _PERSON_FIELD for w in parts):
                    personal = True
                found = self.types_in(fld.type, f)
                related += found
                if any(y.kind == "interface" for y in found):
                    personal = True     # any implementation may stand there
                if len(parts) > 1 and parts[-1] in ("id", "ids"):
                    base = "".join(parts[:-1])
                    if not x.name.lower().endswith(base):      # not the class's own key
                        by_id += [y for name, ys in self.by_name.items() if name.endswith(base) for y in ys]
        got = self._own[id(t)] = (personal, audit, related, by_id)
        return got

    def link(self, roots: list) -> str:
        seen, todo, audit = set(), list(roots), False
        while todo:
            t = todo.pop()
            if id(t) in seen:
                continue
            seen.add(id(t))
            if t.kind == "interface":
                return "personal"
            personal, found, related, by_id = self.own(t)
            if personal or id(t) in self.held:
                return "personal"
            audit = audit or found
            todo += related + by_id
        return "audit" if audit else ""


# -- what a mapper statement writes -------------------------------------------

_REFERENCE = re.compile(r"[#$]\{([^}]*)\}")
_NAME = re.compile(r"[A-Za-z_$][\w$]*")


class Statements:
    """The names a mapper statement reads from its parameters, from XML and SQL annotations."""

    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self._xml: tuple | None = None

    def _mappers(self) -> tuple:
        if self._xml is None:
            found = mybatis._Loader(self.model).mappers()
            fragments, statements = {}, {}
            for _, space, top in found:
                for el in top["parts"]:
                    if not isinstance(el, dict):
                        continue
                    key = f"{space}.{el['attrs'].get('id')}".replace("$", ".")
                    if el["name"] == "sql":
                        fragments[key] = el
                    elif el["name"] in ("select", "insert", "update", "delete"):
                        statements.setdefault(key, []).append((space, el))
            self._xml = (statements, fragments)
        return self._xml

    def written(self, type_q: str | None, f, name: str) -> set | None:
        """The names `name` of this mapper takes from a parameter (empty for a select), or None
        when the statement cannot be read in full."""
        t = self.index.resolve_type(type_q, f) if type_q else None
        if t is None or t.kind != "interface":
            return None
        statements, fragments = self._mappers()
        for decl in (t, *self.index.supertypes(t)):
            methods = [m for m in decl.methods if m.name == name]
            if not methods:
                continue
            whole = {"_parameter", "value"}
            for m in methods:
                for p in m.params:
                    alias = next((a.args.get("value") for a in p.annotations
                                  if a.name.rsplit(".", 1)[-1] == "Param"), None)
                    whole |= {p.name, (alias or {}).get("v") or p.name}
            out: set = set()
            elements = statements.get(f"{decl.qualified}.{name}".replace("$", "."), [])
            for space, el in elements:
                if el["name"] != "select" and not self._xml_names(el, space, fragments, out, whole):
                    return None
            texts = []
            for m in methods:
                for a in m.annotations:
                    short = a.name.rsplit(".", 1)[-1]
                    if short.endswith("Provider"):
                        return None
                    if short in ("Select", "Insert", "Update", "Delete", "SelectKey"):
                        value = a.args.get("statement" if short == "SelectKey" else "value")
                        items = value.get("items", []) if value and value.get("k") == "array" else [value]
                        got = [self.index.string_values(x, self.index.file_of(decl), decl) if x else None
                               for x in items]
                        if not all(got):
                            return None
                        texts.append((short, " ".join(s for x in got for s in x)))
            for short, text in texts:
                if short != "Select" and not self._references(text, out, whole):
                    return None
            return out if elements or texts else None
        return None

    def _references(self, text: str, out: set, whole: set) -> bool:
        for found in _REFERENCE.findall(text):
            expression = found.split(",", 1)[0]
            names = _NAME.findall(expression)
            if len(names) == 1 and names[0] in whole:
                return False        # the whole object is stored
            out.update(names)
        return True

    def _xml_names(self, el: dict, space: str, fragments: dict, out: set, whole: set) -> bool:
        todo, seen, budget = [(el, space)], set(), 20_000
        items: set = set()
        texts = []
        while todo:
            node, at = todo.pop()
            budget -= 1
            if budget < 0:
                return False
            attrs = node["attrs"]
            if node["name"] == "foreach":
                out.update(_NAME.findall(attrs.get("collection", "")))
                items.add(attrs.get("item"))
            elif node["name"] == "bind":
                out.update(_NAME.findall(attrs.get("value", "")))
            elif node["name"] == "property":
                out.update(_NAME.findall(attrs.get("value", "")))
            elif node["name"] == "include":
                ref = attrs.get("refid", "").strip()
                key = (ref if ref in fragments else f"{at}.{ref}").replace("$", ".")
                if key not in fragments:
                    return False
                if key not in seen:
                    seen.add(key)
                    todo.append((fragments[key], key.rpartition(".")[0]))
            for part in node["parts"]:
                if isinstance(part, dict):
                    todo.append((part, at))
                else:
                    texts.append(part[0])
        # one item of a list is not the whole parameter
        return self._references(" ".join(texts), out, whole - items)
