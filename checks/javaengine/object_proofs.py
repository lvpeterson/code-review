"""The closed list of proofs that lets the object rules (rules_object.py) say less.

JAVA-AUTHZ-004 is left out only for one of these, and everything else is REVIEW:
  1. a comparison of this object with the current user that surely refuses (`combine`, `refuses`);
  2. a lookup or delete that carries the current user (`scoped_query`);
  3. a security expression that as a whole ties the owner to the principal (`ties`);
  4. an annotation or URL rule that lets only full administrators in (`full_admin`, `admin_only`).
`Statements.written` tells AUTHZ-009 which values a MyBatis statement writes.
Each question is answered "no" whenever something cannot be read."""
from __future__ import annotations

import re

from checks.javaengine import auth_jaxrs, mybatis, security_spring, units

_NONE: frozenset = frozenset()
_NAME = re.compile(r"[A-Za-z_$][\w$]*")


def _simple(name: str | None) -> str:
    return (name or "").split("<", 1)[0].replace("[]", "").replace("...", "").strip().rsplit(".", 1)[-1]


# -- 1. guards ----------------------------------------------------------------

def checks(tags) -> frozenset:
    """The comparisons in a value: ("check", label, negated). Not negated: the value being true shows
    that the object of `label` is the current user's; negated: the value being false shows it."""
    return frozenset(t for t in tags if t[0] == "check")


def combine(op: str, left: frozenset, right: frozenset) -> frozenset:
    """The comparisons of `left && right` or `left || right`. A true `&&` shows what either side
    shows, a false one only what both show; `||` the other way round."""
    either = op != "&&"       # for negated=False under `||`, both sides must show it
    got = set()
    for negated in (False, True):
        a = {t for t in checks(left) if t[2] == negated}
        b = {t for t in checks(right) if t[2] == negated}
        got |= a & b if either != negated else a | b
    return frozenset(got)


_REFUSAL_CALLS = {"forbidden", "unauthorized", "notFound", "accessDenied", "badRequest", "error", "fail"}
_REFUSAL_NAMES = {"FORBIDDEN", "UNAUTHORIZED", "NOT_FOUND", "BAD_REQUEST"}


# what may stand with the refusing call in one builder chain
_BUILDERS = {"build", "body", "entity", "header", "headers", "contentType", "type", "message", "msg", "code"}


def _status(expr) -> bool:
    """401, 403, 404 or the name of one of them."""
    k = expr.get("k")
    if k == "lit":
        return expr.get("v") in (401, 403, 404, "error", "401", "403", "404")
    return (k == "name" and expr.get("id") in _REFUSAL_NAMES) or \
        (k == "field" and expr.get("name") in _REFUSAL_NAMES)


def _constant(expr) -> bool:
    """A value written in the source: nothing of any object can be in it."""
    stack = [expr]          # not recursive: a long string concatenation is a deep tree
    while stack:
        e = stack.pop() or {}
        k = e.get("k")
        if k == "bin":
            stack += [e.get("l"), e.get("r")]
        elif (k == "call" and e.get("name") == "of") or (k == "new" and not e.get("anon")):
            stack += e.get("args") or []
        elif k in ("name", "field"):
            if not ((e.get("id") or e.get("name") or "").isupper() or _status(e)):
                return False
        elif k not in ("lit", "class_lit"):
            return False
    return True


def refusal(expr) -> bool:
    """`return expr` gives nothing out: the whole value is the refusal, not only a part of it."""
    if expr is None:
        return True
    k = expr.get("k")
    if k == "lit":
        v = expr.get("v")
        return expr.get("t") == "null" or v is False or _status(expr) \
            or (isinstance(v, str) and v.startswith(("redirect:", "error/")))
    if k in ("name", "field"):
        return _status(expr)
    if k == "cond":
        return refusal(expr.get("a")) and refusal(expr.get("b"))
    if k == "bin":      # "redirect:/login?next=" + "home"
        first = expr
        while first.get("k") == "bin":
            first = first.get("l") or {}
        return str(first.get("v", "")).startswith("redirect:") and _constant(expr)
    if k == "new":
        args = expr.get("args") or []
        return _constant(expr) and any(_status(a) for a in args)
    marked = False
    while expr is not None and expr.get("k") == "call":
        name, args = expr.get("name"), expr.get("args") or []
        if not all(_constant(a) for a in args):
            return False
        if name in _REFUSAL_CALLS or (name in ("status", "code", "body") and any(map(_status, args))):
            marked = True
        elif name not in _BUILDERS:
            return False
        expr = expr.get("obj")
    if expr is None:
        return marked
    if expr.get("k") == "new":      # new ResponseEntity<>(..) and the like
        return refusal(expr) or (marked and _constant(expr))
    # the chain starts at a class, not at a variable that may hold data
    return marked and expr.get("k") in ("name", "field") and (expr.get("id") or expr.get("name") or "")[:1].isupper()


def _returns(stmts):
    """Every return, continue and break below `stmts`, lambdas not entered."""
    stack = list(stmts or [])
    while stack:
        n = stack.pop()
        if isinstance(n, list):
            stack.extend(n)
        elif isinstance(n, dict) and n.get("k") != "lambda":
            if n.get("k") in ("return", "continue", "break"):
                yield n
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))


def terminates(stmts) -> bool:
    """No path runs off the end of `stmts`."""
    if not stmts:
        return False
    last = stmts[-1]
    k = last.get("k")
    if k in ("return", "throw"):
        return True
    if k == "if":
        return terminates(last.get("then")) and terminates(last.get("else"))
    if k in ("block", "sync"):
        return terminates(last.get("body"))
    if k == "try":
        return terminates(last.get("fin")) or (terminates(last.get("body")) and all(
            terminates(c.get("body")) for c in last.get("catches") or []))
    return False


def refuses(stmts) -> bool:
    """A branch that ends every path in a refusal: a throw, or a return that gives nothing out."""
    return terminates(stmts) and all(n["k"] == "return" and refusal(n.get("e")) for n in _returns(stmts))


def only_throws(stmts) -> bool:
    """A refusing branch that also stops the callers."""
    return refuses(stmts) and not any(True for _ in _returns(stmts))


# -- 2. lookups ---------------------------------------------------------------

_SCOPED = re.compile(r"(And|By)(User|Owner|Author|Account|Customer|Member|Principal|CreatedBy|Creator|"
                     r"Username)")
_WIDENED = re.compile(r"(Or|Not)(?![a-z])")


def scoped_query(name: str) -> bool:
    """`findByIdAndUserId`: the query takes only rows of the user it is given."""
    return bool(_SCOPED.search(name)) and not _WIDENED.search(name)


# -- 3. expressions -----------------------------------------------------------

_OBJECT = r"(returnObject|#\w+)((?:\.\w+(?:\(\))?)*)"
_WHO = r"(?:authentication\.name|(?:authentication\.)?principal(?:\.\w+(?:\(\))?)*)"
_TIES = [re.compile(p) for p in (
    rf"{_OBJECT}\s*==\s*{_WHO}", rf"{_WHO}\s*==\s*{_OBJECT}",
    rf"{_OBJECT}\.equals\(\s*{_WHO}\s*\)", rf"{_WHO}\.equals\(\s*{_OBJECT}\s*\)")]
_NOT_ALL = re.compile(r"(?i)\b(or|not)\b|\|\||!(?!=)|\?")


def ties(text: str) -> set:
    """(root, path) of every object value that the whole expression requires to be the principal's:
    ("returnObject", "owner"), ("#id", "")."""
    if _NOT_ALL.search(text):
        return set()
    out = set()
    for part in re.split(r"\band\b|&&", text):
        part = part.strip().lstrip("( ")
        while part.endswith(")") and part.count(")") > part.count("("):
            part = part[:-1].rstrip()
        for pattern in _TIES:
            if found := pattern.fullmatch(part):
                path = [x[:-2] if x.endswith("()") else x for x in found[2].split(".") if x]
                path = [x[3].lower() + x[4:] if x.startswith("get") and len(x) > 3 else x for x in path]
                out.add((found[1], ".".join(path)))
                break
    return out


# -- 4. administrators --------------------------------------------------------

_FULL = {"ADMIN", "ADMINISTRATOR", "ROOT", "SUPERUSER", "SUPERADMIN", "SYSADMIN", "SYSTEMADMIN"}
_SPEL_ADMIN = re.compile(r"has(?:Any)?(?:Role|Authority)\s*\(([^()]*)\)")
_QUOTED = re.compile(r"'([^']*)'")


def full_admin(role: str) -> bool:
    """ADMIN and its other names; TENANT_ADMIN, ORG_ADMIN and the like are limited ones."""
    return role.upper().removeprefix("ROLE_").replace("_", "").replace("-", "") in _FULL


def admin_only(name: str, values: list) -> bool:
    """The annotation lets only full administrators in."""
    if name in ("Secured", "RolesAllowed"):
        return all(full_admin(v) for v in values)
    if name != "PreAuthorize":
        return False
    text = values[0]
    if _NOT_ALL.search(text):
        return False
    return any(roles and all(full_admin(r) for r in roles)
               for roles in (_QUOTED.findall(x) for x in _SPEL_ADMIN.findall(text)))


_FLAGS = {"PreAuthorize": "pre_post", "PostAuthorize": "pre_post", "Secured": "secured",
          "RolesAllowed": "jsr250"}


def enforced(model, name: str, path: str, route=None) -> bool:
    """Every application that may deploy `path` applies the annotation `name`."""
    if route is not None and route.meta.get("kind") == "jaxrs" and name in ("RolesAllowed", "Secured"):
        deployed = units.units_for(model, path)
        return bool(deployed) and all(auth_jaxrs.resource_enforcement(model, u, route)[0] == "on"
                                      for u in deployed)
    sec = security_spring.build(model)
    views = [v for _, v in security_spring.views(model, sec, path)]
    views += [v for _, _, v in security_spring.possible_views(model, sec, path)]
    return bool(views) and all(getattr(v.method_security, _FLAGS[name]) for v in views)


# -- what a mapper statement writes -------------------------------------------

_REFERENCE = re.compile(r"[#$]\{([^}]*)\}")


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
