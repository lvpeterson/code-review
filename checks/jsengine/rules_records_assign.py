"""JS-AUTHZ-005, mass assignment: request data written to a record without choosing the fields.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from checks.jsengine.bindings import resolve_value
from checks.jsengine.handlers import resolve_handler
from checks.jsengine.exprs import pattern_names, text as render
from checks.jsengine.findings import js_finding
from checks.jsengine.ir import _walk, body_nodes, iter_calls
from checks.jsengine.taint_tables_records import MASS_RULE
from checks.jsengine.rules_records_common import (_PRIVILEGE, _ROLE_FIELD, _method, _links, _OWNER_FIELD, Code, Where,
                                                  _value_of, _props, _prop, _is_record, _strings_of, _state, _name,
                                                  Entry, _key_of)
from checks.jsengine.rules_records_owner import _route_key, _names_of
from checks.jsengine.rules_records_checks import _is_statement
from checks.jsengine.rules_records_exposure import _place, _statements, _under_condition


# -- mass assignment --------------------------------------------------------------

_WHOLE, _FILTERED = "whole", "filtered"
_OPEN = "the schema lets unknown keys through"
_PICKERS = {"pick", "pickBy", "matchedData", "only"}
_DENIERS = {"omit", "omitBy", "without"}
_KEEPERS = {"assign", "merge", "defaults", "cloneDeep", "clone", "freeze", "structuredClone", "create",
            "fromEntries", "entries"}
_FILTER_NAMES = re.compile(r"(?i)valid|schema|sanitiz|celebrate|filter|strip|whitelist|allowlist|pickBody")
_HARMLESS = re.compile(r"(?i)mongo|xss|hpp")  # these take out operators and markup, not fields
_CHANGES_BODY = re.compile(r"delete\s+(req|request|ctx\.request)\.body\b|\b(req|request|ctx\.request)\.body\s*=(?!=)")
_PARSES = {"parse", "parseAsync", "safeParse", "validate", "validateAsync", "validateSync", "cast"}


def _worst(found: list) -> Optional[tuple]:
    kept = [f for f in found if f]
    return next((f for f in kept if f[0] == _WHOLE), kept[0] if kept else None)


def _closed_body(code: Code, route) -> bool:
    """Does the body schema of this route, at its top level, refuse other fields?"""
    for fn, call in code.calls_by_line.get((route.file, route.line), ()):
        for a in call.get("args") or []:
            got = (fn, a)
            for key in ("schema", "body", "additionalProperties"):
                got = _prop(code, got[0], got[1], key)
                if not got:
                    break
            if got and (got[1] or {}).get("v") is False:
                return True
    return False


class Mass:
    def __init__(self, code: Code, where: Where, entry: Entry):
        self.code, self.where, self.entry = code, where, entry
        self.seen: dict = {}  # (function, name) -> kind

    def kind(self, fn, e, depth=0) -> Optional[tuple]:
        """("whole"|"filtered", why) of a value that is written; None when its keys are chosen by the code."""
        code, where = self.code, self.where
        if not isinstance(e, dict) or depth > 8:
            return None
        k = e.get("k")
        if k in ("await", "spread"):
            return self.kind(fn, e.get("e"), depth + 1)
        if k == "name" and (found := code.lookup(fn, e.get("id"))) and found[0] == "var":
            for value, keys in found[2]:  # `const {password, ...rest} = req.body` names what is left out
                if keys and keys[-1] is None and f"...{e.get('id')}" in code.source_of(found[1]):
                    inner = self.kind(found[1], value, depth + 1)
                    return inner and (_FILTERED, "only the named fields are left out")
        path = where.request_path(fn, e)
        if path is not None:
            if path[:1] in (("request",), ("req",)):
                path = path[1:]
            if not path:
                return (_WHOLE, "") if k == "name" and e.get("id") in ("body", "dto") else None
            if path[0] in ("body", "query", "json", "parseBody", "formData"):
                if len(path) == 1:
                    return self._validated(fn, e, path[0])
                # `req.body.user`, `const { user } = req.body`, `const { data } = await req.json()`
                if len(path) == 2 and path[0] in ("body", "json") and self._object_name(path[1]):
                    return _FILTERED, "an object inside the request body is written whole"
            return None
        if k == "member" and e.get("prop") in ("data", "value"):
            f, made = _value_of(code, fn, e.get("obj"))  # `schema.safeParse(req.body).data`
            if (made or {}).get("k") == "call" and _method(made) in _PARSES:
                return self.kind(f, made, depth + 1)
        if k == "obj":
            return _worst([self.kind(fn, p.get("value"), depth + 1) for p in e.get("props") or []
                           if p.get("spread") or str(p.get("key", "")).startswith("$")
                           or p.get("key") in ("data", "values", "attributes")])
        if k == "arr":
            return _worst([self.kind(fn, i, depth + 1) for i in e.get("items") or []])
        if k == "cond":
            return _worst([self.kind(fn, e.get("then"), depth + 1), self.kind(fn, e.get("else"), depth + 1)])
        if k == "bin":
            return _worst([self.kind(fn, e.get("l"), depth + 1), self.kind(fn, e.get("r"), depth + 1)])
        if k in ("call", "new"):
            return self._call(fn, e, depth)
        if k != "name":
            return None
        key = (fn.id, e.get("id"))
        if key not in self.seen:
            self.seen[key] = None  # while it is being worked out
            self.seen[key] = self._named(fn, e, depth)
        return self.seen[key]

    def _named(self, fn, e, depth) -> Optional[tuple]:
        code, where = self.code, self.where
        found = code.lookup(fn, e.get("id"))
        if found is None:
            return None
        what, owner, got = found
        if what == "var":
            for value, keys in got:
                if keys:  # a field taken out by name, except what a parse call answers with
                    made = value or {}
                    while made.get("k") == "await":
                        made = made.get("e") or {}
                    if not (keys[-1] in ("data", "value") and made.get("k") == "call" and _method(made) in _PARSES):
                        continue
                inner = self.kind(owner, value, depth + 1)
                if inner:
                    if any(d.get("k") == "unary" and d.get("op") == "delete"
                           and render((d.get("e") or {}).get("obj") or {}) == e.get("id") for d in body_nodes(owner)):
                        return _FILTERED, "some fields are removed first"
                    return inner
            added = [{"key": k, "value": v} for k, v in code.fields(owner, e.get("id"))]
            return self.kind(owner, {"k": "obj", "props": added}, depth + 1) if added else None
        index, keys = got
        if keys:
            return None
        return _worst([self.kind(caller, arg, depth + 1) for caller, arg in where.arguments(owner, index)])

    @staticmethod
    def _object_name(name) -> bool:
        return str(name) in ("data", "user", "profile", "update", "updates", "payload", "attributes", "fields",
                             "users", "items", "records", "rows", "entries")

    def _call(self, fn, e, depth) -> Optional[tuple]:
        code = self.code
        name, args = _method(e), e.get("args") or []
        holder = (e.get("callee") or {}).get("obj") or {}
        if name == "valid" and render(holder).endswith(".req"):
            return self._checked_by_route(e)
        targets = code.called(fn, e)
        if targets:
            return _worst([self.kind(t, d["e"], depth + 1) for t in targets for d in body_nodes(t)
                           if d.get("k") == "return" and d.get("e")])
        inner = _worst([self.kind(fn, a, depth + 1) for a in args])
        if name in _PARSES:
            if render(holder) == "JSON":
                return inner
            strips = self._strips(fn, holder, args)
            if strips is True or not inner:
                return None
            if strips is False:
                return _WHOLE, _OPEN
            return _FILTERED, f"it goes through `{render(e.get('callee') or {})}`, whose schema could not be read"
        if inner is None or name in _PICKERS:
            return None
        if name in _DENIERS:
            return _FILTERED, "only the named fields are left out"
        if name in _KEEPERS:
            return inner
        return _FILTERED, f"it goes through `{render(e.get('callee') or {})}`, whose effect could not be read"

    def _strips(self, fn, holder, args) -> Optional[bool]:
        """Does the schema keep only its own keys? None: not known."""
        code = self.code
        chain, cur, f, rel = [], holder, fn, code.rel(fn)
        for _ in range(12):
            if not isinstance(cur, dict):
                break
            if cur.get("k") == "call":
                chain.append(_method(cur))
                if _method(cur) in ("object", "strictObject", "looseObject"):
                    break
                cur = (cur.get("callee") or {}).get("obj")
            elif cur.get("k") == "member":
                cur = cur.get("obj")
            elif cur.get("k") == "name":
                found = resolve_value(code.model, rel, cur, f, deep=True)
                if not found:
                    break
                cur, rel, f = found
            else:
                break
        if not {"object", "strictObject", "looseObject"} & set(chain):
            return None
        if {"passthrough", "loose", "catchall", "looseObject", "unknown"} & set(chain):
            return False
        root = render((cur or {}).get("callee") or {}).split(".")[0]
        specs = [i.spec for i in code.model.ir[rel].imports for n in i.names if n.get("local") == root]
        given = json.dumps(args[1:]) + json.dumps((cur or {}).get("args") or [])
        if any(s == "zod" or s.startswith("zod/") for s in specs):
            return True
        if any(s in ("joi", "@hapi/joi") for s in specs):
            return True if "stripUnknown" in given else None
        if "yup" in specs:
            return "stripUnknown" in given
        return None

    def powers(self, fn, e, depth=0) -> list:
        """The fields that give a right, taken from the request one by one."""
        code, where = self.code, self.where
        out = []
        for key, value, f in _props(code, fn, e) or ():
            if key and _PRIVILEGE.match(key) and _chosen_by_client(code, where, f, value):
                out.append(key)
            elif depth < 4 and str(key).startswith("$"):  # `{ $set: { role } }`
                out += self.powers(f, value, depth + 1)
            elif key is None and depth < 4:  # a spread
                out += self.powers(f, (value or {}).get("e") if (value or {}).get("k") == "spread" else value,
                                   depth + 1)
        f, made = _value_of(code, fn, e)
        if (made or {}).get("k") != "call":
            return out
        args = made.get("args") or []
        if _method(made) in _PICKERS and args and _body_of(where, f, args[0]):
            out += [k for a in args[1:] for k in _strings_of(code, f, a) if _PRIVILEGE.match(k)]
        elif _method(made) in _PARSES and any(_body_of(where, f, a) for a in args):
            cur, rel = (made.get("callee") or {}).get("obj"), code.rel(f)
            for _ in range(12):
                if not isinstance(cur, dict):
                    break
                if cur.get("k") == "call" and _method(cur) in ("object", "strictObject", "looseObject"):
                    given = (cur.get("args") or [{}])[0]
                    out += [p.get("key") for p in given.get("props") or [] if _PRIVILEGE.match(p.get("key") or "")]
                    break
                if cur.get("k") == "name":
                    found = resolve_value(code.model, rel, cur, f, deep=True)
                    if not found:
                        break
                    cur, rel, f = found
                    continue
                cur = (cur.get("callee") or {}).get("obj") if cur.get("k") == "call" else cur.get("obj")
        return out

    def _checked_by_route(self, call) -> Optional[tuple]:
        """Hono `c.req.valid('json')`: what the validator on the route lets through."""
        code, route = self.code, self.entry.route
        if (call.get("args") or [{}])[0].get("v") not in ("json", "form", "query"):
            return None
        for fn, made in code.calls_by_line.get((route.file, route.line), ()):
            for a in made.get("args") or []:
                given = a.get("args") or []
                if a.get("k") == "call" and _method(a).endswith("alidator") and len(given) > 1:
                    strips = self._strips(fn, given[1], [])
                    if strips is True:
                        return None
                    if strips is False:
                        return _WHOLE, _OPEN
        return _FILTERED, "it goes through a validator whose schema could not be read"

    def _validated(self, fn, e, part) -> Optional[tuple]:
        """The whole body, after what may have filtered it on the way in."""
        code, where = self.code, self.where
        route = self.entry.route
        # Nest: the DTO, when a validation pipe strips what it does not declare
        cur, f = e, fn
        for _ in range(6):
            if (cur or {}).get("k") != "name":
                break
            found = code.lookup(f, cur.get("id"))
            if not found:
                break
            what, owner, got = found
            if what == "var":
                cur, f = got[0][0], owner
                continue
            param = owner.params[got[0]]
            if param.decorators:
                return self._pipe(owner, param)
            given = where.arguments(owner, got[0])
            if not given:
                break
            f, cur = given[0]
        schema = route.meta.get("schema")
        if schema and "body" in schema:
            if _closed_body(code, route):
                return None
            return _FILTERED, "the route has a body schema, which may remove fields"
        if self.entry.unread:
            return _FILTERED, f"`{self.entry.unread}` runs first and its code could not be read"
        for_all = _app_filter(code)
        if for_all:
            return _FILTERED, f"{for_all} may change the body for the whole app"
        guard = next((t for t in self.entry.guard_texts
                      if re.search(r"valid|schema|celebrate|sanitiz|pick|filter|allow", t or "", re.I)), None)
        if guard:
            return _FILTERED, f"`{guard}` runs first and may remove fields"
        for g in where.fns:
            source = code.source_of(g)
            if re.search(r"Object\.(keys|entries)\([^)]*\)[\s\S]{0,40}?\.(every|some|filter)\(", source) \
                    or re.search(r"\.(includes|has)\(\s*(key|k|field|prop)\b", source):
                return _FILTERED, "the keys may be checked against a list first"
            for d in body_nodes(g):
                if d.get("k") == "unary" and d.get("op") == "delete" \
                        and where.client_read(g, (d.get("e") or {}).get("obj")):
                    return _FILTERED, "some fields are removed first"
                # `ctx.body` is what a Koa handler answers with, not what it was sent
                if d.get("k") == "assign" and where.client_read(g, d.get("target")) == f"req.{part}" \
                        and not re.match(r"ctx\.(body|response)\b", render(d.get("target") or {})):
                    return _FILTERED, "the request body is replaced first"
        return _WHOLE, ""

    def _pipe(self, fn, param) -> Optional[tuple]:
        code = self.code
        text = code.settings()
        rel = code.rel(fn)
        type_name = (param.type or "").partition("<")[0].strip()
        if not type_name and param.name:
            found = re.search(rf"\b{re.escape(param.name)}\??\s*:\s*([A-Za-z_]\w*)", code.source_of(fn))
            type_name = found.group(1) if found else ""
        common = any(i.spec == "@nestjs/common" and n.get("local") == "ValidationPipe"
                     for f in code.model.ir.values() for i in f.imports for n in i.names)
        other = next((p for p in self._pipes(fn) if not (p == "ValidationPipe" and common)
                      and not re.match(r"Parse\w*Pipe$", p)), None)
        if other:
            return _FILTERED, f"it goes through `{other}`, whose effect could not be read"
        if not common or not re.search(r"\bValidationPipe\b", text):
            return _WHOLE, ""
        cls = code.program.class_named(rel, type_name) if type_name else None
        if re.search(r"whitelist\s*:\s*true", text):
            if not cls:
                return _WHOLE, "the parameter has no DTO class, so the validation pipe checks nothing"
            everywhere = re.search(r"(useGlobalPipes|APP_PIPE)[\s\S]{0,200}?whitelist\s*:\s*true", text)
            if everywhere and code.program.checked_class(rel, type_name):
                return None
            return _FILTERED, "a validation pipe with `whitelist` may remove fields the DTO does not declare"
        if re.search(r"new ValidationPipe\(\s*[A-Za-z_.]", text):
            return _FILTERED, "the options of the validation pipe could not be read"
        return _WHOLE, "the validation pipe has no `whitelist`, so extra fields stay"


    def _pipes(self, fn) -> list:
        """The names of the pipes on the method, its class and the whole app."""
        code = self.code
        cls = code.program.class_of(fn.id)
        out = []
        for d in list(fn.decorators) + (code.program.classes[cls].decorators if cls else []):
            if render(d.get("callee") or {}) == "UsePipes":
                out += [render((a.get("callee") if a.get("k") in ("new", "call") else a) or {})
                        for a in d.get("args") or [] if a.get("k") != "obj"]
        text = code.settings()
        for given in re.findall(r"useGlobalPipes\(([^;]*)", text):
            out += re.findall(r"new\s+([\w.]+)", given)
        out += re.findall(r"APP_PIPE[\s\S]{0,80}?use(?:Class|Value|Factory|Existing)\s*:\s*(?:\([^)]*\)\s*=>\s*)?"
                          r"(?:new\s+)?(\w+)", text)
        return out


def _app_filter(code: Code) -> Optional[str]:
    """A middleware of the whole app that may take fields out of the body."""
    if not hasattr(code, "app_filter"):  # asked for every route, found once
        code.app_filter = _find_app_filter(code)
    return code.app_filter


def _find_app_filter(code: Code) -> Optional[str]:
    for rel, f in code.model.ir.items():
        for fn in f.functions:
            for c in iter_calls(fn):
                if _method(c) != "use":
                    continue
                for a in c.get("args") or []:
                    label = render(a.get("callee") or a)
                    if _FILTER_NAMES.search(label) and not _HARMLESS.search(label):
                        return f"`{label}`"
                    if a.get("k") not in ("name", "member", "func", "call"):
                        continue
                    found = resolve_handler(code.model, rel, a, fn)
                    if found and _CHANGES_BODY.search(code.source_of(found.fn)):
                        return f"the middleware at {code.rel(found.fn)}:{found.fn.line}"
    return None


def _chosen_by_client(code, where: Where, fn, e, depth=0) -> bool:
    """Can the value be what the request body holds: `req.body.role || 'user'`?"""
    if not isinstance(e, dict) or depth > 6:
        return False
    k = e.get("k")

    def again(x, f=fn):
        return _chosen_by_client(code, where, f, x, depth + 1)
    if k == "await":
        return again(e.get("e"))
    if k == "bin" and e.get("op") in ("||", "??", "&&"):
        return again(e.get("l")) or again(e.get("r"))
    if k == "cond":
        return again(e.get("then")) or again(e.get("else"))
    if k == "call" and render(e.get("callee") or {}) in ("String", "Number", "Boolean") and e.get("args"):
        return again(e["args"][0])
    if (where.client_read(fn, e) or "").startswith(("req.body", "req.json", "req.query")):
        return True
    if k == "name":
        f, value = _value_of(code, fn, e)
        return value is not e and again(value, f)
    return False


def _written(code: Code, entry: Entry, where: Where) -> list:
    """`user.role = req.body.role` on a record that is saved."""
    out = []
    route = entry.route
    if entry.role_guard() or _role_checked(where):
        return out
    for fn in where.fns:
        saved = {((c.get("callee") or {}).get("obj") or {}) and render((c.get("callee") or {}).get("obj") or {})
                 for c in iter_calls(fn) if _method(c) == "save"}
        saved |= {render(a) for c in iter_calls(fn) if _method(c) == "save" for a in c.get("args") or []}
        found = []
        for d in body_nodes(fn):
            if d.get("k") in ("assign", "assignx") and (d.get("target") or {}).get("k") == "member":
                target = d["target"]
                found.append((target.get("obj"), target.get("prop"), d.get("value"), d.get("line", 0)))
            elif d.get("k") == "call" and _method(d) == "set" and len(d.get("args") or []) > 1 \
                    and d["args"][0].get("k") == "str":
                found.append(((d.get("callee") or {}).get("obj"), d["args"][0]["v"], d["args"][1], d.get("line", 0)))
        for record, key, value, line in found:
            if key and _PRIVILEGE.match(key) and render(record or {}) in saved \
                    and (_is_record(code, fn, record) or where.is_user(fn, record)) \
                    and _chosen_by_client(code, where, fn, value):
                text = (f"{key} of {render(record)} is taken from the request body, and no role check was found on "
                        f"the way, so the client may choose it. Route: {_name(route)}.")
                out.append((False, "medium", code.rel(fn), line, route, text))
    return out


def _mass(code, schemas, flow, fn, call, access, routes_of) -> list:
    if not access.data:
        return []
    out = []
    receiver = (call.get("callee") or {}).get("obj")
    if _method(call) == "assign":
        receiver = (call.get("args") or [None])[0]
    elif call.get("k") == "new":
        receiver = call.get("callee")
    name, traced = schemas.of(fn, receiver)
    if not name and _is_record(code, fn, receiver) and receiver.get("k") == "name":
        found = code.lookup(fn, receiver.get("id"))
        for value, _ in found[2]:
            for d in _links(value):
                if not name:
                    name, traced = schemas.of(found[1], (d.get("callee") or {}).get("obj"))
    if "params" in flow.source[2]:  # the id that picks the record is not what is written
        return out
    schema = schemas.get(name)
    if not schema and receiver and receiver.get("k") == "member" and receiver.get("prop") == "user":
        schema, name = schemas.get("user"), "User"
    for entry, where in routes_of(flow, fn):
        fixed = _fixed_keys(code, where, fn, call, access.data)
        judge = Mass(code, where, entry)
        got = _worst([judge.kind(f, e) for e, f in access.data])
        route = entry.route
        if not got:
            picked = sorted({k for e, f in access.data for k in judge.powers(f, e)} - fixed)
            if picked and not entry.role_guard() and not _role_checked(where):
                label = name or render(receiver or {}) or "a record"
                text = (f"{', '.join(picked)} of {label} is taken from the request body, and no role check was "
                        f"found on the way, so the client may choose it. Route: {_name(route)}.")
                out.append((False, "medium", flow.file, flow.line, route, text))
            continue
        kind, why = got
        doubts = [d for d in flow.doubts if "chain of calls" not in d
                  and not (traced and ("is not traced" in d or "may be the same object" in d
                                       or "may be more than one function" in d))
                  and not (why == _OPEN and "passes through" in d)
                  and not ("has a schema" in d and not route.meta.get("schema"))
                  # the solver takes `ctx.body = ..`, the response, for a new request body
                  and not ("replaces `ctx.request.body`" in d
                           and not re.search(r"\brequest\.body\s*=(?!=)", code.text()))]
        notes = [why[0].upper() + why[1:]] if why else []
        other = _unread_write(code, where, fn, call, access.data)
        if other:
            notes.append(f"{other} is given what is written, and what it does to it was not read")
        certain = kind == _WHOLE and not doubts and not other
        severity = "medium"
        if schema:
            # a field the code writes on some paths only, or with the client's value first: not one it sets
            unsettled = sorted(k for k in _touched(where, fn, call, access.data) - fixed if _PRIVILEGE.match(k))
            if unsettled:
                certain = False
                notes.append(f"The code also writes {', '.join(unsettled)}; whether a value of the client can still "
                             "reach the record there was not shown")
            powers = sorted(f for f in schema.fields if _PRIVILEGE.match(f) and f not in fixed)
            owners = [f for f in schema.fields if _OWNER_FIELD.search(f) and f not in fixed]
            if powers:
                severity = "high"
                notes.append(f"The model declares {', '.join(powers)}: check whether the client can set it")
            elif schema.fields and not owners and not any(map(_PRIVILEGE.match, schema.fields)):
                certain = False
                notes.append("No field that gives a right or names an owner was found in the schema")
            if schema.library == "mongoose":
                notes.append("Mongoose strict mode drops only fields the schema does not declare")
        own = sorted(k for k in fixed if k and _PRIVILEGE.match(k))
        if own:
            certain = False
            notes.append(f"The code sets {', '.join(own)} itself")
        if receiver and receiver.get("k") == "member" and receiver.get("prop") == "user":
            certain = False  # it is saved, so it is taken for a record; what made it was not read
            notes.append(f"What `{render(receiver)}` is could not be read")
        if _state(route) == "unprotected":
            notes.append("The route has no login (JS-AUTHZ-001)")
        if not certain and doubts and kind == _WHOLE:
            notes.append("Not certain: " + "; ".join(doubts))
        label = name or render(receiver or {}) or "a record"
        what = "request query" if "query" in flow.source[2] else "request body"
        text = (f"The {what} is written to {label} without choosing the fields, so the client decides which "
                f"fields are set. Source: {flow.source[2]} ({flow.source[0]}:{flow.source[1]}). "
                f"Route: {_name(route)}.")
        if notes:
            text += " " + ". ".join(notes) + "."
        out.append((certain, severity, flow.file, flow.line, route, text))
    return out


_DEFAULTS = {"||=", "&&=", "??=", "+="}


def _fixes(code, where: Where, fn, key, value) -> bool:
    """Is `value` one of the code's own, whatever the client sent: not taken from the request, and not read
    from the field itself, as in `data.role || 'user'`?"""
    if key is None or _chosen_by_client(code, where, fn, value):
        return False
    return not any(d.get("k") == "member" and d.get("prop") == key or d.get("k") == "name" and d.get("id") == key
                   for d in _walk(value or {}))


def _every_time(fn, node, use) -> bool:
    """Is the write at `node` made on every path that reaches `use`, the write of the record? In another
    function than `use`, one of its own statements."""
    _, blocks, _ = _place(fn, node)
    at = _place(fn, use)
    around = at[1] if at[2] < 10 ** 9 else (id(fn.body),)
    return blocks == around[:len(blocks)] and not _under_condition(fn, node)


def _writes_of(d, held: str) -> list:
    """[(key, value)] that the statement writes on `held`, however it is written."""
    k = d.get("k")
    if k in ("assign", "assignx"):
        target = d.get("target") or {}
        if target.get("k") == "member" and render(target.get("obj") or {}) == held and d.get("op") not in _DEFAULTS:
            return [(_key_of(target), d.get("value"))]
        return []
    if k != "call":
        return []
    args = d.get("args") or []
    if _method(d) == "set" and render((d.get("callee") or {}).get("obj") or {}) == held:
        if len(args) > 1 and args[0].get("k") == "str":
            return [(args[0]["v"], args[1])]
        return [(p.get("key"), p.get("value")) for p in args[0].get("props") or []] if args else []
    if render(d.get("callee") or {}) == "Object.assign" and args and render(args[0]) == held:
        return _assigned(args)
    return []


def _assigned(args) -> list:
    """The keys `Object.assign(a, b, { role })` certainly writes: those of the objects written after the last
    one whose keys are not in sight."""
    out = []
    for a in args[1:]:
        if a.get("k") != "obj" or any(p.get("spread") for p in a.get("props") or []):
            out = []
        else:
            out += [(p.get("key"), p.get("value")) for p in a.get("props") or []]
    return out


def _set_on(code, where: Where, fn, e, use, after=0, depth=0) -> set:
    """The fields written on `e` with a value of the code's own, from line `after` on, on every path to `use`."""
    if not isinstance(e, dict) or depth > 3:
        return set()
    found = code.lookup(fn, e.get("id")) if e.get("k") == "name" else None
    owner = found[1] if found else fn
    held = render(e)
    out = set()
    for g in [owner] + ([x for x in where.fns if x is not owner] if held.startswith(("req.", "ctx.")) else []):
        for d in body_nodes(g):
            if d.get("line", after) < after:
                continue
            out |= {key for key, value in _writes_of(d, held)
                    if _fixes(code, where, g, key, value) and _every_time(g, d, use)}
    if found and found[0] == "param" and not found[2][1]:
        for caller, arg in where.arguments(owner, found[2][0]):
            out |= _set_on(code, where, caller, arg, use, 0, depth + 1)
    return out - {None}


def _fixed_keys(code, where: Where, fn, call, data) -> set:
    """The fields the code writes itself after the request: `{ ...req.body, role: 'user' }`, or a write on the
    body, on a copy of it or on the record."""
    out = set()
    records = []  # what holds the record once the request is in it
    if _method(call) == "assign":
        records = (call.get("args") or [])[:1]
    elif call.get("k") == "new":
        records = [{"k": "name", "id": n} for n in _names_of(fn, call)]
    elif _method(call) == "set":
        records = [(call.get("callee") or {}).get("obj")]
    for record in records:
        out |= _set_on(code, where, fn, record, call, call.get("line", 0))
    for index, (e, f) in enumerate(data):
        out |= _set_on(code, where, f, e, call)
        g, made = _value_of(code, f, e)
        if (made or {}).get("k") == "call" and render(made.get("callee") or {}) == "Object.assign":
            out |= {k for k, v in _assigned(made.get("args") or []) if _fixes(code, where, g, k, v)}
        props = _props(code, f, e)
        if props is None:
            continue
        given = made.get("props") or []
        spreads = [i for i, p in enumerate(given) if p.get("spread")]
        if spreads:
            out |= {p.get("key") for p in given[spreads[-1] + 1:] if _fixes(code, where, g, p.get("key"), p.get("value"))}
        elif index and _method(call) == "assign":  # `Object.assign(user, req.body, { role })`
            out |= {k for k, v, h in props if _fixes(code, where, h, k, v)}
    return out - {None}


def _touched(where: Where, fn, call, data) -> set:
    """The fields written anywhere on the way on what holds the data or the record."""
    held = {render(e) for e, _ in data}
    held |= {render(a) for a in (call.get("args") or [])[:1]}
    held |= set(_names_of(fn, call)) if call.get("k") == "new" else set()
    return {key for g in where.fns for d in body_nodes(g) for h in held for key, _ in _writes_of(d, h)} - {None}


def _unread_write(code, where: Where, fn, call, data) -> Optional[str]:
    """A call that is given the data or the record and answers nothing that is used: it may write to it."""
    held = {render(e) for e, _ in data}
    held |= {render((call.get("callee") or {}).get("obj") or {})} if _method(call) == "set" else set()
    held |= {render(a) for a in (call.get("args") or [])[:1]} if _method(call) == "assign" else set()
    made = call.get("k") == "new"  # it is written later, by what saves it
    held |= set(_names_of(fn, call)) if made else set()
    held = {h for h in held if h not in ("?", "obj", "arr")}
    for s in body_nodes(fn):
        c = s.get("e") if s.get("k") == "expr" else s
        while (c or {}).get("k") == "await":
            c = c.get("e")
        if s.get("k") not in ("call", "expr") or (c or {}).get("k") != "call" or c is call \
                or not made and s.get("line", 0) > call.get("line", 0) or not _is_statement(fn, c):
            continue
        label = render(c.get("callee") or {})
        if _method(c) in ("json", "send", "save", "stringify") or label.startswith("console."):
            continue
        args = c.get("args") or []
        if any(render(a) in held for a in args) or _method(c) in ("set", "setDataValue") \
                and render((c.get("callee") or {}).get("obj") or {}) in held and args and args[0].get("k") != "str" \
                and args[0].get("k") != "obj":
            return f"`{label}`"
    return None


def _refuses(body) -> bool:
    """Does the block turn the request away: a throw, `next(err)`, a 4xx or a redirect?"""
    for s in _walk(body or []):
        if s.get("k") == "throw":
            return True
        if s.get("k") == "call":
            name, args = _method(s), s.get("args") or []
            if name in ("abort", "forbidden", "unauthorized", "notFound", "redirect", "throw") \
                    or name == "next" and args or name in ("sendStatus", "status", "code") and args \
                    and args[0].get("k") == "num" and 400 <= float(args[0]["v"]) < 500:
                return True
    return False


def _names_a_role(where: Where, fn, cond) -> bool:
    """Does the test hold a role written in the code: a string, a constant, or a flag of the user by itself?"""
    for d in _walk(cond):
        k = d.get("k")
        if k == "str" or k in ("name", "member") and re.match(r"^[A-Z][A-Z_0-9]+$|^Roles?\.\w+$", render(d)):
            return True
    flags = [cond]
    while flags:
        e = flags.pop() or {}
        if e.get("k") == "unary" and e.get("op") == "!":
            flags.append(e.get("e"))
        elif e.get("k") == "bin" and e.get("op") in ("&&", "||"):
            flags += [e.get("l"), e.get("r")]
        elif e.get("k") == "member" and re.search(r"(?i)admin|superuser|staff", e.get("prop") or "") \
                and where.is_user(fn, e.get("obj")):
            return True
    return False


def _role_checked(where: Where) -> bool:
    """Does anything on the way test a role or a flag of the user, and refuse on it or name the role? A test
    of the user's own record against what the client sends is neither."""
    for fn in where.fns:
        for s in body_nodes(fn):
            if s.get("k") not in ("if", "cond"):
                continue
            cond = s.get("cond") or s.get("test")
            if any(d.get("k") == "member" and _ROLE_FIELD.search(d.get("prop") or "")
                   and where.is_user(fn, d.get("obj")) for d in _walk(cond)) \
                    and (_refuses(s.get("then")) or _refuses(s.get("else")) or _names_a_role(where, fn, cond)):
                return True
    return False


def _body_of(where: Where, fn, e) -> Optional[str]:
    """"body" or "query" when `e` is the whole of it, or the list of its keys."""
    if (e or {}).get("k") == "call" and _method(e) in ("keys", "entries") \
            and render((e.get("callee") or {}).get("obj") or {}) == "Object" and e.get("args"):
        e = e["args"][0]
    path = where.request_path(fn, e)
    if path and path[:1] in (("request",), ("req",)):
        path = path[1:]
    return path[0] if path and len(path) == 1 and path[0] in ("body", "query", "json") else None


def _copies(code: Code, where: Where, fn) -> list:
    """(function, the loop's statements, the loop's names, line) of each walk over the whole body."""
    out = []
    for s in body_nodes(fn):
        if s.get("k") == "loop" and s.get("head") and _body_of(where, fn, s["head"][0]):
            body = s.get("body") or []
            first = body[0] if body and body[0].get("k") == "var" else {}
            names = {first.get("name")} | {n.get("id") for n, _, _ in pattern_names(first.get("pattern"))}
            out.append((fn, body[1:], names - {None}, s.get("line", 0)))
        elif s.get("k") == "call" and _method(s) == "forEach" and s.get("args") \
                and _body_of(where, fn, (s.get("callee") or {}).get("obj")):
            given = code.function(s["args"][0].get("ref")) if s["args"][0].get("k") == "func" else None
            if given and given.params:
                names = {p.name for p in given.params}
                names |= {n.get("id") for p in given.params for n, _, _ in pattern_names(p.pattern)}
                out.append((given, given.body, names - {None}, s.get("line", 0)))
    return out


def _copied(code: Code, entry: Entry, where: Where) -> list:
    """`for (const k in req.body) user[k] = req.body[k]`: the whole body, written field by field."""
    out = []
    route = entry.route
    for outer in where.fns:
        for fn, body, names, line in _copies(code, where, outer):
            for s in _walk(body):
                target = s.get("target") or {} if s.get("k") == "assign" else {}
                key = (target.get("computed") or {}).get("id")
                record = target.get("obj")
                if key not in names or not (_is_record(code, fn, record) or _is_record(code, outer, record)
                                            or where.is_user(fn, record)):
                    continue
                value = s.get("value") or {}
                if not (value.get("id") in names or value.get("k") == "member"
                        and (value.get("computed") or {}).get("id") == key):
                    continue
                # certain only when every key is copied, with nothing that leaves one out
                sure = not where.code.model.degraded and any(x is s or x.get("e") is s for x in body) \
                    and not any(x.get("k") in ("if", "cond", "jump") for x in _walk(body))
                text = (f"The request body is copied field by field to {render(record)}, so the client decides which "
                        f"fields are set. Route: {_name(route)}.")
                if not sure:
                    text += " Some keys may be left out by the code around it."
                out.append((sure, "medium", code.rel(fn), s.get("line", line), route, text))
    return out


def _saves_only(model, file: str, line: int, made: int) -> bool:
    """Does the line only store what line `made` built: `const u = repo.create(body); await repo.save(u);`, or
    the two nested over several lines?"""
    for fn in model.ir[file].functions:
        nodes = list(body_nodes(fn))
        calls = [n for n in nodes if n.get("k") == "call" and n.get("line") == line and n.get("args")]
        if not calls:
            continue
        if not all(_method(c) == "save" for c in calls):
            return False
        built = [n for n in nodes if n.get("k") == "call" and n.get("line") == made and _method(n) == "create"]
        for c in calls:
            e = c["args"][0]
            if e.get("k") == "name":
                # a name that is set once, to what was built there
                sets = [n.get("init") or n.get("value") for n in nodes
                        if n.get("k") == "var" and n.get("name") == e.get("id") and n.get("init")
                        or n.get("k") in ("assign", "assignx") and (n.get("target") or {}).get("id") == e.get("id")]
                e = sets[0] if len(sets) == 1 and sets[0] else {}
            while e.get("k") == "await":
                e = e.get("e") or {}
            if not any(e is b for b in built) or render((e.get("callee") or {}).get("obj") or {}) \
                    != render((c.get("callee") or {}).get("obj") or {}):
                return False
        return True
    return False


def _mass_findings(model, found: list) -> list:
    best: dict = {}
    places: dict = {}  # route -> where the request is written to a record
    for item in found:
        key = _route_key(item[4])
        places.setdefault(key, set()).add((item[2], item[3]))
        if key not in best or (item[1] == "high", item[0]) > (best[key][1] == "high", best[key][0]):
            best[key] = item
    sites: dict = {}
    for item in best.values():
        sites.setdefault((item[2], item[3]), []).append(item)
    out = []
    for (file, line), items in sorted(sites.items()):
        _, severity, _, _, route, text = max(items, key=lambda x: (x[1] == "high", x[0]))
        if len(items) > 1:
            text += f" {len(items) - 1} other routes write here too."
        also = sorted(places[_route_key(route)] - {(file, line)})
        also = [(f, at) for f, at in also if f != file or not (
            _saves_only(model, file, at, line) or _saves_only(model, file, line, at))]
        if also:
            text += " The route also writes request data to a record at " \
                    + ", ".join(f"{f}:{at}" for f, at in also[:3]) + (", ..." if len(also) > 3 else "") + "."
        out.append(js_finding(
            MASS_RULE, severity, "Mass assignment: the request object is written to a record", text, file, line,
            model=model, route=route, api_surface=bool(route.meta.get("api_surface")),
            confidence="REVIEW"))  # never certain: what keeps a field out may stand where it is not seen
    return out
