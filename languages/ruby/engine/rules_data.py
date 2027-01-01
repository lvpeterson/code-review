"""RB-MASS-001/002, RB-RES-001/004 and RB-INT-001: what goes into a model, what
goes out to the client, and calls to and from other hosts. INT-001 reads `.rb`
files only; templates are not read."""
from __future__ import annotations

import re

from core.fsutil import read_text_safe
from languages.ruby.engine.code_walk import (const, ident, is_web_class, key_name, root_of, statements,
                                             subtree, target_name, units, walk)
from languages.ruby.engine.config_values import evaluate
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.mass_flow import _is_model, mass_writes

_WRITES = ("update", "update!", "create", "create!", "new", "build", "assign_attributes", "update_attributes",
           "update_attributes!", "attributes=", "insert_all", "upsert_all", "update_all", "first_or_create")
_URL_BUILDERS = re.compile(r"^(?:url_for|redirect_to|link_to|to_query)$|_(?:path|url)$")
_PRIVILEGE = re.compile(r"^(?:is_)?(?:super_?)?admin$|^is_superuser$|^superuser$|^roles?(?:_ids?)?$|"
                        r"^permissions?(?:_ids)?$|^(?:user|owner|account|organization|organisation|tenant|company)_id$")
_PASSWORDS_OF_DEVISE = {"encrypted_password", "password_salt", "reset_password_token", "confirmation_token",
                        "unlock_token", "remember_token"}


def _params_rooted(e: Expr | None) -> bool:
    head = root_of(e)
    return head is not None and head.kind == "call" and head.name == "params" and not head.args


def _controller_routes(project, routes, cls: str) -> list:
    hit = project.cache.get("rb_routes_by_class")
    if hit is None:
        hit = project.cache["rb_routes_by_class"] = {}
        for r in routes:
            ref = r.meta.get("controller")
            if r.meta.get("framework") == "rails" and ref and "{" not in ref:
                found = project.resolve_const(project.controller_for(ref), [])
                hit.setdefault(found, []).append(r)
    return hit.get(cls, [])


def _admin_only(project, routes, cls: str) -> bool:
    """Every route of the controller is authenticated, and its authenticator or authorization names an admin."""
    # `resources` also routes actions the controller does not have
    own = [r for r in _controller_routes(project, routes, cls)
           if project.find_method(cls, str(r.meta.get("action"))) is not None]

    def admin(r) -> bool:
        a = r.meta.get("auth") or {}
        words = " ".join([str(a.get("source", "")), *map(str, a.get("authorization") or [])])
        return a.get("state") == "protected" and ("admin" in words.lower() or cls.startswith("Admin::"))

    return bool(own) and all(map(admin, own))


def _permitted(e: Expr, path: tuple = ()):
    """The path of each key a `permit` argument names, through nested hashes and arrays."""
    if e.kind in ("sym", "str") and isinstance(e.value, str):
        yield (*path, e.value.lstrip(":"))
    elif e.kind == "array":
        for a in e.args:
            yield from _permitted(a, path)
    elif e.kind == "other" and e.value == "pair" and len(e.args) == 2:     # `[:a, b: [:c]]`
        for key in _permitted(e.args[0], path):
            yield key
            yield from _permitted(e.args[1], key)
    elif e.kind == "hash":
        for k, v in e.kwargs.items():
            yield (*path, key_name(k))
            yield from _permitted(v, (*path, key_name(k)))


def mass_assignment(project, routes, out) -> None:
    def add(u, line, certain, title, text):
        out.add("RB-MASS-001", "high", title, text, u.file, line, certain)

    every = ("Every parameter permitted",
             "permit! lets the request set any attribute, including ones the form does not show.")
    unfiltered = ("Unfiltered parameters written to a record",
                  "to_unsafe_h skips strong parameters, so the request can set any attribute.")
    listed = ("Every column permitted", "The permit list is every column, so the request can set any attribute.")
    for u, source, name, certain in mass_writes(project):        # reaches a write
        add(u, source.line, certain, *(every if name == "permit!" else listed if name == "permit" else unfiltered))

    for u in units(project):
        web = is_web_class(project, u.cls)
        for e, ctx in walk(project, u.stmts):
            if e.kind != "call":
                continue
            if any(p.kind == "call" and p.name in ("slice", "only") for p in ctx.parents):
                continue                                          # only the named keys go on
            if e.name == "permit!" and not e.args:
                if _params_rooted(e.receiver) or web and "param" in ident(e.receiver or e).lower():
                    add(u, e.line, False, *every)
            elif e.name in ("to_unsafe_h", "to_unsafe_hash") and _params_rooted(e.receiver):
                if any(p.kind == "call" and p.name in _WRITES for p in ctx.parents):
                    add(u, e.line, False, *unfiltered)
            elif e.name == "permit" and _params_rooted(e.receiver) and any(
                    x.kind == "call" and x.name in ("column_names", "attribute_names", "keys")
                    for a in e.args for x in subtree(a)):
                add(u, e.line, False, *listed)
            elif e.name == "permit" and _params_rooted(e.receiver):
                paths = [p for a in e.args for p in _permitted(a)]
                for k, v in e.kwargs.items():
                    paths += [(key_name(k),), *_permitted(v, (key_name(k),))]
                risky = list(dict.fromkeys(".".join(p) for p in paths if _PRIVILEGE.match(p[-1])))
                if risky and not (u.cls and _admin_only(project, routes, u.cls)):
                    add(u, e.line, False, "Privilege attribute can be mass assigned",
                        f"permit allows {', '.join(risky)}. Check that the caller may choose these.")
            elif e.name == "attr_accessible" and e.receiver is None:
                risky = [str(a.value) for a in e.args if a.kind == "sym" and _PRIVILEGE.match(str(a.value))]
                if risky:
                    add(u, e.line, False, "Privilege attribute can be mass assigned",
                        f"attr_accessible allows {', '.join(risky)}.")


# -- RB-MASS-002 -----------------------------------------------------------------
_SENSITIVE_COLUMN = re.compile(r"(?i)password|token|secret|^otp_|_digest$")
_COLUMN_TYPES = ("string", "text", "binary", "json", "jsonb", "column")
_RECORDS = ("find", "find_by", "find_by!", "all", "where", "first", "last", "order", "includes", "limit", "page",
            "per", "take", "joins", "preload", "eager_load", "new", "create")


def _camel(name: str) -> str:
    return "".join(p[:1].upper() + p[1:] for p in name.split("_") if p)


def _singular(name: str) -> str:
    if name.endswith("ies"):
        return name[:-3] + "y"
    if name.endswith(("sses", "xes", "ches", "shes", "uses")):
        return name[:-2]
    return name[:-1] if name.endswith("s") and not name.endswith("ss") else name


def _secret_columns(project) -> dict[str, list[str]]:
    """Model name -> the columns of its table that hold something secret; [] for a table without any."""
    hit = project.cache.get("rb_secret_columns")
    if hit is None:
        hit = project.cache["rb_secret_columns"] = {}
        for rel, fir in project.files.items():
            if not rel.endswith("db/schema.rb"):
                continue
            for e, _ in walk(project, fir.top):
                if not (e.kind == "call" and e.name == "create_table" and e.args and e.block is not None):
                    continue
                cols = [str(c.args[0].value) for c, _ in walk(project, e.block.body)
                        if c.kind == "call" and c.name in _COLUMN_TYPES and c.args]
                cols = [c for c in cols if _SENSITIVE_COLUMN.search(c) and not c.endswith("_at")]
                hit[_camel(_singular(str(e.args[0].value)))] = cols
    return hit


def _model_of(e: Expr) -> str:
    """The model a rendered value holds, going by how it is named or loaded; "" when it cannot be told."""
    if e.kind == "call" and e.name == "to_json" and e.receiver is not None and not e.args and not e.kwargs:
        e = e.receiver
    head = root_of(e)
    if e.kind == "call" and e.receiver is not None:
        return const(head) if const(head) and e.name in _RECORDS else ""
    name = ident(e)
    return _camel(_singular(name.removeprefix("current_"))) if name else ""


# definitions that are not a plain `def`: what they send cannot be read
_JSON_DEFINED = re.compile(r"(?m)^\s*(?:delegate\b[^#\n]*?:|alias\s+:?|alias_method[\s(]+:|"
                           r"define_method[\s(]+[:'\"])(?:as_json|serializable_hash|to_json)\b")


_JSON_METHODS = ("to_json", "as_json", "serializable_hash")


def _fixed_lists(project, body: list) -> dict[str, Expr]:
    """Local variables that hold one literal list for the whole method."""
    lists = {s.target.value: s.expr for s in body if s.kind == "assign" and s.target is not None
             and s.target.kind == "lvar" and s.expr is not None and s.expr.kind == "array"}
    writes = [s.target.value for s in statements(project, body) if s.kind in ("assign", "opassign")
              and s.target is not None and s.target.kind == "lvar"]
    used = {e.receiver.value for e, _ in walk(project, body)
            if e.kind == "call" and e.receiver is not None and e.receiver.kind == "lvar"}
    return {n: e for n, e in lists.items() if writes.count(n) == 1 and n not in used}


def _listed(project, e: Expr) -> list[str] | None:
    """The names in an `only:` / `except:` list; None when it cannot be read."""
    v = evaluate(project, e)
    items = v.value if v.known and isinstance(v.value, list) else [v]
    if not all(getattr(x, "known", False) for x in items):
        return None
    return [str(x.value) for x in items]


def _cuts(project, only: bool, values: list, cols: list[str], fixed: dict) -> bool:
    lists = [_listed(project, fixed.get(v.value, v) if v.kind == "lvar" else v) for v in values]
    if not lists or any(x is None for x in lists):
        return False
    names = {n for x in lists for n in x}
    return not names & set(cols) if only else set(cols) <= names


def _covered(project, e: Expr, parents: tuple, cols: list[str], fixed: dict) -> bool:
    """Do the options of `e`, or a `slice` / `except` on its result, keep the secret columns out?"""
    hashes = [e.kwargs] + [x.kwargs for a in e.args for x in subtree(a)]
    for h in hashes:
        for key, v in h.items():
            if key_name(key) in ("only", "except") and _cuts(project, key_name(key) == "only", [v], cols, fixed):
                return True
    return any(p.kind == "call" and p.name in ("slice", "only", "except", "without") and p.args
               and root_of(p) is root_of(e) and _cuts(project, p.name in ("slice", "only"), p.args, cols, fixed)
               for p in parents)


def _passes(project, model: str, m, cols: list[str], depth: int = 0) -> str:
    """"hides", "leaks", or "super": the next definition decides."""
    if m.partial:
        return "leaks"
    got, fixed = "hides", _fixed_lists(project, m.body)
    for e, ctx in walk(project, m.body):
        up = e.name == "super" or e.kind == "other" and e.value == "super"
        own = e.kind == "call" and (e.receiver is None or e.receiver.kind == "self")
        up = up or own and e.name in _JSON_METHODS
        if up or own and e.name in ("attributes", "attributes_before_type_cast"):
            if not _covered(project, e, ctx.parents, cols, fixed):
                got = "super" if up and got != "leaks" else "leaks"
        elif own and depth < 2:
            helper = project.find_method(model, e.name)
            if helper is not None and _passes(project, model, helper, cols, depth + 1) != "hides":
                got = "leaks"
    return got


def _delegated(project, model: str, infos: list):
    """The model's own method that `delegate :as_json, to: :x` names, when that is the only such definition."""
    texts = {d.file: read_text_safe(project.root / d.file) for info in infos for d in info.defs}
    if sum(len(_JSON_DEFINED.findall(t)) for t in texts.values()) != 1:
        return None
    for _, s in project.class_body(model):
        e = s.expr
        if e is None or e.kind != "call" or e.name != "delegate" or e.receiver is not None:
            continue
        to = {key_name(k): v for k, v in e.kwargs.items()}
        if any(a.kind == "sym" and a.value == "as_json" for a in e.args) and set(to) == {"to"} \
                and to["to"].kind == "sym":
            m = project.find_method(model, str(to["to"].value))
            last = m.body[-1].expr if m is not None and m.body else None
            return m if last is not None and last.kind != "self" else None
    return None


def _json_hides(project, model: str, cols: list[str]) -> bool:
    """Is it proven that the model's own JSON leaves the secret columns out? What cannot be read is not."""
    infos = [project.classes[a] for a in project.ancestors(model) if a in project.classes]
    if any(_JSON_DEFINED.search(read_text_safe(project.root / d.file)) for info in infos for d in info.defs):
        m = _delegated(project, model, infos)
        return m is not None and _passes(project, model, m, cols) == "hides"
    for name in _JSON_METHODS:
        for info in infos:
            if name not in info.methods:
                continue
            got = _passes(project, model, info.methods[name], cols)
            if got != "super":
                return got == "hides"
    return False


def _leaking(project, model: str, unread: set | None = None) -> list[str]:
    """The secret columns that the model's JSON sends. A model whose table is in no db/schema.rb goes to
    `unread`, unless `has_secure_password` names its column."""
    if model not in project.classes:
        return []
    tables = _secret_columns(project)            # a subclass without a table of its own uses its parent's
    cols = next((tables[n] for a in project.ancestors(model) for n in (a, a.replace("::", "")) if n in tables), None)
    if cols is None:
        cols = [f"{e.args[0].value if e.args and e.args[0].kind == 'sym' else 'password'}_digest"
                for e in (s.expr for _, s in project.class_body(model))
                if e is not None and e.kind == "call" and e.name == "has_secure_password"]
        if not cols and unread is not None and f"{model}Serializer" not in project.classes \
                and _is_model(project, model):
            unread.add(model)
    if not cols:
        return []
    if f"{model}Serializer" in project.classes:
        return []
    if any(s.expr is not None and s.expr.kind == "call" and s.expr.name == "devise"
           for _, s in project.class_body(model)):
        cols = [c for c in cols if c not in _PASSWORDS_OF_DEVISE]
    return [] if not cols or _json_hides(project, model, cols) else cols


_FILTERS = ("only", "except", "serializer", "each_serializer", "methods")


def _rendered(e: Expr):
    """The values `render json:` or `x.to_json` sends."""
    if e.kind in ("array", "hash"):
        for x in [*e.args, *e.kwargs.values()]:
            yield from _rendered(x)
    else:
        yield e


def whole_model(project, routes, out) -> None:
    unread: set = set()
    for u in units(project):
        if not is_web_class(project, u.cls):
            continue
        for e, _ in walk(project, u.stmts):
            if not (e.kind == "call" and e.name == "render" and e.receiver is None and "json" in e.kwargs):
                continue
            if set(_FILTERS) & {key_name(k) for k in e.kwargs}:
                continue
            for value in _rendered(e.kwargs["json"]):
                model = _model_of(value)
                cols = _leaking(project, model, unread) if model else []
                if cols:
                    out.add("RB-MASS-002", "medium", "Whole record sent to the client",
                            f"A {model} is rendered without choosing fields, and its table holds "
                            f"{', '.join(cols)}.", u.file, value.line, False)
    if unread:
        names = sorted(unread)
        project.cache["rb_unread_tables"] = (
            f"RB-MASS-002: {', '.join(names[:8])}{' and others' if len(names) > 8 else ''} sent as whole records, but "
            "no db/schema.rb with their tables was found (db/structure.sql is not read), so it was not checked "
            "whether that sends secret columns.")


# -- RB-RES-001 ------------------------------------------------------------------
_BOUNDS = {"limit", "page", "paginate", "per", "per_page", "find_each", "in_batches", "first", "take", "pagy",
           "paginated", "cursor", "offset", "paginate_array", "find_in_batches"}
_TAKES = {"first", "take"}
_LISTS = {"all", "where", "order", "includes", "joins", "preload", "eager_load", "not", "reorder", "distinct",
          "select", "with_attached_image", "left_joins", "references", "group"}
_ONE = {"count", "sum", "exists?", "find", "find_by", "find_by!", "last", "new", "average", "maximum", "minimum"}
_SMALL_TABLES = re.compile(r"(?:Role|Category|Country|Currency|State|Province|Region|Plan|Tag|Setting|Locale|Status|"
                           r"Type|Kind|Language|Permission|Timezone|TimeZone)$")


def _is_model(project, name: str) -> bool:
    cls = project.resolve_const(name, [])
    return cls is not None and any(a in ("ApplicationRecord", "ActiveRecord::Base") for a in project.ancestors(cls)[1:])


_DAYS = ("today", "yesterday", "all_day", "all_week", "all_month", "all_quarter", "all_year")
# a lower bound: an upper one (`< now`) keeps all of the past
_DATE_SQL = re.compile(r"(?i)(?:_at|_on|date)\b[\"'`]?\s*(?:>|between\b)")


def _narrowed(e: Expr) -> bool:
    """A `where` on a date window, or on the current user's own association."""
    if not (e.kind == "call" and e.name == "where"):
        return False
    values = [*e.args, *e.kwargs.values(), *(v for a in e.args for v in a.kwargs.values())]
    for value in values:
        if value.kind == "range" and value.value != "beginless" or value.kind == "call" and value.name in _DAYS:
            return True
    for x in (y for a in values for y in subtree(a)):
        if x.kind == "call" and x.name.startswith("current_") and x.receiver is None:
            return True
        if x.kind == "str" and _DATE_SQL.search(str(x.value)):
            return True
    return False


def unbounded_index(project, routes, out) -> None:
    for r in routes:
        meta = r.meta
        if meta.get("framework") != "rails" or meta.get("action") != "index" or not meta.get("controller"):
            continue
        cls = project.resolve_const(project.controller_for(meta["controller"]), [])
        m = project.find_method(cls, "index") if cls else None
        if m is None:
            continue
        nodes = list(walk(project, m.body))
        if any(e.kind == "call" and (e.name in _BOUNDS - _TAKES or _narrowed(e)) for e, _ in nodes):
            continue
        # `.first` / `.take` bound the list they are called on, and no other
        taken = {ident(root_of(e)) for e, _ in nodes if e.kind == "call" and e.name in _TAKES and e.receiver is not None
                 and root_of(e).kind in ("lvar", "ivar", "call")} - {""}
        for e, ctx in nodes:
            if not (e.kind == "call" and e.name in _LISTS and e.receiver is not None):
                continue
            chain = [p for p in ctx.parents if p.kind == "call"]
            if any(p.name in _ONE | _TAKES for p in chain) \
                    or ctx.stmt is not None and target_name(ctx.stmt) in taken:
                continue
            head = const(root_of(e))
            if not head or _SMALL_TABLES.search(head) or not _is_model(project, head):
                continue
            sent = any(p.name == "render" for p in chain) or \
                (ctx.stmt is not None and ctx.stmt.target is not None and ctx.stmt.target.kind == "ivar")
            if sent:
                out.add("RB-RES-001", "medium", "Whole table returned",
                        f"The index action loads every matching {head} with no limit or pagination.",
                        m.file, e.line, False, route=r)


# -- RB-RES-004 ------------------------------------------------------------------
_VERBS = {"get", "post", "put", "patch", "delete", "head"}
_NET_ONE_SHOT = {"get", "get_response", "post", "post_form"}
_TIMEOUT = re.compile(r"(?i)timeout")


def _has_timeout(e: Expr) -> bool:
    return any(_TIMEOUT.search(key_name(k)) for x in subtree(e) for k in x.kwargs)


def _untimed(e: Expr, httparty: bool) -> bool:
    """Is `e` an outbound call that sets no timeout of its own?"""
    owner = const(e.receiver)
    if owner == "Net::HTTP":
        return e.name in _NET_ONE_SHOT or e.name in ("new", "start") and not _has_timeout(e)
    if _has_timeout(e):
        return False
    if owner in ("HTTParty", "RestClient", "Typhoeus"):
        return e.name in _VERBS
    if owner == "Faraday":
        return e.name in _VERBS or e.name == "new"
    if owner in ("RestClient::Request",):
        return e.name == "execute"
    if owner in ("RestClient::Resource", "Typhoeus::Request"):
        return e.name == "new"
    if owner == "URI":
        return e.name == "open"
    return httparty and e.name in _VERBS and e.receiver is not None and ident(e.receiver) == "class"


def no_timeout(project, routes, out) -> None:
    scopes: dict = {}
    for u in units(project):
        scopes.setdefault((u.file, u.cls), []).append(u)
    for (file, cls), members in scopes.items():
        httparty = cls is not None and "HTTParty" in project.ancestors(cls)
        nodes = [e for u in members for e, _ in walk(project, u.stmts) if e.kind == "call"]
        # a timeout set on the client or as the class default
        if any(_TIMEOUT.search(e.name) and (e.name.endswith("=") or e.receiver is None) for e in nodes):
            continue
        lines = sorted({e.line for e in nodes if _untimed(e, httparty)})
        if lines:
            out.add("RB-RES-004", "low", "Outbound calls without a timeout",
                    "A slow host holds the worker. Calls with no timeout: "
                    + ", ".join(f"{file}:{n}" for n in lines) + ".", file, lines[0], False)


# -- RB-INT-001 ------------------------------------------------------------------
_REMOTE = re.compile(r"^(?:https?:)?//")
_TAG = re.compile(r"<(script|link)\b[^>]*>", re.I)
_SOURCE = re.compile(r"""\b(?:src|href)\s*=\s*["']((?:https?:)?//[^"']+)""", re.I)
# served unversioned by the vendor, so no hash can be pinned
_UNPINNABLE = re.compile(r"(?:fonts\.googleapis\.com|js\.stripe\.com|googletagmanager\.com|google-analytics\.com|"
                         r"google\.com/recaptcha|maps\.googleapis\.com|challenges\.cloudflare\.com)")


def _unpinned(text: str) -> bool:
    for tag in _TAG.finditer(text):
        src = _SOURCE.search(tag.group(0))
        if not src or "integrity" in tag.group(0) or _UNPINNABLE.search(src.group(1)):
            continue
        if tag.group(1).lower() == "script" or "stylesheet" in tag.group(0).lower():
            return True
    return False


def no_integrity(project, routes, out) -> None:
    def add(u, line):
        out.add("RB-INT-001", "low", "Third-party script without an integrity hash",
                "A script or stylesheet from another host is loaded with no integrity attribute, so that host "
                "can change what runs in the page.", u.file, line, False)

    for u in units(project):
        for e, _ in walk(project, u.stmts):
            if e.kind == "call" and e.name in ("javascript_include_tag", "stylesheet_link_tag"):
                if "integrity" not in {key_name(k) for k in e.kwargs} and any(
                        a.kind == "str" and _REMOTE.match(str(a.value)) and not _UNPINNABLE.search(str(a.value))
                        for a in e.args):
                    add(u, e.line)
            elif e.kind in ("str", "interp"):
                text = str(e.value) if e.kind == "str" else "".join(str(p.value) for p in e.parts if p.kind == "str")
                if _unpinned(text):
                    add(u, e.line)


RULES = (mass_assignment, whole_model, unbounded_index, no_timeout, no_integrity)
