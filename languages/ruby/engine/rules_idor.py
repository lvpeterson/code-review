"""RB-IDOR-001: a record looked up by an id from the request with no check that it belongs to the person asking.

One finding per lookup (file, line), naming the routes that reach it. A route whose id gives no such finding keeps one
low REVIEW finding unless it is proven that every read of the id is a scoped lookup (`idor_proof.unproven`). Certain
(no `confidence`) only for a write that nothing can have refused (`idor_proof.straight`, `_doubt`)."""
from __future__ import annotations

import re

from checks.idor import _is_id_like
from core.models import Finding, Route
from core.paths import extract_path_param_names
from languages.ruby.engine import idor_proof, idor_writes
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.idor_owner import walk_all_stmts
from languages.ruby.engine.idor_scope import Code, Judge, facts, inner
from languages.ruby.engine.ir import MethodIR
from languages.ruby.engine.lookups import COLUMN, LOOKUP, chain_root, column_keys, lookup_keys, sql_equals
from languages.ruby.engine.rules_taint import _RAW, _doubt as _value_doubt, _route_name

_NAMED = 10
_ROLE = re.compile(r"admin|staff|moderator|superuser|role", re.I)
# a login of someone else than the plain user
_LOGIN_KIND = re.compile(r"authenticate_(\w+?)!|\b(\w+?)_signed_in\?|route authenticated? :(\w+)")
_LOGIN = re.compile(r"authenticat|http_basic|http_digest|require_login|logged_in|signed_in|sign_in|doorkeeper")
_LAST_KEY = re.compile(r"\[(?::|\")(\w+)\"?\]$")


def id_names(route: Route) -> list[str]:
    """The ids a route takes: those of its path and of its body or query fields."""
    names = [*extract_path_param_names(route.path), *route.extra_param_names]
    return list(dict.fromkeys(n for n in names if _is_id_like(n)))


def _finding_at_route(route: Route, names: list, why: str) -> Finding:
    return rb_finding("RB-IDOR-001", "low", "Route takes an object id and no ownership check was proven",
                      f"Takes {', '.join(names)}: it is not proven that every record looked up with it belongs to the "
                      f"current user ({why}). Verify the handler checks that. Route {_route_name(route)}.",
                      route.file, route.line, route=route, confidence="REVIEW")


def unproven_routes(routes: list[Route], why: str) -> list[Finding]:
    """When the analysis itself failed: every route with an id keeps a finding."""
    return [_finding_at_route(r, id_names(r), why) for r in routes if id_names(r)]


def _role_guarded(route: Route, run) -> bool:
    auth = route.meta.get("auth", {})
    words = [route.path, run.cls or "", str(auth.get("source", "")), *map(str, auth.get("reasons", []))]
    for b in run.bodies:
        words += [b.unresolved, getattr(b.method, "name", "") or ""]
    if any(_ROLE.search(w) for w in words):
        return True
    return any(x.kind == "call" and x.name.endswith("?") and _ROLE.search(x.name)
               for b in run.bodies for x in inner(b.stmts))


def _conditional(project, route: Route) -> str:
    """Why the route may be reachable by some people only."""
    for rr in project.cache.get("rb_rails_routes") or []:
        if (rr.file, rr.line) == (route.file, route.line) and (rr.ctx.get("constraints") or rr.ctx.get("auth")):
            return "the route sits under a constraint or an authenticate block, which may let only some people in"
    for sr in (project.cache.get("rb_sinatra") or (None, []))[1]:
        if (sr.file, sr.line) == (route.file, route.line) and sr.conditions:
            return "the route has conditions"
    if any((g.file, g.line) == (route.file, route.line) for g in project.gaps):
        return "the route was not fully read"
    return ""


def _other_login(route: Route, run) -> bool:
    auth = route.meta.get("auth", {})
    words = [str(auth.get("source", "")), *map(str, auth.get("reasons", []))]
    for b in run.bodies:
        words += [b.unresolved, getattr(b.method, "name", "") or ""]
        words += [x.name for x in inner(b.stmts) if x.kind == "call"]
    return any(who not in ("", "user") for w in words for found in _LOGIN_KIND.findall(w) for who in found)


def _two_logins(project, run) -> bool:
    """More than one login mechanism in the controller chain: who passed which is not known."""
    names = {b.unresolved or getattr(b.method, "name", "") or "" for b in run.bodies if b.role != "action"}
    names |= {x.name for b in run.bodies for x in inner(b.stmts)
              if x.kind == "call" and x.name.startswith("authenticate_")}
    for cls in project.ancestors(run.cls) if run.cls else []:
        names |= {s.expr.name for _, s in project.class_body(cls)
                  if s.expr is not None and s.expr.kind == "call" and s.expr.name.startswith("http_")}
    return len([n for n in names if _LOGIN.search(n)]) > 1


def _other_person(project) -> bool:
    """`current_user` may be something else than the `User` records belong to."""
    if "rb_idor_person" not in project.cache:
        found = [x for m in facts(project).defs.get("current_user", []) for x in walk_all_stmts(m.body)]
        other = any(x.kind == "const" and str(x.value) in project.classes and str(x.value) not in ("User", "Current")
                    for x in found)
        project.cache["rb_idor_person"] = other or any(
            x.kind == "call" and x.name == "devise_for" and any(k.lstrip(":") == "class_name" for k in x.kwargs)
            for rel in sorted(project.files) for x in walk_all_stmts(project.files[rel].top))
    return project.cache["rb_idor_person"]


class _Route:
    """What one run gives: its code and the judge of it, built when first asked for."""

    def __init__(self, project, result):
        self.project, self.result, self.run = project, result, result.run
        self._code = None

    @property
    def code(self) -> Code:
        if self._code is None:
            self._code = Code(self.project, self.run, self.run.cls, self.run.bodies)
            action = self.run.route.meta.get("action") or getattr(getattr(self.run.action, "method", None), "name", None)
            login = self.run.route.meta.get("auth", {}).get("state") == "protected"
            self.judge = Judge(self._code, self.project, login, action)
        return self._code


class _Methods:
    """Lookups no run shows the code of (a service, a model, code no route reaches): judged in their own method."""

    def __init__(self, project):
        self.project, self.found = project, {}

    def around(self, file: str, line: int, scopes: bool = False) -> tuple:
        """(the method holding the line, its class), (None, None) outside every method. `scopes`: a scope's lambda
        counts as a class method of the model."""
        fir = self.project.files.get(file)
        if fir is None:
            return None, None
        methods = [(m, c.name) for c in fir.classes for m in (*c.methods, *c.concern_class_methods)]
        methods += [(m, None) for m in fir.top_methods]
        found = next(((m, cls) for m, cls in methods if m.line <= line <= m.end_line), None)
        if found is None and scopes:
            found = next(((m, m.owner) for m in _scopes(fir) if m.line <= line <= m.end_line), None)
        return found or (None, None)

    def sites(self, file: str, line: int, scopes: bool = False) -> tuple:
        m, cls = self.around(file, line, scopes)
        if m is None:
            return [], None
        key = (file, m.line, cls, m.name)
        if key not in self.found:
            code = Code(self.project, None, cls, [_Body(m)])
            self.found[key] = code, Judge(code, self.project)
        code, judge = self.found[key]
        return code.sites.get((file, line), []), judge


def _scopes(fir):
    """`scope :slugged, ->(s) { .. }` as a method of its class."""
    for c in fir.classes:
        for s in (*c.body, *c.concern_included):
            e = s.expr
            if e is None or e.kind != "call" or e.name != "scope" or len(e.args) < 2 or e.args[1].block is None:
                continue
            block = e.args[1].block
            end = max((x.line for x in inner(block.body)), default=s.line)
            yield MethodIR(c.name, str(e.args[0].value).lstrip(":"), True, block.params, block.body, fir.path,
                           s.line, end, "scope", False)


def _own_finder(project, expr, cls: str | None) -> bool:
    """`find_by_slug(x)` called inside a model that writes that method itself: the lookup inside it is the one judged, when
    it plainly runs with what the method is given (not in a block, which may not be followed)."""
    r = expr.receiver
    if not expr.name.startswith("find_by_") or not (r is None or r.kind == "self") or cls not in project.classes:
        return False
    m = project.find_method(cls, expr.name, singleton=True)
    if m is None:
        return False
    blocks = {id(y) for x in inner(m.body) if x.kind == "call" and x.block is not None for y in inner(x.block.body)}
    return any(x.kind == "call" and x.name != expr.name and id(x) not in blocks
               and any(v.kind == "lvar" and str(v.value) in m.params for _, k in column_keys(x) for v in _parts(k))
               for x in inner(m.body))


def _parts(e) -> list:
    """`e` and every expression inside it."""
    out, todo = [], [e]
    while todo:
        x = todo.pop()
        out.append(x)
        todo += [y for y in (x.receiver, *x.args, *x.parts, *x.kwargs.values()) if y is not None]
    return out


def _sql_owned(judge, site) -> bool:
    """`where("slug = ? AND user_id = ?", x, current_user.id)`: judged as the same condition written as a hash."""
    e = site.expr
    condition = sql_equals(e)
    if not condition:
        return False
    args, kwargs = e.args, e.kwargs
    e.args, e.kwargs = [], condition
    try:
        return judge.scoped(site)
    finally:
        e.args, e.kwargs = args, kwargs


class _Body:
    role, maybe, unresolved = "action", False, ""

    def __init__(self, method):
        self.stmts, self.file, self.method = method.body, method.file, method


def _lookup_sites(sites: list) -> list:
    return [s for s in sites if s.expr.kind == "call" and lookup_keys(s.expr)]


def _column_write(project, at: _Route | None, methods: _Methods, hit) -> tuple:
    """(why, the line of the write, the lookup) when a record found through another column is changed with nothing
    showing whose it is; line 0 when its use could not be followed; None for a read, an owned record or a checked
    login."""
    sites, judge, own = [], None, False
    if at is not None:
        sites = [s for s in at.code.sites.get((hit.file, hit.line), []) if column_keys(s.expr)]
        judge, own = at.judge, bool(sites)
    if not sites:
        found, judge = methods.sites(hit.file, hit.line, scopes=True)
        sites = [s for s in found if s.expr.kind == "call" and column_keys(s.expr)]
    if not sites:           # a view only shows what it finds; other code that is not seen keeps the finding
        return ("", 0, None) if hit.file.endswith(".rb") else None
    unseen = None
    run = at.run if at is not None else None
    for site in sites:
        if judge.scoped(site) or _sql_owned(judge, site):
            continue
        method, cls = (None, None) if own else methods.around(hit.file, hit.line, scopes=True)
        if _own_finder(project, site.expr, cls):
            continue
        written = idor_writes.written(project, run, at.code if run is not None else None, site, method, cls)
        if written is None:
            continue
        if not written:
            unseen = "", 0, None
            continue
        why = (_circumstances(project, run) if run is not None else "no route reaches this code") \
            or "such a value can be guessed or read from a page, and nothing found checks whose record it is"
        return why, written, site.expr
    return unseen


class _Sink:
    column = False

    def __init__(self, file: str, line: int):
        self.file, self.line = file, line
        self.label = ""
        self.sources: dict = {}
        self.routes: dict = {}      # id(route) -> (route, why it is not certain, the line of the write)
        self.why = ""               # when no route reaches it
        self.written = 0            # the line of the write, when no route reaches it

    def add(self, hit, label: str, route: Route | None, why: str, written: int) -> None:
        self.label = self.label or label
        self.sources[hit.origin.detail] = None
        if route is None:
            self.why, self.written = why, written
            return
        old = self.routes.get(id(route))
        if old is None or old[1] and not why:
            self.routes[id(route)] = (route, why, written)

    def finding(self, running: list) -> Finding:
        every = sorted(self.routes.values(), key=lambda t: (bool(t[1]), t[0].meta.get("api_surface") is not True,
                                                            t[0].path, t[0].methods, t[0].file, t[0].line))
        sources = ", ".join(sorted(self.sources)[:3])
        text = [f"{self.label} takes {sources} as the id of a record, with no ownership check found."]
        if self.column:
            written = every[0][2] if every else self.written
            text = [f"{self.label} picks a record by {sources}, not by an id, and the record is changed (line "
                    f"{written}) with no ownership check found."]
        certain = bool(every) and not every[0][1]
        if certain:
            route, _, written = every[0]
            text.append(f"Certain: {_route_name(route)} requires a login, the record is written (line {written}) and "
                        "no step before it can refuse another user's id.")
        else:
            text.append(f"Review: {every[0][1] if every else self.why or 'no route reaches this code'}.")
        if every:
            names = list(dict.fromkeys(_route_name(r) for r, _, _ in every))
            more = f" and {len(names) - _NAMED} more" if len(names) > _NAMED else ""
            text.append(f"Reached from {', '.join(names[:_NAMED])}{more}.")
        usable = [r for r, _, _ in every if r.meta.get("framework") in running]
        title = "Record looked up by a request value and changed without an ownership check" if self.column \
            else "Record looked up by a request id without an ownership check"
        return rb_finding("RB-IDOR-001", "medium", title,
                          " ".join(text), self.file, self.line, route=usable[0] if usable else None,
                          confidence=None if certain else "REVIEW")


def _circumstances(project, run) -> str:
    """What about the route leaves open whether this person may act on every record; "" when nothing does."""
    route = run.route
    if _conditional(project, route):
        return _conditional(project, route)
    if _other_login(route, run):
        return "a login of another kind than the plain user: what such a person may act on is not known"
    if _other_person(project):
        return "the logged-in person may not be the `User` the records belong to"
    if _two_logins(project, run):
        return "more than one login mechanism runs for this route"
    if _role_guarded(route, run):
        return "an admin-only or role-guarded route: whether that role may act on every record is not known"
    if route.meta.get("auth", {}).get("authorization"):
        return "an authorization check is present that does not clearly cover this lookup"
    return ""


def _doubt(project, at: _Route, hit, sites: list) -> tuple[str, int]:
    """(why the lookup is not certain on this route, "" when it is; the line of the write)."""
    run, route = at.run, at.run.route
    auth = route.meta.get("auth", {})
    found = {id(s.expr) for s in sites}
    other = _circumstances(project, run)
    if other:
        return other, 0
    written = idor_proof.straight(project, at.code, run, found) if found else 0
    if not written:
        writes = any(x.kind == "call" and x.name in idor_proof.WRITES and x.receiver is not None
                     for b in run.bodies for x in inner(b.stmts))
        return ("a read: the record may be public" if not writes else
                "no write on the record was found with every step before it understood: a condition, callback, scope or "
                "call may check the owner"), 0
    if auth.get("state") != "protected":
        return "it is not known that the route requires a login", 0
    why = _value_doubt(hit, at.result) if at.result.complete else ""
    if not why and (hit.review or hit.flow.weak or hit.origin.kind != "source" or not _RAW.match(hit.origin.detail)):
        why = "the value is not plainly the request's"
    why = why or _run_gap(project, at)
    return why, written


def _run_gap(project, at: _Route) -> str:
    run, result = at.run, at.result
    if result.unread or run.notes or run.doubt or run.changed:
        return "part of what runs for this route was not read"
    missing = [b.unresolved for b in run.bodies if b.unresolved]
    if any(not idor_proof.login_only(project, m) for m in missing) or not result.complete and not missing:
        return "part of what runs for this route was not read"
    return idor_proof.class_doubt(project, run.cls)


def idor_findings(project, results: list, unreached: list, routes: list[Route], running: list) -> list[Finding]:
    sinks: dict = {}
    covered: dict = {}          # id(route) -> the ids a lookup finding names it for
    methods = _Methods(project)
    by_route: dict = {}
    columns: dict = {}          # as `sinks`, for lookups through another column
    unfollowed: set = set()     # (file, line) of those whose use was not seen: a gap, not a finding

    def add_column(hit, at: _Route | None) -> None:
        try:
            got = _column_write(project, at, methods, hit)
        except Exception as e:  # noqa: BLE001 -- what cannot be followed keeps its finding, and the id findings stay
            project.gap(hit.file, hit.line, f"IDOR: a lookup by another column was not followed ({type(e).__name__})")
            got = "", 0, None
        if got is None:
            return
        why, written, expr = got
        key = (hit.file, hit.line)
        if not written:
            unfollowed.add(key)
            return
        if key not in columns:
            columns[key] = _Sink(*key)
            columns[key].column = True
        name = hit.label[len(COLUMN):]
        receiver = chain_root(expr.receiver)
        model = str(receiver.value) if receiver is not None and receiver.kind == "const" else ""
        columns[key].add(hit, f"{model}.{name}" if model else name, at.run.route if at is not None else None, why,
                         written)

    def add(hit, at: _Route | None) -> None:
        if hit.kind != LOOKUP or hit.origin.kind != "source":
            return
        if hit.label.startswith(COLUMN):
            add_column(hit, at)
            return
        sites, judge, own = [], None, False
        if at is not None:
            sites = _lookup_sites(at.code.sites.get((hit.file, hit.line), []))
            judge, own = at.judge, bool(sites)
        if not sites:
            found, judge = methods.sites(hit.file, hit.line)
            sites = _lookup_sites(found)
        if sites and all(judge.scoped(s) for s in sites):
            return
        route = at.run.route if at is not None else None
        why, written = _doubt(project, at, hit, sites if own else []) if at is not None \
            else ("no route reaches this code", 0)
        key = (hit.file, hit.line)
        if key not in sinks:
            sinks[key] = _Sink(*key)
        name = sites[0].expr.name if sites else "a lookup"
        receiver = sites[0].expr.receiver if sites else None
        while receiver is not None and receiver.kind == "call" and receiver.receiver is not None:
            receiver = receiver.receiver
        model = str(receiver.value) if receiver is not None and receiver.kind == "const" else ""
        sinks[key].add(hit, f"{model}.{name}" if model else name, route, why, written)
        if route is not None:
            key_name = _LAST_KEY.search(hit.origin.detail)
            if key_name:
                covered.setdefault(id(route), set()).add(key_name.group(1))

    for r in results:
        at = _Route(project, r)
        by_route[id(r.run.route)] = at
        for hit in r.hits:
            add(hit, at)
    for hit in unreached:
        add(hit, None)
    sinks.update({k: v for k, v in columns.items() if k not in sinks})      # one finding a line: the id's
    unseen = sorted(unfollowed - sinks.keys())
    if unseen:
        places = ", ".join(f"{file}:{line}" for file, line in unseen[:5])
        project.gap(*unseen[0], f"{len(unseen)} lookup(s) by a request value other than an id could not be followed "
                                f"to their use: {places}")
    out = [sinks[k].finding(running) for k in sorted(sinks)]
    for route in routes:
        names = [n for n in id_names(route) if n not in covered.get(id(route), ())]
        if not names:
            continue
        at = by_route.get(id(route))
        try:
            if at is None:
                why = idor_proof.unproven(project, None, names, None, None)
            else:
                code = at.code
                why = idor_proof.unproven(project, at.result, names, code, at.judge)
        except Exception as e:  # noqa: BLE001 -- a proof that fails is no proof
            project.gap(route.file, route.line, f"IDOR proof failed ({type(e).__name__})")
            why = dict.fromkeys(names, "the analysis of this route failed")
        if why:
            out.append(_finding_at_route(route, list(why), next(iter(why.values()))))
    return out
