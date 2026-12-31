"""The ordered bodies each route runs: its callbacks or filters and its handler. Nothing is evaluated here;
`entries.py` runs them. A builder that fails leaves a gap and never stops the route from being reported."""
from __future__ import annotations

import re
from dataclasses import replace

from languages.ruby.engine.auth import _applies, class_events, replay
from languages.ruby.engine.auth_rack import _GRAPE_ORDER, _filter_kind, _find_block_file, _mounted_by, pattern_applies
from languages.ruby.engine.entries import Body, RouteRun
from languages.ruby.engine import exposures
from languages.ruby.engine.entry_ir import calls_as_yield, content_type, halting, receiver_self, responses
from languages.ruby.engine.grape_routes import clean_type
from languages.ruby.engine.guards import _ITEM
from languages.ruby.engine.ir import Stmt, default_stmts, kw_exprs
from languages.ruby.engine.taint import mentioned
from languages.ruby.engine.taint_tables import MUTATORS

NO_ACTION = "routes without a found action"
STOCK = "stock framework controllers (devise) are not in the project and are not followed"
MOUNTED = "mounted apps are not followed"
HIDDEN = "callbacks that cannot all be listed may set what is not followed"
# calls that are handed `params` and only read it
_READS_PARAMS = frozenset("info debug warn error fatal render redirect_to redirect url_for to_json declared puts p "
                          "require merge".split())
# a whole value of letters, digits, `_` and `-`
_HARMLESS = re.compile(r"(?:\\A|\^)?(?:\\[wd]|\[-?" + _ITEM + r"*-?\])(?:[+*]|\{\d+(?:,\d*)?\})?(?:\\z|\\Z|\$)?")


def _record(project, route, build, *args) -> None:
    try:
        run = build(project, route, *args)
    except Exception as e:  # noqa: BLE001 -- one route lost is a gap, never silence
        project.gap(route.file, route.line, f"taint: route run not built ({type(e).__name__})")
        return
    if run is not None:
        project.cache.setdefault("rb_runs", []).append(run)


def record_rails(project, route, rr, action) -> None:
    _record(project, route, rails_run, rr, action)


def record_sinatra(project, route, sr, app) -> None:
    _record(project, route, sinatra_run, sr, app)


def record_grape(project, route, gr) -> None:
    _record(project, route, grape_run, gr)


def _cached(project, owner, key: tuple, build):
    """One answer per object and key: many routes run the same callbacks and filters. The object is kept with the
    answer, so its id is not given to another one that would then get the answer."""
    cache = project.cache.setdefault("rb_bodies", {})
    at = (id(owner), *key)
    held = cache.get(at)
    if held is None or held[0] is not owner:
        held = cache[at] = (owner, build())
    return held[1]


def _block_file(project, block, names: tuple, first: list) -> str:
    return _cached(project, block, ("file",), lambda: _find_block_file(project, block, names, first))


def _method_body(m, role: str, maybe: bool = False) -> Body:
    stmts = default_stmts(m) + m.body
    if role in ("callback", "around"):
        stmts = halting(stmts)
    return Body(stmts, m.file, m, role, maybe, src=m)


def _block_body(block, file: str, role: str, maybe: bool = False, pattern: str | None = None) -> Body:
    return Body(default_stmts(block) + block.body, file, None, role, maybe, src=block, pattern=pattern)


# -- Rails ---------------------------------------------------------------------------------------------------------------

def _callback_block(block, file: str, role: str, maybe: bool) -> Body:
    names = [p.lstrip("*&").rstrip(":") for p in block.params]
    stmts = default_stmts(block) + block.body
    if role == "around":
        stmts = calls_as_yield(stmts, names[1:] or names)
        names = names[:1]
    stmts = receiver_self(stmts, names)
    if role != "after":
        stmts = halting(stmts)
    return Body(stmts, file, None, role, maybe, src=block)


def _callbacks(project, cls: str, items: list, role: str, maybe: bool, macro: str) -> list:
    """`items`: the method name, or the literal blocks, of one declared callback."""
    name, blocks, file, opaque = items
    if name is not None:
        m = project.find_method(cls, name) or exposures.method(project, cls, name)
        if m is None:
            return [Body([], "", None, role, maybe, unresolved=f"callback :{name} is not in the project")]
        return [_cached(project, m, (role, maybe), lambda: _method_body(m, role, maybe))]
    out = [_cached(project, b, (role, maybe), lambda b=b: _callback_block(b, file, role, maybe)) for b in blocks]
    if opaque or not blocks:
        out.append(Body([], "", None, role, maybe, unresolved=f"a {macro} callback that is not a method or a block"))
    return out


def _regex_options(project, file: str, line: int) -> dict:
    """`get "x/:id", id: /\\d+/`: the requirements written on the route call itself."""
    def index() -> dict:
        fir = project.files.get(file)
        found: dict = {}
        for x in mentioned(fir.top) if fir is not None else []:
            if x.kind == "call":
                for k, v in x.kwargs.items():
                    if v.kind == "regex":
                        found.setdefault(x.line, {})[k] = v.value
        return found

    return dict(_cached(project, None, ("requirements", file), index).get(line, {}))


def _writes_params(stmts: list) -> bool:
    """These statements change `params`: what the route said about a key may no longer hold."""
    def of_params(e) -> bool:
        while e is not None and e.kind == "call" and e.receiver is not None:
            e = e.receiver
        return e is not None and e.kind == "call" and e.name == "params"

    todo = list(stmts)
    while todo:
        x = todo.pop()
        if isinstance(x, Stmt):
            if x.target is not None and x.target.kind == "call" and of_params(x.target):
                return True
            todo += [y for y in (x.target, x.expr, x.cond) if y is not None]
            todo += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
        else:
            if x.kind == "call" and x.name in MUTATORS and x.receiver is not None and of_params(x.receiver):
                return True
            todo += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *kw_exprs(x)) if y is not None]
            todo += x.block.body if x.block is not None else []
    return False


def _is_params(e) -> bool:
    """The params object itself, alone or inside a literal."""
    todo = [e]
    while todo:
        x = todo.pop()
        if x is None:
            continue
        if x.kind == "call" and x.receiver is None and x.name == "params" and not x.args:
            return True
        if x.kind in ("array", "hash", "other"):
            todo += [*x.args, *x.kwargs.values()]
    return False


def _hands_params(stmts: list) -> bool:
    """`params` itself is given to a call or stored: what happens to it there is not followed."""
    todo = list(stmts)
    while todo:
        x = todo.pop()
        if isinstance(x, Stmt):
            if x.kind in ("assign", "opassign") and _is_params(x.expr):
                return True
            todo += [y for y in (x.target, x.expr, x.cond) if y is not None]
            todo += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
        else:
            if x.kind == "call" and x.name not in _READS_PARAMS \
                    and any(_is_params(a) for a in (*x.args, *x.kwargs.values(), x.block_pass)):
                return True
            todo += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *kw_exprs(x)) if y is not None]
            todo += x.block.body if x.block is not None else []
    return False


def _run_stmts(project, run: RouteRun) -> list:
    """The statement lists a route runs: its bodies, its helpers and the methods of its class they name."""
    lists = [b.stmts for b in run.bodies] + [m.body for m in run.helpers.values()]
    seen: set = set()
    at = 0
    while at < len(lists):
        stmts = lists[at]
        at += 1
        names = _cached(project, stmts, ("names",), lambda: tuple(sorted(
            {x.name for x in mentioned(stmts) if x.kind == "call" and (x.receiver is None or x.receiver.kind == "self")})))
        for name in names:
            if run.cls and name not in seen:
                seen.add(name)
                m = project.find_method(run.cls, name) or exposures.method(project, run.cls, name)
                if m is not None:
                    lists.append(m.body)
    return lists


def _own_methods(project, cls) -> list:
    """The bodies of every project method `cls` can call on itself."""
    out: list = []
    for name in project.ancestors(cls) if cls else []:
        info = project.classes.get(name)
        if info is not None:
            out += [m.body for m in info.methods.values()]
    return out


def _keys(project, run: RouteRun, safe: frozenset) -> frozenset:
    """`safe`, unless `params` is written or handed on; then the keys, and what is read from `params`, are in doubt."""
    def wrote(stmts) -> bool:
        return _cached(project, stmts, ("writes",), lambda: _writes_params(stmts))

    lists = _run_stmts(project, run)
    run.changed = any(wrote(x) or _cached(project, x, ("hands",), lambda x=x: _hands_params(x)) for x in lists)
    if not safe:
        return safe
    own = _cached(project, None, ("own writes", run.cls),
                  lambda: any(wrote(x) for x in [*_own_methods(project, run.cls),
                                                 *(exposures.bodies(project, run.cls) if run.cls else [])]))
    if run.changed or own:
        run.doubted |= safe
        return frozenset()
    return safe


def _safe_path_keys(project, rr) -> frozenset:
    """`params` keys a route requirement makes harmless: the whole segment must match, the segment must be there."""
    values = _regex_options(project, rr.file, rr.line)
    for c in rr.ctx.get("constraints", []):
        if c.get("kind") == "hash":
            values.update(c["values"])
    path, before = rr.path, None
    while path != before:
        before, path = path, re.sub(r"\([^()]*\)", "", path)
    out = set()
    for key, pattern in values.items():
        if isinstance(pattern, str) and _HARMLESS.fullmatch(pattern) \
                and re.search(rf"[:*]{re.escape(key)}(?![A-Za-z0-9_])", path):
            out.update((f"params[:{key}]", f'params["{key}"]'))
    return frozenset(out)


def _constraint_doubt(project, rr) -> tuple[str, frozenset]:
    """(why nothing on the route is certain, the keys a requirement narrows without making them harmless)."""
    doubt, keys = "", set()
    values = _regex_options(project, rr.file, rr.line)
    for c in rr.ctx.get("constraints", []):
        if c.get("kind") == "hash":
            values.update(c["values"])
            continue
        body = c.get("body")
        if body is None or any(x.kind == "call" and x.name in ("params", "query_parameters", "headers", "cookies",
                                                               "query_string", "GET", "POST")
                               for x in mentioned(body.body)):
            doubt = "a route constraint that was not understood may check the value"
    for key, pattern in values.items():
        if not (isinstance(pattern, str) and _HARMLESS.fullmatch(pattern)):
            keys.update((f"params[:{key}]", f'params["{key}"]'))
    return doubt, frozenset(keys)


def rails_run(project, route, rr, action):
    if rr.kind == "redirect":
        return None
    run = RouteRun(route, "rails", action.cls, [], {}, action)
    if rr.kind == "mounted-app" or rr.kind == "engine":
        run.notes.append(MOUNTED)
        return run
    if action.framework == "devise":
        run.notes.append(STOCK)
        return run
    cls = action.cls
    if cls is None:
        run.notes.append(NO_ACTION)
        return run
    if action.method is None and action.template is None:
        run.notes.append(NO_ACTION)
    evs, hiding = class_events(project, cls)
    if hiding:
        run.notes.append(HIDDEN)
    active, _, unknowns = replay(evs, rr.action)
    if unknowns and not hiding:
        run.notes.append(HIDDEN)
    for cb in active:
        if cb.macro == "http_basic_authenticate_with":
            continue
        role = "around" if cb.kind == "around" else "callback"
        run.bodies += _callbacks(project, cls, (cb.name, cb.blocks, cb.file, cb.opaque), role, bool(cb.uncertain),
                                 cb.macro)
    if action.method is not None:
        run.bodies.append(_cached(project, action.method, ("action",), lambda: _method_body(action.method, "action")))
    for ev in evs:
        applies = _applies(ev, rr.action) if ev.op == "after" else False
        if applies is False:
            continue
        maybe = ev.cond or applies is None
        for name in ev.names:
            run.bodies += _callbacks(project, cls, (name, [], ev.file, False), "after", maybe, ev.macro)
        if ev.blocks or ev.opaque:
            run.bodies += _callbacks(project, cls, (None, ev.blocks, ev.file, ev.opaque), "after", maybe, ev.macro)
    run.doubt, run.doubted = _constraint_doubt(project, rr)
    run.safe = _keys(project, run, _safe_path_keys(project, rr))
    run.doubted -= run.safe
    return run


# -- Sinatra -------------------------------------------------------------------------------------------------------------

def _marker(project, cls, before: list) -> str:
    """What marks a route's response body, "" when a filter has set a content type that is not HTML."""
    unsure = False
    for b in before:
        for s in b.stmts:
            kind = content_type(s)
            if kind == "other" and not b.maybe:
                return ""
            unsure = unsure or bool(kind)
    if not unsure and cls:
        unsure = _cached(project, None, ("default type", cls), lambda: any(
            x.kind == "sym" and x.value == "default_content_type"
            for x in mentioned([s for _, s in project.class_body(cls)])))
    return "__rb_body_unsure" if unsure else "__rb_body"


def sinatra_run(project, route, sr, app):
    cls = app.name if app.name in project.classes else None
    run = RouteRun(route, "sinatra", cls, [], {m.name: m for m in app.helpers}, None)
    path = sr.app_path or sr.path
    before, after = [], []
    for kind, pattern, block, _line in app.filters:
        applies = pattern_applies(pattern, path)
        if applies is False:
            continue
        file = _block_file(project, block, ("before", "after"), [sr.file, app.file])
        maybe = applies is None
        (after if kind == "after" else before).append(_cached(
            project, block, ("filter", maybe, pattern), lambda: _block_body(block, file, "filter", maybe, pattern)))
    action = _cached(project, sr.block, ("action", path),
                     lambda: _block_body(sr.block, sr.file, "action", pattern=path))
    marker = _marker(project, cls, before)
    if marker:
        action = _cached(project, sr.block, ("response", path, marker), lambda: replace(
            action, stmts=responses(action.stmts, marker)))
    run.bodies = [*before, action, *after]
    _keys(project, run, frozenset())
    return run


# -- Grape ---------------------------------------------------------------------------------------------------------------

def _rescues_validation(project, api: str) -> bool:
    """A handler for validation errors that does not end the request: the declared types then prove nothing."""
    apis, todo = [], [api]
    while todo:
        c = todo.pop()
        if c not in apis:
            apis.append(c)
            todo += _mounted_by(project).get(c, [])
    for c in apis:
        for _, s in project.class_body(c) if c in project.classes else []:
            e = s.expr
            if e is None or e.kind != "call" or e.name != "rescue_from":
                continue
            if not any(a.kind == "const" and "Validation" in str(a.value) for a in e.args):
                continue
            body = e.block.body if e.block is not None else []
            if not any(x.kind == "call" and x.receiver is None and x.name in ("error!", "raise")
                       for x in mentioned(body)):
                return True
    return False


def _spellings(path: list) -> list:
    """`o[q]` as the code may write it, from `params` or `declared(params)`."""
    out = ["params", "declared(params)"]
    for name in path:
        out = [f"{head}[{key}]" for head in out for key in (f":{name}", f'"{name}"')]
    return out


def _typed_keys(project, gr) -> tuple[frozenset, frozenset, frozenset]:
    """(the params Grape's declarations make harmless, those an anchored pattern narrows, those that a validator not
    read may narrow). A param nested in anything but a `Hash` is not told apart from its parent: the parent is in
    doubt."""
    types: dict = {}
    for name, kind, _ in gr.params:
        types.setdefault(name, set()).add(kind)
    found: dict = {"safe": set(), "pattern": set(), "doubt": set()}
    for name, kinds in sorted(types.items(), key=lambda t: t[0]):
        path = re.findall(r"[^\[\]]+", name)
        if all(clean_type(k) for k in kinds):
            what = "safe"
        elif all(k == "Pattern" or clean_type(k) for k in kinds):
            what = "pattern"
        elif "Unread" in kinds or "Pattern" in kinds or "Listed" in kinds:
            what = "doubt"
        else:
            continue
        outer = [name.split("[")[0], *("[".join(name.split("[")[:i + 1]) for i in range(1, len(path) - 1))]
        if len(path) > 1 and any(types.get(p) != {"Hash"} for p in outer):
            path, what = path[:1], "doubt"
        found[what].update(_spellings(path))
    if any(found.values()) and _cached(project, None, ("rescues", gr.api),
                                       lambda: _rescues_validation(project, gr.api)):
        return frozenset(), frozenset(), frozenset()
    return tuple(frozenset(found[k]) for k in ("safe", "pattern", "doubt"))


def grape_run(project, route, gr):
    cls = gr.api if gr.api in project.classes else None
    run = RouteRun(route, "grape", cls, [], {m.name: m for m in gr.helpers}, None)
    ordered = []
    for i, block in enumerate(gr.filters):
        file = _block_file(project, block, ("before", "before_validation", "after_validation"), [gr.file])
        kind = _filter_kind(project, file, block.line)
        body = _cached(project, block, ("filter",), lambda: _block_body(block, file, "filter"))
        ordered.append((_GRAPE_ORDER.get(kind, 0), i, body))
        if any(x.kind == "other" and x.value == "unresolved-filter" for x in mentioned(block.body)):
            run.notes.append("grape filters without a literal block are not followed")
    run.bodies = [body for _, _, body in sorted(ordered, key=lambda t: t[:2])]
    run.bodies.append(_cached(project, gr.block, ("action",), lambda: _block_body(gr.block, gr.file, "action")))
    for block in gr.afters:
        file = _block_file(project, block, ("after",), [gr.file])
        run.bodies.append(_cached(project, block, ("after",), lambda: _block_body(block, file, "filter")))
    safe, patterned, run.validated = _typed_keys(project, gr)
    run.safe = _keys(project, run, safe)
    run.patterned = frozenset() if run.changed else patterned
    run.validated |= patterned if run.changed else frozenset()
    return run
