"""Which templates a route renders, with which values, and what reaches their outputs.

The calls that render are recorded while the bodies of a run are evaluated (`Rendered`); the implicit view and the
layout are added here. Each template is evaluated like any other body. A template no route renders is read once on its
own. Whatever cannot be told (a target chosen at run time, a template that is missing, a cycle) is a gap."""
from __future__ import annotations

from dataclasses import replace

from languages.ruby.engine.entries import HALTED, REQUEST_KINDS
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint import NOT_CHECKED, Env, Frame, Rendered, evaluate, matches_checked, mentioned
from languages.ruby.engine.sinatra_routes import CLASSIC
from languages.ruby.engine.taint_values import CLEAN, Value, rows_of, state_key, weaken
from languages.ruby.engine.taint_calls import CONTENT
from languages.ruby.engine.view_erb import escaping, not_html, sinatra_at, sinatra_view_roots
from languages.ruby.engine.view_lookup import (ANSWERS, RENDERS, ambiguous, answers_html, app_helpers, component_templates,
                                               default_layout, first_of, form_fields, handed_back, is_page,
                                               layout_names, lists_html, lookup, prefixes, responds, underscore,
                                               view_helpers, view_roots, written_on_answered_paths)
from languages.ruby.engine.view_notes import not_followed
from languages.ruby.engine.views import (File, deep_yields, describe, from_text, load_template, placed, read_at,
                                         stronger, templates)

MAX_NESTING = 8
LINKED = "a link written in a template"
_VIEWS = (".erb",)
NOT_SHOWN = "which template is rendered is not certain"
IN_DEV = "the view is rendered on a path for development or test only"
MAIL = "a mail body is not a page of the site"
HTML_ANSWERED = "the HTML format of a respond_to answers by itself"
_NOT_FOUND = "ruby taint: the view template of a render call was not found"
_DYNAMIC = "ruby taint: a render target is chosen at run time; the template is not followed"
# options of `render` that are no locals
_OPTIONS = frozenset("partial template action locals collection as object layout status formats format content_type "
                     "variants handlers spacer_template location cached".split())
_NO_TEMPLATE = frozenset("plain json body xml js inline file nothing text html".split())
_SINATRA = frozenset("erb erubi erubis haml slim".split())


class _Ctx:
    """Who renders: the route's run (or None), and what a template sees there."""

    def __init__(self, run=None, cls: str | None = None, framework: str = "rails", helpers: dict | None = None,
                 component: str | None = None):
        self.run, self.cls, self.framework = run, cls, framework
        self.helpers, self.component = helpers or {}, component


class _Views:
    def __init__(self, project):
        from languages.ruby.engine.entries import entry_solver
        self.project = project
        self.solver = entry_solver(project)
        self.cache: dict = {}
        self.reached: set = project.cache.setdefault("rb_reached_templates", set())
        self.names: dict = {}           # template -> (instance variables it reads, names it calls)
        self.skipped = 0

    # -- one template --------------------------------------------------------------------------------------------------
    def reads(self, t) -> tuple:
        if t.file not in self.names:
            found = list(mentioned(t.stmts))
            self.names[t.file] = (frozenset(str(x.value) for x in found if x.kind == "ivar"),
                                  frozenset(x.name for x in found if x.kind == "call"
                                                  and (x.receiver is None or x.receiver.kind == "self")))
        return self.names[t.file]

    def evaluated(self, ctx: _Ctx, t, ivars: dict, locals_: dict) -> tuple | None:
        """(hits, renders, instance variables written, left for development only)."""
        read, calls = self.reads(t)
        helpers = None if ctx.component or ctx.framework == "sinatra" else (
            view_helpers(self.project, ctx.cls) if ctx.run is not None else app_helpers(self.project))
        # a helper may read any variable, through methods that are no view helpers: all of them count
        every = bool(ctx.component or ctx.framework == "sinatra" or helpers and calls & set(helpers))
        key = (t.file, t.stmts and id(t.stmts), ctx.cls, ctx.component, ctx.framework,
               tuple(sorted((n, state_key(v)) for n, v in ivars.items()
                            if every or n in read or n.startswith("@" + CONTENT))),
               tuple(sorted((n, state_key(v)) for n, v in locals_.items())))
        if key not in self.cache:
            if self.solver.budget.spent():
                self.skipped += 1
                return None
            cls = ctx.component or (ctx.cls if ctx.framework == "sinatra" else None)
            frame = Frame(self.project, cls, False, t.file, "view", ctx.helpers, self.solver.hook, self.solver.guard,
                          t.broken, renders=[], view_helpers=helpers, plain=not is_page(t.fmt),
                          form_fields=form_fields(t.stmts))
            try:
                out = evaluate(t.stmts, frame, Env(dict(locals_), dict(ivars)))
            except Exception as e:  # noqa: BLE001 -- one template lost is a gap; the others go on
                self.project.gap(t.file, 1, f"taint analysis failed ({type(e).__name__}): the template was not checked")
                self.cache[key] = None
                return None
            self.solver.budget.spend(out.steps)
            self.project.cache["rb_taint_statements"] = self.project.cache.get("rb_taint_statements", 0) + out.steps
            wrote = {n: v for n, v in out.env.ivars.items() if ivars.get(n) is not v}
            renders = [replace(r, ivars={n: v for n, v in r.ivars.items() if ivars.get(n) is not v})
                       for r in frame.renders]
            renders += _inside_methods(self.project, calls, helpers or {}, t)
            if ctx.run is not None and helpers:
                for outer, inner in handed_back(self.project, ctx.cls, helpers, calls, ivars):
                    self.project.gap(t.file, 1, f"ruby taint: the helper `{outer}` calls `{inner}`, a helper_method "
                                                "of the controller; what it reads is not followed")
            self.cache[key] = (out.hits, renders, wrote, out.dev)
        return self.cache[key]


class _Page:
    """What one route (or one template on its own) renders."""

    def __init__(self, views: _Views, ctx: _Ctx, checked: frozenset = frozenset(), halted: bool = False,
                 safe: frozenset = frozenset(), keys: dict | None = None):
        self.views, self.project, self.ctx = views, views.project, ctx
        self.checked, self.halted, self.safe, self.keys = checked, halted, safe, keys or {}
        self.hits: dict = {}
        self.start = ""             # the context the template being rendered lands in

    def take(self, hits: list, doubt: str) -> None:
        for h in hits:
            if h.origin.kind not in REQUEST_KINDS or h.origin.kind == "source" and h.origin.detail in self.safe:
                continue
            why = HALTED if self.halted else NOT_CHECKED if matches_checked(h.origin, self.checked) else doubt
            why = why or (LINKED if h.kind == "url" and h.file.endswith(_VIEWS) else "")
            if why and not h.review:
                h = replace(h, review=True, why=why)
            key = (h.kind, h.file, h.line, h.origin)
            if key not in self.hits or self.hits[key].review and not h.review:
                self.hits[key] = h

    def show(self, t, ivars: dict, locals_: dict, doubt: str, stack: tuple, ctx: _Ctx | None = None) -> dict:
        """Evaluate the template and what it renders; the instance variables afterwards."""
        ctx = ctx or self.ctx
        self.views.reached.add(t.file)
        if t.engine != "erb" or not t.stmts:
            return ivars
        if t.file in stack and not t.file.endswith(".rb"):
            self.project.gap(t.file, 1, "ruby taint: a template renders itself; the cycle is not followed further")
            return ivars
        if len(stack) >= MAX_NESTING:
            self.project.gap(t.file, 1, "ruby taint: templates are nested too deeply to be followed")
            return ivars
        if locals_:
            locals_ = {**locals_, "local_assigns": Value(_joined(locals_).flows, "hash", fields=dict(locals_))}
        got = self.views.evaluated(ctx, t, ivars, {**self.keys, **locals_})
        if got is None:
            return ivars
        hits, renders, wrote, dev = got
        doubt = doubt or (IN_DEV if dev else "")
        self.take(hits, doubt)
        ivars = {**ivars, **wrote}
        for r in renders:
            ivars = self.follow(replace(r, ivars={**ivars, **r.ivars}), doubt, (*stack, t.file), t, ctx)
        return ivars

    def file(self, f: File, ivars: dict, locals_: dict, doubt: str, stack: tuple, ctx: _Ctx | None = None) -> dict:
        return self.show(load_template(self.project, f.rel, self.start), ivars, locals_, doubt, stack, ctx)

    # -- a render call -------------------------------------------------------------------------------------------------
    def follow(self, r: Rendered, doubt: str, stack: tuple, within=None, ctx: _Ctx | None = None) -> dict:
        """`within`: the template the call is written in, None in a controller."""
        ctx = ctx or self.ctx
        doubt = doubt or r.doubt
        before, self.start = self.start, r.place
        try:
            return self.followed(r, doubt, stack, within, ctx)
        finally:
            self.start = before

    def followed(self, r: Rendered, doubt: str, stack: tuple, within, ctx: _Ctx) -> dict:
        e = r.call
        if ctx.framework == "sinatra":
            return self.sinatra(r, doubt, stack, within) if e.name in _SINATRA else r.ivars
        if e.name not in ("render", "render_to_string") or e.receiver is not None:
            return r.ivars
        options = dict(e.kwargs)
        values = dict(r.kwargs)
        first = e.args[0] if e.args else None
        if first is not None and first.kind == "hash":
            options.update(first.kwargs)
            values.update(r.args[0].fields)
            first = None
        partial = within is not None
        named = None
        around = options.get("layout")
        if around is not None and (within is not None or "partial" in options):
            self.wrapping(ctx, r, around, options, values, doubt, stack, within)
        if "partial" in options:
            named, partial = options["partial"], True
        elif "template" in options:
            named, partial = options["template"], False
        elif "action" in options:
            named, partial = options["action"], False
        elif first is not None:
            named = first
        elif _NO_TEMPLATE & set(options) or around is not None and within is not None:
            return r.ivars
        elif within is None:
            return self.implicit(ctx, r.ivars, doubt, self.locals(r, options, values, ""), options)
        else:
            return r.ivars
        if named.kind == "other" and named.value in ("conditional", "if", "unless") and len(named.args) > 2 \
                and all(a.kind in ("str", "sym") for a in named.args[1:]):
            ivars = r.ivars
            for a in named.args[1:]:
                ivars = self.follow(replace(r, call=replace(e, args=[a], kwargs={}), args=[CLEAN], kwargs={}), doubt,
                                    stack, within, ctx)
            return ivars
        if named.kind in ("str", "sym"):
            name = str(named.value)
            stem = name.rsplit("/", 1)[-1].split(".")[0]
            found = self.find(ctx, name, partial, within)
            if not found:
                self.project.gap(r.file, e.line, _NOT_FOUND)
                return r.ivars
            return self.render(ctx, found, r, options, self.locals(r, options, values, stem), doubt, stack, partial)
        if named.kind in ("interp", "nil", "false", "true"):
            if named.kind == "interp":
                self.project.gap(r.file, e.line, _DYNAMIC)
            return r.ivars
        return self.object(ctx, r, named, options, values, doubt, stack, within)

    def wrapping(self, ctx: _Ctx, r: Rendered, around: Expr, options: dict, values: dict, doubt: str, stack: tuple,
                 within) -> None:
        """The partial that `layout:` of a partial render wraps it in."""
        if around.kind in ("nil", "false"):
            return
        if around.kind not in ("str", "sym"):
            self.project.gap(r.file, r.call.line, _DYNAMIC)
            return
        name = str(around.value)
        found = self.find(ctx, name, True, within) or lookup(
            self.project, view_roots(self.project, ctx.cls), f"layouts/{name}", True)
        if not found:
            self.project.gap(r.file, r.call.line, _NOT_FOUND)
            return
        locals_ = self.locals(r, options, values, name.rsplit("/", 1)[-1])
        unsure = ambiguous(found)
        for f in found:
            self.file(f, r.ivars, locals_, doubt or (NOT_SHOWN if f.rel in unsure else ""), stack, ctx)

    def object(self, ctx: _Ctx, r: Rendered, named: Expr, options: dict, values: dict, doubt: str, stack: tuple,
               within) -> dict:
        """`render @post`, `render @posts`, `render Card.new(..)`."""
        v = r.values.get("first") or CLEAN
        if v.tag == "new" or named.kind == "call" and named.name == "new":
            return self.component(ctx, v, r, doubt, stack)
        model = v.cls if v.tag == "record" and rows_of(v) is None else rows_of(v)
        written = str(named.value) if named.kind in ("ivar", "lvar") else named.name
        if not model:
            if named.kind not in ("ivar", "lvar", "call") or named.kind == "call" and (named.args or named.name == "[]") \
                    or any(o.kind == "source" for o in v.flows):
                self.project.gap(r.file, r.call.line, _DYNAMIC)
                return r.ivars
            word = written.lstrip("@")
            singular = word[:-3] + "y" if word.endswith("ies") else word[:-1] if word.endswith("s") else word
            folder, many = (word if word.endswith("s") else word + "s"), word != singular
        else:
            folder = underscore(model)
            folder = folder[:-1] + "ies" if folder.endswith("y") and folder[-2:-1] not in "aeiou" else folder + "s"
            singular, many = underscore(model).rsplit("/", 1)[-1], rows_of(v) is not None
        found = self.find(ctx, f"{folder}/{singular}", True, within)
        if not found:
            self.project.gap(r.file, r.call.line, _NOT_FOUND)
            return r.ivars
        held = r.values.get("each", v) if many else v
        locals_ = {**self.locals(r, options, values, singular), singular: held}
        return self.render(ctx, found, r, options, locals_, doubt, stack, True)

    def component(self, ctx: _Ctx, v: Value, r: Rendered, doubt: str, stack: tuple) -> dict:
        found = component_templates(self.project, v.cls) if v.cls else []
        inner = _Ctx(ctx.run, ctx.cls, ctx.framework, component=v.cls)
        for f in found:
            t = load_template(self.project, f.rel)
            ivars = {k: x for k, x in v.fields.items() if k.startswith("@")}
            if not ivars and v.flows:
                ivars = {k: weaken(v) for k in self.views.reads(t)[0]}
            self.show(t, ivars, {}, doubt, stack, inner)
        return r.ivars

    def locals(self, r: Rendered, options: dict, values: dict, stem: str) -> dict:
        out: dict = {}
        passed = values.get("locals")
        if passed is not None:
            out.update(passed.fields)
            if passed.flows and not passed.fields:
                self.project.gap(r.file, r.call.line, "ruby taint: the locals of a render call are not a literal "
                                                      "hash and are not followed")
        if "partial" not in options:
            for k, v in values.items():
                if k not in _OPTIONS and not k.startswith("<"):
                    out[k] = v
            if len(r.args) > 1 and r.args[1].tag == "hash":
                out.update(r.args[1].fields)
        if stem:
            given = options.get("as")
            name = str(given.value) if given is not None and given.kind in ("str", "sym") else stem.lstrip("_")
            if "collection" in options:
                out[name] = r.values.get("each", CLEAN)
            elif "object" in options:
                out[name] = values.get("object", CLEAN)
        out.pop("<keys>", None)
        return out

    def find(self, ctx: _Ctx, name: str, partial: bool, within) -> list:
        roots = view_roots(self.project, ctx.cls)
        if "/" in name.strip("/"):
            return lookup(self.project, roots, name, partial)
        folders = prefixes(self.project, ctx.cls) if ctx.cls else []
        found = first_of(self.project, roots, folders, name, partial)
        if not found and within is not None:
            own = within.file.rpartition("/")[0]
            found = lookup(self.project, [own], name, partial)
        return found

    def render(self, ctx: _Ctx, found: list, r: Rendered, options: dict, locals_: dict, doubt: str, stack: tuple,
               partial: bool) -> dict:
        unsure = ambiguous(found)
        ivars = r.ivars
        whole = not partial and not stack
        layouts, why = self.layouts(ctx, {f.fmt for f in found}, options) if whole else ([], "")
        before, self.start = self.start, self.body_place(layouts) if whole else self.start
        for f in found:
            ivars = {**ivars, **self.file(f, r.ivars, locals_, doubt or (NOT_SHOWN if f.rel in unsure else ""), stack,
                                          ctx)}
        self.start = before
        self.wrap(ctx, layouts, ivars, doubt or why, stack)
        return ivars

    def body_place(self, layouts: list) -> str:
        """Where a plain `yield` of one of `layouts` is written."""
        where = ""
        for f, _ in layouts:
            where = stronger(where, deep_yields(self.project, load_template(self.project, f.rel)).get("", ""))
        return where

    def wrap(self, ctx: _Ctx, layouts: list, ivars: dict, doubt: str, stack: tuple) -> None:
        before, self.start = self.start, ""
        for f, why in layouts:
            self.file(f, ivars, {}, doubt or why, (*stack, "<layout>"), ctx)
        self.start = before

    def layouts(self, ctx: _Ctx, formats: set, options: dict) -> tuple[list, str]:
        """([(layout file, why it is not certain)], "") of a page."""
        roots = view_roots(self.project, ctx.cls)
        given = options.get("layout")
        unsure = False
        if given is not None and given.kind in ("false", "nil"):
            return [], ""
        if given is not None and given.kind in ("str", "sym"):
            name = str(given.value)
            found = lookup(self.project, roots, name if name.startswith("layouts/") else f"layouts/{name}")
            if not found:
                self.project.gap(ctx.run.route.file, ctx.run.route.line, _NOT_FOUND)
        else:
            names, unsure, why = layout_names(self.project, ctx.cls)
            if why:
                self.project.gap(ctx.run.route.file, ctx.run.route.line, f"ruby taint: {why}; it is not proven which "
                                                                         "layout runs")
            found = []
            for name in names:
                got = default_layout(self.project, roots, ctx.cls) if name is None else lookup(self.project, roots, name)
                if not got and name is not None:
                    self.project.gap(ctx.run.route.file, ctx.run.route.line, _NOT_FOUND)
                found += got
        found = [f for f in found if f.fmt in formats]
        same = ambiguous(found)
        return [(f, NOT_SHOWN if unsure or f.rel in same else "") for f in found], ""

    def implicit(self, ctx: _Ctx, ivars: dict, doubt: str, locals_: dict, options: dict) -> dict:
        """The template named after the action."""
        action = ctx.run.route.meta.get("action") if ctx.run is not None else None
        if not action or not ctx.cls:
            return ivars
        roots = view_roots(self.project, ctx.cls)
        found = first_of(self.project, roots, prefixes(self.project, ctx.cls), action)
        if not found:
            return ivars
        stmts = [s for b in ctx.run.bodies for s in b.stmts]
        unsure = ambiguous(found)
        html, answered = lists_html(stmts), answers_html(stmts)
        out = ivars
        layouts, why_layout = self.layouts(ctx, {f.fmt for f in found}, options)
        before, self.start = self.start, self.body_place(layouts)
        for f in found:
            why = doubt or (NOT_SHOWN if f.rel in unsure or not html and f.fmt == "html" else
                            HTML_ANSWERED if answered and f.fmt == "html" else "")
            out = {**out, **self.file(f, ivars, locals_, why, (), ctx)}
        self.start = before
        self.wrap(ctx, layouts, out, doubt or why_layout or (HTML_ANSWERED if answered else ""), ())
        return out

    # -- Sinatra -------------------------------------------------------------------------------------------------------
    def sinatra(self, r: Rendered, doubt: str, stack: tuple, within) -> dict:
        e = r.call
        if not e.args:
            return r.ivars
        app = within.file if within is not None else r.file
        base = app.rpartition("/")[0]
        roots = list(dict.fromkeys([f"{base}/views" if base else "views", "views"]))
        options = dict(e.kwargs)
        for a in e.args[1:]:
            if a.kind == "hash":
                options.update(a.kwargs)
        values = dict(r.kwargs)
        if len(r.args) > 1:
            values.update(r.args[1].fields)
        passed = values.get("locals")
        locals_ = dict(passed.fields) if passed is not None else {}
        first = e.args[0]
        inline = _inline(self.project, r.file) if within is None else {}
        inline = inline or self.project.cache.get("rb_inline_last", {})
        layouts: list = []
        given = options.get("layout")
        if within is None and not (given is not None and given.kind in ("false", "nil")):
            name = str(given.value) if given is not None and given.kind in ("str", "sym") else "layout"
            layouts = [inline[name]] if name in inline else [
                load_template(self.project, f.rel) for f in lookup(self.project, roots, name)]
        cls = self.ctx.cls or (CLASSIC if self.ctx.run is not None else None)
        escapes, why = escaping(self.project, cls, e, options, app)
        doubt = doubt or not_html(self.project, self.ctx.run, options, self.ctx.helpers)

        def written(t, where: str):
            return sinatra_at(self.project, t, where, escapes, why, self.ctx.helpers)

        start = self.start
        for t in layouts:
            start = stronger(start, deep_yields(self.project, t).get("", ""))
        ivars = r.ivars
        if first.kind == "str":
            kept = self.project.cache.setdefault("rb_literal_templates", {})
            if (r.file, e.line, first.value) not in kept:
                kept[r.file, e.line, first.value] = from_text(r.file, "\n" * (e.line - 1) + str(first.value))
            body = written(kept[r.file, e.line, first.value], start)
            ivars = self.show(body, r.ivars, locals_, doubt, stack)
        elif first.kind == "sym":
            name = str(first.value)
            if name in inline:
                ivars = self.show(written(inline[name], start), r.ivars, locals_, doubt, stack)
            else:
                found = lookup(self.project, roots, name)
                if not found:
                    self.project.gap(r.file, e.line, _NOT_FOUND)
                for f in found:
                    body = written(load_template(self.project, f.rel), start)
                    ivars = self.show(body, r.ivars, locals_, doubt, stack)
        else:
            self.project.gap(r.file, e.line, _DYNAMIC)
            return r.ivars
        before, self.start = self.start, ""
        for t in layouts:
            self.show(written(t, ""), ivars, {}, doubt, ("<layout>",))
        self.start = before
        return ivars


def _joined(table: dict) -> Value:
    from languages.ruby.engine.taint import plain
    return plain(*[table[k] for k in sorted(table)])


def _inline(project, rel: str) -> dict:
    """The templates after `__END__` in a Sinatra file, with the file's own line numbers."""
    cache = project.cache.setdefault("rb_inline", {})
    if rel not in cache:
        from languages.ruby.engine.deps import read_text
        cache[rel] = {}
        lines = (read_text(project.root, rel) or "").split("\n")
        at = next((i for i, line in enumerate(lines) if line.rstrip() == "__END__"), None)
        name, start, body = None, 0, []
        for i in range(at + 1 if at is not None else len(lines), len(lines) + 1):
            line = lines[i] if i < len(lines) else "@@"
            if line.startswith("@@"):
                if name:
                    cache[rel][name] = from_text(rel, "\n" * start + "\n".join(body))
                    for at_line, reason in cache[rel][name].gaps:
                        project.gap(rel, at_line, f"ruby taint: {reason}")
                name, start, body = line[2:].strip(), i + 1, []
            else:
                body.append(line)
    if cache[rel]:
        project.cache["rb_inline_last"] = cache[rel]
    return cache[rel]


def _inside_methods(project, names, helpers: dict, t) -> list:
    """The render calls written in the view helpers a template calls: their values are not known."""
    out: list = []
    places = {x.name: where for where, x in placed(t.stmts) if x.kind == "call" and x.receiver is None}
    for name in sorted(set(names) & set(helpers)):
        for m, _ in helpers[name]:
            out += [replace(r, place=places.get(name, "")) for r in _written(project, m.body, m.file, {})]
    return out


def _written(project, stmts: list, file: str, ivars: dict) -> list:
    """`Rendered`s for the render calls in the text of `stmts`."""
    out = []
    for x in mentioned(stmts):
        if x.kind != "call" or x.receiver is not None or x.name not in RENDERS:
            continue
        if x.kwargs or len(x.args) > 1:
            project.gap(file, x.line, "ruby taint: a render call inside a method: what it passes is not followed")
        out.append(Rendered(x, [CLEAN] * len(x.args), {}, {}, dict(ivars), file, NOT_SHOWN))
    return out


# -- the runs -------------------------------------------------------------------------------------------------------------

def _run_page(views: _Views, result) -> list:
    """The hits of what one route renders."""
    from languages.ruby.engine.entry_builders import NO_ACTION, STOCK, _run_stmts
    project, run = views.project, result.run
    if run.framework == "grape" or STOCK in run.notes:
        return []
    action = run.action
    cls = action.cls if action is not None else run.cls
    ctx = _Ctx(run, cls, run.framework, run.helpers if run.framework == "sinatra" else {})
    keys = {k: v for k, v in result.env.locals.items() if k.startswith("params[")}
    page = _Page(views, ctx, result.checked, result.halted, run.safe, keys)
    doubt = IN_DEV if result.dev else ""
    ivars = dict(result.env.ivars)
    renders = list(result.renders)
    for stmts in _run_stmts(project, run)[len(run.bodies):]:
        renders += _written(project, stmts, run.route.source_file or run.route.file, ivars)
    for r in renders:
        page.follow(r, doubt, ())
    if run.framework == "rails" and NO_ACTION not in run.notes and cls:
        stmts = [s for b in run.bodies if b.role == "action" for s in b.stmts]
        if not responds(stmts):
            for name in written_on_answered_paths(stmts) & set(ivars):
                ivars[name] = weaken(ivars[name])
            if "ActionController::API" in project.ancestors(cls) and "ActionController::Base" not in project.ancestors(cls):
                doubt = doubt or "an API controller renders no view on its own"
            elif _may_answer(project, cls, stmts):
                doubt = doubt or "a method the action calls may answer by itself"
            page.implicit(ctx, ivars, doubt, {}, {})
    return list(page.hits.values())


def _may_answer(project, cls: str, stmts: list) -> bool:
    """A method of the class that the action calls renders or redirects."""
    for x in mentioned(stmts):
        if x.kind == "call" and (x.receiver is None or x.receiver.kind == "self"):
            m = project.find_method(cls, x.name)
            if m is not None and any(y.kind == "call" and y.receiver is None and y.name in ANSWERS
                                     for y in mentioned(m.body)):
                return True
    return False


def run_views(project, results: list, clock, deadline: float) -> list:
    """`results` with the hits of what each route renders added."""
    not_followed(project)
    if not templates(project) and not any(r.renders for r in results):
        return results
    views = project.cache["rb_views"] = _Views(project)
    done: dict = {}
    out: list = []
    late = 0
    for r in results:
        run = r.run
        key = (id(r.env), run.route.meta.get("action"), getattr(run.action, "cls", None), run.framework)
        if key not in done:
            if clock() >= deadline:
                late += 1
                done[key] = []
            else:
                try:
                    done[key] = _run_page(views, r)
                except Exception as e:  # noqa: BLE001 -- one page lost is a gap; the others go on
                    done[key] = []
                    project.gap(run.route.file, run.route.line,
                                f"taint analysis failed ({type(e).__name__}): the views of a route were not checked")
        out.append(replace(r, hits=r.hits + done[key]) if done[key] else r)
    if late or views.skipped:
        project.gap(".", 1, f"ruby taint: the time budget ran out; the views of {late} route(s) and {views.skipped} "
                            "template(s) were not analyzed")
    return out


def _mail(views: _Views) -> list:
    """The templates of the mails the code sends, with the values the mailer method set."""
    project = views.project
    hits: list = []
    for cls, action, ivars in project.cache.get("rb_mailed", []):
        ctx = _Ctx(None, cls, "rails")
        page = _Page(views, ctx)
        roots = view_roots(project, cls)
        for f in lookup(project, roots, f"{underscore(cls)}/{action}"):
            after = page.file(f, ivars, {}, MAIL, (), ctx)
            names, _, _ = layout_names(project, cls)
            for name in names:
                if name is not None:
                    for layout in lookup(project, roots, name):
                        if layout.fmt == f.fmt:
                            page.file(layout, after, {}, MAIL, ("<layout>",), ctx)
        hits += list(page.hits.values())
    return hits


def other_views(project, runs: list) -> list:
    """The hits of mails, then of the templates nothing renders, each read on its own."""
    if not templates(project):
        return []
    views = project.cache.get("rb_views") or _Views(project)
    hits = _mail(views)
    components = {}
    for name in sorted(project.classes):
        if name.endswith("Component"):
            components.update({f.rel: name for f in component_templates(project, name)})
    for folder in sorted(templates(project)):
        for f in templates(project)[folder]:
            if f.rel in views.reached:
                continue
            cls = components.get(f.rel)
            framework = "rails" if "app/" in f.rel or not project.cache.get("rb_sinatra", ([],))[0] else "sinatra"
            ctx = _Ctx(None, None, framework, component=cls)
            page = _Page(views, ctx)
            doubt = MAIL if "mailer" in f.folder else ""
            if framework == "sinatra" and f.folder in sinatra_view_roots(project):
                escapes, why = escaping(project, None, None, {}, f.rel)
                page.show(sinatra_at(project, load_template(project, f.rel), "", escapes, why, {}), {}, {}, doubt, ())
            else:
                page.file(f, {}, {}, doubt, (), ctx)
            hits += list(page.hits.values())
    return hits


__all__ = ["run_views", "other_views", "describe"]
