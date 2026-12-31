"""Which templates, layouts and view helpers a name stands for: the lookup Rails and Sinatra do. No values here."""
from __future__ import annotations

import re

from languages.ruby.engine import exposures
from languages.ruby.engine.ir import Expr, default_stmts
from languages.ruby.engine.solver_resolve import get_resolver
from languages.ruby.engine.taint import mentioned
from languages.ruby.engine.views import File, templates

RENDERS = frozenset("render render_to_string erb erubi erubis haml slim".split())
ANSWERS = frozenset("render redirect_to redirect_back redirect_back_or_to redirect head send_file send_data".split())
_NOT_HTML_FORMATS = ("json", "text", "csv", "ics", "yaml", "txt")


def underscore(name: str) -> str:
    name = name.replace("::", "/")
    name = re.sub(r"([A-Z\d]+)([A-Z][a-z])", r"\1_\2", name)
    return re.sub(r"([a-z\d])([A-Z])", r"\1_\2", name).lower()


def is_page(fmt: str) -> bool:
    return fmt not in _NOT_HTML_FORMATS


# -- where ----------------------------------------------------------------------------------------------------------------

def prefixes(project, cls: str | None) -> list[str]:
    """The view folders of a controller, its own first, then those it inherits."""
    out = [underscore(a[:-len("Controller")]) for a in (project.ancestors(cls) if cls else [])
           if a.endswith("Controller")]
    return list(dict.fromkeys([*out, "application"]))


def view_roots(project, cls: str | None) -> list[str]:
    """Every `app/views` of the project, the one beside the controller first."""
    if "rb_view_roots" not in project.cache:
        found = {m.group(1) for folder in templates(project)
                 if (m := re.match(r"^((?:.*/)?app/views)(?:/|$)", folder))}
        project.cache["rb_view_roots"] = sorted(found, key=lambda r: (r != "app/views", r))
    roots = project.cache["rb_view_roots"]
    info = project.classes.get(cls) if cls else None
    own = [d.file.rsplit("/app/controllers/", 1)[0] + "/app/views" for d in (info.defs if info else [])
           if "/app/controllers/" in d.file]
    return [*[r for r in roots if r in own], *[r for r in roots if r not in own]]


def lookup(project, roots: list, name: str, partial: bool = False) -> list[File]:
    """Every template `name` ("posts/show") may be: all formats, in all roots."""
    folder, _, stem = name.strip("/").rpartition("/")
    stem = stem.split(".")[0]
    if partial:
        stem = "_" + stem
    index = templates(project)
    out = []
    for root in roots:
        at = "/".join(p for p in (root, folder) if p)
        out += [f for f in index.get(at, []) if f.stem == stem]
    return out


def first_of(project, roots: list, folders: list, stem: str, partial: bool = False) -> list[File]:
    """`stem` in the first of `folders` that has it."""
    for folder in folders:
        found = lookup(project, roots, f"{folder}/{stem}" if folder else stem, partial)
        if found:
            return found
    return []


def ambiguous(files: list) -> set:
    """The files that are not the only one of their folder and format: which of them renders is not known."""
    seen: dict = {}
    for f in files:
        folder = f.folder.split("app/views/")[-1]
        seen.setdefault((folder, f.stem, f.fmt), []).append(f.rel)
    return {rel for group in seen.values() if len(group) > 1 for rel in group}


# -- layouts --------------------------------------------------------------------------------------------------------------

def layout_names(project, cls: str | None) -> tuple[list, bool, str]:
    """(the layouts the controller may use, True when which one is not certain, why one could not be told).
    None in the list stands for the conventional layout."""
    ancestors = project.ancestors(cls) if cls else []
    for a in ancestors:
        info = project.classes.get(a)
        calls = [s.expr for d in (info.defs if info else []) for s in d.body
                 if s.kind == "expr" and s.expr is not None and s.expr.kind == "call" and s.expr.receiver is None
                 and s.expr.name == "layout"]
        if not calls:
            continue
        e = calls[-1]
        arg = e.args[0] if len(e.args) == 1 else None
        narrowed = "only" in e.kwargs or "except" in e.kwargs
        if arg is not None and arg.kind == "str":
            name = str(arg.value)
            names = [name if name.startswith("layouts/") else f"layouts/{name}"]
            return ([*names, None], True, "") if narrowed else (names, False, "")
        if arg is not None and arg.kind == "false":
            return ([None], True, "") if narrowed else ([], False, "")
        if arg is not None and arg.kind == "nil":
            return [None], narrowed, ""
        return [None], True, "the layout is chosen at run time"
    if "ActionController::API" in ancestors and "ActionController::Base" not in ancestors:
        return [], False, ""
    return [None], False, ""


def default_layout(project, roots: list, cls: str | None) -> list[File]:
    for prefix in prefixes(project, cls):
        found = lookup(project, roots, f"layouts/{prefix}")
        if found:
            return found
    return []


# -- what an action may leave to the implicit view -------------------------------------------------------------------------

def _answering(e: Expr | None) -> bool:
    """This expression has sent the response once it has run."""
    if e is None:
        return False
    if e.kind == "other" and e.value in ("return", "parenthesized_statements"):
        return any(_answering(a) for a in e.args)
    if e.kind == "other" and e.value == "conditional" and len(e.args) == 3:
        return _answering(e.args[1]) and _answering(e.args[2])
    if e.kind != "call":
        return False
    if e.name in ("and", "&&"):
        return _answering(e.receiver) or any(_answering(a) for a in e.args)
    if e.receiver is not None:
        return False
    if e.name in ANSWERS:
        return True
    if e.name == "respond_to" and e.block is not None:
        formats = _formats(e)
        return bool(formats) and all(f.block is not None and responds(f.block.body) for f in formats)
    return False


def _formats(respond_to: Expr) -> list:
    """The `format.x` calls of a `respond_to` block."""
    names = [p.lstrip("*&") for p in respond_to.block.params]
    return [x for x in mentioned(respond_to.block.body)
            if x.kind == "call" and x.receiver is not None and x.receiver.kind == "lvar"
            and str(x.receiver.value) in names]


def responds(stmts: list) -> bool:
    """Every path through `stmts` sends a response itself."""
    for s in stmts:
        if s.kind in ("expr", "return", "assign") and _answering(s.expr):
            return True
        if s.kind == "return":
            return False            # leaves without having answered: the implicit view runs
        if s.kind == "if" and s.then and s.orelse and responds(s.then) and responds(s.orelse):
            return True
        if s.kind == "case" and s.orelse and responds(s.orelse) and all(responds(c.then) for c in s.then):
            return True
        if s.kind == "begin" and responds(s.then) and all(responds(r.body) for r in s.rescues):
            return True
        if s.kind in ("if", "case", "begin") and _leaves_unanswered(s):
            return False
    return False


def _leaves_unanswered(s) -> bool:
    """A branch holds a `return` that has sent nothing: what follows may be skipped, the implicit view not."""
    todo = [s]
    while todo:
        x = todo.pop()
        if x.kind == "return" and not _answering(x.expr):
            return True
        todo += [*x.then, *x.orelse, *x.ensure, *(y for r in x.rescues for y in r.body)]
    return False


_ELSEWHERE = frozenset("template action partial plain json body xml js inline file nothing text html".split())


def _own_view(e: Expr) -> bool:
    """`render` or `render status: x`: the view of the action's own name."""
    return e.kind == "call" and e.name == "render" and e.receiver is None and not e.args \
        and not _ELSEWHERE & set(e.kwargs)


def answers_html(stmts: list) -> bool:
    """A `respond_to` in `stmts` answers the HTML format by itself, so no HTML view of the action's name follows."""
    for x in mentioned(stmts):
        if x.kind == "call" and x.name == "respond_to" and x.receiver is None and x.block is not None:
            if any(f.name in ("html", "any", "all") and f.block is not None and responds(f.block.body)
                   and not any(_own_view(y) for y in mentioned(f.block.body)) for f in _formats(x)):
                return True
    return False


def lists_html(stmts: list) -> bool:
    """False when a `respond_to` in `stmts` names formats and none of them is a page."""
    for x in mentioned(stmts):
        if x.kind == "call" and x.name == "respond_to" and x.receiver is None and x.block is not None:
            names = {f.name for f in _formats(x)}
            if names and not names & {"html", "any", "all"}:
                return False
    return True


def written_on_answered_paths(stmts: list) -> set:
    """Instance variables written in a branch that then answers by itself: the implicit view does not see that write,
    though the state at the end of the run still holds it."""
    found: set = set()
    todo = list(stmts)
    while todo:
        s = todo.pop()
        arms = [s.then, s.orelse]
        if s.kind == "case":
            arms = [*[c.then for c in s.then], s.orelse]
        elif s.kind == "begin":
            arms = [s.then, *[r.body for r in s.rescues]]
        if s.kind in ("if", "case", "begin"):
            for arm in arms:
                if any(x.kind in ("expr", "return") and _answering(x.expr) for x in arm):
                    found |= {str(x.target.value) for x in arm
                              if x.kind in ("assign", "opassign") and x.target is not None and x.target.kind == "ivar"}
                todo += arm
        todo += s.ensure
    return found


# -- helpers --------------------------------------------------------------------------------------------------------------

def app_helpers(project) -> dict:
    """{name: [(method, module)]} of the modules under `app/helpers`."""
    if "rb_view_helpers" not in project.cache:
        table: dict = {}
        for name, info in sorted(project.classes.items()):
            if info.kind != "module" or not any("app/helpers/" in d.file for d in info.defs):
                continue
            for m in info.methods.values():
                table.setdefault(m.name, []).append((m, name))
        project.cache["rb_view_helpers"] = table
    return project.cache["rb_view_helpers"]


def view_helpers(project, cls: str | None) -> dict:
    """What a call without a receiver in this controller's views may run: `helper_method`s first."""
    key = ("rb_controller_helpers", cls)
    if key not in project.cache:
        table = dict(app_helpers(project))
        for a in (project.ancestors(cls) if cls else []):
            if a not in project.classes:
                continue
            for _, s in project.class_body(a):
                e = s.expr
                if e is None or e.kind != "call" or e.receiver is not None or e.name != "helper_method":
                    continue
                for arg in e.args:
                    if arg.kind not in ("sym", "str"):
                        continue
                    name = str(arg.value)
                    if (m := project.find_method(cls, name)) is not None:
                        table[m.name] = [(m, cls)]
                    elif hit := get_resolver(project).lookup(cls, name, False, 0):      # `attr_reader`, `delegate`
                        table[name] = [(m, cls) for m in hit[1]]
        for name in exposures.names(project, cls) if cls else []:    # each is a `helper_method`
            if found := exposures.methods(project, cls, name):
                table[name] = [(m, cls) for m in found]
        project.cache[key] = table
    return project.cache[key]


def component_templates(project, cls: str) -> list[File]:
    """The sidecar templates of a ViewComponent class."""
    info = project.classes.get(cls)
    out: list = []
    index = templates(project)
    for d in (info.defs if info else []):
        folder, _, name = d.file.rpartition("/")
        stem = name[:-3]
        out += [f for f in index.get(folder, []) if f.stem == stem]
        out += [f for f in index.get(f"{folder}/{stem}", []) if f.stem == stem]
    return out


_FORM_HELPERS = frozenset("form_with form_for fields_for fields simple_form_for semantic_form_for nested_form_for "
                          "bootstrap_form_with bootstrap_form_for simple_fields_for".split())


def form_fields(stmts: list) -> frozenset:
    """The block parameters of the form helpers of a template."""
    return frozenset(p.lstrip("*&") for x in mentioned(stmts)
                     if x.kind == "call" and x.name in _FORM_HELPERS and x.block is not None for p in x.block.params)


def handed_back(project, cls: str | None, helpers: dict, names, ivars: dict) -> list:
    """[(app helper, helper_method)] where an app helper the template calls calls back into the controller, and what
    is run there may read the request or a variable that holds some of it."""
    own = {n for n, defs in helpers.items() if any(owner == cls for _, owner in defs)}
    held = {n for n, v in ivars.items() if v.flows}

    def reads(name: str) -> bool:
        seen, todo = set(), [m for m, _ in helpers[name]]
        while todo:
            m = todo.pop()
            if id(m) in seen:
                continue
            seen.add(id(m))
            for x in mentioned(default_stmts(m) + m.body):
                if x.kind == "ivar" and str(x.value) in held:
                    return True
                if x.kind == "call" and (x.receiver is None or x.receiver.kind == "self"):
                    if x.name in ("params", "cookies", "request", "send", "instance_variable_get"):
                        return True
                    if (other := project.find_method(cls, x.name)) is not None:
                        todo.append(other)
        return False

    out, seen, todo = [], set(), [n for n in names if n in helpers and n not in own]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for m, _ in helpers[name]:
            for x in mentioned(default_stmts(m) + m.body):
                if x.kind == "call" and (x.receiver is None or x.receiver.kind == "self") and x.name in helpers:
                    if x.name not in own:
                        todo.append(x.name)
                    elif reads(x.name):
                        out.append((name, x.name))
    return sorted(set(out))
