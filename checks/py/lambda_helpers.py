"""Where the Lambda event and the caught exceptions go, for LMB-007 and LMB-012 in the handler
function and in what it calls.

The findings are written by checks/aws_lambda.py (`_Checker.logged`, `.returned`, `.add`), and
checks/py/lambda_flow.py says what each name holds. This module says which functions to walk, and
with which names:

- a function a handler reaches through the call graph: the parameters that are handed the event (or
  its headers, body or requestContext) or the caught exception, and whether its result is part of the
  reply. A decorator of a handler counts, its wrapper being handed what the handler is.
- a function that nothing is seen to call, in the handlers' package or what packaging puts beside
  it: a parameter named `event` and its own `except` blocks are REVIEW low. One kept in a dispatch
  table or registered with a router counts too, by `event`, `evt` or `lambda_event`.
"""
from __future__ import annotations

import ast
from collections import deque
from typing import Optional

from checks.py.callgraph import _dotted, find_method
from checks.py.lambda_flow import (MAYBE, SURE, Flow, TextFlow, View, holds, is_copy, is_records, is_whole,
                                   root)
from checks.py.lambda_imports import PackagedImports, packaging_root
from checks.py.lambda_util import is_handler, is_lambda_source
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import app_modules, call_sites
from checks.py.rules_logging import sensitive_name
from checks.py.rules_taint import _project_symbols
from checks.py.summaries import get_summaries
from checks.py.taint import calls_with_targets, is_plain_method, param_layout

_FILLS = frozenset({"append", "extend", "insert", "add", "update", "setdefault"})
_WEB = frozenset({"flask", "fastapi", "django", "starlette", "rest_framework", "aiohttp", "tornado", "bottle",
                  "pyramid", "falcon", "sanic"})
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
_MAX_VISITS = 6    # of one function; then everything it is handed is REVIEW
_MAX_DEPTH = 50    # calls down from a handler; past it, REVIEW
_TABLE_EVENTS = ("evt", "lambda_event")  # with `event`: what a function handed to a table calls it
_REGISTERS = frozenset({"route", "register", "on", "get", "post", "put", "patch", "delete", "command", "handler",
                        "add", "subscribe", "action", "event"})


class _Fn:
    """What one reached function is handed. Every set only grows."""

    def __init__(self, sym: Symbol):
        self.sym = sym
        self.events: set = set()  # parameter names holding the event or a whole part of it
        self.packed: set = set()  # `*args` names whose first item is the event
        self.maybe: set = set()   # parameter names that may still hold it: REVIEW only
        self.bags: set = set()    # a wrapper's `**kwargs`: the handler's arguments by name
        self.copies: set = set()     # of `events`, the ones handed a copy
        self.originals: set = set()  # and the ones handed the object itself
        self.lists: set = set()      # parameter names holding the event's records
        self.wholes: set = set()     # parameter names holding the whole event, headers and all
        self.errors: set = set()  # parameter names holding a caught exception
        self.in_except = False    # called while an exception is handled
        self.reply = False        # its result is part of a handler's reply
        # the same three, only where the text is shown to reach that reply: else REVIEW
        self.told: set = set()    # of `errors`
        self.told_except = False  # of `in_except`
        self.whole = False        # of `reply`: the result is used as it is, not one part of it
        self.slots: set = set()   # else: the items of a returned tuple that reach it
        self.proven = False       # it does run: else everything about it is REVIEW
        self.depth = 0
        self.visits = 0

    def sig(self) -> tuple:
        return len(self.events), len(self.packed), len(self.maybe), len(self.errors), self.in_except, self.reply, self.proven, len(self.told), \
            self.told_except, self.whole, len(self.slots), len(self.copies), len(self.originals), len(self.lists), \
            len(self.wholes)


def _own_nodes(fn):
    """The nodes of a function body, without the bodies of nested defs."""
    stack = list(reversed(fn.body))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, _DEFS + (ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(n))))


def _names(node) -> list:
    return [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]


def _bindings(fn) -> list:
    """(target names, value, only a part of the value) of every assignment, loop, `with` and
    container fill of `fn`."""
    out: list = []
    for n in _own_nodes(fn):
        if isinstance(n, ast.Assign):
            part = any(isinstance(t, (ast.Tuple, ast.List)) for t in n.targets)
            roots = [root(x) for t in n.targets for x in (t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t])]
            out.append((roots, n.value, part))
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
            out.append(([root(n.target)], n.value, False))
        elif isinstance(n, (ast.For, ast.AsyncFor)):
            out.append((_names(n.target), n.iter, True))
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            out += [(_names(i.optional_vars), i.context_expr, False) for i in n.items if i.optional_vars is not None]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _FILLS:
            out += [([root(n.func.value)], a, False) for a in list(n.args) + [k.value for k in n.keywords]]
    return out


def _flowing(fn) -> tuple:
    """(ids of the calls whose result can be part of what `fn` returns, those of them whose result
    gets there as it is: not one item, key or attribute of it, {call id: the items of an unpacked
    result that do})."""
    sources: dict = {}
    for roots, value, part in _bindings(fn):
        for i, r in enumerate(roots):
            sources.setdefault(r, []).append((value, part, i))
    slots: dict = {}
    todo = [(n.value, True) for n in _own_nodes(fn) if isinstance(n, ast.Return) and n.value is not None]
    any_of: set = set()
    whole: set = set()
    seen: set = set()
    while todo:
        n, direct = todo.pop()
        if isinstance(n, ast.Call):
            any_of.add(id(n))
            if direct:
                whole.add(id(n))
        elif isinstance(n, ast.Name) and (n.id, direct) not in seen:
            seen.add((n.id, direct))
            for value, part, i in sources.get(n.id, []):
                if direct and part and isinstance(value, ast.Call):
                    slots.setdefault(id(value), set()).add(i)
                todo.append((value, direct and not part))
        if isinstance(n, (ast.Subscript, ast.Attribute)):
            direct = False
        todo += [(c, direct) for c in ast.iter_child_nodes(n)]
    return any_of, whole, slots


def _excepts(fn) -> dict:
    """id(call) -> names of the exceptions being handled around it."""
    out: dict = {}
    for h in ast.walk(fn):
        if isinstance(h, ast.ExceptHandler):
            for st in h.body:
                for n in ast.walk(st):
                    if isinstance(n, ast.Call):
                        out.setdefault(id(n), set()).add(h.name)
    return out


def _hand_over(state: _Fn, callee: _Fn, call: ast.Call, flow: Flow, errors: set, told: set, unbound: bool,
               edge: bool) -> None:
    """Bind the arguments of `call` that hold the event or an exception to the callee's parameters."""
    lay = param_layout(callee.sym)
    args = list(call.args)[1 if unbound else 0:]

    env = flow.env
    names, packed = View(env, SURE), View(env, SURE, state.packed)
    may, may_packed = View(env, MAYBE), View(env, MAYBE, state.packed)

    def give(param: str, value) -> None:
        if edge and holds(value, names, packed, flow.lists):
            callee.events.add(param)
            (callee.copies if is_copy(value, flow.copies) else callee.originals).add(param)
        elif holds(value, may, may_packed, flow.lists):
            callee.maybe.add(param)
        if is_records(value, may, flow.lists):
            callee.lists.add(param)
        if is_whole(value, flow.wholes):
            callee.wholes.add(param)
        if isinstance(value, ast.Name) and value.id in errors:
            callee.errors.add(param)
            if value.id in told:
                callee.told.add(param)

    for i, a in enumerate(args):
        if isinstance(a, ast.Starred):
            if isinstance(a.value, ast.Name) and a.value.id in may_packed:
                got = callee.events if edge and a.value.id in packed else callee.maybe
                if i < len(lay.pos):
                    got.add(lay.pos[i])
                elif lay.vararg:
                    got.add(lay.vararg)
                    callee.packed.add(lay.vararg)
        elif i < len(lay.pos):
            give(lay.pos[i], a)
        elif lay.vararg:
            give(lay.vararg, a)
            if i == len(lay.pos) and holds(a, may, may_packed, flow.lists):
                callee.packed.add(lay.vararg)
    for k in call.keywords:
        if k.arg is None:
            continue
        if k.arg in lay.pos or k.arg in lay.kwonly:
            give(k.arg, k.value)
        elif lay.kwarg:
            give(lay.kwarg, k.value)


def _wrappers(project: PyProject, handler: Symbol, packaged: PackagedImports, read: set) -> list:
    """(state of the decorator itself or of the function it wraps the handler in)."""
    out: list = []
    for d in handler.node.decorator_list:
        name = _dotted(d.func if isinstance(d, ast.Call) else d)
        deco = project.resolve(handler.module, name) if name else None
        found_decos, proven = ([deco], True) if deco is not None else packaged.symbols(handler.module, name) \
            if name else ([], False)
        for deco in found_decos:
            key = (id(deco.node), isinstance(d, ast.Call))
            if deco.kind in ("function", "class") and key not in read:
                read.add(key)
                out += _decorator(d, deco, proven)
    return out


def _decorator(d, deco: Symbol, proven: bool) -> list:
    out = [_Fn(deco)]
    outer = deco.node
    if deco.kind == "class":
        call = next((m for m in outer.body if isinstance(m, _DEFS) and m.name == "__call__"), None)
        if call is None:
            out[0].proven = proven
            return out
        outer = call
    inner = [n for n in ast.walk(outer) if isinstance(n, _DEFS) and n is not outer]
    wrapped = {a.arg for f in [outer] + inner for a in f.args.posonlyargs + f.args.args}
    found = [f for f in inner if any(isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                                     and c.func.id in wrapped for c in ast.walk(f))]
    if deco.kind == "class" and not found and not isinstance(d, ast.Call):
        found = [outer]  # `__call__` is the wrapper
    for w in found:
        state = _Fn(Symbol(deco.module, f"{deco.qualname}.<{w.name}>", "function", w))
        params = [a.arg for a in w.args.posonlyargs + w.args.args if a.arg not in ("self", "cls")]
        if params:
            state.events.add(params[0])
            state.wholes.add(params[0])
        elif w.args.vararg:
            state.events.add(w.args.vararg.arg)
            state.packed.add(w.args.vararg.arg)
        if w.args.kwarg:
            state.bags.add(w.args.kwarg.arg)
        state.reply = state.whole = True
        out.append(state)
    for state in out:
        state.proven = proven
    return out


def _packaged_targets(project: PyProject, packaged: PackagedImports, module: str, call: ast.Call) -> tuple:
    name = _dotted(call.func)
    if not name:
        return [], False
    found, proven = packaged.symbols(module, name)
    if not found and "." in name:  # a method of a class found that way
        owner, _, method = name.rpartition(".")
        found, proven = packaged.symbols(module, owner)
        found = [m for c in found if c.kind == "class" for m in [find_method(project, c, method)] if m]
    out: list = []
    for sym in found:
        if sym.kind == "class":
            sym = find_method(project, sym, "__init__")
        if sym is not None:
            out.append(sym)
    return out, proven


def _reaching(state: _Fn, ret: ast.Return) -> Optional[ast.Return]:
    """The part of `ret` shown to reach the reply: all of it, or the items the caller keeps."""
    if state.whole:
        return ret
    if not state.slots or not isinstance(ret.value, ast.Tuple):
        return None
    kept = [e for i, e in enumerate(ret.value.elts) if i in state.slots]
    return ast.copy_location(ast.Return(value=ast.copy_location(ast.Tuple(elts=kept, ctx=ast.Load()), ret)), ret)


def _walk(state: _Fn, visit, event_names: set, eventish: set, maybe=frozenset()) -> None:
    """`visit(call, flow)` for every call of the function; `eventish`: in a handler file, the names
    its handlers give the event."""
    flow = Flow(state.sym.node, state.events, state.maybe | maybe, state.packed, lambda call, env: visit(call, flow),
                state.bags, event_names, eventish, state.copies - state.originals, state.lists, state.wholes)
    flow.run()


def _reach(project: PyProject, seeds: list, skipped: set, event_names: set, packaged: PackagedImports,
           handler_modules: set) -> dict:
    """id(function node) -> _Fn for everything the handlers call (a monotone worklist)."""
    states: dict = {}
    todo: deque = deque()  # first in, first out: callers settle before what they call
    waiting: set = set()
    wrapped: dict = {}  # id(node) -> calls_with_targets, resolved once

    def state_of(sym: Symbol) -> _Fn:
        return states.get(id(sym.node)) or _Fn(sym)

    def settle(state: _Fn, before: Optional[tuple]) -> None:
        key = id(state.sym.node)
        if key not in states:
            states[key] = state
        elif before == state.sig():
            return
        if key not in waiting:
            waiting.add(key)
            todo.append(key)

    for seed in seeds:
        have = state_of(seed.sym)
        before = have.sig()
        have.events |= seed.events
        have.wholes |= seed.wholes
        have.packed |= seed.packed
        have.bags |= seed.bags
        have.reply |= seed.reply
        have.whole |= seed.whole
        have.proven |= seed.proven
        settle(have, before)
    while todo:
        key = todo.popleft()
        waiting.discard(key)
        state = states[key]
        fn = state.sym.node
        if not isinstance(fn, _DEFS):
            continue
        state.visits += 1
        if state.visits > _MAX_VISITS + 3:  # the flags that can still change have changed
            continue
        if state.visits == _MAX_VISITS:
            params = [a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
                      + [fn.args.vararg, fn.args.kwarg] if a is not None and a.arg not in ("self", "cls")]
            state.maybe.update(params)
            state.errors.update(params)
        try:
            flowing, whole, slots = _flowing(fn)
            excepts = _excepts(fn)
            found = wrapped.get(key)
            if found is None:
                found = wrapped[key] = {id(c): ts for c, ts in calls_with_targets(project, state.sym)}

            def visit(call, flow):
                targets, edge = found.get(id(call), ()), True
                if not targets:
                    targets, edge = _packaged_targets(project, packaged, state.sym.module, call)
                edge = edge and state.proven and state.depth < _MAX_DEPTH
                handled = excepts.get(id(call))
                errors = state.errors | (handled or set())
                direct = edge and state.whole and id(call) in whole
                told = state.told | (handled or set()) if direct else set()
                for target in targets:
                    if target.module in skipped:
                        continue
                    callee = state_of(target)
                    before = callee.sig()
                    if id(target.node) not in states:
                        callee.depth = state.depth + 1
                    unbound = False
                    if is_plain_method(target) and isinstance(call.func, ast.Attribute):
                        owner = _dotted(call.func.value)
                        ref = project.resolve(state.sym.module, owner) if owner else None
                        unbound = ref is not None and ref.kind == "class"
                    _hand_over(state, callee, call, flow, errors, told, unbound, edge)
                    callee.proven |= edge
                    callee.in_except |= state.in_except or handled is not None
                    callee.reply |= state.reply and id(call) in flowing
                    callee.whole |= direct
                    if edge and state.whole:
                        callee.slots |= slots.get(id(call), set())
                    callee.told_except |= direct and (state.told_except or handled is not None)
                    settle(callee, before)

            _walk(state, visit, event_names, event_names if state.sym.module in handler_modules else set())
        except Exception:
            get_summaries(project).failed.append(state.sym)
    return states


class _Callers:
    """Whether a function that no handler reaches is one whose callers cannot be seen."""

    def __init__(self, project: PyProject, names: set, states: dict):
        self.project, self.states = project, states
        self.sites: dict = {}
        for site in call_sites(project):
            leaf = _dotted(site.call.func).rpartition(".")[2] if isinstance(site.call.func, (ast.Name, ast.Attribute)) \
                else ""
            self.sites.setdefault(leaf, []).append(site)
        self.targets: dict = {}
        self.by_leaf: dict = {}
        self.webs: dict = {}
        self.refs: dict = {}  # id(node) -> True when referenced as a value outside a web module
        reached: dict = {}
        for s in states.values():
            reached.setdefault(s.sym.module, []).append(s.sym.node)
        for mod in app_modules(project):
            tree = mod.pf.tree
            called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
            web = self._web(mod.name)
            inside = {id(n) for fn in reached.get(mod.name, ()) for n in ast.walk(fn)}
            for n in ast.walk(tree):
                if not isinstance(n, (ast.Name, ast.Attribute)) or id(n) in called \
                        or not isinstance(n.ctx, ast.Load):
                    continue
                dotted = _dotted(n)
                if not dotted or dotted.rpartition(".")[2] not in names:
                    continue
                sym = project.resolve(mod.name, dotted)
                if sym is None or sym.kind not in ("function", "method"):
                    continue
                lam = id(n) in inside or not web
                self.refs[id(sym.node)] = self.refs.get(id(sym.node), False) or lam

    def _of(self, sym: Symbol) -> list:
        """The enclosing function (None at module level) of every call that may reach `sym`.
        The calls of one name are resolved once, however many functions share it."""
        leaf = sym.qualname.rpartition(".")[2]
        if leaf == "__init__":
            leaf = sym.qualname.split(".")[-2]
        table = self.by_leaf.get(leaf)
        if table is None:
            table = self.by_leaf[leaf] = {}
            for site in self.sites.get(leaf, ()):
                if site.func is None:
                    found = self.project.resolve(site.module, _dotted(site.call.func))
                    if found is not None:
                        table.setdefault(id(found.node), []).append(None)
                    continue
                targets = self.targets.get(id(site.func.node))
                if targets is None:
                    targets = self.targets[id(site.func.node)] = {
                        id(c): [t.node for t in ts] for c, ts in calls_with_targets(self.project, site.func)}
                for node in targets.get(id(site.call), ()):
                    table.setdefault(id(node), []).append(site.func)
        return table.get(id(sym.node), [])

    def _web(self, module: str) -> bool:
        hit = self.webs.get(module)
        if hit is None:
            hit = self.webs[module] = self._imports_web(module)
        return hit

    def _imports_web(self, module: str) -> bool:
        tree = self.project.module(module).pf.tree
        for n in ast.walk(tree):
            if isinstance(n, ast.Import) and any(a.name.split(".")[0] in _WEB for a in n.names):
                return True
            if isinstance(n, ast.ImportFrom) and not n.level and (n.module or "").split(".")[0] in _WEB:
                return True
        return False

    def registered(self, sym: Symbol) -> bool:
        """`sym` is kept as a value (a table, `router.add(path, sym)`) or decorated into a router."""
        if self.refs.get(id(sym.node)):
            return True
        for d in getattr(sym.node, "decorator_list", ()):
            name = _dotted(d.func if isinstance(d, ast.Call) else d)
            if "." in name and name.rpartition(".")[2] in _REGISTERS and not self._web(sym.module):
                return True
        return False

    def unseen(self, syms: list) -> set:
        """ids of the nodes for which the function, or some chain of callers up from it, has no
        caller to read. Every function is visited once, however many chains pass through it."""
        found: set = set()
        below: dict = {}  # caller -> the functions it calls
        seen: set = set()
        todo = list(syms)
        while todo:
            s = todo.pop()
            key = id(s.node)
            if key in seen or key in self.states:
                continue
            seen.add(key)
            callers = self._of(s)
            if self.registered(s) or (not callers and key not in self.refs and not self._web(s.module)):
                found.add(key)
            for c in callers:
                if c is not None:
                    below.setdefault(id(c.node), []).append(key)
                    todo.append(c)
        work = list(found)
        while work:
            for key in below.get(work.pop(), ()):
                if key not in found:
                    found.add(key)
                    work.append(key)
        return found


def _quick(fn) -> tuple:
    """(the parameters named for the event that are used, has an `except` block that returns)."""
    a = fn.args
    params = {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs} & {"event", *_TABLE_EVENTS}
    if params:
        params &= {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
    nodes = list(ast.walk(fn))  # the text may be kept and returned after the `except`
    returns = any(isinstance(h, ast.ExceptHandler) for h in nodes) and any(isinstance(n, ast.Return) for n in nodes)
    return params, returns


class _Among:
    def __init__(self, *sets):
        self.sets = sets

    def __contains__(self, name) -> bool:
        return any(name in s for s in self.sets)


def helper_findings(project: PyProject, checker_cls) -> tuple:
    """LMB-007 and LMB-012 for the functions of a Lambda project, by what they are handed, and the
    (file, line) of every call whose LMB-007 verdict this gives."""
    modules = {m.name: m for m in app_modules(project) if m.pf.tree is not None}
    seeds: list = []
    handler_modules: set = set()
    packaged = PackagedImports(project)
    decorators: set = set()
    for name, mod in modules.items():
        if not is_lambda_source(mod.pf.text):
            continue
        for sym in _project_symbols(name, mod.pf.tree):
            if sym.kind in ("function", "method") and is_handler(sym.node):
                handler_modules.add(name)
                state = _Fn(sym)
                params = [a.arg for a in sym.node.args.args if a.arg not in ("self", "cls")]
                state.events.update(params[:1])
                state.wholes.update(params[:1])
                state.reply = state.whole = state.proven = True
                seeds += [state] + _wrappers(project, sym, packaged, decorators)
    if not seeds:
        return [], set()
    # a local of this name is the event in the handler file, and so here
    names_of_the_event = {n for s in seeds if s.sym.module in handler_modules and is_handler(s.sym.node)
                          for n in s.events}
    skipped = {m.name for m in project.iter_modules(include_tests=True)} - set(modules)
    states = _reach(project, seeds, skipped, names_of_the_event, packaged, handler_modules)
    walked: set = set()

    checkers: dict = {}
    probes: dict = {}

    def checker(module: str, table: dict):
        hit = table.get(module)
        if hit is None:
            pf = modules[module].pf
            hit = table[module] = checker_cls(pf.rel, pf.tree, pf.text)
        return hit

    def returned(c, node, shown, sure: tuple, may: tuple, conf: Optional[str]) -> None:
        before = len(c.findings)
        if shown is not None:
            c.returned(shown, *sure, conf)
        if len(c.findings) == before:
            c.returned(node, *may, "REVIEW")

    def apply(c, state: _Fn, conf: Optional[str], judged: Optional[set] = None) -> None:
        conf = conf if state.proven else "REVIEW"
        fn = state.sym.node
        try:
            eventish = names_of_the_event if state.sym.module in handler_modules else set()
            # a parameter named like the event that is not shown to be handed it
            unshown = {p.arg for p in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
                       if p.arg in eventish} - state.events

            def visit(call, flow):
                env, before = flow.env, len(c.findings)
                if judged is not None:
                    judged.add((c.relative, call.lineno))
                c.logged(call, View(env, SURE), View(env, SURE, state.packed), conf, flow.lists)
                if len(c.findings) == before:
                    c.logged(call, View(env, MAYBE), View(env, MAYBE, state.packed), "REVIEW", flow.lists)

            _walk(state, visit, names_of_the_event, eventish, unshown)
            if not state.reply:
                return
            handlers = [n for n in ast.walk(fn) if isinstance(n, ast.ExceptHandler)]
            for n in ast.walk(fn):
                if isinstance(n, ast.ExceptHandler):
                    for ret in ast.walk(n):
                        if isinstance(ret, ast.Return):
                            returned(c, ret, _reaching(state, ret), ({n.name}, True), ({n.name}, True), conf)
                elif isinstance(n, ast.Return) and (state.errors or state.in_except):
                    returned(c, n, n if state.whole else None, (state.told, state.told_except),
                             (state.errors, state.in_except), conf)
            if handlers or state.errors or state.in_except:
                kept_text(c, state, conf)
        except Exception:  # an expression too deep to read: the other functions are still checked
            get_summaries(project).failed.append(state.sym)

    def kept_text(c, state: _Fn, conf: Optional[str]) -> None:
        """LMB-012 for text that was kept in a name, a key or an attribute and is then returned."""
        def found(ret, level) -> None:
            shown = _reaching(state, ret)
            sure = level == SURE and shown is not None and flow.level(shown.value, True) == SURE \
                and state.errors <= state.told
            c.add("LMB-012", "low", "Exception details returned to the caller",
                  "Stack traces / exception messages reveal internals (paths, SQL, ARNs, library "
                  "versions). Log them, return a generic error and a request id.", ret, conf if sure else "REVIEW")

        flow = TextFlow(state.sym.node, state.errors, state.in_except, found)
        flow.run()

    for state in states.values():
        if state.sym.module in modules and isinstance(state.sym.node, _DEFS):
            apply(checker(state.sym.module, checkers), state, None, walked)

    # the rest of a handler file: there a name the handlers give the event is the event
    for name in handler_modules:
        for sym in _project_symbols(name, modules[name].pf.tree):
            if sym.kind not in ("function", "method") or id(sym.node) in states:
                continue
            state = _Fn(sym)
            state.events = {p.arg for p in sym.node.args.posonlyargs + sym.node.args.args
                            + sym.node.args.kwonlyargs} & names_of_the_event
            state.wholes = set(state.events)
            state.proven = True
            apply(checker(name, checkers), state, None, walked)

    # functions no handler is seen to call
    packages = {modules[m].pf.rel.replace("\\", "/").rpartition("/")[0] for m in handler_modules}
    for mod in modules.values():  # and what packaging puts beside them
        parts = mod.pf.rel.replace("\\", "/").split("/")
        top = packaging_root(parts)
        if top and (parts[top - 1] == "python" or any(m.startswith("/".join(parts[:top]) + "/") for m in packages)
                    or "/".join(parts[:top]) in packages):
            packages.add("/".join(parts[:top]))
    reached = {s.sym.module for s in states.values()}
    candidates: list = []
    for name, mod in modules.items():
        path = mod.pf.rel.replace("\\", "/")
        if name not in reached and not any(not d or path.startswith(d + "/") for d in packages):
            continue
        for sym in _project_symbols(name, mod.pf.tree):
            if sym.kind not in ("function", "method") or id(sym.node) in states:
                continue
            logs, returns = _quick(sym.node)
            if not logs and not returns:
                continue
            # (the parameters read as the event, only for a function registered somewhere)
            for names, table_only in (({"event"} & logs, False), (logs & set(_TABLE_EVENTS), True)):
                if not names and (table_only or not returns):
                    continue
                state = _Fn(sym)
                state.events = names
                state.wholes = set(names)
                state.reply = returns and not table_only
                probe = checker(name, probes)
                before = len(probe.findings)
                apply(probe, state, "REVIEW")
                if len(probe.findings) > before:
                    candidates.append((sym, table_only, probe.findings[before:]))
    review: list = []
    if candidates:
        callers = _Callers(project, {s.qualname.rpartition(".")[2] for s, _t, _f in candidates}, states)
        unseen = callers.unseen([s for s, _t, _f in candidates])
        for sym, table_only, found in candidates:
            if id(sym.node) in unseen and (not table_only or callers.registered(sym)):
                review += found

    out: dict = {}
    found = [f for c in checkers.values() for f in c.findings] + review
    for f in sorted(found, key=lambda f: f.confidence is not None):  # a proven one is listed first
        if f.check_id in ("LMB-007", "LMB-012"):
            out.setdefault((f.check_id, str(f.file), f.line), f)
    return [out[k] for k in sorted(out)], walked
