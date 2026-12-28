"""Resolves which framework a decorated `app`/`router`-style object actually
belongs to.

Flask's shortcut decorators (`@app.get(...)`, `@app.post(...)`, added in
Flask 2.x) are syntactically identical to FastAPI's. Without this, a
codebase running both frameworks side by side would get every FastAPI route
double-counted by the Flask analyzer too (and vice versa). This finds the
constructor call (`Flask(...)`, `FastAPI(...)`, etc) behind each object, so
each analyzer can veto a match it can prove isn't its own. The proof is a
constructor call in sight -- followed through imports, assignments and factory
returns -- never what a module happens to import. With no proof both analyzers
keep the route and the merge drops the duplicate findings.

Objects are keyed by (module, name), imports resolved: `app = Flask(...)` in
one module says nothing about an `app` of another module.
"""
from __future__ import annotations

import ast
from typing import Optional

from languages.python._ast_utils import dotted_name

# Blueprint/APIRouter count too -- `@bp.route(...)` and `@router.get(...)`
# are just as diagnostic of which framework owns an object as the top-level
# app instance is.
_CONSTRUCTORS = {
    "Flask": "flask",
    "APIFlask": "flask",
    "Blueprint": "flask",
    "FastAPI": "fastapi",
    "APIRouter": "fastapi",
    "Starlette": "fastapi",
}
# Names too generic to match on the last segment alone.
_QUALIFIED = {"flask_openapi3.OpenAPI": "flask"}
# What `_frameworks` answers for a value whose construction is out of sight.
_UNSEEN = frozenset({None})
_MAX_HOPS = 20
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _framework(qualified: str) -> Optional[str]:
    return _QUALIFIED.get(qualified) or _CONSTRUCTORS.get(qualified.rsplit(".", 1)[-1])


def _params(func) -> list:
    args = func.args
    return args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]


def _returns(func):
    """The return statements of `func` itself, not of anything defined inside it."""
    stack = list(func.body)
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Return):
            yield node
        elif not isinstance(node, _FUNCTIONS + (ast.ClassDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))


def _registers_on(func, name: str) -> bool:
    """Whether `func` registers routes on `name` (a decorator or `name.add_...(...)`)."""
    for node in ast.walk(func):
        if isinstance(node, _FUNCTIONS + (ast.ClassDef,)) and node is not func:
            for d in node.decorator_list:
                if (dotted_name(d.func if isinstance(d, ast.Call) else d) or "").startswith(name + "."):
                    return True
        elif isinstance(node, ast.Call) and (dotted_name(node.func) or "").startswith(name + ".add_"):
            return True
    return False


def _wraps_itself(node: ast.AST, name: str) -> bool:
    """`app = Wrapper(app)`: the object the routes and hooks were registered on is the one inside."""
    value = getattr(node, "value", None)
    return isinstance(value, ast.Call) and any(
        isinstance(a, ast.Name) and a.id == name for a in [*value.args, *(k.value for k in value.keywords)])


def _may_add(symbol, name: str) -> bool:
    """This meaning of an object's name may bring a check of its own (`dependencies=`, `middleware=`, an Api's
    `decorators=`), or cannot be read."""
    value = getattr(getattr(symbol, "node", None), "value", None)
    if not isinstance(value, ast.Call):
        return True
    leaf = (dotted_name(value.func) or "").rsplit(".", 1)[-1]
    if leaf not in _CONSTRUCTORS and leaf not in ("Api", "Namespace"):
        return True
    return any(k.arg in (None, "dependencies", "middleware", "decorators") for k in value.keywords)


def object_doubt(project, module: str, node: ast.AST, dotted: str) -> Optional[tuple]:
    """For an app, router, blueprint or Api name as written at `node`: None when it stands for one object, else
    (the keys of the objects it may stand for, whether one of them may bring a check by its constructor)."""
    here = project.at(module, node, dotted)
    if not project.ambiguous(here, dotted):
        return None
    found = project.lookup(here, dotted)[2]
    name = dotted.rsplit(".", 1)[-1]
    real = [o for o in found if isinstance(o, str) or not _wraps_itself(o.node, name)
            and not (isinstance(getattr(o.node, "value", None), ast.Constant) and o.node.value.value is None)]
    if len(real) == 1 and len(found) > 1:
        return None
    keys = {(o.module.partition("#")[0], o.qualname) for o in real if not isinstance(o, str)}
    sym = project.resolve(module, dotted)
    keys.add((sym.module, sym.qualname) if sym is not None and sym.kind == "assign" else (module, dotted))
    return frozenset(keys), not real or any(isinstance(o, str) or _may_add(o, name) for o in real)


class AppIndex:
    def __init__(self, project):
        self.project = project
        self.values: dict = {}  # (module, name) -> expressions bound to it
        self.params: dict = {}  # (module, name) -> frameworks of parameters routes are registered on
        for mod in project.iter_modules(include_tests=True):
            read = set()  # ids of the Name targets the assignments below account for
            for node in ast.walk(mod.pf.tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    read.update(id(n) for t in targets for n in ast.walk(t) if isinstance(n, ast.Name))
                    if node.value is None or (isinstance(node.value, ast.Constant) and node.value.value is None):
                        continue
                    for target in targets:
                        if isinstance(target, ast.Name):
                            self.values.setdefault((mod.name, target.id), []).append(node.value)
                        elif isinstance(target, (ast.Tuple, ast.List)):
                            # unpacked: what each name gets is not read
                            for name in (e.id for e in target.elts if isinstance(e, ast.Name)):
                                self.values.setdefault((mod.name, name), []).append(target)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and id(node) not in read:
                    # bound by for / with / := / += and the like: what it gets is not read
                    self.values.setdefault((mod.name, node.id), []).append(node.ctx)
                elif isinstance(node, _FUNCTIONS):
                    for arg in _params(node):
                        if not _registers_on(node, arg.arg):
                            continue
                        annotation = dotted_name(arg.annotation) if arg.annotation is not None else None
                        built = _framework(project.qualify(mod.name, annotation)) if annotation else None
                        self.params.setdefault((mod.name, arg.arg), set()).add(built)

    def _object(self, module: str, dotted: str, seen: set) -> set:
        """Frameworks whose constructors are seen to build the object `dotted` names in `module`;
        None stands for a construction that cannot be seen."""
        sym = self.project.resolve(module, dotted)
        key = (sym.module, sym.qualname) if sym is not None and sym.kind == "assign" else (module, dotted)
        if key in seen or len(seen) > _MAX_HOPS or key not in self.values:
            return set(_UNSEEN)
        seen = seen | {key}
        out: set = set()
        for value in self.values[key]:
            out |= self._value(key[0], value, seen)
        return out

    def _value(self, module: str, value, seen: set) -> set:
        """As `_object`, for an expression: a constructor call, another object, or a call of a
        project factory whose every return is one of those."""
        if isinstance(value, (ast.Name, ast.Attribute)):
            dotted = dotted_name(value)
            return self._object(module, dotted, seen) if dotted else set(_UNSEEN)
        called = dotted_name(value.func) if isinstance(value, ast.Call) else None
        if called is None:
            return set(_UNSEEN)
        built = _framework(self.project.qualify(module, called))
        if built is not None:
            return {built}
        sym = self.project.resolve(module, called)
        if sym is None or not isinstance(sym.node, _FUNCTIONS) or sym.node.decorator_list:
            return set(_UNSEEN)
        key = (sym.module, sym.qualname, "()")
        if key in seen or len(seen) > _MAX_HOPS:
            return set(_UNSEEN)
        params = {a.arg for a in _params(sym.node)}
        out: set = set()
        for ret in _returns(sym.node):
            if ret.value is None or (isinstance(ret.value, ast.Name) and ret.value.id in params):
                return set(_UNSEEN)
            out |= self._value(sym.module, ret.value, seen | {key})
        return out or set(_UNSEEN)

    def foreign(self, module: str, owner: str, mine: str) -> bool:
        """True only when every construction of `owner`, as used in `module`, is in sight and none
        is `mine`'s. Anything else (an unread factory, a parameter, a subclass) is claimed -- both
        analyzers keep it and the merge drops the duplicate findings; a veto would lose the route."""
        built = self._object(module, owner, set()) | self.params.get((module, owner), set())
        return None not in built and mine not in built
