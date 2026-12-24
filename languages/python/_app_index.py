"""Resolves which framework a decorated `app`/`router`-style object actually
belongs to.

Flask's shortcut decorators (`@app.get(...)`, `@app.post(...)`, added in
Flask 2.x) are syntactically identical to FastAPI's. Without this, a
codebase running both frameworks side by side would get every FastAPI route
double-counted by the Flask analyzer too (and vice versa). This finds the
constructor call (`Flask(...)`, `FastAPI(...)`, etc) behind each object, so
each analyzer can veto a match it can prove isn't its own.

Objects are keyed by (module, name), imports resolved: `app = Flask(...)` in
one module says nothing about an `app` of another module.
"""
from __future__ import annotations

import ast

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
}
# The framework packages themselves: an extension (flask_sqlalchemy, flask_cors) is also used
# outside its framework, so importing one says nothing about who builds an app.
_PACKAGES = {"flask": "flask", "apiflask": "flask", "fastapi": "fastapi", "starlette": "fastapi"}


def _imported_frameworks(tree: ast.AST) -> set:
    out: set = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            modules = [node.module or ""]
        else:
            continue
        for name in modules:
            top = name.split(".")[0]
            if top in _PACKAGES:
                out.add(_PACKAGES[top])
    return out


class AppIndex:
    def __init__(self, project):
        self.project = project
        self.objects: dict = {}  # (module, name) -> frameworks constructed into it
        self.imports: dict = {}  # module -> frameworks it imports
        for mod in project.iter_modules(include_tests=True):
            self.imports[mod.name] = _imported_frameworks(mod.pf.tree)
            for node in ast.walk(mod.pf.tree):
                if not isinstance(node, (ast.Assign, ast.AnnAssign)) or not isinstance(node.value, ast.Call):
                    continue
                constructor = dotted_name(node.value.func)
                if constructor is None:
                    continue
                framework = _CONSTRUCTORS.get(project.qualify(mod.name, constructor).rsplit(".", 1)[-1])
                if framework is None:
                    continue
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if isinstance(target, ast.Name):
                        self.objects.setdefault((mod.name, target.id), set()).add(framework)

    def foreign(self, module: str, owner: str, mine: str) -> bool:
        """True only on positive proof that `owner`, as used in `module`, is not `mine`: the
        object is built by the other framework, or (nothing says how it is built: a factory, a
        parameter) the module using it, together with the module an imported object comes from,
        imports the other framework and not this one. Otherwise the route is claimed -- vetoing an unresolved object would silently drop real routes."""
        sym = self.project.resolve(module, owner)
        key = (sym.module, sym.qualname) if sym is not None and sym.kind == "assign" else (module, owner)
        built = self.objects.get(key) or (self.imports.get(module, set()) | self.imports.get(key[0], set()))
        return bool(built) and mine not in built
