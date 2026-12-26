"""Imports that only resolve once Lambda packaging has put a module at its run-time name, for the
helper rules alone (checks/py/lambda_helpers.py). `project.resolve` is left as it is.

The roots packaging adds are `src/` and a layer's `python/` directory; a function's own code folder
is already one (project.py). One project file under such a root: that is what runs. Several, or a
file that only ends in the imported name: it may run, so what follows from it is REVIEW.
"""
from __future__ import annotations

import sys

from checks.py.project import PyProject
from checks.py.rulebase import app_modules

_MAX_DEPTH = 6


def packaging_root(parts: list) -> int:
    """The number of leading directories of a file path that packaging strips, or 0."""
    for i in range(len(parts) - 2, -1, -1):
        if parts[i] == "src" or (parts[i] == "python" and any(p.startswith("layer") for p in parts[:i])):
            return i + 1
    return 0


class PackagedImports:
    def __init__(self, project: PyProject):
        self.project = project
        self._index = None
        self._seen: dict = {}

    def _modules(self) -> dict:
        """dotted name -> (modules under a packaging root, modules that only end in the name)."""
        if self._index is None:
            self._index = {}
            for mod in app_modules(self.project):
                parts = mod.pf.rel.replace("\\", "/").split("/")
                top = packaging_root(parts)
                names = parts[:-1] + ([] if mod.is_package else [parts[-1][:-3]])
                for i in range(len(names)):
                    strong, weak = self._index.setdefault(".".join(names[i:]), ([], []))
                    (strong if top and i == top else weak).append(mod.name)
        return self._index

    def symbols(self, module: str, dotted: str) -> tuple:
        """(the symbols `dotted` of `module` may name, True when it is the one that runs)."""
        hit = self._seen.get((module, dotted))
        if hit is None:
            hit = self._seen[(module, dotted)] = self._find(module, dotted, 0)
        return hit

    def _find(self, module: str, dotted: str, depth: int) -> tuple:
        first, _, rest = dotted.partition(".")
        target = self.project.binding(module, first)
        if target is not None:
            full = target.split(".") + (rest.split(".") if rest else [])
            for i in range(len(full) - 1, 0, -1):
                name = ".".join(full[:i])
                if self.project.module_for_import(module, name) is not None:
                    break  # normal resolution owns it
                got = self._in(name, ".".join(full[i:]), depth)
                if got[0]:
                    return got
            return [], False
        mod = self.project.module(module)
        for src in (n.module for n in mod.pf.tree.body if getattr(n, "names", None) and not getattr(n, "level", 1)
                    and n.names[0].name == "*" and n.module):
            if self.project.module_for_import(module, src) is None:
                got = self._in(src, dotted, depth)
                if got[0]:
                    return got
        return [], False

    def _in(self, name: str, attr: str, depth: int) -> tuple:
        if depth >= _MAX_DEPTH or name.split(".")[0] in sys.builtin_module_names:
            return [], False
        strong, weak = self._modules().get(name, ([], []))
        standard = name.split(".")[0] in sys.stdlib_module_names
        modules = strong or ([] if standard else weak)
        proven = len(strong) == 1 and not standard
        out: list = []
        for found in modules:
            sym = self.project.resolve(found, attr)
            if sym is not None and sym.kind != "assign":
                out.append(sym)
            elif sym is None:
                more, sure = self._find(found, attr, depth + 1)  # a package that imports it in turn
                out += more
                proven &= sure
        return out, proven
