"""Definitions of local variables, for the proofs in flow.py.

A variable is followed only when it has exactly one definition and nothing else writes it:
counting is by name inside the declaring function and every function nested in it, because
the IR gives a redeclaration (`var x` twice) its own symbol and a closure may write the
variable. Anything else means the value cannot be known, and callers treat it as no proof.
"""
from __future__ import annotations

from checks.jsengine.exprs import is_name, member, nodes, pattern_names
from checks.jsengine.ir import FileIR


def find_class(f: FileIR, ref):
    for c in f.classes:
        if c.name == ref or ref == f"<anon>@{c.line}":
            return c
    return None


class LocalIndex:
    def __init__(self, f: FileIR):
        self.file = f
        self.by_sym: dict[str, tuple] = {}  # sym -> (fid, name, init | None, key path, has default)
        self.assigns: dict[str, list] = {}  # sym -> values of statement-level `x = v`
        self.own: dict[tuple[str, str], int] = {}  # (fid, name) -> definitions and writes in that body
        self.children: dict[str, list[str]] = {}
        self._total: dict[tuple[str, str], int] = {}
        for fn in f.functions:
            self._scan(fn)

    def _bump(self, fid: str, name: str | None) -> None:
        if name:
            self.own[(fid, name)] = self.own.get((fid, name), 0) + 1

    def _scan(self, fn) -> None:
        fid = fn.id
        kids = self.children.setdefault(fid, [])
        for p in fn.params:
            self._bump(fid, p.name)
            for nm, _, _ in pattern_names(p.pattern):
                self._bump(fid, nm.get("id"))
        for n in nodes(fn.body):
            k = n.get("k")
            if k == "var":
                init = n.get("init")
                if n.get("name"):
                    if init is not None:
                        self._bump(fid, n["name"])
                    if n.get("sym"):
                        self.by_sym.setdefault(n["sym"], (fid, n["name"], init, (), False))
                for nm, path, dflt in pattern_names(n.get("pattern")):
                    self._bump(fid, nm.get("id"))
                    if nm.get("sym"):
                        self.by_sym.setdefault(nm["sym"], (fid, nm["id"], init, path, dflt))
            elif k == "assign":
                t = n.get("target")
                if is_name(t) and n.get("op") == "=":
                    self._bump(fid, t.get("id"))
                    if t.get("sym"):
                        self.assigns.setdefault(t["sym"], []).append(n.get("value"))
                else:
                    for nm, _, _ in pattern_names(t):
                        self._bump(fid, nm.get("id"))
            elif k == "assignx":
                for nm, _, _ in pattern_names(n.get("target")):
                    self._bump(fid, nm.get("id"))
            elif k == "unary" and n.get("op") in ("++", "--") and is_name(n.get("e")):
                self._bump(fid, n["e"].get("id"))
            elif k == "try" and n.get("param"):
                self._bump(fid, n["param"])
            elif k == "func" and n.get("ref"):
                kids.append(n["ref"])
            elif k == "class":
                c = find_class(self.file, n.get("ref"))
                if c is not None:
                    kids.extend(c.methods)

    def total(self, fid: str, name: str, _seen=()) -> int:
        key = (fid, name)
        if key in self._total:
            return self._total[key]
        if fid in _seen:
            return 0
        n = self.own.get(key, 0) + sum(self.total(c, name, _seen + (fid,)) for c in self.children.get(fid, []))
        self._total[key] = n
        return n

    def definition(self, ref: dict):
        """The expression a local variable always holds (destructuring followed), or None when
        `ref` is not a local with exactly one definition and no other write."""
        rec = self.by_sym.get(ref.get("sym") or "")
        if rec is None:
            return None
        fid, name, init, path, dflt = rec
        if dflt or None in path or self.total(fid, name) != 1:
            return None
        if init is None:
            vals = self.assigns.get(ref["sym"], [])
            if len(vals) != 1:
                return None
            init = vals[0]
        for key in path:
            init = member(init, key)
        return init


    def values(self, ref: dict):
        """(values, complete) for a local variable: every expression it may hold (its initialiser,
        with destructuring followed, and the values of statement-level `x = v`), and whether those
        are all of its definitions. None when `ref` is not a local variable of this file (an
        import, a global, a parameter). Unlike `definition`, several definitions are fine."""
        sym = ref.get("sym") or ""
        rec = self.by_sym.get(sym)
        if rec is None:
            return None
        fid, name, init, path, dflt = rec
        vals = []
        if init is not None:
            v = init
            for key in path:
                if key is not None:
                    v = member(v, key)
            vals.append(v)
        vals += self.assigns.get(sym, [])
        complete = not dflt and None not in path and len(vals) == self.total(fid, name)
        return vals, complete


def index_for(model, rel: str) -> LocalIndex:
    cache = model.cache.setdefault("jsflow_locals", {})
    if rel not in cache:
        cache[rel] = LocalIndex(model.ir[rel])
    return cache[rel]
