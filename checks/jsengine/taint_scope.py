"""Who declares each name, which functions and classes there are, for the data-flow solver."""
from __future__ import annotations

import re

from checks.jsengine.common import read_lines
from checks.jsengine.exprs import assigned_names, pattern_names
from checks.jsengine.ir import _walk


_STORES = {"push", "unshift", "add", "set", "append", "splice", "fill"}


def _provided(model) -> set:
    """The names given as `{provide: X, useClass/useValue/...: other}`."""
    out = set()
    for f in model.ir.values():
        roots = [fn.body for fn in f.functions] + [c.decorators for c in f.classes]
        for d in _walk(roots):
            if d.get("k") != "obj":
                continue
            props = {p.get("key"): p.get("value") or {} for p in d.get("props") or []}
            name = (props.get("provide") or {}).get("id")
            if name and any(k and k.startswith("use") and v.get("id") != name for k, v in props.items()):
                out.add(name)
    return out


def program_of(model) -> "Program":
    """The `Program` of the model, made once: it is only read."""
    if "js_program" not in model.cache:
        model.cache["js_program"] = Program(model)
    return model.cache["js_program"]


class Program:
    def __init__(self, model):
        self.model = model
        self.functions: dict = {}  # fid -> (rel, fn)
        self.parents: dict = {}
        self.syms: dict = {}  # fid -> the syms it declares
        self.names: dict = {}  # fid -> {name: key} it declares or is given
        self.params: dict = {}  # fid -> {name: index}
        self.classes: dict = {}  # (rel, name, line) -> ClassIR
        self.method_of: dict = {}  # fid -> class key
        for rel, f in model.ir.items():
            for fn in f.functions:
                self.functions[fn.id] = (rel, fn)
            for c in f.classes:
                key = (rel, c.name, c.line)
                self.classes[key] = c
                for m in c.methods:
                    self.method_of[m] = key
        self.replaced: dict = {}  # method id -> the class Nest is told to supply something else for
        names = _provided(model)
        for key, c in self.classes.items():
            if c.name in names:
                for m in c.methods:
                    self.replaced[m] = c.name
        self._writes: dict = {}
        self._values: dict = {}
        self._captured: set = set()
        self.changed_inside: set = set()  # variables an inner function changes
        self._scopes: dict = {}
        for fid, (rel, fn) in self.functions.items():
            self._declare(fid, rel, fn)
        for fid, (rel, fn) in self.functions.items():
            if fid != self.top(rel):
                self.parents.setdefault(fid, self.top(rel))
        for fid, (rel, fn) in self.functions.items():
            self._uses(fid, rel, fn)
        for rel, f in model.ir.items():
            for e in f.exports:
                if e.sym:
                    self._captured.add((f.top, e.sym))

    def top(self, rel: str) -> str:
        return self.model.ir[rel].top

    def order(self) -> list:
        """Inner functions before outer ones, imported files before those that import them, module
        bodies last."""
        files, seen = [], set()
        for root in sorted(self.model.ir):
            stack = [(root, False)]
            while stack:
                rel, done = stack.pop()
                if done:
                    files.append(rel)
                elif rel not in seen:
                    seen.add(rel)
                    stack.append((rel, True))
                    stack += [(i.resolved, False) for i in reversed(self.model.ir[rel].imports)
                              if i.resolved in self.model.ir and i.resolved not in seen]
        out = [fn.id for rel in files for fn in reversed(self.model.ir[rel].functions) if fn.id != self.top(rel)]
        return out + [self.top(rel) for rel in files]

    def _declare(self, fid, rel, fn):
        syms, names = set(), {}
        params = self.params[fid] = {}
        for i, p in enumerate(fn.params):
            if p.name:
                params[p.name] = i
                names[p.name] = p.name
                self._writes[(fid, p.name)] = 1
            for n, _, _ in pattern_names(p.pattern):
                params.setdefault(n.get("id"), i)
                names[n.get("id")] = n.get("sym") or n.get("id")
                if n.get("sym"):
                    syms.add(n["sym"])
        for d in _walk(fn.body):
            k = d.get("k")
            if k == "func" and d.get("ref") != fid:
                self.parents[d["ref"]] = fid
            elif k == "var":
                found = [(d.get("name"), d.get("sym"), d.get("init"))] if d.get("name") else []
                found += [(n.get("id"), n.get("sym"), d.get("init")) for n, _, _ in pattern_names(d.get("pattern"))]
                for name, sym, init in found:
                    key = sym or name
                    if sym:
                        syms.add(sym)
                    names.setdefault(name, key)
                    if init is not None:
                        self._writes[(fid, key)] = self._writes.get((fid, key), 0) + 1
                        if init.get("k") == "func" and d.get("name"):
                            self._values[(fid, key)] = init.get("ref")
        self.syms[fid], self.names[fid] = syms, names

    def _uses(self, fid, rel, fn):
        nodes = list(_walk(fn.body))
        for d in nodes:
            k = d.get("k")
            if k == "name":
                found = self.owner(fid, d.get("id", ""), d.get("sym"))
                if found and found[0] != fid:
                    self._captured.add(found)
            elif k in ("assign", "assignx"):
                for n, _, _ in pattern_names(d.get("target")):
                    found = self.owner(fid, n.get("id", ""), n.get("sym"))
                    if found:
                        if d.get("op", "=") != "+=":  # adding to it keeps what was there
                            self._writes[found] = self._writes.get(found, 0) + 1
                        if found[0] != fid:
                            self.changed_inside.add(found)
                self._changes(fid, d.get("target"))
            elif k == "call":
                callee = d.get("callee") or {}
                if callee.get("k") == "member" and callee.get("prop") in _STORES:
                    self._changes(fid, callee.get("obj"))
                elif callee.get("prop") == "assign" and (callee.get("obj") or {}).get("id") == "Object":
                    self._changes(fid, (d.get("args") or [None])[0])
        for name in assigned_names(n for n in nodes if n.get("k") == "unary"):
            found = self.owner(fid, name, None)
            if found:
                self._writes[found] = self._writes.get(found, 0) + 1

    def _changes(self, fid, target):
        """A property of `target` or what it holds is written in `fid`."""
        while isinstance(target, dict) and target.get("k") == "member":
            target = target.get("obj")
        if isinstance(target, dict) and target.get("k") == "name":
            found = self.owner(fid, target.get("id", ""), target.get("sym"))
            if found and found[0] != fid:
                self.changed_inside.add(found)

    def scope(self, fid: str) -> set:
        """`fid` and the functions it is written in."""
        out = self._scopes.get(fid)
        if out is None:
            out, cur = set(), fid
            while cur is not None and cur not in out:
                out.add(cur)
                cur = self.parents.get(cur)
            self._scopes[fid] = out
        return out

    def declared(self, fid: str, sym) -> bool:
        return bool(sym) and sym in self.syms.get(fid, ())

    def owner(self, fid: str, name: str, sym) -> tuple | None:
        """(function, key) of the declaration of the name used in `fid`."""
        cur, seen = fid, 0
        while cur is not None and seen < 200:
            if sym and sym in self.syms.get(cur, ()):
                return cur, sym
            if name in self.params.get(cur, ()):
                return cur, self.names[cur][name]
            if not sym and name in self.names.get(cur, ()):
                return cur, self.names[cur][name]
            cur, seen = self.parents.get(cur), seen + 1
        return None

    def param_index(self, fn, name):
        return self.params.get(fn.id, {}).get(name)

    def captured(self, fid, key) -> bool:
        return (fid, key) in self._captured

    def writes(self, fid, key) -> int:
        return self._writes.get((fid, key), 0)

    def function_value(self, fid, key):
        return self._values.get((fid, key))

    # -- classes --------------------------------------------------------------

    def class_of(self, fid: str):
        for cur in self._chain(fid):
            if cur in self.method_of:
                return self.method_of[cur]
        return None

    def _chain(self, fid):
        seen = set()
        while fid is not None and fid not in seen:
            seen.add(fid)
            yield fid
            fid = self.parents.get(fid)

    def class_named(self, rel: str, name: str, line: int | None = None, depth: int = 0):
        """The key of the class `name` stands for in `rel`."""
        if not name or depth > 5 or rel not in self.model.ir:
            return None
        f = self.model.ir[rel]
        found = [(rel, c.name, c.line) for c in f.classes if c.name == name or name == f"<anon>@{c.line}"]
        if len(found) > 1 and line is not None:
            found = [k for k in found if k[2] == line]
        if len(found) == 1:
            return found[0]
        for imp in f.imports:
            for n in imp.names:
                if n.get("local") != name or imp.resolved not in self.model.ir:
                    continue
                wanted = n.get("imported")
                target = self.model.ir[imp.resolved]
                for e in target.exports:
                    if e.name == wanted:
                        local = (e.sym or "").rpartition("@")[0].rpartition("#")[2] or e.local or wanted
                        got = self.class_named(imp.resolved, local, depth=depth + 1)
                        if got:
                            return got
                return self.class_named(imp.resolved, name, depth=depth + 1)
        return None

    def lineage(self, key) -> list:
        out = []
        while key is not None and key not in out and len(out) < 8:
            out.append(key)
            base = self.classes[key].extends
            key = self.class_named(key[0], base.get("id")) if base and base.get("k") == "name" else None
        return out

    def methods(self, key, name: str) -> list:
        for k in self.lineage(key):
            rel = k[0]
            found = []
            for m in self.classes[k].methods:
                fn = self.functions.get(m, (None, None))[1]
                if fn is not None and fn.name == name:
                    found.append(m)
            if found:
                return found
        return []

    def constructors(self, key) -> list:
        """The constructor that runs for `new` of the class."""
        for k in self.lineage(key):
            found = []
            for m in self.classes[k].methods:
                fn = self.functions.get(m, (None, None))[1]
                if fn is not None and fn.name in (None, "constructor") and not fn.computed:
                    found.append(m)
            if found:
                return found
        return []

    def constructor_package(self, key, name: str):
        """(package, class) of the constructor parameter `name` when its type is imported from a package."""
        for m in (m for k in self.lineage(key) for m in self.constructors(k)):
            rel, fn = self.functions[m]
            for p in fn.params:
                if p.name != name or not (wanted := self._declared_type(rel, fn, p)):
                    continue
                for imp in self.model.ir[rel].imports:
                    for n in imp.names:
                        if n.get("local") == wanted and not imp.resolved and not imp.spec.startswith((".", "/")):
                            return imp.spec, n.get("imported", "default")
        return None

    def constructor_type(self, key, name: str):
        """The class of the constructor parameter `name`, which Nest and TypeScript keep on the object."""
        for m in self.constructors(key):
            rel, fn = self.functions[m]
            for p in fn.params:
                if p.name == name and (wanted := self._declared_type(rel, fn, p)):
                    return self.class_named(rel, wanted)
        return None

    def _declared_type(self, rel: str, fn, p) -> str:
        """The class a constructor parameter is declared with. The frontends give no type for a class they
        cannot load, so it is then read from the source: a parameter kept on the object has a modifier."""
        if p.type:
            return p.type.partition("<")[0].strip()
        text = "\n".join(read_lines(self.model, rel)[fn.line - 1:fn.end_line or fn.line])
        found = re.search(rf"\b(?:private|public|protected|readonly)\s+{re.escape(p.name)}\??\s*:\s*([A-Za-z_]\w*)",
                          text)
        return found.group(1) if found else ""

    def decorator_name(self, rel: str, fn, d):
        callee = d.get("callee") or {}
        name = callee.get("id") or callee.get("prop") or "?"
        for imp in self.model.ir[rel].imports:
            for n in imp.names:
                if n.get("local") == name:
                    return n.get("imported"), None if imp.resolved else imp.spec
        return name, None

    def checked_class(self, rel: str, type_name: str) -> bool:
        key = self.class_named(rel, type_name)
        return bool(key) and any(f.get("decorators") for k in self.lineage(key) for f in self.classes[k].fields)
