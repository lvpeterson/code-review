"""Name resolution over the lowered IR: types, constants, annotations, calls."""
from __future__ import annotations

from checks.javaengine.ir import Annotation, FileIR, Method, TypeDecl, iter_types

_MAX_RESULTS = 16
_MAX_DEPTH = 6


def _strip(name: str) -> str:
    """Drop generic arguments and array/varargs suffixes: `List<A>[]` -> `List`."""
    out, depth = [], 0
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out).replace("[]", "").replace("...", "").strip()


def _dotted(e: dict | None) -> str | None:
    """`a.b.C` for a chain of name/field expressions, else None."""
    if not isinstance(e, dict):
        return None
    if e.get("k") == "name":
        return e["id"]
    if e.get("k") == "field":
        base = _dotted(e.get("obj"))
        return f"{base}.{e['name']}" if base else None
    return None


def _arity_ok(m: Method, n: int) -> bool:
    if len(m.params) == n:
        return True
    return bool(m.params) and m.params[-1].varargs and n >= len(m.params) - 1


def _declare(out: dict[str, str | None], name: str, ty: str | None) -> None:
    """Record a variable; a name declared twice with different types is unknown."""
    if not name:
        return
    out[name] = ty if name not in out or out[name] == ty else None


def _walk_locals(node, out: dict[str, str | None]) -> None:
    """Collect variables declared in a method body, not descending into lambdas
    or anonymous classes (those have their own scope)."""
    if isinstance(node, dict):
        k = node.get("k")
        if k in ("lambda", "local_class"):
            return
        if k == "local" and "name" in node:
            ty = node.get("type") or ""
            init = node.get("init")
            if ty == "var":
                ty = (init["type"] if isinstance(init, dict) and init.get("k") == "new"
                      and not init.get("anon") else None)
            _declare(out, node["name"], ty)
        elif k == "foreach" and "name" in node:
            ty = node.get("type")
            _declare(out, node["name"], None if ty == "var" else ty)
        elif k == "instanceof":
            for pair in node.get("binds") or []:
                if len(pair) == 2:
                    _declare(out, pair[1], pair[0])
        elif k is None and "types" in node and "name" in node:
            types = node["types"]
            _declare(out, node["name"], types[0] if len(types) == 1 else None)
        for key, v in node.items():
            if key != "anon" and isinstance(v, (dict, list)):
                _walk_locals(v, out)
    elif isinstance(node, list):
        for v in node:
            _walk_locals(v, out)


class Index:
    def __init__(self, files: list[FileIR]) -> None:
        self.files = files
        self._by_path = {f.path: f for f in files}
        self._qualified: dict[str, TypeDecl] = {}
        self._file_of: dict[int, FileIR] = {}
        self._all: list[TypeDecl] = []
        for f in files:
            for t in iter_types(f):
                self._qualified.setdefault(t.qualified, t)
                self._file_of[id(t)] = f
                self._all.append(t)
        self._supers: dict[int, list[TypeDecl]] = {}
        self._impls: dict[int, list[TypeDecl]] | None = None

    # -- types ---------------------------------------------------------

    def file_of(self, t: TypeDecl) -> FileIR:
        f = self._file_of.get(id(t))
        return f if f is not None else self._by_path[t.file]

    def resolve_type(self, name: str, f: FileIR) -> TypeDecl | None:
        name = _strip(name)
        if not name:
            return None
        if "." in name:
            hit = self._qualified.get(name)
            if hit is not None:
                return hit
            head, _, rest = name.partition(".")
            outer = self.resolve_type(head, f)
            while outer is not None and rest:
                seg, _, rest = rest.partition(".")
                outer = self._qualified.get(f"{outer.qualified}.{seg}")
            return outer
        for t in iter_types(f):
            if t.name == name:
                return t
        for imp in f.imports:
            if not imp.endswith(".*") and imp.rsplit(".", 1)[-1] == name:
                return self._qualified.get(imp)  # an external import shadows the package
        hit = self._qualified.get(f"{f.package}.{name}" if f.package else name)
        if hit is not None:
            return hit
        for imp in f.imports:
            if imp.endswith(".*"):
                hit = self._qualified.get(f"{imp[:-1]}{name}")
                if hit is not None:
                    return hit
        return None

    def supertypes(self, t: TypeDecl) -> list[TypeDecl]:
        cached = self._supers.get(id(t))
        if cached is not None:
            return cached
        out: list[TypeDecl] = []
        seen = {id(t)}
        queue = [t]
        while queue:
            nxt = []
            for cur in queue:
                cf = self.file_of(cur)
                for n in list(cur.extends) + list(cur.implements):
                    s = self.resolve_type(n, cf)
                    if s is not None and id(s) not in seen:
                        seen.add(id(s))
                        out.append(s)
                        nxt.append(s)
            queue = nxt
        self._supers[id(t)] = out
        return out

    def implementations(self, t: TypeDecl) -> list[TypeDecl]:
        if self._impls is None:
            impls: dict[int, list[TypeDecl]] = {}
            for cand in self._all:
                for s in self.supertypes(cand):
                    impls.setdefault(id(s), []).append(cand)
            self._impls = impls
        return list(self._impls.get(id(t), []))

    # -- constants -----------------------------------------------------

    def string_values(self, expr: dict, f: FileIR, t: TypeDecl | None,
                      m: Method | None = None) -> list[str] | None:
        """Possible string values of `expr`, or None when any part is unresolvable.

        When `m` is given, a name that is a parameter or local of `m` is unknown."""
        shadow = self._scope_vars(t, m) if m is not None and t is not None else {}
        return self._sv(expr, f, t, 0, shadow, True)

    def _sv(self, e, f: FileIR, t: TypeDecl | None, depth: int,
            shadow: dict, top: bool) -> list[str] | None:
        if depth > _MAX_DEPTH or not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "lit":
            return [e["v"]] if e.get("t") == "str" else None
        if k == "bin":
            if e.get("op") != "+":
                return None
            left = self._sv(e["l"], f, t, depth, shadow, False)
            right = self._sv(e["r"], f, t, depth, shadow, False)
            if left is None or right is None or len(left) * len(right) > _MAX_RESULTS:
                return None
            return [a + b for a in left for b in right]
        if k == "array":
            if not top:
                return None  # an array is a value, not an alternative inside `+`
            out: list[str] = []
            for item in e.get("items", []):
                vals = self._sv(item, f, t, depth, shadow, False)
                if vals is None:
                    return None
                out.extend(vals)
            return out if len(out) <= _MAX_RESULTS else None
        if k == "name":
            if e["id"] in shadow:
                return None
            return self._sv_name(e["id"], f, t, depth, top)
        if k == "field":
            return self._sv_field(e, f, t, depth, top)
        return None

    def _eval_field(self, found, depth: int, top: bool) -> list[str] | None:
        if found is None:
            return None
        fld, owner = found
        if not {"static", "final"} <= fld.modifiers or fld.init is None:
            return None
        return self._sv(fld.init, self.file_of(owner), owner, depth + 1, {}, top)

    def _find_field(self, t: TypeDecl, name: str):
        for cand in [t] + self.supertypes(t):
            for fld in cand.fields:
                if fld.name == name:
                    return fld, cand
        return None

    def _enclosing(self, t: TypeDecl) -> list[TypeDecl]:
        out = [t]
        while out[-1].outer is not None:
            o = self._qualified.get(out[-1].outer)
            if o is None or o in out:
                break
            out.append(o)
        return out

    def _sv_name(self, ident: str, f: FileIR, t: TypeDecl | None, depth: int, top: bool):
        if t is not None:
            for scope in self._enclosing(t):
                found = self._find_field(scope, ident)
                if found is not None:
                    return self._eval_field(found, depth, top)
        for owner in self._static_import_types(ident, f):
            found = self._find_field(owner, ident)
            if found is not None:
                return self._eval_field(found, depth, top)
        return None

    def _static_import_types(self, member: str, f: FileIR) -> list[TypeDecl]:
        out = []
        for si in f.static_imports:
            head, _, last = si.rpartition(".")
            if last in (member, "*") and head:
                owner = self.resolve_type(head, f)
                if owner is not None:
                    out.append(owner)
        return out

    def _sv_field(self, e: dict, f: FileIR, t: TypeDecl | None, depth: int, top: bool):
        obj = e.get("obj")
        if isinstance(obj, dict) and obj.get("k") == "this":
            if t is None:
                return None
            return self._eval_field(self._find_field(t, e["name"]), depth, top)
        path = _dotted(obj)
        if path is None:
            return None
        owner = self.resolve_type(path, f)
        if owner is None:
            return None
        return self._eval_field(self._find_field(owner, e["name"]), depth, top)

    # -- annotations ---------------------------------------------------

    def annotation_names(self, a: Annotation, f: FileIR) -> set[str]:
        out = {a.name}
        seen: set[int] = set()
        stack = [(a.name, f)]
        while stack:
            name, cf = stack.pop()
            decl = self.resolve_type(name, cf)
            if decl is None or decl.kind != "annotation" or id(decl) in seen:
                continue
            seen.add(id(decl))
            df = self.file_of(decl)
            for ann in decl.annotations:
                out.add(ann.name)
                stack.append((ann.name, df))
        return out

    # -- calls ---------------------------------------------------------

    def _methods_named(self, t: TypeDecl, name: str, n: int, bodies_only: bool = False):
        return [(t, m) for m in t.methods
                if m.name == name and not m.is_constructor and not m.name.startswith("lambda$")
                and _arity_ok(m, n) and (m.body is not None or not bodies_only)]

    def _scope_vars(self, t: TypeDecl, m: Method) -> dict[str, str | None]:
        """Locals and params visible in `m`; a lambda also sees its enclosing method's."""
        out: dict[str, str | None] = {}
        if m.name.startswith("lambda$"):
            for cand in t.methods:
                if (not cand.name.startswith("lambda$")
                        and cand.start_line <= m.start_line <= cand.end_line):
                    out.update(self._scope_vars(t, cand))
                    break
        for p in m.params:
            _declare(out, p.name, p.type)
        _walk_locals(m.body or [], out)
        return out

    def _declared_type(self, name: str, f: FileIR, t: TypeDecl,
                       m: Method) -> tuple[bool, str | None, FileIR]:
        """(known, type text, file to resolve it in) for a local, param, then field."""
        scope = self._scope_vars(t, m)
        if name in scope:
            return True, scope[name], f
        for encl in self._enclosing(t):
            found = self._find_field(encl, name)
            if found is not None:
                return True, found[0].type, self.file_of(found[1])
        return False, None, f

    def _targets(self, owner: TypeDecl, name: str, n: int):
        if owner.kind == "interface" or "abstract" in owner.modifiers:
            out = []
            for impl in self.implementations(owner):
                if impl.kind == "interface" or "abstract" in impl.modifiers:
                    continue
                hit = self._methods_named(impl, name, n)
                if not hit:
                    for s in self.supertypes(impl):
                        hit = self._methods_named(s, name, n, bodies_only=True)
                        if hit:
                            break
                out.extend(hit)
            if out:
                return out
        hit = self._methods_named(owner, name, n)
        if hit:
            return hit
        for s in self.supertypes(owner):
            hit = self._methods_named(s, name, n)
            if hit:
                return hit
        return []

    def resolve_call(self, f: FileIR, t: TypeDecl, m: Method, call: dict) -> list[tuple[TypeDecl, Method]]:
        out: list[tuple[TypeDecl, Method]] = []
        seen: set[tuple[int, int]] = set()
        for owner, meth in self._resolve_call(f, t, m, call):
            if (id(owner), id(meth)) not in seen:
                seen.add((id(owner), id(meth)))
                out.append((owner, meth))
        return out

    def _resolve_call(self, f: FileIR, t: TypeDecl, m: Method, call: dict) -> list[tuple[TypeDecl, Method]]:
        name = call.get("name")
        n = len(call.get("args") or [])
        obj = call.get("obj")
        if not name:
            return []
        if obj is None or (isinstance(obj, dict) and obj.get("k") == "this"):
            for scope in self._enclosing(t):
                hit = self._methods_named(scope, name, n)
                if not hit:
                    hit = [x for s in self.supertypes(scope)
                           for x in self._methods_named(s, name, n)]
                if hit:
                    return hit
            if obj is None:
                for owner in self._static_import_types(name, f):
                    hit = self._targets(owner, name, n)
                    if hit:
                        return hit
            return []
        if isinstance(obj, dict) and obj.get("k") == "super":
            return [x for s in self.supertypes(t) for x in self._methods_named(s, name, n)]
        owner = self._receiver_type(obj, f, t, m)
        return self._targets(owner, name, n) if owner is not None else []

    def _receiver_type(self, obj: dict, f: FileIR, t: TypeDecl, m: Method) -> TypeDecl | None:
        k = obj.get("k")
        if k == "new":
            return None if obj.get("anon") else self.resolve_type(obj["type"], f)
        if k == "name":
            known, ty, tf = self._declared_type(obj["id"], f, t, m)
            if known:
                return self.resolve_type(ty, tf) if ty else None
            return self.resolve_type(obj["id"], f)
        if k == "field":
            base = obj.get("obj")
            if isinstance(base, dict) and base.get("k") == "this":
                found = self._find_field(t, obj["name"])
                return (self.resolve_type(found[0].type, self.file_of(found[1]))
                        if found else None)
            path = _dotted(obj)
            if path is None:
                return None
            return self.resolve_type(path, f)
        return None
