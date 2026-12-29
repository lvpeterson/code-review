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


def _local_type(node: dict) -> str | None:
    ty = node.get("type") or ""
    if ty == "var":
        init = node.get("init")
        return (init["type"] if isinstance(init, dict) and init.get("k") == "new"
                and not init.get("anon") else None)
    return ty


def _collect_block(node, out: dict[str, str | None]) -> None:
    """Variables declared below the top level of a body (nested blocks, loops, catch
    params, foreach vars, instanceof binds). Lambdas and local classes have own scopes.
    No recursion: a long expression nests thousands of nodes deep."""
    stack = [node]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(reversed(node))
            continue
        if not isinstance(node, dict):
            continue
        k = node.get("k")
        if k in ("lambda", "local_class"):
            continue
        if k == "local" and "name" in node:
            _declare(out, node["name"], _local_type(node))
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
        stack.extend(reversed([v for key, v in node.items()
                               if key != "anon" and isinstance(v, (dict, list))]))


def _own_vars(m: Method) -> dict[str, str | None]:
    """Params and locals of `m` (not of enclosing scopes). A name declared only in a
    nested block, or at top level with a different type, is unknown (None)."""
    top: dict[str, str | None] = {}
    for p in m.params:
        _declare(top, p.name, p.type)
    block: dict[str, str | None] = {}
    for st in m.body or []:
        if isinstance(st, dict) and st.get("k") == "local" and "name" in st:
            _declare(top, st["name"], _local_type(st))
            _collect_block(st.get("init"), block)
        else:
            _collect_block(st, block)
    out = dict(top)
    for name, ty in block.items():
        if name not in top or top[name] != ty or ty is None:
            out[name] = None
    return out


def _find_anon_and_lambdas(body, t: TypeDecl, cur: Method, by_name: dict,
                           lam_parent: dict, class_encl: dict) -> None:
    """Map each lambda, anonymous class and local class to the method whose body holds it.
    No recursion: a long expression nests thousands of nodes deep."""
    stack = [(body, cur)]
    while stack:
        node, cur = stack.pop()
        if isinstance(node, list):
            stack.extend((v, cur) for v in reversed(node))
            continue
        if not isinstance(node, dict):
            continue
        k = node.get("k")
        if k == "lambda":
            lam = by_name.get(node.get("method"))
            if lam is not None:
                lam_parent[(id(t), lam.name)] = cur
                stack.append((node.get("body"), lam))
            continue
        if k == "local_class":
            _note_class(class_encl, f"{t.qualified}.{node.get('type')}", (t, cur))
        if k == "new" and node.get("anon"):
            _note_class(class_encl, node["anon"], (t, cur))
        stack.extend((v, cur) for key, v in reversed(node.items())
                     if key != "anon" and isinstance(v, (dict, list)))


def _note_class(class_encl: dict, qualified: str, owner) -> None:
    prev = class_encl.get(qualified, owner)
    same = prev is not None and prev[0] is owner[0] and prev[1] is owner[1]
    class_encl[qualified] = owner if same else None  # None: ambiguous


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
        self._encl: tuple[dict, dict] | None = None
        self._encl_failed = False
        self._vars: dict[tuple[int, int], dict[str, str | None]] = {}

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
        return self._sv(expr, f, t, 0, m, True)

    def _sv(self, e, f: FileIR, t: TypeDecl | None, depth: int,
            m: Method | None, top: bool) -> list[str] | None:
        if depth > _MAX_DEPTH or not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "lit":
            return [e["v"]] if e.get("t") == "str" else None
        if k == "bin":      # operands left to right, without recursion over a long chain
            out = [""]
            stack = [e]
            while stack:
                n = stack.pop()
                if isinstance(n, dict) and n.get("k") == "bin":
                    if n.get("op") != "+":
                        return None
                    stack += [n["r"], n["l"]]
                    continue
                vals = self._sv(n, f, t, depth, m, False)
                if vals is None or len(out) * len(vals) > _MAX_RESULTS:
                    return None
                out = [a + b for a in out for b in vals]
            return out
        if k == "array":
            if not top:
                return None  # an array is a value, not an alternative inside `+`
            out: list[str] = []
            for item in e.get("items", []):
                vals = self._sv(item, f, t, depth, m, False)
                if vals is None:
                    return None
                out.extend(vals)
            return out if len(out) <= _MAX_RESULTS else None
        if k == "name":
            if m is not None and t is not None and self._lookup_var(e["id"], f, t, m)[0] == "local":
                return None
            return self._sv_name(e["id"], f, t, depth, top)
        if k == "field":
            return self._sv_field(e, f, t, depth, top)
        return None

    def _eval_field(self, found, depth: int, top: bool) -> list[str] | None:
        if found is None:
            return None
        fld, owner = found
        if fld.partial or not {"static", "final"} <= fld.modifiers or fld.init is None:
            return None
        return self._sv(fld.init, self.file_of(owner), owner, depth + 1, None, top)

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
                and m.synthetic != "element"
                and _arity_ok(m, n) and (m.body is not None or not bodies_only)]

    def _enclosing_maps(self) -> tuple[dict, dict]:
        if self._encl is None:
            lam_parent: dict = {}
            class_encl: dict = {}
            try:
                for t in self._all:
                    by_name = {x.name: x for x in t.methods if x.name.startswith("lambda$")}
                    for root in t.methods:
                        if not root.name.startswith("lambda$"):
                            _find_anon_and_lambdas(root.body, t, root, by_name, lam_parent, class_encl)
            except Exception:  # noqa: BLE001 -- fail once, not on every lookup
                lam_parent, class_encl = {}, {}
                self._encl_failed = True
            self._encl = (lam_parent, class_encl)
        return self._encl

    def _scope_vars(self, t: TypeDecl, m: Method) -> dict[str, str | None]:
        """Locals and params visible in `m`; a lambda also sees its enclosing method's."""
        cached = self._vars.get((id(t), id(m)))
        if cached is not None:
            return cached
        out: dict[str, str | None] = {}
        if m.name.startswith("lambda$"):
            parent = self._enclosing_maps()[0].get((id(t), m.name))
            if parent is not None:
                out.update(self._scope_vars(t, parent))
        out.update(_own_vars(m))
        self._vars[(id(t), id(m))] = out
        return out

    def _lookup_var(self, name: str, f: FileIR, t: TypeDecl,
                    m: Method | None) -> tuple[str | None, str | None, FileIR]:
        """(kind, type text, file to resolve it in); kind is "local", "field" or None.

        Order: the method's scope, the class's fields (with supertypes), then for a local or
        anonymous class the enclosing method's scope, then the outer class's fields."""
        class_encl = self._enclosing_maps()[1]
        seen: set[int] = set()
        while t is not None and id(t) not in seen:
            seen.add(id(t))
            if m is not None:
                scope = self._scope_vars(t, m)
                if name in scope:
                    return "local", scope[name], self.file_of(t)
            found = self._find_field(t, name)
            if found is not None:
                return "field", found[0].type, self.file_of(found[1])
            m = None
            if t.qualified in class_encl:
                enc = class_encl[t.qualified]
                if enc is None:
                    return "local", None, self.file_of(t)  # ambiguous local class
                t, m = enc
                continue
            if self._encl_failed and t.outer:
                # Without the maps a nested class may capture a local: unknown, not an outer field.
                return "local", None, self.file_of(t)
            t = self._qualified.get(t.outer) if t.outer else None
        return None, None, f

    def _inherited(self, supers: list[TypeDecl], name: str, n: int):
        """Candidates among `supers` (nearest first) for an unqualified or `super.` call. A class wins
        over an interface, as in Java; interface declarations are used only when no body exists."""
        for s in supers:
            if s.kind != "interface":
                hit = self._methods_named(s, name, n)
                if hit:
                    return hit
        interfaces = [s for s in supers if s.kind == "interface"]
        for s in interfaces:
            hit = self._methods_named(s, name, n, bodies_only=True)
            if hit:
                return hit
        return [x for s in interfaces for x in self._methods_named(s, name, n)]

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
                if not hit or (scope.kind == "interface" and all(x.body is None for _, x in hit)):
                    inherited = self._inherited(self.supertypes(scope), name, n)
                    if not hit or any(x.body is not None for _, x in inherited):
                        hit = inherited
                if hit:
                    return hit
            if obj is None:
                for owner in self._static_import_types(name, f):
                    hit = self._targets(owner, name, n)
                    if hit:
                        return hit
            return []
        if isinstance(obj, dict) and obj.get("k") == "super":
            return self._inherited(self.supertypes(t), name, n)
        owner = self._receiver_type(obj, f, t, m)
        return self._targets(owner, name, n) if owner is not None else []

    def _receiver_type(self, obj: dict, f: FileIR, t: TypeDecl, m: Method) -> TypeDecl | None:
        k = obj.get("k")
        if k == "new":
            return None if obj.get("anon") else self.resolve_type(obj["type"], f)
        if k == "name":
            kind, ty, tf = self._lookup_var(obj["id"], f, t, m)
            if kind:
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
