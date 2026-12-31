"""Value origins across files: where does an expression's value come from?

`origins` follows names to their declarations, imports (ESM and `require`) to the
target file's export, `module.exports` / `exports.x` assignments, member access
on modules and object literals, calls of first-party functions to their `return`
expressions, and `.bind(...)` to its receiver. Anything it cannot follow is an
`unknown` origin with a reason; callers must never read unknown as safe.

The two frontends differ in the syms they put on imported names (the helper
leaves first-party namespace and require bindings null, tree-sitter points them
at the export declaration), so a name bound by an Import record always resolves
through that record.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from core.fsutil import names_other_root
from checks.jsengine import classes, exportwrites, objuse
from checks.jsengine.exprs import chain, default_values, hidden_writes, is_null, is_undefined, pattern_names, shadowed
from checks.jsengine.ir import FileIR, FunctionIR, _walk

MAX_DEPTH = 12
_CREATE_MIDDLEWARE = "npm:hono/factory#createMiddleware"  # hands its argument back as the middleware
_INLINE = ("inline",)  # holder of `new C().m`: nothing else has the instance
_FROM_PROP = ("prop",)  # holder of a `method` made by calling a property read from a library instance


@dataclass(frozen=True)
class Origin:
    kind: str  # npm | call | new | func | class | obj | module | param | method | prop | unknown
    key: str
    file: str = ""
    line: int = 0
    # `method`: the result of calling method `key` on a library instance or param `base`
    # (`new Hono().basePath('/x')`); `arg` is the first argument when a string literal.
    # `prop`: property `key` (dotted when nested) read from the library instance `base`, never proof
    base: "Origin | None" = None
    arg: str = ""
    site: dict | None = field(default=None, compare=False)  # the call or `new` expr
    # `obj`: what holds the object literal (see objuse.py); a member read from an object that may be
    # changed after it is created is unknown
    holder: tuple | None = field(default=None, compare=False)
    # the column of `site`, so that two made on one line are not one; None without a column
    col: int | None = field(default=None, init=False)

    def __post_init__(self):
        object.__setattr__(self, "col", (self.site or {}).get("col"))


def object_identity(origin: Origin) -> str:
    """Stable id for an app/router instance."""
    if origin.kind == "method" and origin.base is not None:
        return f"{object_identity(origin.base)}>{origin.file}:{origin.line}:{origin.key}({origin.arg})"
    return f"{origin.file}:{origin.line}:{origin.key}"


# -- sym and statement helpers ------------------------------------------------

def _parse_sym(sym: str | None):
    """('npm', spec, export) | ('src', rel, name, line) | None."""
    if not sym:
        return None
    if sym.startswith("npm:"):
        spec, _, exp = sym[4:].rpartition("#")
        return ("npm", spec, exp)
    head, _, line = sym.rpartition("@")
    rel, _, name = head.rpartition("#")
    if not rel or not line.isdigit():
        return None
    return ("src", rel, name, int(line))


def _stmts(body):
    """Statements in body, in order, going into compound statements but not into functions. A stack,
    not recursion: source can nest deeper than the recursion limit."""
    stack = list(reversed(body or []))
    while stack:
        s = stack.pop()
        yield s
        k = s.get("k")
        if k == "if":
            inner = (s.get("then"), s.get("else"))
        elif k in ("loop", "block"):
            inner = (s.get("body"),)
        elif k == "switch":
            inner = tuple(c.get("body") for c in s.get("cases") or [])
        elif k == "try":
            inner = (s.get("body"), s.get("catch"), s.get("finally"))
        else:
            continue
        stack.extend(reversed([x for part in inner for x in part or []]))


def _pattern_names(p, path=()):
    """(name expr, key path) for each binding in a destructuring pattern; a None in
    the path means the position cannot be named (array item, rest, computed key)."""
    for name, keys, _ in pattern_names(p, path):
        yield name, keys


def _is_module_exports(e) -> bool:
    return (e.get("k") == "member" and e.get("prop") == "exports"
            and e["obj"].get("k") == "name" and e["obj"].get("id") == "module")


def _is_exports_obj(e) -> bool:
    return (e.get("k") == "name" and e.get("id") == "exports") or _is_module_exports(e)


class _Index:
    """Declarations and assignments of one file, keyed for sym lookup."""

    def __init__(self, f: FileIR):
        self.vars: dict[tuple[str, int], tuple] = {}  # (name, line) -> (fn, stmt, path)
        self.assigns: dict[tuple[str, int], list] = {}  # (name, line) -> [(fn, value)]
        self.params: dict[str, list] = {}  # name -> [fn]
        # declarations written by something other than a plain statement `x = v`
        self.opaque_writes: set[tuple[str, int]] = set()
        for fn in f.functions:
            self._scan_writes(fn.body)
            for p in fn.params:
                self._scan_writes(list(default_values(p.pattern)))
            for p in fn.params:
                if p.name:
                    self.params.setdefault(p.name, []).append(fn)
                for n, _ in _pattern_names(p.pattern):
                    self.params.setdefault(n["id"], []).append(fn)
            for s in _stmts(fn.body):
                k = s.get("k")
                if k == "var":
                    if s.get("name") and s.get("sym"):
                        ps = _parse_sym(s["sym"])
                        if ps and ps[0] == "src":
                            self.vars.setdefault((ps[2], ps[3]), (fn, s, ()))
                    for n, path in _pattern_names(s.get("pattern")):
                        ps = _parse_sym(n.get("sym"))
                        if ps and ps[0] == "src":
                            self.vars.setdefault((ps[2], ps[3]), (fn, s, path))
                elif k == "assign" and s.get("op") == "=" and s["target"].get("k") == "name":
                    ps = _parse_sym(s["target"].get("sym"))
                    if ps and ps[0] == "src":
                        self.assigns.setdefault((ps[2], ps[3]), []).append((fn, s["value"]))
        for c in f.classes:
            self._scan_writes([{"k": "field", "init": x.get("init")} for x in c.fields])
            self._scan_writes([c.extends])

    def _scan_writes(self, body: list) -> None:
        for d in _walk(body):
            k = d.get("k")
            if k not in ("assign", "assignx"):
                continue
            tgt = d.get("target")
            if not isinstance(tgt, dict):
                continue
            if k == "assign" and d.get("op") == "=" and tgt.get("k") == "name":
                continue  # statement-level `x = v` is followed through `assigns`
            if tgt.get("k") == "name":
                names = [tgt]
            else:
                names = [n for n, _ in _pattern_names(tgt)]
            for n in names:
                ps = _parse_sym(n.get("sym"))
                if ps and ps[0] == "src":
                    self.opaque_writes.add((ps[2], ps[3]))


class _Ctx:
    def __init__(self, model):
        self.model = model
        self.active: set = set()
        # IR is immutable after prepare, so per-file indexes live as long as the model.
        self._index: dict[str, _Index] = model.cache.setdefault("jsbind_index", {})

    def index(self, rel: str) -> _Index:
        if rel not in self._index:
            self._index[rel] = _Index(self.model.ir[rel])
        return self._index[rel]


def _held(items, holder, value):
    """Tag object literals that nothing else holds (`exports.x = {...}`), and the instance that the
    value `new C()` makes, with `holder`."""
    return [(replace(o, holder=holder) if o.holder is None
             and (o.kind == "obj" or o.kind == "new" and o.site is value) else o, p) for o, p in items]


def _called(key: str) -> str:
    """The symbol that is called or constructed: a namespace import that is, is the default export."""
    return key[:-1] + "default" if key.startswith("npm:") and key.endswith("#*") else key


def _unk(reason: str, file: str, line: int):
    return [(Origin("unknown", reason, file, line), None)]


def _dedupe(items):
    seen, out = set(), []
    for o, payload in items:
        if o not in seen:
            seen.add(o)
            out.append((o, payload))
    return out


# -- evaluation -----------------------------------------------------------------

def _eval(e, rel: str, fn, ctx: _Ctx, depth: int):
    """[(Origin, payload)]; payload is the object-literal expr for `obj` origins."""
    line = e.get("line", 0) if isinstance(e, dict) else 0
    if depth > MAX_DEPTH:
        return _unk("depth limit reached", rel, line)
    d = depth + 1
    k = e.get("k")
    if k == "name":
        return _eval_name(e, rel, fn, ctx, d)
    if k == "member":
        return _eval_member(e, rel, fn, ctx, d)
    if k == "call":
        return _eval_call(e, rel, fn, ctx, d)
    if k == "new":
        out = []
        for o, _ in _eval(e["callee"], rel, fn, ctx, d):
            if o.kind in ("npm", "class", "func"):
                out.append((Origin("new", _called(o.key), rel, line, site=e), None))
            else:
                out.append((o, None))
        return _dedupe(out)
    if k == "cond":
        return _dedupe(_eval(e["then"], rel, fn, ctx, d) + _eval(e["else"], rel, fn, ctx, d))
    if k == "bin" and e.get("op") in ("||", "??", "&&"):
        return _dedupe(_eval(e["l"], rel, fn, ctx, d) + _eval(e["r"], rel, fn, ctx, d))
    if k == "await":
        return _eval(e["e"], rel, fn, ctx, d)
    if k == "assignx":
        return _eval(e["value"], rel, fn, ctx, d)
    if k == "seq" and e.get("items"):
        return _eval(e["items"][-1], rel, fn, ctx, d)
    if k == "func":
        f = ctx.model.ir[rel].function(e.get("ref"))
        return [(Origin("func", e.get("ref", ""), rel, f.line if f else line), None)]
    if k == "obj":
        # with the column: two literals on one line are not one object
        return [(Origin("obj", f"{rel}#{line}:{e.get('col', 0)}", rel, line), e)]
    if k == "class":
        ref = e.get("ref", "")
        found = [c for c in ctx.model.ir[rel].classes if c.name == ref or ref == f"<anon>@{c.line}"]
        if len(found) > 1:  # two classes of one name: only the line tells them apart
            found = [c for c in found if c.line == line]
            if len(found) != 1:
                return _unk(f"two classes are named {ref}", rel, line)
        for c in found:
            return [(Origin("class", c.sym or f"{rel}#{ref}", rel, c.line), None)]
        return [(Origin("class", f"{rel}#{ref}", rel, line), None)]
    return _unk(f"{k} expression", rel, line)


def _find_imports(f: FileIR, local: str) -> list:
    """[(Import, imported)] that may bind `local`: the first one, and with it every other file that the
    same import stands for when the tsconfigs that share `f` disagree about its alias."""
    for imp in f.imports:
        for n in imp.names:
            if n.get("local") == local:
                return [(i, n.get("imported", "default")) for i in same_import(f, imp)]
    return []


def same_import(f: FileIR, imp) -> list:
    """The records of `f` made from the import statement of `imp`, one per file it may stand for."""
    return [i for i in f.imports if i.spec == imp.spec and i.line == imp.line and i.names == imp.names]


def _from_imports(hits, file, line, ctx, depth):
    return _dedupe([x for imp, imported in hits for x in _from_import(imp, imported, file, line, ctx, depth)])


def _eval_name(e, rel, fn, ctx, depth):
    ident, line = e.get("id", ""), e.get("line", 0)
    if ident == "exports":
        return [(Origin("module", rel, rel, line), None)]
    ps = _parse_sym(e.get("sym"))
    f = ctx.model.ir[rel]
    if ps and ps[0] == "src" and ps[1] == rel:
        r = _eval_decl(ps, ctx, depth)
        if r is not None:
            return r
        hits = _find_imports(f, ident)
        if hits:
            return _from_imports(hits, rel, line, ctx, depth)
        return _unk(f"declaration {e['sym']} not found", rel, line)
    hits = _find_imports(f, ident)
    if hits:
        return _from_imports(hits, rel, line, ctx, depth)
    if ps and ps[0] == "npm":
        return [(Origin("npm", e["sym"], rel, line), None)]
    if ps:
        r = _eval_decl(ps, ctx, depth)
        return r if r is not None else _unk(f"declaration {e['sym']} not found", rel, line)
    return _unk(f"unresolved name {ident}", rel, line)


def _eval_decl(ps, ctx, depth):
    """Origins of the declaration `ps` = ('src', rel, name, line); None when not found."""
    _, drel, name, dline = ps
    if drel not in ctx.model.ir:
        return None
    idx = ctx.index(drel)
    key = ("decl", drel, name, dline)
    rec = idx.vars.get((name, dline))
    if rec is not None:
        if key in ctx.active:
            return _unk("cycle", drel, dline)
        ctx.active.add(key)
        try:
            dfn, stmt, path = rec
            if hidden_writes(ctx.model, drel):
                return _unk(f"{drel} is nested too deeply to read, so {name} may be changed", drel, dline)
            reassigned = (name, dline) in idx.opaque_writes
            if reassigned:
                return _unk("reassigned by an expression the engine cannot follow", drel, dline)
            if path:
                if None in path:
                    return _unk("destructuring pattern", drel, dline)
                if stmt.get("init") is None:
                    return _unk("no initializer", drel, dline)
                cur = _eval(stmt["init"], drel, dfn, ctx, depth)
                for prop in path:
                    cur = _dedupe([x for o, p in cur
                                   for x in _member_of(o, p, prop, drel, dline, ctx, depth)])
                return cur
            out = []
            if stmt.get("init") is not None:
                out += _eval(stmt["init"], drel, dfn, ctx, depth)
            for afn, val in idx.assigns.get((name, dline), []):
                out += _eval(val, drel, afn, ctx, depth)
            made = stmt.get("init")
            while isinstance(made, dict) and made.get("k") == "await":
                made = made.get("e")
            out = _held(out, ("var", drel, name, dline), made)
            return _dedupe(out) if out else _unk("no initializer", drel, dline)
        finally:
            ctx.active.discard(key)
    cands = [f for f in idx.params.get(name, []) if f.line <= dline <= (f.end_line or f.line)]
    if cands:
        f = max(cands, key=lambda x: x.line)
        return [(Origin("param", f"{f.id}:{name}", drel, f.line), None)]
    return None


def _from_import(imp, imported, file, line, ctx, depth):
    if imp.resolved is None:
        if imp.spec.startswith((".", "/")):
            return _unk(f"import {imp.spec} not resolved", file, line)
        return [(Origin("npm", f"npm:{imp.spec}#{imported}", file, line), None)]
    target = imp.resolved
    if target not in ctx.model.ir:
        return _unk(f"{target} not analysed", file, line)
    if imported == "*":
        return [(Origin("module", target, file, line), None)]
    found = _find_export(target, imported, ctx, depth)
    if found is not None:
        return found
    if imported == "default":  # require of the whole module, or an interop default import
        return [(Origin("module", target, file, line), None)]
    return _unk(f"export {imported} not found in {target}", file, line)


def _member_of(o, payload, prop, rel, line, ctx, depth):
    if prop is None:
        return _unk("computed member", rel, line)
    if o.kind == "prop":
        return [(Origin("prop", f"{o.key}.{prop}", rel, line, o.base), None)]
    if o.kind in ("call", "new") and o.key.startswith("npm:"):
        return [(Origin("prop", prop, rel, line, o), None)]
    if o.kind in ("class", "new") and classes.find_class(ctx.model, o):
        return _class_member(o, prop, rel, line, ctx, depth)
    if o.kind == "npm":
        spec, _, exp = o.key[4:].rpartition("#")
        new = prop if exp in ("default", "*") else f"{exp}.{prop}"
        return [(Origin("npm", f"npm:{spec}#{new}", rel, line), None)]
    if o.kind == "module":
        if o.key not in ctx.model.ir:
            return _unk(f"{o.key} not analysed", rel, line)
        found = _find_export(o.key, prop, ctx, depth)
        return found if found is not None else _unk(f"export {prop} not found in {o.key}", rel, line)
    if o.kind == "obj" and payload is not None:
        if exportwrites.member_rewritten(ctx.model, o.file, prop):
            return _unk(f"member {prop} is written more than once or open to change", rel, line)
        if o.holder is not None and objuse.changed(ctx.model, o.holder, _function_members(payload, o.file, ctx)):
            return _unk("the object is changed after it is created or handed to other code", rel, line)
        return _obj_member(payload, o.file, prop, rel, line, ctx, depth)
    if o.kind == "unknown":
        return [(o, None)]
    return _unk(f"member {prop} of {o.kind}", rel, line)


# (Origin) -> is it an app or router of a framework? Added by the route modules; the one kind of value
# that is read from a `this.<name> =` of a constructor.
CREATIONS: list = []


def _creations(model):
    """`made` for `classes.member`: is the value directly the creation of an app or a router?"""
    def made(rel, fn, value) -> bool:
        active = model.cache.setdefault("js_ctor_values", set())
        if id(value) in active:
            return False
        active.add(id(value))
        try:
            found = origins(model, rel, value, fn)
        finally:
            active.discard(id(value))
        return bool(found) and all(o.site is value and any(is_one(o) for is_one in CREATIONS) for o in found)

    return made


def _class_member(o, prop, rel, line, ctx, depth):
    """A member of a first-party class, or of an instance of one."""
    if o.kind == "new":
        if o.holder is None:
            return _unk(f"the instance is not held where its uses can be checked, so {prop} may be changed", rel, line)
        if o.holder != _INLINE and objuse.changed(ctx.model, o.holder):
            return _unk("the instance is changed after it is created or handed to other code", rel, line)
    crel, cls = classes.find_class(ctx.model, o)
    found = classes.member(ctx.model, crel, cls, prop, o.kind == "class", _creations(ctx.model))
    return _member_found(found, prop, rel, line, ctx, depth)


def _member_found(found, prop, rel, line, ctx, depth):
    """Origins of what `classes.member` returned."""
    if found[0] == "unknown":
        return _unk(found[1], rel, line)
    kind, frel, value = found
    if kind == "method":
        return [(Origin("func", value.id, frel, value.line), None)]
    key = ("field", frel, id(value))
    if key in ctx.active:
        return _unk("cycle", rel, line)
    ctx.active.add(key)
    try:
        out = _eval(value, frel, ctx.model.ir[frel].function(ctx.model.ir[frel].top), ctx, depth + 1)
    finally:
        ctx.active.discard(key)
    # "made" is an app or router, whose uses are what the route modules read
    if kind != "made" and any(o.kind in ("obj", "new") and o.holder is None for o, _ in out):
        return _unk(f"the object in the field {prop} may be changed", rel, line)
    return out


def _own_class(model, rel, fn):
    """The class whose method `fn` is, or None."""
    if fn is None or fn.class_ is None:
        return None
    return next((c for c in model.ir[rel].classes if fn.id in c.methods), None)


def _function_members(obj, orel, ctx):
    """(prop) -> is that member of the object literal a function, or a name of one?"""
    def is_function(prop):
        props = obj.get("props") or []
        values = [p["value"] for p in props if p.get("key") == prop and p.get("computed") is None]
        if prop is None or not values or any(p.get("spread") for p in props):
            return False
        found = _eval(values[-1], orel, None, ctx, 0)
        return bool(found) and all(o.kind == "func" for o, _ in found)

    return is_function


def _obj_member(obj, orel, prop, rel, line, ctx, depth):
    out, found = [], False
    if shadowed(obj.get("props"), prop):
        return _unk(f"member {prop} may be replaced by a later computed key or spread", rel, line)
    for pr in obj.get("props") or []:
        computed = pr.get("computed")
        literal = computed.get("v") if isinstance(computed, dict) and computed.get("k") == "str" else None
        if pr.get("spread"):
            for o, p in _eval(pr["value"], orel, None, ctx, depth):
                out += _member_of(o, p, prop, rel, line, ctx, depth)
                found = True
        elif (literal if computed is not None else pr.get("key")) == prop:
            out = _eval(pr["value"], orel, None, ctx, depth)  # last definition wins
            found = True
    return _dedupe(out) if found else _unk(f"property {prop} not found", rel, line)


def _prop_name(e):
    if e.get("prop") is not None:
        return e["prop"]
    c = e.get("computed")
    if isinstance(c, dict) and c.get("k") == "str":
        return c.get("v")
    return None


def _arrow_member(rel, fn, prop, line, ctx, depth):
    """`this.<prop>` in an arrow function: `this` is that of the method or constructor it is written
    in, through arrow functions only. Read only when the member is the creation of an app or a router,
    so that nothing else (a guard, a secret) gets a value this way; None otherwise."""
    from checks.jsengine.once import _parents  # once imports this module

    model = ctx.model
    seen: set = set()
    while fn is not None and fn.arrow is True and fn.id not in seen:
        seen.add(fn.id)
        fn = _parents(model, rel).get(fn.id, (None,))[0]
    cls = _own_class(model, rel, fn)
    if cls is None:
        return None
    creations = _creations(model)
    found = classes.this_member(model, rel, cls, prop, fn, creations)
    if found[0] == "field":
        frel, value = found[1:]
        top = model.ir[frel].function(model.ir[frel].top)
        if value.get("k") not in ("call", "new") or not creations(frel, top, value):
            return None
    elif found[0] != "made":
        return None
    return _member_found(found, prop, rel, line, ctx, depth)


def _eval_member(e, rel, fn, ctx, depth):
    line = e.get("line", 0)
    if _is_module_exports(e):
        return [(Origin("module", rel, rel, line), None)]
    prop = _prop_name(e)
    out = []
    owner = e.get("obj") or {}
    if owner.get("k") == "name" and owner.get("id") == "this":
        cls = _own_class(ctx.model, rel, fn)
        if cls is not None and prop is not None:
            found = classes.this_member(ctx.model, rel, cls, prop, fn, _creations(ctx.model))
            return _member_found(found, prop, rel, line, ctx, depth)
        if prop is not None and fn is not None and fn.arrow is True:
            made = _arrow_member(rel, fn, prop, line, ctx, depth)
            if made is not None:
                return made
    found = _eval(owner, rel, fn, ctx, depth)
    if owner.get("k") == "new":
        found = [(replace(o, holder=_INLINE) if o.kind == "new" and o.site is owner else o, p) for o, p in found]
    for o, p in found:
        out += _member_of(o, p, prop, rel, line, ctx, depth)
    return _dedupe(out)


def _returns(fn: FunctionIR):
    return [s["e"] for s in _stmts(fn.body) if s.get("k") == "return" and s.get("e")]


def _eval_call(e, rel, fn, ctx, depth):
    line = e.get("line", 0)
    callee = e["callee"]
    if callee.get("k") == "name" and callee.get("id") == "require" and not callee.get("sym"):
        args = e.get("args") or []
        if args and args[0].get("k") == "str":
            return _eval_require(args[0]["v"], rel, line, ctx, depth)
    if callee.get("k") == "member" and _prop_name(callee) == "bind":
        return _eval_bind(e, callee["obj"], rel, fn, ctx, depth)
    out = []
    args = e.get("args") or []
    for o, _ in _callee_origins(e, callee, rel, fn, ctx, depth):
        if o.kind == "method":
            out.append((o, None))
        elif o.kind == "prop":
            arg = args[0].get("v", "") if args and args[0].get("k") == "str" else ""
            out.append((Origin("method", o.key, rel, line, o.base, str(arg), e, _FROM_PROP), None))
        elif o.kind == "npm" and o.key == _CREATE_MIDDLEWARE and len(args) == 1:
            out += _eval(args[0], rel, fn, ctx, depth)
        elif o.kind == "npm":
            out.append((Origin("call", _called(o.key), rel, line, site=e), None))
        elif o.kind == "func":
            out += _call_func(o, rel, line, ctx, depth)
        elif o.kind == "unknown":
            out.append((o, None))
        else:
            out += _unk(f"call of {o.kind}", rel, line)
    return _dedupe(out)


def _eval_bind(e, target, rel, fn, ctx, depth):
    """`target.bind(x)`. Arguments bound beyond the receiver may replace what the function checks, and
    a class method must keep the object it is a member of as its receiver."""
    args = e.get("args") or []
    line = e.get("line", 0)
    if len(args) > 1:
        return _unk("bound with arguments", rel, line)
    if args and args[0].get("k") == "spread":
        return _unk("bound with arguments", rel, line)
    out = _eval(target, rel, fn, ctx, depth)
    if _bind_replaced(ctx, out):
        return _unk("`.bind` is replaced on the function", rel, line)
    receiver = args[0] if args else None
    if receiver is None or is_null(receiver) or is_undefined(receiver):
        return out
    for o, _ in out:
        owner = ctx.model.ir[o.file].function(o.key) if o.kind == "func" else None
        if owner is None or owner.class_ is None:
            continue
        base, props = chain(receiver)
        of, of_props = chain((target.get("obj") if target.get("k") == "member" else None) or {})
        if not (base.get("k") == "name" == of.get("k") and base.get("id") == of.get("id")
                and base.get("sym") == of.get("sym") and props == of_props):
            return _unk("a method bound to another object", rel, line)
    return out


def _bind_writes(model) -> list:
    """[(file, function, expr)] for what the project gives a `bind` of its own."""
    found = model.cache.get("jsbind_writes")
    if found is None:
        found = model.cache["jsbind_writes"] = []
        for rel, f in model.ir.items():
            for g in f.functions:
                for d in _walk(g.body):
                    if d.get("k") in ("assign", "assignx"):
                        t = d.get("target") or {}
                        if t.get("k") == "member" and _prop_name(t) == "bind":
                            found.append((rel, g, t["obj"]))
                    elif d.get("k") == "call":
                        args = d.get("args") or []
                        base, props = chain(d.get("callee"))
                        if base and base.get("id") in ("Object", "Reflect") and len(args) > 1 and (
                                args[1].get("v") == "bind" or any(p.get("key") == "bind" for p in
                                                                 args[1].get("props") or [])):
                            found.append((rel, g, args[0]))
    return found


def _bind_replaced(ctx, targets) -> bool:
    keys = {o.key for o, _ in targets if o.kind == "func"}
    for rel, fn, owner in _bind_writes(ctx.model) if keys else []:
        if (chain(owner)[0] or {}).get("id") == "Function":
            return True
        if any(o.key in keys for o, _ in _eval(owner, rel, fn, ctx, 0)):
            return True
    return False


def _is_instance(o: Origin) -> bool:
    return (o.kind in ("new", "call") and o.key.startswith("npm:")) or o.kind in ("method", "param")


def _callee_origins(e, callee, rel, fn, ctx, depth):
    """Origins of a call's callee. A method called on a library instance yields a
    `method` origin (so chains like `new Hono().basePath(p)` keep their receiver);
    every other callee is evaluated as an expression."""
    prop = _prop_name(callee) if callee.get("k") == "member" else None
    if prop is None or _is_module_exports(callee) or (callee["obj"].get("k") == "name"
                                                      and callee["obj"].get("id") == "this"):
        return _eval(callee, rel, fn, ctx, depth)
    args = e.get("args") or []
    arg = args[0].get("v", "") if args and args[0].get("k") == "str" else ""
    out = []
    for o, p in _eval(callee["obj"], rel, fn, ctx, depth):
        if _is_instance(o):
            out.append((Origin("method", prop, rel, e.get("line", 0), o, str(arg), e), None))
        elif o.kind == "prop":
            out.append((Origin("method", f"{o.key}.{prop}", rel, e.get("line", 0), o.base, str(arg), e,
                               _FROM_PROP), None))
        else:
            out += _member_of(o, p, prop, rel, callee.get("line", 0), ctx, depth)
    return _dedupe(out)


def _call_func(o, rel, line, ctx, depth):
    target = ctx.model.ir.get(o.file)
    f = target.function(o.key) if target else None
    if f is None:
        return _unk(f"function {o.key} not found", rel, line)
    key = ("ret", o.key)
    if key in ctx.active:
        return _unk("cycle", rel, line)
    rets = _returns(f)
    if not rets:
        return _unk(f"function {o.key} has no return value", rel, line)
    ctx.active.add(key)
    try:
        out = []
        for r in rets:
            out += _eval(r, o.file, f, ctx, depth)
        return out
    finally:
        ctx.active.discard(key)


def _eval_require(spec, rel, line, ctx, depth):
    f = ctx.model.ir[rel]
    cands = [i for i in f.imports if i.spec == spec]
    imp = next((i for i in cands if i.line == line), cands[0] if cands else None)
    if imp is None:
        return _unk(f"require({spec}) not recorded", rel, line)
    return _from_imports([(i, "default") for i in same_import(f, imp)], rel, line, ctx, depth)


# -- exports --------------------------------------------------------------------

def _find_export(rel, name, ctx, depth):
    """Origins of `rel`'s export `name`; None when the file has no such export."""
    key = ("export", rel, name)
    if key in ctx.active:
        return _unk("cycle", rel, 0)
    if depth > MAX_DEPTH:
        return _unk("depth limit reached", rel, 0)
    f = ctx.model.ir[rel]
    if exportwrites.rewritten(ctx.model, rel, name):
        return _unk(f"export {name} of {rel} is written more than once or open to change", rel, 0)
    ctx.active.add(key)
    try:
        found = _own_export(rel, name, ctx, depth)
        if found is None and name != "default":
            found = _star_export(rel, name, ctx, depth)
        return found
    finally:
        ctx.active.discard(key)


def _reexports(f: FileIR, name: str):
    """(Import, imported) for the `export .. from` entries that export `name`."""
    return [(imp, n.get("imported")) for imp in f.imports for n in imp.names
            if n.get("local") is None and n.get("exported") == name]


def _rewritten_binding(f: FileIR, ctx) -> bool:
    """Is any name that `f` imports written more than once, or open to change, where it is defined?"""
    return any(n.get("local") and n.get("imported") != "*" and imp.resolved in ctx.model.ir
               and exportwrites.rewritten(ctx.model, imp.resolved, n["imported"])
               for imp in f.imports for n in imp.names)


def handed_on(model, ex) -> dict | None:
    """The local name (an expression) of an import that the export `ex` hands on, when an alias of the
    project stands for several files: `ex.sym` is the declaration in the first one only, however many
    files are between, so the import records have to be followed instead."""
    shared = model.cache.get("jsbind_shared")
    if shared is None:
        shared = model.cache["jsbind_shared"] = any(
            len({i.resolved for i in same_import(f, imp)}) > 1 for f in model.ir.values()
            for n, imp in enumerate(f.imports[1:]) if imp.line == f.imports[n].line and imp.spec == f.imports[n].spec)
    return {"k": "name", "line": ex.line, "id": ex.via, "sym": None} if shared and ex.via else None


def _own_export(rel, name, ctx, depth):
    """Origins of an export `rel` itself names (`export *` not followed); None when it has none."""
    f = ctx.model.ir[rel]
    top = f.function(f.top)
    if name == "default" and exportwrites.default_overwritten(ctx.model, rel):
        return _unk(f"{rel} has an `export default` and also writes module.exports or exports.default", rel, 0)
    # a re-export goes through the target's own export, so what is refused there stays refused
    reexports = _reexports(f, name)
    if reexports:
        out = []
        for imp, imported in reexports:
            out += _from_import(imp, imported, rel, imp.line, ctx, depth + 1)
        return _dedupe(out)
    if name != "default" and exportwrites.replaced_by_key(ctx.model, rel, name):
        return _unk(f"export {name} of {rel} may be replaced by a later computed key or spread", rel, 0)
    for ex in f.exports:
        if ex.name == name and (via := handed_on(ctx.model, ex)):
            return _eval(via, rel, top, ctx, depth + 1)
        if ex.name != name or not ex.sym:
            continue
        ps = _parse_sym(ex.sym)
        if ps is None:
            continue
        if ps[0] == "npm":
            return [(Origin("npm", ex.sym, rel, ex.line), None)]
        # `import { a } from './x'; export { a }`: the sym is the declaration, past x's export
        if ps[1] != rel and _rewritten_binding(f, ctx):
            return _unk(f"export {name} of {rel} hands on an import that is written more than once or open "
                        f"to change", rel, ex.line)
        r = _eval_decl(ps, ctx, depth + 1)
        return r if r is not None else _unk(f"declaration {ex.sym} not found", rel, ex.line)
    for ex in f.exports:
        if ex.name == name and ex.value is not None:
            return _dedupe(_held(_eval(ex.value, rel, top, ctx, depth + 1), ("export", rel, name), ex.value))
    found = _commonjs_export(rel, name, ctx, depth)
    if found is None and any(ex.name == name for ex in f.exports):
        # named here, so it hides `export *` and is never taken for the module object
        return _unk(f"export {name} of {rel} cannot be followed", rel, 0)
    return found


def _commonjs_export(rel, name, ctx, depth):
    f = ctx.model.ir[rel]
    direct, whole = [], []
    top = f.function(f.top)
    for s in _stmts(top.body if top else []):
        if s.get("k") != "assign" or s.get("op") != "=":
            continue
        t = s["target"]
        if t.get("k") != "member":
            continue
        if _is_module_exports(t):
            whole += _held(_eval(s["value"], rel, top, ctx, depth + 1), ("export", rel, "default"), s["value"])
        elif _is_exports_obj(t["obj"]) and _prop_name(t) == name:
            direct += _held(_eval(s["value"], rel, top, ctx, depth + 1), ("export", rel, name), s["value"])
    if direct:
        return _dedupe(direct)
    if whole:
        if name == "default":
            return _dedupe(whole)
        out = []
        for o, p in whole:
            out += _member_of(o, p, name, rel, 0, ctx, depth + 1)
        return _dedupe(out)
    return None


def _star_targets(model, rel):
    """(Import, resolved or None) for every `export * from` of `rel`."""
    for imp in model.ir[rel].imports:
        if any(n.get("local") is None and n.get("exported") == "*" for n in imp.names):
            yield imp, imp.resolved if imp.resolved in model.ir else None


def _may_name(model, rel: str, name: str) -> bool:
    """Does `rel` export `name` itself, or write its exports object in a way that may set it?"""
    cache = model.cache.setdefault("jsbind_named", {})
    if rel not in cache:
        cache[rel] = {x.name for x in model.ir[rel].exports} | {
            n.get("exported") for imp in model.ir[rel].imports for n in imp.names if n.get("local") is None}
    return name in cache[rel] or exportwrites.writes_name(model, rel, name)


def _unread_star(model, rel: str, imp) -> str | None:
    """What an `export * from` whose target is not in the model stands for: "package", "source" (the
    project's own code that was not read) or None (declarations or data: no runtime names)."""
    from checks.jsengine import passport_reg  # passport_reg imports this module

    if imp.resolved is None and not imp.spec.startswith((".", "/")) and not names_other_root(imp.spec):
        return "source" if imp.spec.startswith(("#", "~", "@/")) else "package"
    return "source" if passport_reg._hidden_source(model, rel, imp.spec, imp.resolved) else None


def _star_export(rel, name, ctx, depth):
    """`name` through `export * from`: the union over every file reached, a file that names it itself
    hiding what it re-exports with `*`. Unknown is added when the project's own code among the targets
    was not read or writes the name in a way not followed, and when a package is starred before the
    first hit: compiled CommonJS keeps the first star that has a name (native ESM refuses the clash), so
    a package starred after the hit cannot replace it. Files are walked once, in source order."""
    out, unread, package, seen = [], [], [], {rel}

    def unfollowed(cur):
        unread.append((f"{cur}, which writes {name} in a way that is not followed", cur, 0))

    if exportwrites.writes_name(ctx.model, rel, name):
        unfollowed(rel)
    todo = [(rel, t) for t in _star_targets(ctx.model, rel)][::-1]
    while todo:
        cur, (imp, target) = todo.pop()
        if target is None:
            what = _unread_star(ctx.model, cur, imp)
            if what == "source":
                unread.append((imp.spec, cur, imp.line))
            elif what == "package" and not out:
                package.append((imp.spec, cur, imp.line))
            continue
        if target in seen:
            continue
        seen.add(target)
        key = ("export", target, name)
        found = None
        if _may_name(ctx.model, target, name):
            if exportwrites.rewritten(ctx.model, target, name):
                out += _unk(f"export {name} of {target} is written more than once or open to change", target, 0)
                continue
            if key in ctx.active:
                continue
            ctx.active.add(key)
            try:
                found = _own_export(target, name, ctx, depth + 1)
            finally:
                ctx.active.discard(key)
            if found is None and exportwrites.writes_name(ctx.model, target, name):
                unfollowed(target)
        if found is None:
            todo += [(target, t) for t in _star_targets(ctx.model, target)][::-1]
        else:
            out += found
    doubts = unread + package
    if doubts:
        spec, file, line = doubts[0]
        out += _unk(f"may come from export * of {spec}", file, line)
    return _dedupe(out) if out else None


# -- public API -----------------------------------------------------------------

def origins(model, file: str, expr: dict, fn: FunctionIR) -> list[Origin]:
    """All origins `expr` (in `fn` of `file`) may have; cycles and the depth limit
    yield unknown origins."""
    if file not in model.ir:
        return [Origin("unknown", f"{file} not analysed", file, expr.get("line", 0))]
    return [o for o, _ in _eval(expr, file, fn, _Ctx(model), 0)]


def resolve_objects(model, file: str, expr: dict, fn: FunctionIR) -> list[tuple[Origin, dict | None]]:
    """Like `origins`, with each `obj` origin paired with its literal expression."""
    if file not in model.ir:
        return [(Origin("unknown", f"{file} not analysed", file, expr.get("line", 0)), None)]
    return _eval(expr, file, fn, _Ctx(model), 0)


def export_origins(model, rel: str, name: str) -> list[Origin] | None:
    """The origins of `rel`'s export `name`; None when the file has no such export."""
    if rel not in model.ir:
        return [Origin("unknown", f"{rel} not analysed", rel, 0)]
    found = _find_export(rel, name, _Ctx(model), 0)
    return None if found is None else [o for o, _ in found]


def export_names(model, rel: str) -> set[str]:
    """Every name `rel` exports: its own, the re-exported ones and those of the first-party files it
    reaches through `export * from` (never their `default`)."""
    out: set[str] = set()
    seen, todo = set(), [(rel, False)]
    while todo:
        cur, starred = todo.pop()
        if cur in seen or cur not in model.ir:
            continue
        seen.add(cur)
        names = {ex.name for ex in model.ir[cur].exports}
        names |= {n["exported"] for imp in model.ir[cur].imports for n in imp.names
                  if n.get("local") is None and n.get("exported") not in (None, "*")}
        out |= names - {"default"} if starred else names
        todo += [(target, True) for _, target in _star_targets(model, cur) if target]
    return out


def resolve_value(model, file: str, expr: dict, fn: FunctionIR, *, deep: bool = False):
    """(expr, file, fn) of the value behind `expr`, following names through plain
    single-initializer declarations; None when a name cannot be followed that way.

    `deep` also follows members, imports and exports to the one expression that defines the value:
    None when there are several definitions, a reassignment, a parameter or no definition. It is for
    finding code, not for proof: a member read of an options object stays unread otherwise."""
    ctx = _Ctx(model)
    if deep:
        return _defining(file, expr, fn, ctx, 0) if file in model.ir else None
    followed = False
    for _ in range(MAX_DEPTH):
        if not isinstance(expr, dict):
            return None
        if expr.get("k") != "name":
            # an object a variable holds may be changed where the engine did not look
            if followed and expr.get("k") in ("obj", "arr", "new", "call") and hidden_writes(model):
                return None
            return expr, file, fn
        ps = _parse_sym(expr.get("sym"))
        if not ps or ps[0] != "src" or ps[1] not in model.ir:
            return None
        key = (ps[2], ps[3])
        idx = ctx.index(ps[1])
        rec = idx.vars.get(key)
        if rec is None or rec[2] or rec[1].get("init") is None:
            return None
        if key in idx.opaque_writes or idx.assigns.get(key):
            return None  # more than one definition
        if hidden_writes(model, ps[1]):
            return None
        fn, expr, file, followed = rec[0], rec[1]["init"], ps[1], True
    return None


# -- the defining expression (`resolve_value(deep=True)`) ----------------------------------------

def _defining(rel, e, fn, ctx, depth):
    if depth > MAX_DEPTH or not isinstance(e, dict):
        return None
    k = e.get("k")
    if k == "name":
        return _defining_name(rel, e, ctx, depth)
    if k == "member":
        return _defining_member(rel, e, fn, ctx, depth)
    if k == "call":
        callee, args = e.get("callee") or {}, e.get("args") or []
        if callee.get("k") == "name" and callee.get("id") == "require" and not callee.get("sym") and args \
                and args[0].get("k") == "str":
            imp = next((i for i in ctx.model.ir[rel].imports if i.spec == args[0]["v"]), None)
            return _defining_import(imp, "default", ctx, depth) if imp and len(same_import(ctx.model.ir[rel], imp)) == 1 else None
    return e, rel, fn


def _defining_name(rel, e, ctx, depth):
    model = ctx.model
    ps = _parse_sym(e.get("sym"))
    hits = _find_imports(model.ir[rel], e.get("id", ""))
    if len({imp.resolved for imp, _ in hits}) > 1:
        return None
    hit = hits[0] if hits else None
    if ps and ps[0] == "src" and ps[1] in model.ir and (ps[1] == rel or not hit):
        _, drel, name, line = ps
        idx = ctx.index(drel)
        rec = idx.vars.get((name, line))
        if rec is not None:
            dfn, stmt, path = rec
            value = stmt.get("init")
            if value is None or None in path or (name, line) in idx.opaque_writes or idx.assigns.get((name, line)):
                return None
            for prop in path:
                value = {"k": "member", "line": line, "obj": value, "prop": prop, "computed": None}
            return _defining(drel, value, dfn, ctx, depth + 1)
    return _defining_import(*hit, ctx, depth) if hit else None


def _defining_import(imp, imported, ctx, depth):
    if imp.resolved not in ctx.model.ir or imported == "*":
        return None
    return _defining_export(imp.resolved, imported, ctx, depth + 1)


def _defining_export(rel, name, ctx, depth):
    model = ctx.model
    f = model.ir[rel]
    if depth > MAX_DEPTH or exportwrites.rewritten(model, rel, name) or (
            name == "default" and exportwrites.default_overwritten(model, rel)) or (
            name != "default" and exportwrites.replaced_by_key(model, rel, name)):
        return None
    top = f.function(f.top)
    reexports = _reexports(f, name)
    if reexports:
        return _defining_import(*reexports[0], ctx, depth) if len(reexports) == 1 else None
    for ex in f.exports:
        if ex.name == name and (via := handed_on(model, ex)):
            return _defining(rel, via, top, ctx, depth + 1)
        ps = _parse_sym(ex.sym) if ex.name == name else None
        if ps and ps[0] == "src":
            return _defining_name(rel, {"k": "name", "id": ps[2], "sym": ex.sym}, ctx, depth + 1)
    for ex in f.exports:
        if ex.name == name and ex.value is not None:
            return _defining(rel, ex.value, top, ctx, depth + 1)
    direct, whole = [], []
    for s in _stmts(top.body if top else []):
        if s.get("k") == "assign" and s.get("op") == "=" and s["target"].get("k") == "member":
            if _is_module_exports(s["target"]):
                whole.append(s["value"])
            elif _is_exports_obj(s["target"]["obj"]) and _prop_name(s["target"]) == name:
                direct.append(s["value"])
    if direct:
        return _defining(rel, direct[0], top, ctx, depth + 1) if len(direct) == 1 else None
    if len(whole) != 1:
        return None
    value = whole[0] if name == "default" else {"k": "member", "line": 0, "obj": whole[0], "prop": name,
                                                "computed": None}
    return _defining(rel, value, top, ctx, depth + 1)


def _defining_member(rel, e, fn, ctx, depth):
    prop, owner = _prop_name(e), e.get("obj") or {}
    if prop is None:
        return None
    model = ctx.model
    if owner.get("k") == "name" and owner.get("id") == "this":
        cls = _own_class(model, rel, fn)
        return _defining_class(classes.this_member(model, rel, cls, prop, fn), ctx, depth) if cls else None
    found = _eval(owner, rel, fn, ctx, 0)
    if owner.get("k") == "new":
        found = [(replace(o, holder=_INLINE) if o.kind == "new" and o.site is owner else o, p) for o, p in found]
    if len(found) != 1:
        return None
    o, payload = found[0]
    if o.kind == "module":
        return _defining_export(o.key, prop, ctx, depth + 1) if o.key in model.ir else None
    if o.kind == "obj" and payload is not None:
        if exportwrites.member_rewritten(model, o.file, prop) or shadowed(payload.get("props"), prop) or (
                o.holder is not None
                and objuse.changed(model, o.holder, _function_members(payload, o.file, ctx))):
            return None
        value = None
        for pr in payload.get("props") or []:
            if pr.get("spread"):
                value = None
            elif pr.get("key") == prop and pr.get("computed") is None:
                value = pr.get("value")
        top = model.ir[o.file].function(model.ir[o.file].top)
        return _defining(o.file, value, top, ctx, depth + 1) if value else None
    hit = classes.find_class(model, o) if o.kind in ("class", "new") else None
    return _defining_class(classes.member(model, *hit, prop, o.kind == "class"), ctx, depth) if hit else None


def _defining_class(found, ctx, depth):
    if found[0] == "unknown":
        return None
    kind, rel, value = found
    top = ctx.model.ir[rel].function(ctx.model.ir[rel].top)
    if kind == "method":
        return {"k": "func", "line": value.line, "ref": value.id}, rel, top
    return _defining(rel, value, top, ctx, depth + 1)


def resolve_function(model, file: str, expr: dict, fn: FunctionIR):
    """(rel, function) when the expression's single origin is a first-party function."""
    found = origins(model, file, expr, fn)
    if len(found) != 1 or found[0].kind != "func":
        return None
    target = model.ir.get(found[0].file)
    f = target.function(found[0].key) if target else None
    return (found[0].file, f) if f else None
