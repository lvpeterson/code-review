"""Is an object literal unchanged after it is created?

`const m = { auth: requireAuth }; if (x) m.auth = noop; app.get('/a', m.auth, h)` resolves
`m.auth` to the middleware that is protective only if nothing changes `m`. The same holds for an
options object that a verifier call reads. The holder of the object is one of:

* ("var", file, name, line)  a variable the literal was assigned to,
* ("export", file, name)     an export that is the literal itself (`exports.opts = {...}`,
                             `module.exports = {...}`; name "default" for the whole module).

The object counts as UNCHANGED only when every use of it, in its own file and in each file that
imports it, is one of: a member read (also `m.a.b`), a call of a member, being exported, being
spread, or being passed whole to a library (npm) call. Anything else (an alias, a member write,
`delete`, `Object.assign(m, ...)`, handing it to first-party or unresolved code, returning it) makes
it changed, and a member read from it unknown. A file that exports the object again (`export {m}`,
`export default {m}`, `exports.x = m`, `module.exports = require('./m')`) is followed to its own
importers, and so is a `require('./m')` written without a binding. An `import('./m')` that is used
for anything is a change. Test files that the app does not load are ignored.

`strict` asks more, of a class whose members are to prove something ("class": only `new C()`, a member
read, export and import) or of an instance of one ("instance": only a member read or call, being bound
to its own member, export and import): nothing else may hold it, a library call included.
"""
from __future__ import annotations

from checks.jsengine.common import unrun
from checks.jsengine.exprs import (binds_own, chain, default_values, hidden_writes, is_name, nodes, pattern_names,
                                   prop_of)

_EXPORT_ROOTS = {"module", "exports"}
_PROTOTYPE = {"prototype", "__proto__", "constructor"}
_FN = "<function>"  # ends a path: what is there is a function picked out of the object, not the object


class _Seen(set):
    """The (file, export, path) already walked in one query, and `is_function(prop)`: is the member
    `prop` of the object asked about a function?"""

    def __init__(self, is_function=None, strict=None):
        super().__init__()
        self.is_function = is_function or (lambda prop: False)
        self.strict = strict


def _walk(body, g, out: dict) -> None:
    """Record every reference to a name (with its ancestors); the names a destructuring pattern
    declares (`const { opts } = ...`) are bindings, not uses."""
    stack = [(body, ())]
    declared: set[int] = set()
    while stack:
        node, anc = stack.pop()
        if isinstance(node, dict):
            if node.get("k") == "var" and node.get("pattern"):
                declared.update(id(nm) for nm, _, _ in pattern_names(node["pattern"]))
            if node.get("k") == "name" and node.get("id") and id(node) not in declared:
                out.setdefault(node["id"], []).append((g, node, anc))
            spec = _loaded(node)
            if spec is not None:
                out.setdefault(("require", spec), []).append((g, node, anc))
            sub = anc + (node,)
            stack.extend((v, sub) for v in node.values() if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend((v, anc) for v in node)


def _loaded(node) -> str | None:
    """The spec of a `require('x')` or `import('x')` call, else None."""
    callee = node.get("callee")
    if node.get("k") != "call" or not (is_name(callee, "require") or is_name(callee, "import")):
        return None
    args = node.get("args") or []
    return args[0].get("v") if args and args[0].get("k") == "str" else None


def refs(model, rel: str, *, outside: bool = True) -> dict:
    """{identifier: [(function, name node, ancestors)]} for every function, parameter default and class
    field of the file, built once; under ("require", spec) the calls that load `spec`."""
    if not outside:  # without base class expressions and decorators
        return {k: kept for k, v in refs(model, rel).items()
                if (kept := [r for r in v if not (r[2] and r[2][0].get("outside"))])}
    cache = model.cache.setdefault("jsobj_refs", {})
    if rel not in cache:
        out: dict = {}
        for g in model.ir[rel].functions:
            _walk(g.body, g, out)
            _walk([{"k": "field", "init": v} for x in g.params for v in default_values(x.pattern)], g, out)
        top = model.ir[rel].function(model.ir[rel].top)
        for c in model.ir[rel].classes:
            _walk([{"k": "field", "init": f.get("init")} for f in c.fields], top, out)
        for expr in class_expressions(model, rel):
            _walk([expr], top, out)
        cache[rel] = out
    return cache[rel]


def class_expressions(model, rel: str):
    """What a file evaluates outside function bodies and field initialisers: a base class that is not
    just a name, and the decorators (as calls of what they name)."""
    f = model.ir[rel]
    found = [d for c in f.classes for d in c.decorators]
    found += [d for c in f.classes for x in c.fields for d in x.get("decorators") or []]
    for g in f.functions:
        found += g.decorators + [d for x in g.params for d in x.decorators]
    for c in f.classes:
        if c.extends is not None and c.extends.get("k") != "name":
            yield {"k": "extends", "e": c.extends, "outside": True}
    for d in found:
        yield {"k": "call", "line": d.get("line", 0), "callee": d.get("callee") or {}, "args": d.get("args") or [],
               "outside": True}


def private(model, rel: str, name: dict):
    """(initial value, [(function, name node, ancestors)] references) of the variable a name expression
    stands for, when it is declared once in `rel` and not exported; else None."""
    sym = name.get("sym")
    if hidden_writes(model, rel):
        return None
    if name.get("k") != "name" or not sym or not sym.startswith(rel + "#"):
        return None
    if any(x.sym == sym for x in model.ir[rel].exports):
        return None
    inits = [n.get("init") for g in model.ir[rel].functions for n in nodes(g.body)
             if n.get("k") == "var" and n.get("sym") == sym]
    if len(inits) != 1 or not inits[0]:
        return None
    return inits[0], [r for r in refs(model, rel).get(name.get("id"), []) if r[1].get("sym") == sym]


def importers(model, rel: str) -> list:
    """[(importing file, Import)] for the files that import `rel`."""
    idx = model.cache.get("jsobj_importers")
    if idx is None:
        idx = model.cache["jsobj_importers"] = {}
        for r, f in model.ir.items():
            for imp in f.imports:
                if imp.resolved:
                    idx.setdefault(imp.resolved, []).append((r, imp))
    return idx.get(rel, [])


def aliases(model, rel: str, names) -> tuple[set, set]:
    """Where re-export entries (`export .. from`, `module.exports = require(..)`) hand on the exports
    `names` of `rel`: ({(file, export name)} including the given ones, {(file, export name)} under which
    a whole module that holds one of them is reached, from `export * as ns`)."""
    plain_names = {(rel, n) for n in names}
    spaces: set = set()
    todo = [(rel, n, False) for n in names]
    while todo:
        cur, name, space = todo.pop()
        for irel, imp in importers(model, cur):
            found = []  # (name it has in irel, is it inside a module object there)
            for nm in imp.names:
                imported, exported = nm.get("imported"), nm.get("exported")
                if nm.get("local") is not None or not exported:
                    continue
                if exported == "*":
                    if name != "default":
                        found.append((name, space))
                elif imported == name:
                    found.append((exported, space))
                elif imported == "*":
                    found.append((exported, True))
            if irel in model.ir and any(_whole_module(node, anc) for _, node, anc in
                                        refs(model, irel).get(("require", imp.spec), [])):
                found.append((name, space))
            for new, inside in found:
                into = spaces if inside else plain_names
                if (irel, new) not in into:
                    into.add((irel, new))
                    todo.append((irel, new, inside))
    return plain_names, spaces


def _whole_module(node, anc) -> bool:
    """Is this the value of `module.exports = require(..)`?"""
    parent = anc[-1] if anc else {}
    if parent.get("k") not in ("assign", "assignx") or parent.get("value") is not node:
        return False
    base, props = chain(parent.get("target"))
    return is_name(base, "module") and props == ("exports",)


def _sym_exports(model, sym: str) -> list:
    """[(file, name)] for every export record that carries `sym` (`import {a} ..; export {a}` too)."""
    idx = model.cache.get("jsobj_sym_exports")
    if idx is None:
        idx = model.cache["jsobj_sym_exports"] = {}
        for r, f in model.ir.items():
            for ex in f.exports:
                if ex.sym:
                    idx.setdefault(ex.sym, []).append((r, ex.name))
    return idx.get(sym, [])


def _is_export_target(e) -> bool:
    """`module.exports`, `exports.x`, `module.exports.x`."""
    base, props = chain(e)
    if not is_name(base) or base.get("id") not in _EXPORT_ROOTS:
        return False
    return base["id"] == "exports" or (props[:1] == ("exports",))


def _writes(anc, n) -> bool:
    """Is `n` (or the member chain it ends) inside the target of an assignment?"""
    for j, a in enumerate(anc):
        if a.get("k") in ("assign", "assignx"):
            child = anc[j + 1] if j + 1 < len(anc) else n
            if child is a.get("target"):
                return True
    return False


def plain(model, rel, g, n, anc, strict=None) -> bool:
    """Is this reference to the object (a name, or a member of a module namespace) only a read, a
    call of a member, an export, a spread, or an argument of a library call?"""
    strict = None if strict == "code" else strict
    cur, i = n, len(anc) - 1
    while i >= 0 and anc[i].get("k") == "member" and anc[i].get("obj") is cur:
        cur, i = anc[i], i - 1
    parent = anc[i] if i >= 0 else None
    if not isinstance(parent, dict):
        return False
    if cur is not n:  # a member chain `m.a.b`: a read, unless it is written, deleted or incremented
        # what hangs on a prototype is shared: a reference to it can change the object itself
        if _writes(anc, cur) or _PROTOTYPE & set(chain(cur)[1]):
            return False
        if strict == "class" and chain(cur)[1][:1] in (("bind",), ("call",), ("apply",)):
            return False
        return not (parent.get("k") == "unary" and parent.get("op") in ("delete", "++", "--"))
    pk = parent.get("k")
    if pk == "expr":
        return True  # a bare reference: `export default m` is lowered this way
    if pk == "assign":
        return parent.get("value") is n and _is_export_target(parent.get("target"))
    if pk is None:  # a property of an object literal: `{ m }` or `{ ...m }`
        obj = anc[i - 1] if i >= 1 else None
        if parent.get("spread"):
            return not strict
        if isinstance(obj, dict) and obj.get("k") == "obj" and i >= 2:
            owner = anc[i - 2]
            if owner.get("k") == "expr":
                return True  # `export default { m }`
            return owner.get("k") == "assign" and owner.get("value") is obj and _is_export_target(owner.get("target"))
        return False
    if strict:
        if pk == "new" and parent.get("callee") is n:
            return strict == "class"
        return pk == "call" and any(a is n for a in parent.get("args") or []) and binds_own(parent, n)
    if pk == "spread":
        grand = anc[i - 1] if i >= 1 else None
        return isinstance(grand, dict) and grand.get("k") == "arr"
    if pk == "new" and parent.get("callee") is n:
        return True  # an instance is made of a class
    if pk == "bin" and parent.get("op") == "instanceof" and parent.get("r") is n:
        return True
    if pk == "call" and any(a is n for a in parent.get("args") or []):
        if binds_own(parent, n):
            return True
        from checks.jsengine.bindings import origins  # bindings imports this module

        found = origins(model, rel, parent.get("callee") or {}, g)
        return bool(found) and all(o.kind in ("npm", "call", "new") and o.key.startswith("npm:") for o in found)
    return False


def _landing(model, rel: str, n, anc, is_function=lambda prop: False) -> list:
    """Where the file `rel` exports the value `n`: [(export name, keys from that export down to it)]; a
    None name is one that cannot be told. Empty when the value is not exported."""
    cur, i, path = n, len(anc) - 1, ()
    while i >= 0:
        parent = anc[i]
        k = parent.get("k")
        if k == "member" and parent.get("obj") is cur and not path:
            if is_function(prop_of(parent)):
                path = (_FN,)  # the function is handed on, not the object that names it
            cur, i = parent, i - 1  # else an object inside it
        elif k is None and parent.get("value") is cur and i >= 1 and anc[i - 1].get("k") == "obj":
            if not parent.get("spread"):
                path = (parent.get("key") if parent.get("computed") is None else None,) + path
            cur, i = anc[i - 1], i - 2
        elif k == "arr":
            path, cur, i = (None,) + path, parent, i - 1
        elif k == "spread":
            cur, i = parent, i - 1
        elif k == "expr":  # `export default m` is lowered to a bare expression
            return [("default", path)] if any(x.name == "default" for x in model.ir[rel].exports) else []
        elif k in ("assign", "assignx") and parent.get("value") is cur:
            if not _is_export_target(parent.get("target")):
                if k == "assign":
                    return []
                cur, i = parent, i - 1
                continue
            base, props = chain(parent.get("target"))
            keys = props[1:] if is_name(base, "module") else props
            if not keys:  # `module.exports = ..`: a key of the literal is also a named export
                named = [(path[0], path[1:])] if path and path[0] not in (None, _FN) else []
                return [("default", path)] + named
            return [(keys[0], keys[1:] + path)]
        else:
            return []
    return []


def _handed_on(model, rel: str, n, anc, rest: tuple, seen: set) -> bool:
    """`n` holds the object at the keys `rest`: may an importer of `rel` change it through an export?"""
    picks = seen.is_function if not rest else lambda prop: False  # `n` is the object itself
    return any(name is None or _follow(model, rel, name, path + rest, seen)
               for name, path in _landing(model, rel, n, anc, picks))


def _use(model, rel: str, g, n, anc, path: tuple, seen: set) -> bool:
    """May this reference change the object that is at the keys `path` inside the value `n`?"""
    cur, i = n, len(anc) - 1
    while path and path[0] != _FN and i >= 0 and anc[i].get("k") == "member" and anc[i].get("obj") is cur:
        key = prop_of(anc[i])
        if key is not None and path[0] is not None and key != path[0]:
            return False  # another member
        cur, i, path = anc[i], i - 1, path[1:]
    anc = anc[:i + 1]
    parent = anc[-1] if anc else {}
    if cur.get("k") == "call" and parent.get("k") == "call" and parent.get("callee") is cur:
        return False  # `require('./routes')(app)`
    if not path:
        return not plain(model, rel, g, cur, anc, seen.strict) or _handed_on(model, rel, cur, anc, (), seen)
    if path == (_FN,):
        return not _function_use(model, rel, g, cur, anc, seen.strict) or _handed_on(model, rel, cur, anc, path, seen)
    if _landing(model, rel, cur, anc):
        return _handed_on(model, rel, cur, anc, path, seen)
    # what holds the object is itself aliased or handed on
    return parent.get("k") not in ("var", "expr")


def _function_use(model, rel: str, g, n, anc, strict=None) -> bool:
    """Is this use of a picked function one that leaves it as it is: a call, what `plain` allows, or
    an argument of a method of a library object (`app.get(path, auth)`)?"""
    from checks.jsengine.bindings import origins  # bindings imports this module

    parent = anc[-1] if anc else {}
    if parent.get("k") == "call":
        callee = parent.get("callee") or {}
        if callee is n:
            return True
        owner = callee.get("obj") or {}
        if any(a is n for a in parent.get("args") or []) and callee.get("k") == "member" \
                and not (is_name(owner, "Object") or is_name(owner, "Reflect")):
            found = origins(model, rel, owner, g)
            if found and all(o.kind in ("npm", "call", "new") and o.key.startswith("npm:") for o in found):
                return True
    return plain(model, rel, g, n, anc, strict)


def _takes_default(pattern) -> bool:
    """May this destructuring of a module object take its `default`?"""
    if pattern.get("k") != "obj":
        return True
    return any(p.get("spread") or p.get("key") in (None, "default") for p in pattern.get("props") or [])


def _names_recorded(pattern) -> bool:
    """Is every binding of `const <pattern> = require(..)` a name the import records?"""
    if pattern.get("k") != "obj":
        return False
    for p in pattern.get("props") or []:
        value = p.get("value") or {}
        if value.get("k") == "assignx":
            value = value.get("target") or {}
        if p.get("spread") or p.get("key") is None or p.get("computed") is not None or value.get("k") != "name":
            return False
    return True


def _through_dot_default(model, rel: str, imported: str, local: str, path: tuple, seen: set) -> bool:
    """`local` is the module object (`require`, `import * as`) or a default import: may `local.default`
    be used to change the object at `path` inside the default export?"""
    keys = ("default", None) if imported == "*" else ("default",)
    for g, n, anc in refs(model, rel, outside=seen.strict != "code").get(local, []):
        parent = anc[-1] if anc else {}
        if parent.get("k") == "member" and parent.get("obj") is n:
            if prop_of(parent) in keys and _use(model, rel, g, parent, anc[:-1], path, seen):
                return True
        elif parent.get("k") == "var" and parent.get("init") is n:
            if _takes_default(parent["pattern"]) if parent.get("pattern") else imported == "*":
                return True
    return False


def _paths(imported: str, name: str, path: tuple) -> list:
    """Where the object, at `path` inside the export `name` of a file, is inside what an importer of
    `imported` gets; "require" is the value of the call itself."""
    function = path == (_FN,)  # the export is that function: nothing is inside it
    if imported == "require":
        if name != "default":
            return [(name,) + path]
        return [path] if function else [path, ("default",) + path]
    if imported == "*":
        return [(name,) + path]
    if imported == name:
        return [path, ("default",) + path] if name == "default" and path and not function else [path]
    if imported == "default":  # an interop default import is the module object
        return [(name,) + path]
    if name == "default" and path and path[0] == imported:  # a key of `module.exports`, imported by name
        return [path[1:]]
    return []


def _changed_through(model, rel: str, name: str, path: tuple, seen: set) -> bool:
    """May a file that imports `rel` change the object at `path` inside its export `name`?"""
    for irel, imp in importers(model, rel):
        if irel not in model.ir or unrun(model, irel):
            continue
        for nm in imp.names:
            local = nm.get("local")
            if not local:
                continue
            imported = nm.get("imported")
            if name == "default" and imported in ("default", "*") \
                    and _through_dot_default(model, irel, imported, local, path, seen):
                return True
            for p in _paths(imported, name, path):
                if any(_use(model, irel, g, n, anc, p, seen) for g, n, anc in refs(model, irel, outside=seen.strict != "code").get(local, [])):
                    return True
                if any(ex.local == local and _follow(model, irel, ex.name, p, seen) for ex in model.ir[irel].exports):
                    return True
        for g, n, anc in refs(model, irel, outside=seen.strict != "code").get(("require", imp.spec), []):
            parent = anc[-1] if anc else {}
            if is_name(n.get("callee"), "import"):
                if parent.get("k") != "expr":
                    return True
            elif parent.get("k") == "var" and parent.get("init") is n:  # a binding is read above
                if parent.get("pattern") and not _names_recorded(parent["pattern"]):
                    return True
            else:
                if any(_use(model, irel, g, n, anc, p, seen) for p in _paths("require", name, path)):
                    return True
    return False


def _follow(model, rel: str, name: str, path: tuple, seen: set) -> bool:
    """May the object at `path` inside the export `name` of `rel` be changed by a file that reaches it?"""
    if (rel, name, path) in seen:
        return False
    seen.add((rel, name, path))
    if len(path) > 8:
        return True
    got, spaces = aliases(model, rel, {name})
    # a namespace re-export puts the object one level down: any importer that takes it is a doubt
    for brel, ns in spaces:
        for irel, imp in importers(model, brel):
            if not unrun(model, irel) and any(nm.get("local") and nm.get("imported") in (ns, "*", "default")
                                              for nm in imp.names):
                return True
    return any(_changed_through(model, r, n, path, seen) for r, n in got)


def changed(model, holder, is_function=None, strict=None, path: tuple = ()) -> bool:
    """May the object held by `holder` be changed, or handed to code that may change it? `path`: the
    keys of an object inside it that is asked about instead."""
    if hidden_writes(model):
        return True
    cache = model.cache.setdefault("jsobj_changed", {})
    key = (holder, strict, path)
    if key in cache:
        return cache[key]
    cache[key] = True  # a cycle through this holder is not proof of anything
    cache[key] = res = _changed(model, holder, _Seen(is_function, strict), path)
    return res


def _changed(model, holder, seen: _Seen, path: tuple = ()) -> bool:
    if holder[0] != "var":
        _, rel, exp = holder
        return _follow(model, rel, exp, path, seen)
    _, rel, name, line = holder
    sym = f"{rel}#{name}@{line}"
    for g, n, anc in refs(model, rel, outside=seen.strict != "code").get(name, []):
        if n.get("sym") == sym and (_use(model, rel, g, n, anc, path, seen) if path else
                                    not plain(model, rel, g, n, anc, seen.strict)
                                    or _handed_on(model, rel, n, anc, (), seen)):
            return True
    exported = [(rel, x.name) for x in model.ir[rel].exports
                if x.sym == sym or (x.local == name and x.sym is None)]
    exported += [(r, x) for r, x in _sym_exports(model, sym) if r != rel]
    return any(_follow(model, r, x, path, seen) for r, x in exported)
