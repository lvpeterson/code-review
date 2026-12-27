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
it changed, and a member read from it unknown. Test files are ignored. Limits: re-exports through a
barrel file and `require('./x').opts.y = z` written without a binding are not seen.
"""
from __future__ import annotations

from checks.jsengine.exprs import chain, is_name, is_test_file, nodes, pattern_names, prop_of

_EXPORT_ROOTS = {"module", "exports"}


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
            sub = anc + (node,)
            stack.extend((v, sub) for v in node.values() if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend((v, anc) for v in node)


def refs(model, rel: str) -> dict:
    """{identifier: [(function, name node, ancestors)]} for every function of the file, built once."""
    cache = model.cache.setdefault("jsobj_refs", {})
    if rel not in cache:
        out: dict = {}
        for g in model.ir[rel].functions:
            _walk(g.body, g, out)
        cache[rel] = out
    return cache[rel]


def private(model, rel: str, name: dict):
    """(initial value, [(function, name node, ancestors)] references) of the variable a name expression
    stands for, when it is declared once in `rel` and not exported; else None."""
    sym = name.get("sym")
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
    """Where re-export entries (`export .. from`) hand on the exports `names` of `rel`:
    ({(file, export name)} including the given ones, {(file, export name)} under which a whole module
    that holds one of them is reached, from `export * as ns`)."""
    plain_names = {(rel, n) for n in names}
    spaces: set = set()
    todo = [(rel, n, False) for n in names]
    while todo:
        cur, name, space = todo.pop()
        for irel, imp in importers(model, cur):
            for nm in imp.names:
                imported, exported = nm.get("imported"), nm.get("exported")
                if nm.get("local") is not None or not exported:
                    continue
                if exported == "*":
                    new, inside = (None if name == "default" else name), space
                elif imported == name:
                    new, inside = exported, space
                elif imported == "*":
                    new, inside = exported, True
                else:
                    continue
                if new is None:
                    continue
                into = spaces if inside else plain_names
                if (irel, new) not in into:
                    into.add((irel, new))
                    todo.append((irel, new, inside))
    return plain_names, spaces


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


def plain(model, rel, g, n, anc) -> bool:
    """Is this reference to the object (a name, or a member of a module namespace) only a read, a
    call of a member, an export, a spread, or an argument of a library call?"""
    cur, i = n, len(anc) - 1
    while i >= 0 and anc[i].get("k") == "member" and anc[i].get("obj") is cur:
        cur, i = anc[i], i - 1
    parent = anc[i] if i >= 0 else None
    if not isinstance(parent, dict):
        return False
    if cur is not n:  # a member chain `m.a.b`: a read, unless it is written, deleted or incremented
        if _writes(anc, cur):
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
            return True
        if isinstance(obj, dict) and obj.get("k") == "obj" and i >= 2:
            owner = anc[i - 2]
            if owner.get("k") == "expr":
                return True  # `export default { m }`
            return owner.get("k") == "assign" and owner.get("value") is obj and _is_export_target(owner.get("target"))
        return False
    if pk == "spread":
        grand = anc[i - 1] if i >= 1 else None
        return isinstance(grand, dict) and grand.get("k") == "arr"
    if pk == "call" and any(a is n for a in parent.get("args") or []):
        from checks.jsengine.bindings import origins  # bindings imports this module

        found = origins(model, rel, parent.get("callee") or {}, g)
        return bool(found) and all(o.kind in ("npm", "call", "new") and o.key.startswith("npm:") for o in found)
    return False


def _var_exports(model, rel: str, name: str, sym: str) -> set:
    """The names a variable is exported under: `export const m`, `export { m }`, `module.exports = m`,
    `exports.x = m`, `module.exports = { x: m }`."""
    out = {ex.name for ex in model.ir[rel].exports if ex.sym == sym}
    for g, n, anc in refs(model, rel).get(name, []):
        if n.get("sym") != sym or not anc:
            continue
        parent = anc[-1]
        if parent.get("k") == "assign" and parent.get("value") is n:
            base, props = chain(parent.get("target"))
            if is_name(base, "module") and props == ("exports",):
                out.add("default")
            elif is_name(base, "exports") and len(props) == 1 and props[0]:
                out.add(props[0])
            elif is_name(base, "module") and len(props) == 2 and props[0] == "exports" and props[1]:
                out.add(props[1])
        elif parent.get("k") is None and len(anc) >= 3 and anc[-2].get("k") == "obj":
            owner = anc[-3]
            exported = owner.get("k") == "assign" and owner.get("value") is anc[-2] \
                and _is_export_target(owner.get("target"))
            if exported and parent.get("key"):
                out.add(parent["key"])
    return out


def changed(model, holder) -> bool:
    """May the object held by `holder` be changed, or handed to code that may change it?"""
    cache = model.cache.setdefault("jsobj_changed", {})
    if holder in cache:
        return cache[holder]
    cache[holder] = True  # a cycle through this holder is not proof of anything
    cache[holder] = res = _changed(model, holder)
    return res


def _changed(model, holder) -> bool:
    if holder[0] == "var":
        _, rel, name, line = holder
        sym = f"{rel}#{name}@{line}"
        for g, n, anc in refs(model, rel).get(name, []):
            if n.get("sym") == sym and not plain(model, rel, g, n, anc):
                return True
        exposed = _var_exports(model, rel, name, sym)
        handed_on = [(r, n) for r, n in _sym_exports(model, sym) if r != rel]
    else:
        _, rel, exp = holder
        exposed, handed_on = {exp}, []
    by_file: dict = {rel: set(exposed)}
    spaces: set = set()
    for start, names in [(rel, exposed)] + [(r, {n}) for r, n in handed_on]:
        got, inside = aliases(model, start, names)
        spaces |= inside
        for r, n in got:
            by_file.setdefault(r, set()).add(n)
    # a namespace re-export puts the object one level down: any importer that takes it is a doubt
    for brel, ns in spaces:
        for irel, imp in importers(model, brel):
            if not is_test_file(irel) and any(nm.get("local") and nm.get("imported") in (ns, "*", "default")
                                              for nm in imp.names):
                return True
    return any(_changed_through(model, r, names) for r, names in by_file.items())


def _changed_through(model, rel: str, exposed: set) -> bool:
    """May a file that imports `rel` change the object it exports under one of `exposed`?"""
    for irel, imp in importers(model, rel):
        if is_test_file(irel) or irel not in model.ir:
            continue
        for nm in imp.names:
            imported, local = nm.get("imported"), nm.get("local")
            if not local:
                continue
            for g, n, anc in refs(model, irel).get(local, []):
                if imported in exposed:  # the object itself is bound to `local`
                    if not plain(model, irel, g, n, anc):
                        return True
                elif imported in ("default", "*"):  # the module: `local.<export>` is the object
                    parent = anc[-1] if anc else None
                    # a namespace import reaches the default export as `.default`
                    named = exposed if imported == "*" else exposed - {"default"}
                    if not named:
                        continue
                    if isinstance(parent, dict) and parent.get("k") == "member" and parent.get("obj") is n:
                        if prop_of(parent) in named or prop_of(parent) is None:
                            if not plain(model, irel, g, parent, anc[:-1]):
                                return True
                    elif not (isinstance(parent, dict) and parent.get("k") == "var"):
                        return True  # the module object itself is aliased or handed on
    return False
