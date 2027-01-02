"""Is an export, or a member of an exported object, written more than once or open to change?

`exports.auth = requireAuth; if (DEV) exports.auth = noop` leaves no single value for `auth`. The
binding resolution asks here before it follows an export name, and a yes resolves to unknown.

Counted as a change, anywhere in the file that exports the name: a second assignment (to
`exports.x`, `module.exports.x` or `module.exports` itself), a computed key on the exports object,
`this.x = ..` outside a class, and the exports object handed on in any form (an alias, `Object.assign`,
`defineProperty` of the name, an argument). Counted in the files that import it, for a member of the
module object: writing the member or a computed one, and handing the object to code that is not a
library. Every doubt is a change.
"""
from __future__ import annotations

from checks.jsengine import objuse
from checks.jsengine.exprs import chain, hidden_writes, is_name, nodes, prop_of, shadowed

_ASSIGN = ("assign", "assignx")
_EVERY = None  # a write that may set any name


def _key(e):
    if e.get("prop") is not None:
        return e["prop"]
    c = e.get("computed")
    return c.get("v") if isinstance(c, dict) and c.get("k") == "str" else _EVERY


def _is_target(anc, node) -> bool:
    """Is `node` what the nearest ancestor assigns, deletes or increments?"""
    parent = anc[-1] if anc else {}
    if parent.get("k") in _ASSIGN:
        return parent.get("target") is node
    return parent.get("k") == "unary" and parent.get("op") in ("delete", "++", "--")


def _export_refs(model, rel):
    """(node, ancestors) for every use of the exports object: `exports` or `module.exports`."""
    refs = objuse.refs(model, rel)
    for _, n, anc in refs.get("exports", []):
        yield n, anc
    for _, n, anc in refs.get("module", []):
        if anc and anc[-1].get("k") == "member" and anc[-1].get("obj") is n and prop_of(anc[-1]) == "exports":
            yield anc[-1], anc[:-1]


def _own_writes(model, rel) -> tuple[int, dict, bool]:
    """(writes of the whole module, {name: writes}, may any name be changed) in `rel` itself."""
    cache = model.cache.setdefault("jsexp_own", {})
    if rel in cache:
        return cache[rel]
    whole, names, every = 0, {}, False

    def count(name):
        nonlocal every
        if name is _EVERY:
            every = True
        else:
            names[name] = names.get(name, 0) + 1

    for _, n, anc in objuse.refs(model, rel).get("module", []):
        parent = anc[-1] if anc else {}
        if parent.get("k") in ("var", "obj", "arr", "jsx", "return", "call", "new") or (
                parent.get("k") in _ASSIGN and parent.get("value") is n):
            every = True  # `module` itself is handed on, and `.exports` with it
    for node, anc in _export_refs(model, rel):
        parent = anc[-1] if anc else {}
        k = parent.get("k")
        if _is_target(anc, node):
            if node.get("k") == "member":  # `module.exports = ..`; `exports = ..` only rebinds a name
                whole += 1
        elif k == "member" and parent.get("obj") is node:
            if _is_target(anc[:-1], parent):
                count(_key(parent))
        elif k == "call" and any(a is node for a in parent.get("args") or []):
            callee, args = parent.get("callee") or {}, parent.get("args") or []
            if (prop_of(callee) == "defineProperty" and is_name(callee.get("obj"), "Object") and len(args) == 3
                    and args[0] is node and args[1].get("k") == "str"):
                count(args[1].get("v"))
            else:
                every = True
        elif k in ("unary", "bin", "if", "cond", "expr", "spread"):
            pass  # a test, `typeof module.exports`, `{ ...exports }`
        else:
            every = True  # aliased, stored or returned
    for fn in model.ir[rel].functions:
        if fn.class_ is not None:
            continue
        for n in nodes(fn.body):
            if n.get("k") not in _ASSIGN:
                continue
            target = n.get("target") or {}
            if target.get("k") == "member" and is_name(target.get("obj"), "this"):
                key = _key(target)
                if key is _EVERY:
                    every = True
                else:
                    names[key] = names.get(key, 0) + 2  # on top of whatever defined it
    cache[rel] = whole, names, every
    return cache[rel]


def writes_name(model, rel: str, name: str) -> bool:
    """Does `rel` write its exports object in a way that may set `name`?"""
    whole, names, every = _own_writes(model, rel)
    return bool(every or whole or names.get(name))


def default_overwritten(model, rel: str) -> bool:
    """An ESM default export beside a `module.exports = ..` or `exports.default = ..` that may put
    something else there. Writing the very same variable is not a different value."""
    whole, names, _ = _own_writes(model, rel)
    if not (whole or names.get("default")):
        return False
    records = [x for x in model.ir[rel].exports if x.name == "default"]
    top = model.ir[rel].function(model.ir[rel].top)
    direct = {id(s) for s in (top.body if top else [])}
    written, statements = [], 0  # the values of every such write; how many are plain statements
    for fn in model.ir[rel].functions:
        for n in nodes(fn.body):
            if n.get("k") not in _ASSIGN:
                continue
            base, props = chain(n.get("target"))
            if (is_name(base, "module") and props in (("exports",), ("exports", "default"))) \
                    or (is_name(base, "exports") and props == ("default",)):
                written.append(n.get("value") or {})
                statements += id(n) in direct
    # each plain statement has an export record of its own; any other record is ESM syntax
    if len(records) <= statements and not any(x.value for x in records):
        return False
    syms = {x.sym for x in records}
    return not (len(syms) == 1 and None not in syms and not any(x.value for x in records)
                and all(is_name(v) and v.get("sym") in syms for v in written))


def _exported_literals(model, rel: str) -> list:
    """The properties of each literal `module.exports = {..}` in `rel`."""
    cache = model.cache.setdefault("jsbind_export_literals", {})
    if rel not in cache:
        cache[rel] = [n["value"].get("props") or [] for fn in model.ir[rel].functions for n in nodes(fn.body)
                      if n.get("k") in _ASSIGN and (n.get("value") or {}).get("k") == "obj"
                      and _is_module_exports(n.get("target"))]
    return cache[rel]


def _is_module_exports(target) -> bool:
    base, props = chain(target)
    return is_name(base, "module") and props == ("exports",)


def replaced_by_key(model, rel: str, name: str) -> bool:
    """Is `name` a member of the literal `module.exports = {..}` that a later computed key or spread
    may replace?"""
    # the export records name plain keys only, so `['name']: other` counts as a replacement
    return any(shadowed(given, name) or any((pr.get("computed") or {}).get("v") == name for pr in given)
               for given in _exported_literals(model, rel))


def member_rewritten(model, rel: str, prop: str) -> bool:
    """May the member `prop` of an object literal in `rel` be replaced through the exports object
    (`module.exports = {..}; module.exports.x = ..`) or through `this`?"""
    whole, names, every = _own_writes(model, rel)
    return every or names.get(prop, 0) > (0 if whole else 1)


def _library_call(model, rel, g, call) -> bool:
    from checks.jsengine.bindings import origins  # bindings imports this module

    callee = call.get("callee") or {}
    if is_name(callee.get("obj"), "Object") or is_name(callee.get("obj"), "Reflect"):
        return False
    found = origins(model, rel, callee, g)
    return bool(found) and all(
        (o.kind in ("npm", "call", "new") and o.key.startswith("npm:"))
        or (o.kind == "method" and o.base is not None and o.base.key.startswith("npm:") and o.holder is None)
        for o in found)


def _changed_by(model, rel, name: str, local: str, seen: set) -> bool:
    """May the file `rel`, which binds the module object to `local`, change its member `name`?"""
    for g, n, anc in objuse.refs(model, rel).get(local, []):
        parent = anc[-1] if anc else {}
        k = parent.get("k")
        if _is_target(anc, n):
            continue  # the local name is assigned, the object is not
        if k == "member" and parent.get("obj") is n:
            if _is_target(anc[:-1], parent) and _key(parent) in (name, _EVERY):
                return True
        elif k == "call" and parent.get("callee") is n or k in ("new", "expr", "spread", "unary", "bin", "if"):
            continue
        elif k == "call":
            if not _library_call(model, rel, g, parent):
                return True
        elif k == "var" and parent.get("init") is n and parent.get("name"):
            if (rel, parent["name"]) not in seen:
                seen.add((rel, parent["name"]))
                if _changed_by(model, rel, name, parent["name"], seen):
                    return True
        elif not (k == "var" and parent.get("init") is n):  # destructuring reads members
            return True
    return False


def _writes_through_require(model, irel, spec: str, name: str) -> bool:
    """`require('./m').name = ..` without a name for the module."""
    return any(given == spec and key in (name, _EVERY) for given, key in _required_writes(model, irel))


def _required_writes(model, irel) -> list:
    """[(what is required, the member)] of each write `require(..).name = ..` in `irel`."""
    cache = model.cache.setdefault("jsbind_required_writes", {})
    if irel not in cache:
        cache[irel] = found = []
        for fn in model.ir[irel].functions:
            for n in nodes(fn.body):
                if n.get("k") not in _ASSIGN:
                    continue
                target = n.get("target") or {}
                base = target.get("obj") if target.get("k") == "member" else None
                if (isinstance(base, dict) and base.get("k") == "call" and is_name(base.get("callee"), "require")
                        and base.get("args")):
                    found.append((base["args"][0].get("v"), _key(target)))
    return cache[irel]


def rewritten(model, rel: str, name: str) -> bool:
    """May the export `name` of `rel` have a value other than the one its definition gives it?"""
    # an importer cannot replace a default export, only what its own file writes can
    if hidden_writes(model) and (name != "default" or hidden_writes(model, rel)):
        return True
    cache = model.cache.setdefault("jsexp_rewritten", {})
    if (rel, name) in cache:
        return cache[(rel, name)]
    cache[(rel, name)] = True  # a cycle proves nothing
    cache[(rel, name)] = res = _rewritten(model, rel, name)
    return res


def _rewritten(model, rel: str, name: str) -> bool:
    """`rel` and every file that hands the export on with `export .. from`."""
    handed_on, spaces = objuse.aliases(model, rel, {name})
    if any(_rewritten_here(model, r, n) for r, n in handed_on):
        return True
    return any(_written_in_namespace(model, r, ns, name) for r, ns in spaces)


def _written_in_namespace(model, rel: str, ns: str, name: str) -> bool:
    """The module is the export `ns` of `rel`: may an importer of `rel` change its member `name`?"""
    for irel, imp in objuse.importers(model, rel):
        if irel not in model.ir:
            continue
        for bound in imp.names:
            local, imported = bound.get("local"), bound.get("imported")
            if not local:
                continue
            if imported == ns:
                if _changed_by(model, irel, name, local, {(irel, local)}):
                    return True
            elif imported in ("*", "default"):  # `local.<ns>` is the module
                for _, n, anc in objuse.refs(model, irel).get(local, []):
                    parent = anc[-1] if anc else {}
                    if parent.get("k") == "expr":
                        continue
                    if not (parent.get("k") == "member" and parent.get("obj") is n):
                        return True  # the object that holds it is handed on
                    if _key(parent) not in (ns, _EVERY):
                        continue
                    above = anc[-2] if len(anc) > 1 else {}
                    if not (above.get("k") == "member" and above.get("obj") is parent):
                        return True
                    if _is_target(anc[:-2], above) and _key(above) in (name, _EVERY):
                        return True
    return False


def _esm_default(model, rel: str) -> bool:
    """An `export default` and no use of the exports object; asked once per file, not once per name."""
    cache = model.cache.setdefault("jsexp_esm_default", {})
    if rel not in cache:
        cache[rel] = next(_export_refs(model, rel), None) is None \
            and any(x.name == "default" for x in model.ir[rel].exports)
    return cache[rel]


def _rewritten_here(model, rel: str, name: str) -> bool:
    whole, names, every = _own_writes(model, rel)
    if every or whole > 1 or names.get(name, 0) > 1:
        return True
    if name == "default":
        return False
    if whole and names.get(name):
        return True
    # beside an `export default`, a default import is that value and not the module object
    module_objects = ("*",) if _esm_default(model, rel) else ("default", "*")
    for irel, imp in objuse.importers(model, rel):
        if irel not in model.ir:
            continue
        for bound in imp.names:
            local = bound.get("local")
            if local and bound.get("imported") in module_objects \
                    and _changed_by(model, irel, name, local, {(irel, local)}):
                return True
        if _writes_through_require(model, irel, imp.spec, name):
            return True
    return False
