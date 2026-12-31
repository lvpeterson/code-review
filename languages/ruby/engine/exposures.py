"""decent_exposure: what an `expose` declares, read as a method of the class or concern that declares it.

A block or lambda is the method's body. A bare `expose :post` is a stored record of the model (or what its
`post_params` build). Where a name may have several values (each `expose` of it in the hierarchy, and what `self.name =`
assigns) each is a definition of its own, judged alone, so none hides another and none is certain. Whatever cannot be
read is a gap; neither that nor any `expose` in a project without the gem is certain."""
from __future__ import annotations

from dataclasses import replace

from languages.ruby.engine.ir import Expr, MethodIR, Stmt
from languages.ruby.engine.libraries import EXPOSES, controller_class, gems
from languages.ruby.engine.mass_flow import _is_model
from languages.ruby.engine.taint_values import weaken

# options that only say which record the default lookup takes
_LOOKUP_OPTIONS = frozenset("model id find_by build_params attributes".split())


def _literal(e: Expr | None) -> str:
    return str(e.value).lstrip(":") if e is not None and e.kind in ("sym", "str") and isinstance(e.value, str) else ""


def _camel(name: str) -> str:
    return "".join(p[:1].upper() + p[1:] for p in name.split("_"))


def _singulars(name: str) -> list:
    out = [name[:-3] + "y"] if name.endswith("ies") else []
    out += [name[:-2]] if name.endswith("es") else []
    return out + ([name[:-1]] if name.endswith("s") else [])


def _record(project, name: str, options: dict) -> tuple[str, str] | None:
    """(the model, "first" or "all") that the default lookup of `name` hands out."""
    given = options.get("model")
    if given is not None:
        model = str(given.value).lstrip(":") if given.kind == "const" else _camel(_literal(given))
        return (model, "first") if _is_model(project, model) else None
    if _is_model(project, _camel(name)):
        return _camel(name), "first"
    return next(((_camel(one), "all") for one in _singulars(name) if _is_model(project, _camel(one))), None)


def _default(project, name: str, line: int, options: dict) -> list:
    found = _record(project, name, options)
    if found is None:
        return []
    model = Expr("const", line, value=found[0])
    stored = Stmt("expr", line, expr=Expr("call", line, name=found[1], receiver=model))
    builder = _literal(options.get("build_params") or options.get("attributes")) or f"{name}_params"
    from languages.ruby.engine.solver_resolve import get_resolver
    if found[1] != "first" or not get_resolver(project).by_name(builder):
        return [stored]
    # on a request that is no GET the record is built from the parameters; never certain
    built = Expr("call", line, name="new", receiver=model, args=[Expr("call", line, name=builder)])
    given = Stmt("return", line, expr=Expr("other", line, value="exposed_build", args=[built]))
    sent = Expr("call", line, name="[]", receiver=Expr("call", line, name="params"),
                args=[Expr("sym", line, value="id")])
    return [Stmt("if", line, cond=sent, negated=True, then=[given]), stored]


def _written(e) -> str:
    """The name `self.name` as a target writes, or ""."""
    return e.name if e is not None and e.kind == "call" and e.receiver is not None and e.receiver.kind == "self" \
        and not e.args else ""


def _scope(project, cls: str) -> list:
    """Every class and module of the hierarchy of each class that is or has `cls`: all may hold one object."""
    having = [cls, *(c for c in project.classes if cls in project.ancestors(c))]
    return sorted({a for c in having for a in project.ancestors(c) if a in project.classes})


def _assigned(project, scope: list) -> set:
    """The names that any of `scope` assigns through `self`."""
    out: set = set()
    todo: list = []
    for c in scope:
        info = project.classes.get(c)
        for d in info.defs if info is not None else []:
            todo += [*d.body, *d.concern_included]
            todo += [s for m in [*d.methods, *d.concern_class_methods, *project._included_defs(d)] for s in m.body]
    while todo:
        x = todo.pop()
        if isinstance(x, Stmt):
            if x.kind in ("assign", "opassign") and x.target is not None:     # `self.u, b = ..` is several
                out.update(map(_written, x.target.args if x.target.kind == "array" else [x.target]))
            todo += [y for y in (x.target, x.expr, x.cond) if y is not None]
            todo += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
            continue
        if x.kind == "other" and x.value in ("assignment", "operator_assignment") and x.args:
            out.add(_written(x.args[0]))
        elif x.kind == "call":
            own = x.receiver is None or x.receiver.kind == "self"
            if own and x.name in ("send", "public_send", "__send__") and x.args:
                sent = _literal(x.args[0])
                out.add(sent[:-1] if sent.endswith("=") else "")
            elif own and x.receiver is not None and x.name.endswith("="):
                out.add(x.name[:-1])
        todo += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *x.kwargs.values()) if y is not None]
        todo += x.block.body if x.block is not None else []
    return out - {""}


def _written_value(cls: str, name: str, file: str, line: int) -> tuple[MethodIR, MethodIR]:
    """(the reader, the writer) of what `self.name =` assigns: one more value the name may have."""
    held = Expr("ivar", line, value=f"@__exposed_{name}")
    writer = MethodIR(cls, name + "=", False, ["value"],
                      [Stmt("assign", line, target=held, expr=Expr("lvar", line, value="value"))], file, line, line,
                      "public", False)
    # no parameter is ever given: it only tells this definition from the block on the same line
    reader = MethodIR(cls, name, False, ["_held"], [Stmt("return", line, expr=held)], file, line, 0, "public", False)
    return reader, writer


def _doubt(project) -> dict:
    """(file, line, name) of a doubtful `expose` -> why its own sinks are doubtful too, or ""."""
    return project.cache.setdefault("rb_exposed_doubt", {})


def doubted(project, result):
    """`result`, never certain where the method that ran is a doubtful `expose`."""
    m = result.method
    why = None if m is None else _doubt(project).get((m.file, m.line, m.name))
    if why is None:
        return result
    hits = [replace(h, review=True, why=h.why or why) for h in result.hits] if why else result.hits
    return replace(result, ret=weaken(result.ret), hits=hits)


def exposes(stmts: list) -> list:
    """The `expose` calls among class level statements."""
    return [s.expr for s in stmts if s.expr is not None and s.expr.kind == "call" and s.expr.name in EXPOSES
            and (s.expr.receiver is None or s.expr.receiver.kind == "self")]


def _declared(project, cls: str, d) -> list:
    """The `expose` calls one definition of `cls` makes."""
    info = project.classes.get(cls)
    stmts = list(d.concern_included)
    if info is not None and info.kind == "class" and controller_class(project, cls, d.file):
        stmts += d.body
    return exposes(stmts)


def _name(e: Expr) -> str:
    return _literal(e.args[0]) if e.args else ""


def _read(project, d, e: Expr, name: str) -> tuple[list, str, int]:
    """(the body one `expose` of `name` gives, why it is not wholly read, its last line)."""
    rest = e.args[1:]
    block = e.block or (rest[0].block if len(rest) == 1 and rest[0].kind == "lambda" else None)
    unread = sorted(k for k in e.kwargs if block is not None or k not in _LOOKUP_OPTIONS)
    why = f"its option `{unread[0]}:`" if unread else ""
    if rest and (e.block is not None or block is None) or e.name == "expose_decorated":
        why = why or ("the decorator" if e.name == "expose_decorated" else "its argument")
    if block is not None:
        body = block.body
        if block.params:
            why = why or "what its block is given"
    else:
        body = _default(project, name, e.line, e.kwargs)
        if not body and not why:
            why = "what it looks up (no model of that name)"
    if why:
        project.gap(d.file, e.line, f"taint: `expose :{name}`: {why} is not read; what it holds may not be followed")
    return body, why, block.end_line if block is not None else e.line


def _defs(project) -> set:
    """What identifies each definition an `expose` gave."""
    return project.cache.setdefault("rb_exposed_defs", set())


def _at(m: MethodIR) -> tuple:
    return m.file, m.line, m.end_line, m.owner, m.name, len(m.params)


def gave(project, m: MethodIR) -> bool:
    """An `expose` gave this definition."""
    return _at(m) in _defs(project)


def united(project, results: list, out):
    """`out`, the union of the `results` of one call. Of an exposed name every definition was read, so the call is not
    also an unknown one, and it gives records where all that carries something does."""
    if not all(r.method is not None and r.certain and gave(project, r.method) for r in results):
        return out
    rets = [r.ret for r in results]
    records = [v for v in rets if v.tag in ("record", "relation")]
    carried = [v for v in rets if any(o.kind not in ("ivar", "param") for o in v.flows)]
    ret = out.ret
    # a request value beside a record stays plain: a redirect to a record is quiet
    if records and not ret.tag and len({v.tag for v in records}) == 1 and all(v in records for v in carried):
        models = {v.cls for v in records}
        ret = replace(ret, tag=records[0].tag, cls=models.pop() if len(models) == 1 else None)
    return replace(out, ret=ret, read=True)


def define(project, members, cls: str, d) -> None:
    """Add the methods the `expose`s of one definition of `cls` declare. A `def` of the same name stays."""
    mine = _declared(project, cls, d)
    if not mine:
        return
    scope = _scope(project, cls)
    everywhere = [(owner, other, e) for owner in scope for other in project.classes[owner].defs
                  for e in _declared(project, owner, other)]
    everywhere.sort(key=lambda x: (x[1].file, x[2].line))
    written = _assigned(project, scope)
    unsure = "" if "decent_exposure" in gems(project) else "`expose` may not be decent_exposure's here"
    for first in mine:
        name = _name(first)
        if not name:
            project.gap(d.file, first.line, "taint: `expose` with a name that is not literal: what it declares is not "
                                            "followed")
            continue
        if name in members.inst:
            continue
        values, unread, at = [], False, []
        for owner, other, e in everywhere:
            if _name(e) != name:
                continue
            body, why, end = _read(project, other, e, name)
            # two on one line are told apart by a parameter that is never given
            same = ["_again"] * (2 * at.count((other.file, e.line)))
            at.append((other.file, e.line))
            unread = unread or bool(why)
            values.append(MethodIR(owner, name, False, same, body, other.file, e.line, end, "public", other.partial))
        if unread or unsure:
            members.made.add(name)      # a call of it is never certain
            for m in values:
                _doubt(project)[m.file, m.line, name] = unsure
        if name in written:
            reader, writer = _written_value(values[0].owner, name, values[0].file, values[0].line)
            members.inst.setdefault(name + "=", [writer])
            values.append(reader)
        members.inst[name] = values
        members.exposed.add(name)
        _defs(project).update(_at(m) for m in values)


def methods(project, cls: str | None, name: str) -> list:
    """The definitions the `expose`s give `cls` under `name`: one for each value it may have."""
    from languages.ruby.engine.solver_resolve import get_resolver
    resolver = get_resolver(project)
    hit = resolver.lookup(cls, name, False, 0) if cls else None
    return hit[1] if hit is not None and name in resolver.members(hit[0]).exposed else []


def callback(project, cls: str, name: str) -> MethodIR | None:
    """What a callback named `name` runs. A doubtful one is run as a call, which judges every value it may have."""
    found = methods(project, cls, name)
    if len(found) < 2 and not any((m.file, m.line, name) in _doubt(project) for m in found):
        return found[0] if found else None
    cache = project.cache.setdefault("rb_exposed_callbacks", {})
    if (cls, name) not in cache:
        file, line = found[0].file, found[0].line
        call = Stmt("expr", line, expr=Expr("call", line, name=name))
        cache[cls, name] = MethodIR(cls, name, False, [], [call], file, line, line, "public", False)
    return cache[cls, name]


def names(project, cls: str) -> list:
    """What `cls` exposes by itself or through its concerns and parents: its views may call each."""
    from languages.ruby.engine.solver_resolve import get_resolver
    resolver = get_resolver(project)
    return sorted({n for a in project.ancestors(cls) if a in project.classes for n in resolver.members(a).exposed})


def bodies(project, cls: str) -> list:
    return [m.body for n in names(project, cls) for m in methods(project, cls, n)]
