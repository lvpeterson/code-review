"""decent_exposure: what an `expose` declares, read as a method of the class or concern that declares it.

A block or lambda is the method's body. A bare `expose :post` is a stored record of the model (or what its
`post_params` build). Whatever cannot be read is a gap. Never certain: that, a name the controller also assigns with
`self.name =`, two `expose`s of one name, and any `expose` in a project without the gem."""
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


def _assigned(project, cls: str) -> set:
    """The names that `cls`, a parent, a concern or a subclass assigns through `self`."""
    out: set = set()
    mine = set(project.ancestors(cls))
    todo: list = []
    for c in sorted(mine | {c for c in project.classes if cls in project.ancestors(c)}):
        info = project.classes.get(c)
        for d in info.defs if info is not None else []:
            todo += [*d.body, *d.concern_included]
            todo += [s for m in [*d.methods, *d.concern_class_methods, *project._included_defs(d)] for s in m.body]
    while todo:
        x = todo.pop()
        if isinstance(x, Stmt):
            if x.kind in ("assign", "opassign"):
                out.add(_written(x.target))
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


def _writable(cls: str, name: str, body: list, file: str, line: int) -> tuple[list, MethodIR]:
    """(the reader's body, the writer): what was assigned is read back before the block's value."""
    held = Expr("ivar", line, value=f"@__exposed_{name}")
    value = Expr("lvar", line, value="value")
    writer = MethodIR(cls, name + "=", False, ["value"], [Stmt("assign", line, target=held, expr=value)], file, line,
                      line, "public", False)
    return [Stmt("if", line, cond=held, then=[Stmt("return", line, expr=held)]), *body], writer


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


def define(project, members, cls: str, d) -> None:
    """Add the methods the `expose`s of one definition of `cls` declare. A `def` of the same name stays."""
    info = project.classes.get(cls)
    stmts = list(d.concern_included)
    if info is not None and info.kind == "class" and controller_class(project, cls, d.file):
        stmts += d.body
    found = exposes(stmts)
    written = _assigned(project, cls) if found else set()
    unsure = "" if not found or "decent_exposure" in gems(project) else "`expose` may not be decent_exposure's here"
    for e in found:
        name = _literal(e.args[0]) if e.args else ""
        if not name:
            project.gap(d.file, e.line, "taint: `expose` with a name that is not literal: what it declares is not "
                                        "followed")
            continue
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
            project.gap(d.file, e.line, f"taint: `expose :{name}`: {why} is not read; what it holds may not be "
                                        "followed")
        if name in members.inst:
            if name in members.exposed:     # Ruby takes the last one; both are judged, neither is certain
                first = members.inst[name][0]
                either = Stmt("if", e.line, cond=Expr("other", e.line, value="which_expose"), then=first.body,
                              orelse=body)
                members.inst[name] = [replace(first, body=[either])]
                members.made.add(name)
                _doubt(project)[first.file, first.line, name] = "two `expose`s declare this name"
            continue
        if name in written:
            body, writer = _writable(cls, name, body, d.file, e.line)
            members.inst.setdefault(name + "=", [writer])
            _doubt(project)[d.file, e.line, name] = ""
        members.inst[name] = [MethodIR(cls, name, False, [], body, d.file, e.line,
                                       block.end_line if block is not None else e.line, "public", d.partial)]
        members.exposed.add(name)
        if why or unsure:
            members.made.add(name)      # a call of it is never certain
            _doubt(project)[d.file, e.line, name] = unsure


def method(project, cls: str | None, name: str):
    """The method an `expose` gives `cls` under `name`, or None."""
    from languages.ruby.engine.solver_resolve import get_resolver
    resolver = get_resolver(project)
    hit = resolver.lookup(cls, name, False, 0) if cls else None
    return hit[1][0] if hit is not None and name in resolver.members(hit[0]).exposed else None


def names(project, cls: str) -> list:
    """What `cls` exposes by itself or through its concerns and parents: its views may call each."""
    from languages.ruby.engine.solver_resolve import get_resolver
    resolver = get_resolver(project)
    return sorted({n for a in project.ancestors(cls) if a in project.classes for n in resolver.members(a).exposed})


def bodies(project, cls: str) -> list:
    found = [method(project, cls, n) for n in names(project, cls)]
    return [m.body for m in found if m is not None]
