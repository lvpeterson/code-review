"""Methods that a class gets from outside its own body: `X.prepend(M)` / `include` / `extend` in a startup file, a
`class_eval` block, or a string of Ruby given to an eval. `project.ancestors` does not know them, so a method found there
may not be the one that runs. Everything here errs on the side of "may replace": a receiver that cannot be read
counts for every class."""
from __future__ import annotations

from dataclasses import dataclass, field

from languages.ruby.engine.deny import expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Expr, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.tables import IDENTITY_SETTERS

_MIXINS = ("include", "prepend", "extend")
_EVALS = ("class_eval", "class_exec", "module_eval", "module_exec", "instance_eval", "instance_exec", "eval")
_SENDS = ("send", "__send__", "public_send")
_ACCESSORS = ("attr_accessor", "attr_reader", "attr_writer", "delegate")
# in an eval or through `send`, `attr` too: elsewhere `x.attr(...)` is mostly something else
_EVALED_ACCESSORS = _ACCESSORS + ("attr",)
_EVERYWHERE = ("Object", "Kernel", "BasicObject", "Module", "Class")
RUBY_CORE = frozenset({
    "Array", "BasicObject", "Binding", "Class", "Comparable", "Delegator", "Enumerable", "Enumerator", "Exception",
    "FalseClass", "Float", "Hash", "Integer", "Kernel", "Method", "Module", "NilClass", "Numeric", "Object", "Proc",
    "Range", "Regexp", "Set", "StandardError", "String", "Struct", "Symbol", "Thread", "Time", "TrueClass"})
# Rails load hooks whose block runs in a class that is no controller
_OTHER_HOOKS = frozenset({
    "active_record", "active_record_fixtures", "active_record_sqlite3adapter", "active_record_mysql2adapter",
    "active_record_trilogyadapter", "active_record_postgresqladapter", "active_model", "active_job",
    "active_storage_blob", "active_storage_attachment", "active_storage_record", "action_mailer", "action_text_rich_text",
    "i18n"})
# The class of the page caching gem that writes a finished page to a file, after the action.
_PAGE_CACHE = "ActionController::Caching::Pages::PageCache"
_REACHING = frozenset({"session", "request", "env", "warden", "cookies", "controller", "binding", "reset_session"})
# stands for a method whose name a string builds (`"def #{name}"`)
ANY_NAME = "*"


@dataclass
class Change:
    target: str | None              # full class name, "*controller" for on_load(:action_controller), None: unreadable
    modules: list[str] = field(default_factory=list)
    methods: list[MethodIR] = field(default_factory=list)


def _text_of(e: Expr) -> str | None:
    """The Ruby source in a string literal; an interpolated part becomes a name of its own."""
    if e.kind == "str" and isinstance(e.value, str):
        return e.value
    if e.kind == "interp":
        return "".join(p.value if p.kind == "str" and isinstance(p.value, str) else "zz_unread" for p in e.parts)
    return None


def _method(name: str, b, file: str) -> MethodIR:
    return MethodIR("", name, False, list(b.params), b.body, file, b.line, b.end_line, "public", False, dict(b.defaults))


def eval_methods(e: Expr, file: str = "") -> list[MethodIR]:
    """The methods a string given to `class_eval` / `eval` defines."""
    out: list[MethodIR] = []
    for a in e.args if e.name in _EVALS else ():
        text = _text_of(a)
        if text is None or not any(w in text for w in ("def", "define_method", "alias", "attr", "delegate")):
            continue
        fir = parse_source(text, file)
        found = list(fir.top_methods)
        for c in fir.classes:
            found += c.methods + c.concern_class_methods
        for m in found:
            m.name = ANY_NAME if "zz_unread" in m.name else m.name
            m.partial = m.partial or bool(fir.errors)
        out += found
        out += _block_methods(list(fir.top), file)
    return out


def _block_methods(stmts: list[Stmt], file: str) -> list[MethodIR]:
    """`def`s, `define_method`s, aliases and accessors among statements (an alias or an accessor has no body to read, so
    it is partial)."""
    out: list[MethodIR] = []
    for st in walk_stmts(stmts):
        for x in stmt_exprs(st):
            if x.kind == "lambda" and x.value == "def" and x.block is not None:
                out.append(_method(x.name, x.block, file))
            elif x.kind == "call" and _sent(x)[0] in ("define_method", "define_singleton_method", "alias_method") \
                    and _sent(x)[1]:
                macro, args = _sent(x)
                name = str(args[0].value).lstrip(":") if args[0].kind in ("sym", "str") else ANY_NAME
                out.append(_method(name, x.block, file) if x.block is not None and macro != "alias_method" else
                           MethodIR("", name, False, [], [], file, x.line, x.line, "public", True))
            elif x.kind == "call" and (x.receiver is None or x.receiver.kind == "self") \
                    and _sent(x)[0] in _EVALED_ACCESSORS:
                macro, args = _sent(x)
                out += _accessors(macro, x, args, file)
            elif x.kind == "other" and x.value == "alias" and x.args:
                a = x.args[0]
                name = a.name if a.kind == "call" else str(a.value).lstrip(":")
                out.append(MethodIR("", name, False, [], [], file, x.line, x.line, "public", True))
    return out


def with_owner(stmts: list[Stmt], owner: str = ""):
    """(expression, class or module written inside `stmts` that it stands in, "" for none) for every expression."""
    def ex(e: Expr | None, own: str):
        if e is None:
            return
        yield e, own
        kids = [e.receiver, e.block_pass, *e.args, *e.parts, *kw_exprs(e)]
        if e.kind == "other" and e.value in ("class", "module") and e.args and e.args[0].kind == "const":
            name = str(e.args[0].value)
            own = name[2:] if name.startswith("::") else f"{own}::{name}" if own else name
        elif e.kind == "other" and e.value in ("class", "module", "singleton_class"):
            own = "?"
        for k in kids:
            yield from ex(k, own)
        if e.block is not None:
            yield from st(default_stmts(e.block) + e.block.body, own)

    def st(lst: list[Stmt], own: str):
        for s in lst:
            for root in (s.target, s.expr, s.cond):
                yield from ex(root, own)
            for part in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues)):
                yield from st(part, own)

    yield from st(stmts, owner)


def other_hook(x: Expr) -> bool:
    """`ActiveSupport.on_load(:active_record) do ... end`: the block runs in a class that is no controller."""
    return (x.name == "on_load" and x.receiver is not None and x.receiver.kind == "const"
            and str(x.receiver.value).lstrip(":") == "ActiveSupport" and len(x.args) == 1 and not x.kwargs
            and x.args[0].kind == "sym" and x.args[0].value in _OTHER_HOOKS)


def in_page_cache(owner: str) -> bool:
    return owner == _PAGE_CACHE or owner.startswith(_PAGE_CACHE + "::")


def reaches_request(x: Expr) -> bool:
    """Code of the page cache that may get at the request or the controller."""
    if x.kind in ("ivar", "lvar"):
        return str(x.value).lstrip("@") in _REACHING
    return x.kind == "call" and (x.name in _REACHING or x.name in IDENTITY_SETTERS)


def _sent(x: Expr) -> tuple[str, list[Expr]]:
    if x.name in _SENDS and x.args and x.args[0].kind in ("sym", "str"):
        return str(x.args[0].value), x.args[1:]
    return x.name, x.args


def _target(project: RubyProject, r: Expr | None, own: str | None) -> str | None:
    """The class a receiver names, also as `X.singleton_class`; the enclosing class without one."""
    while r is not None and r.kind == "call" and r.name == "singleton_class":
        r = r.receiver
    if r is None or r.kind == "self":
        return own
    if r.kind != "const":
        return None
    text = str(r.value).lstrip(":")
    return project.resolve_const(text, []) or text


def _accessor_names(macro: str, x: Expr, args: list[Expr]) -> list[str]:
    """The methods `attr_*` / `delegate` define. `delegate ..., prefix:` renames them, so any name may be one."""
    if "prefix" in x.kwargs:
        return [ANY_NAME]
    names = [str(a.value) if a.kind in ("sym", "str") else ANY_NAME for a in args if a.kind != "hash"]
    if macro == "attr_writer":
        return [n if n == ANY_NAME else n + "=" for n in names]
    if macro == "attr_accessor":
        return names + [n + "=" for n in names if n != ANY_NAME]
    return names


def _accessors(macro: str, x: Expr, args: list[Expr], file: str) -> list[MethodIR]:
    return [MethodIR("", n, False, [], [], file, x.line, x.line, "public", True)
            for n in _accessor_names(macro, x, args)]


def _change(project: RubyProject, x: Expr, own: str | None, file: str) -> Change | None:
    name, args = _sent(x)
    bare = x.receiver is None or x.receiver.kind == "self"
    if name in _MIXINS and not bare:
        mods = [str(a.value).lstrip(":") for a in args if a.kind == "const"]
        made = [Stmt("expr", a.line, expr=a) for a in args if a.kind != "const"]
        return Change(_target(project, x.receiver, own), mods, _block_methods(made, file))
    if name in _EVALS:
        c = Change(_target(project, x.receiver, own), [], eval_methods(x, file))
        if x.block is not None and not bare:
            c.methods += _block_methods(x.block.body, file)
            for st in walk_stmts(x.block.body):
                for y in stmt_exprs(st):
                    if y.kind == "call" and (y.receiver is None or y.receiver.kind == "self"):
                        n, a2 = _sent(y)
                        if n in _MIXINS:
                            c.modules += [str(a.value).lstrip(":") for a in a2 if a.kind == "const"]
        return c if c.methods or c.modules else None
    if name in ("define_method", "alias_method") and not bare:
        return Change(_target(project, x.receiver, own), [], _block_methods(
            [Stmt("expr", x.line, expr=Expr("call", x.line, name=name, args=args, block=x.block))], file))
    if not bare and (name in _ACCESSORS or name == "attr" and x.receiver.kind == "const"):
        return Change(_target(project, x.receiver, own), [], _accessors(name, x, args, file))
    if name == "on_load" and x.block is not None and args and str(args[0].value).startswith("action_controller"):
        inner = _change(project, Expr("call", x.line, name="class_eval", receiver=Expr("const", x.line, value="ActionController::Base"),
                                      block=x.block), own, file)
        return Change("*controller", inner.modules, inner.methods) if inner is not None else None
    return None


def changes(project: RubyProject) -> list[Change]:
    hit = project.cache.get("outside_changes")
    if hit is None:
        hit = []
        for rel in sorted(project.files):
            fir = project.files[rel]
            groups: list[tuple[str | None, list[Stmt]]] = [(None, list(fir.top))]
            groups += [(None, default_stmts(m) + m.body) for m in fir.top_methods]
            for c in fir.classes:
                groups.append((c.name, c.body + c.concern_included))
                groups += [(c.name, default_stmts(m) + m.body) for m in c.methods + c.concern_class_methods]
            for own, stmts in groups:
                for st in walk_stmts(stmts):
                    for x in stmt_exprs(st):
                        c = _change(project, x, own, rel) if x.kind == "call" else None
                        if c is not None and (c.modules or c.methods):
                            hit.append(c)
        project.cache["outside_changes"] = hit
    return hit


# Calls on a controller class that only ask it something, or that `changes` and the callback replay already read
_ASKS = frozenset({"render", "renderer", "helpers", "new", "name", "to_s", "descendants", "subclasses", "action_methods",
                   "superclass", "ancestors", "instance_method", "instance_methods", "public_instance_methods", "const_get",
                   "singleton_class", "controller_name", "controller_path", "class", "allocate", "freeze", "logger"})


def class_code(project: RubyProject) -> dict[str, list[tuple[str, list[Stmt]]]]:
    """Class-level code that a class gets from elsewhere, as (file, statements) for each class: `X.some_macro :a`, the
    block of `X.class_eval`, and of `on_load(:action_controller)` (for "*controller"). A class handed to other code
    (`Gem.install(X)`) counts as a call `install(self)` in it. Code inside methods is not read."""
    hit = project.cache.get("outside_class_code")
    if hit is None:
        hit = project.cache["outside_class_code"] = {}
        for rel in sorted(project.files):
            fir = project.files[rel]
            for stmts in [fir.top, *(c.body + c.concern_included for c in fir.classes)]:
                for st in walk_stmts(stmts):
                    for x in stmt_exprs(st):
                        if x.kind == "call":
                            for target, code in _class_code(project, x):
                                hit.setdefault(target, []).append((rel, code))
    return hit


def _class_code(project: RubyProject, x: Expr):
    name, args = _sent(x)
    if x.name == "on_load" and x.block is not None and args and str(args[0].value).startswith("action_controller"):
        yield "*controller", _as_self(x.block.body, x.block.params)
    if x.receiver is None or x.receiver.kind != "const" or name.endswith("?") or not name[:1].isalpha():
        return
    target = _target(project, x.receiver, None)
    if name in _EVALS:
        text = _text_of(args[0]) if args and x.block is None else None
        yield target, _as_self(x.block.body, x.block.params) if x.block is not None else \
            list(parse_source(text, "").top) if text else []
    elif name not in _ASKS:
        yield target, [Stmt("expr", x.line, expr=Expr("call", x.line, name=name, args=args, kwargs=x.kwargs, block=x.block,
                                                  dyn_keys=x.dyn_keys))]
    if name != "new":
        for a in [*args, *x.kwargs.values()]:
            if a.kind == "const":
                yield _target(project, a, None), [Stmt("expr", x.line, expr=Expr("call", x.line, name=name, args=[
                    Expr("self", x.line)]))]


def _as_self(stmts: list[Stmt], params: list[str]) -> list[Stmt]:
    """`stmts` plus one call for each use of the block's parameter, which is the class itself."""
    names = {p.lstrip("*&").rstrip(":") for p in params}
    more = [Stmt("expr", x.line, expr=Expr("call", x.line, name=x.name, args=[Expr("self", x.line)]))
            for st in walk_stmts(stmts) for x in stmt_exprs(st) if x.kind == "call"
            and any(a is not None and a.kind == "lvar" and a.value in names
                    for a in (x.receiver, *x.args, *kw_exprs(x)))]
    return list(stmts) + more


def _reaches(c: Change, line: list[str], every: bool) -> bool:
    if every or c.target is None or c.target in _EVERYWHERE or c.target in line:
        return True
    return c.target == "*controller" and any(a.startswith("ActionController::") for a in line)


def outside_methods(project: RubyProject, cls: str | None, name: str) -> list[MethodIR]:
    """Every method that may run instead of (or under) `name` of class `cls` because of a change made elsewhere."""
    key = ("outside_methods", cls)
    table = project.cache.get(key)
    if table is None:
        table = {}
        line = project.ancestors(cls) if cls is not None else []
        for c in changes(project):
            if not _reaches(c, line, cls is None):
                continue
            found = list(c.methods)
            for mod in c.modules:
                full = project.resolve_const(mod, []) or mod
                for a in project.ancestors(full):
                    if a in project.classes and a not in line:
                        found += project.classes[a].methods.values()
            for m in found:
                # a string whose method names cannot be read counts only for a class it certainly changes
                if m.name != ANY_NAME or c.target is not None:
                    table.setdefault(m.name, []).append(m)
        project.cache[key] = table
    return table.get(name, []) + (table.get(ANY_NAME, []) if name != ANY_NAME else [])


def value_methods(project: RubyProject, name: str) -> list[MethodIR]:
    """The methods called `name` that a change made elsewhere gives to a class, for a call on a value: its class is not
    known, or it is one of Ruby's. A name that cannot be read counts for a change of a Ruby class only."""
    table = project.cache.get("outside_value_methods")
    if table is None:
        table = project.cache["outside_value_methods"] = {}
        for c in changes(project):
            for m in c.methods:
                if m.name != ANY_NAME or c.target in RUBY_CORE:
                    table.setdefault(m.name, []).append(m)
    return table.get(name, []) + (table.get(ANY_NAME, []) if name != ANY_NAME else [])
