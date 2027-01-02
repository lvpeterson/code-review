"""Which project methods a call may reach, for `solver.py`.

A callee is certain only when exactly one definition can run: found through `self`, a constant or a known class, with no
unread ancestor in front of it and no second definition that could win. Everything else is a weak candidate."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from languages.ruby.engine import exposures
from languages.ruby.engine.ir import Expr, MethodIR, Stmt, default_stmts
from languages.ruby.engine.records import looks_like
from languages.ruby.engine.sinks import SinkCtx, _is_model
from languages.ruby.engine.taint import mentioned, text
from languages.ruby.engine.taint_tables import (CLEAN_METHODS, CLEANSERS, FINDERS, HTTP_READERS, HTTP_VERBS, MUTATORS,
                                                PARAMS_METHODS, PASS_THROUGH, RELATION_METHODS, REQUEST_ATTRS,
                                                SAFE_RECORD_ATTRS, UPLOAD_ATTRS)

MAX_CANDIDATES = 8
MAX_MODELS = 4            # models a call of unknown model is followed into

# names a library or the framework answers: an unknown receiver is never taken to be a project object for them
_NO_NAME_MATCH = frozenset().union(
    PASS_THROUGH, CLEAN_METHODS, MUTATORS, FINDERS, RELATION_METHODS, CLEANSERS, PARAMS_METHODS, HTTP_VERBS,
    HTTP_READERS, REQUEST_ATTRS, SAFE_RECORD_ATTRS, UPLOAD_ATTRS,
    "new initialize class send public_send __send__ render redirect_to redirect redirect_back head link_to button_to "
    "puts print p logger raise fail require require_relative load include extend prepend lambda proc loop each "
    "each_with_index each_with_object inject reduce times find_each map! save save! destroy destroy! create create! "
    "build t l raw html_safe content_tag tag halt error! yield super respond_to system eval exec spawn open "
    "attr_reader attr_writer attr_accessor delegate private protected public freeze define_method".split())
# names that Ruby, Rails and many classes define: on an object of unknown class they say nothing about a model
_COMMON = frozenset("name slug title key value type label".split())
# tags of values that are no project object
_PLAIN_TAGS = frozenset("params hash array request env upload pathname http_client http_response html_safe attr "
                        "meta".split())
_NOT_A_RECORD = frozenset("arel_table reflect_on_association reflect_on_all_associations column_for_attribute".split())
_EVERY_OBJECT = frozenset("Object Kernel BasicObject".split())     # reopened: every object has their methods
_REQUEST = frozenset("params request cookies headers env session flash response".split())
_STRUCT = re.compile(r"^Struct\.new\((.*)\)", re.S)


def _scope_block(e: Expr):
    """The body of `scope :name, -> (x) {..}` / `lambda {..}` / `proc {..}`, parenthesized or not."""
    body = e.args[1] if len(e.args) > 1 else e if e.block is not None else None
    while body is not None and body.kind == "other" and len(body.args) == 1:
        body = body.args[0]
    return body.block if body is not None else None


def get_resolver(project) -> "Resolver":
    if "rb_resolver" not in project.cache:
        project.cache["rb_resolver"] = Resolver(project)
    return project.cache["rb_resolver"]


def _returned(method: MethodIR) -> tuple[set, bool]:
    """(the instance variables a method hands out, whether it may hand out anything else)."""
    out, other = set(), False
    exprs: list = []
    stack = list(method.body)
    while stack:
        s = stack.pop()
        if s.kind == "return" and s.expr is not None:
            exprs.append(s.expr)
        stack += [*s.then, *s.orelse, *s.ensure, *(x for r in s.rescues for x in r.body)]
    last = method.body[-1] if method.body else None
    if last is not None and last.kind in ("assign", "opassign") and last.target is not None:
        exprs.append(last.target)
    elif last is not None and last.kind == "expr":
        exprs.append(last.expr)
    elif last is not None and last.kind != "return":
        other = True
    for e in exprs:
        while e.kind == "call" and e.name in ("||", "or") and e.receiver is not None:
            other, e = True, e.receiver
        if e.kind == "other" and e.value in ("assignment", "operator_assignment") and e.args:
            e = e.args[0]
        if e.kind in ("ivar", "cvar"):
            out.add(str(e.value))
        else:
            other = True
    return out, other


def reader_ivars(frame, name: str) -> tuple[list, bool]:
    """What a change to the result of the receiverless reader `name` reaches: (instance variables, all of them)."""
    resolver = get_resolver(frame.project)
    hit = resolver.lookup(frame.cls, name, frame.singleton, 0) if frame.cls and name not in frame.helpers else None
    if hit is None:
        return [], False
    found, other = set(), False
    for m in hit[1]:
        ivars, more = _returned(m)
        found |= ivars
        other = other or more
    return sorted(found), bool(found) and not other


def shared_class_state(project, cls: str | None, name: str) -> bool:
    """Two methods of the class family use `name`, or a macro reads it: what one writes the other may read."""
    if not cls:
        return False
    cache = project.cache.setdefault("rb_class_state", {})
    if (cls, name) not in cache:
        mine = set(project.ancestors(cls))
        family = mine | {c for c in project.classes if cls in project.ancestors(c)}
        users, macro = set(), False
        for c in sorted(family):
            info = project.classes.get(c)
            for d in info.defs if info is not None else []:
                for m in [*d.methods, *d.concern_class_methods]:
                    if any(x.kind in ("ivar", "cvar") and x.value == name for x in mentioned(default_stmts(m) + m.body)):
                        users.add((m.file, m.line))
                for s in d.body:
                    e = s.expr
                    if e is not None and e.kind == "call" and e.name.startswith(("attr", "cattr", "mattr")):
                        macro = macro or any(_lit(a) == name.lstrip("@") for a in e.args)
        cache[cls, name] = macro or len(users) > 1
    return cache[cls, name]


@dataclass
class Found:
    """The definitions a call may reach. `mode` says whose instance variables the callee sees: "self" the caller's,
    "obj" the receiver's, "new" a fresh object's, "class" none."""
    targets: list = field(default_factory=list)     # [(MethodIR, receiving class, singleton)]
    certain: bool = True
    mode: str = "self"
    cls: str | None = None                          # for "new": the class constructed


def _lit(e: Expr | None) -> str | None:
    return str(e.value).lstrip(":") if e is not None and e.kind in ("sym", "str") and isinstance(e.value, str) else None


def _name(e: Expr | None) -> str | None:
    """A name as `alias` writes it."""
    if e is None:
        return None
    return e.name if e.kind == "call" else _lit(e)


def _method(owner: str, name: str, params: list, body: list, file: str, line: int, singleton: bool = False,
            defaults: dict | None = None) -> MethodIR:
    return MethodIR(owner, name, singleton, params, body, file, line, line, "public", False, defaults or {})


def _reader(owner: str, name: str, file: str, line: int) -> MethodIR:
    return _method(owner, name, [], [Stmt("expr", line, expr=Expr("ivar", line, value="@" + name))], file, line)


def _writer(owner: str, name: str, file: str, line: int) -> MethodIR:
    body = [Stmt("assign", line, target=Expr("ivar", line, value="@" + name), expr=Expr("lvar", line, value="value"))]
    return _method(owner, name + "=", ["value"], body, file, line)


class Members:
    """The methods of one class or module, macros included."""

    def __init__(self):
        self.inst: dict = {}
        self.sing: dict = {}
        self.aliases: dict = {}
        self.delegates: dict = {}       # name -> (target, method name, file, line)
        self.made: set = set()          # names from `define_method`: never certain
        self.declared: set = set()      # names from macros that make no method here
        self.exposed: set = set()       # names from decent_exposure's `expose`
        self.module_function = False


class Resolver:
    def __init__(self, project):
        self.project = project
        self._members: dict = {}
        self._structs: dict | None = None
        self._names: dict | None = None
        self._tops: dict | None = None
        self._model_methods: dict | None = None
        self._shims: dict = {}

    # -- the class model ---------------------------------------------------------------------------------------------
    def structs(self) -> dict:
        """`Name = Struct.new(:a, :b) do ... end`: name -> (file, line, fields, block)."""
        if self._structs is None:
            self._structs = {}
            for rel in sorted(self.project.files):
                f = self.project.files[rel]
                self._scan_structs(rel, "", f.top)
                for c in f.classes:
                    self._scan_structs(rel, c.name + "::", c.body)
        return self._structs

    def _scan_structs(self, rel: str, prefix: str, stmts: list) -> None:
        for s in stmts:
            t, e = s.target, s.expr
            if s.kind == "assign" and t is not None and t.kind == "const" and e is not None and e.kind == "call" \
                    and e.name == "new" and e.receiver is not None and str(e.receiver.value) == "Struct":
                fields = [n for n in (_lit(a) for a in e.args) if n]
                self._structs[prefix + str(t.value)] = (rel, s.line, fields, e.block)

    def const(self, name: str, cls: str | None) -> str | None:
        """The project class a constant written inside `cls` names."""
        info = self.project.classes.get(cls) if cls else None
        nesting = info.defs[0].nesting + [cls] if info is not None else [cls] if cls else []
        found = self.project.resolve_const(name, nesting)
        if found is not None:
            return found
        structs = self.structs()
        for scope in [*reversed(nesting), ""]:
            cand = f"{scope}::{name}" if scope else name.lstrip(":")
            if cand in structs:
                return cand
        return None

    def members(self, cls: str) -> Members:
        m = self._members.get(cls)
        if m is None:
            m = self._members[cls] = Members()
            info = self.project.classes.get(cls)
            if info is not None:
                for d in info.defs:
                    for meth in d.methods:
                        (m.sing if meth.singleton else m.inst).setdefault(meth.name, []).append(meth)
                    for meth in d.concern_class_methods:
                        m.sing.setdefault(meth.name, []).append(meth)
                    for meth in self.project._included_defs(d):
                        if meth.name not in m.inst:
                            m.inst[meth.name] = [meth]
                for d in info.defs:
                    exposures.define(self.project, m, cls, d)
                    self._macros(m, cls, d.file, d.body + d.concern_included)
                    s = _STRUCT.match(d.superclass or "")
                    if s:
                        self._struct(m, cls, d.file, d.line, re.findall(r":(\w+)", s.group(1)))
            elif cls in self.structs():
                rel, line, fields, block = self.structs()[cls]
                for s in (block.body if block is not None else []):
                    e = s.expr
                    if e is not None and e.kind == "lambda" and e.value == "def" and e.block is not None:
                        m.inst.setdefault(e.name, []).append(_method(
                            cls, e.name, list(e.block.params), e.block.body, rel, e.line,
                            defaults=dict(e.block.defaults)))
                self._struct(m, cls, rel, line, fields)
        return m

    def _struct(self, m: Members, cls: str, file: str, line: int, fields: list) -> None:
        for n in fields:
            m.inst.setdefault(n, [_reader(cls, n, file, line)])
            m.inst.setdefault(n + "=", [_writer(cls, n, file, line)])
        body = [Stmt("assign", line, target=Expr("ivar", line, value="@" + n), expr=Expr("lvar", line, value=n))
                for n in fields]
        m.inst.setdefault("initialize", [_method(cls, "initialize", list(fields), body, file, line,
                                                 defaults={n: Expr("nil", line) for n in fields})])

    def _macros(self, m: Members, cls: str, file: str, stmts: list) -> None:
        for s in stmts:
            e = s.expr
            if e is None:
                continue
            if e.kind == "other" and e.value == "alias" and len(e.args) >= 2:
                new, old = _name(e.args[0]), _name(e.args[1])
                if new and old:
                    m.aliases[new] = old
                continue
            if e.kind != "call" or e.receiver is not None and e.receiver.kind != "self":
                continue
            names = [n for n in (_lit(a) for a in e.args) if n]
            if e.name in ("class_attribute", "cattr_accessor", "mattr_accessor", "cattr_reader", "mattr_reader",
                          "def_delegators", "def_delegator"):
                m.declared.update(names)
            elif e.name == "attribute":
                m.declared.update(names[:1])
            if e.name in ("attr_reader", "attr_accessor", "attr"):
                for n in names:
                    m.inst.setdefault(n, [_reader(cls, n, file, e.line)])
            if e.name in ("attr_writer", "attr_accessor"):
                for n in names:
                    m.inst.setdefault(n + "=", [_writer(cls, n, file, e.line)])
            if e.name == "alias_method" and len(names) >= 2:
                m.aliases[names[0]] = names[1]
            elif e.name == "delegate":
                to, prefix = _lit(e.kwargs.get("to")), e.kwargs.get("prefix")
                if to:
                    pre = "" if prefix is None or prefix.kind == "false" else (_lit(prefix) or to.lstrip("@")) + "_"
                    for n in names:
                        m.delegates[pre + n] = (to, n, file, e.line)
            elif e.name == "scope" and names:
                block = _scope_block(e)
                if block is None:
                    self.project.gap(file, e.line, f"taint: the body of scope {names[0]} could not be read")
                else:
                    m.sing[names[0]] = [MethodIR(cls, names[0], True, list(block.params), block.body, file, e.line,
                                                 block.end_line, "scope", False, dict(block.defaults))]
            elif e.name == "define_method" and names and e.block is not None:
                m.made.add(names[0])
                m.inst.setdefault(names[0], []).append(_method(
                    cls, names[0], list(e.block.params), e.block.body, file, e.line, defaults=dict(e.block.defaults)))
            elif e.name == "module_function" or e.name == "extend" and any(a.kind == "self" for a in e.args):
                m.module_function = True

    def _shim(self, cls: str, name: str, to: str, meth: str, file: str, line: int, arity: int) -> MethodIR:
        key = (cls, name, arity)
        if key not in self._shims:
            params = [f"a{i}" for i in range(arity)]
            target = Expr("ivar", line, value=to) if to.startswith("@") else Expr("call", line, name=to)
            call = Expr("call", line, name=meth, receiver=target, args=[Expr("lvar", line, value=p) for p in params])
            self._shims[key] = _method(cls, name, params, [Stmt("expr", line, expr=call)], file, line)
        return self._shims[key]

    def lookup(self, cls: str, name: str, singleton: bool, arity: int) -> tuple[str, list] | None:
        """(the ancestor that defines `name`, its definitions), aliases and macros included."""
        seen: set = set()
        while name not in seen:
            seen.add(name)
            renamed = None
            for a in self.project.ancestors(cls):
                m = self.members(a)
                if singleton:
                    if name in m.sing:
                        return a, m.sing[name]
                    info = self.project.classes.get(a)
                    mods = [*reversed(info.extends), f"{a}::ClassMethods"] if info is not None else []
                    for mod in mods:
                        if mod in self.project.classes:
                            for b in self.project.ancestors(mod):
                                if name in self.members(b).inst:
                                    return a, self.members(b).inst[name]
                    continue
                if name in m.inst:
                    return a, m.inst[name]
                if name in m.delegates:
                    to, meth, file, line = m.delegates[name]
                    return a, [self._shim(a, name, to, meth, file, line, arity)]
                if name in m.aliases:
                    renamed = m.aliases[name]
                    break
            if renamed is None:
                return None
            name = renamed
        return None

    def clear(self, cls: str, owner: str, name: str) -> bool:
        """Nothing unread stands in front of `owner`'s definition of `name`."""
        for a in self.project.ancestors(cls):
            info = self.project.classes.get(a)
            if info is None and a not in self.structs():
                return False
            if info is not None and info.partial:
                return False
            if a == owner:
                return name not in self.members(a).made
        return True

    def is_module(self, cls: str) -> bool:
        info = self.project.classes.get(cls)
        return info is not None and info.kind == "module"

    # -- name-only ---------------------------------------------------------------------------------------------------
    def by_name(self, name: str) -> list:
        if self._names is None:
            self._names = {}
            for cls in sorted(self.project.classes):
                for d in self.project.classes[cls].defs:
                    for m in d.methods:
                        if not m.singleton:
                            self._names.setdefault(m.name, []).append((m, cls, False))
            for rel in sorted(self.project.files):
                for m in self.project.files[rel].top_methods:
                    self._names.setdefault(m.name, []).append((m, None, False))
        return self._names.get(name, [])

    def model_methods(self, name: str) -> list:
        """The class methods and scopes of this name over every model of the project."""
        if self._model_methods is None:
            self._model_methods = {}
            for cls in sorted(self.project.classes):
                if not _is_model(SinkCtx(self.project, cls, "", str, False), cls):
                    continue
                for key, defs in self.members(cls).sing.items():
                    for m in defs:
                        self._model_methods.setdefault(key, []).append((m, cls, True))
        return self._model_methods.get(name, [])

    def on_records(self, frame, e: Expr, recv) -> Found | None:
        """`x.search(q)` where `x` may be a relation or association: the model cannot be told, so the few that define
        `search` are followed, never firmly; over more than that the call is named in a gap."""
        name, r = e.name, e.receiver
        if name in _NO_NAME_MATCH or not (r.kind == "call" and (r.receiver is not None or r.args)
                                          or r.kind in ("lvar", "ivar") or recv.tag in ("record", "relation", "attr")) or self._foreign(r, frame.cls):
            return None
        found = [t for t in self.model_methods(name) if not self.columns_only(frame, e, recv, t)]
        if not found:
            return None
        frame.project.cache.setdefault("rb_named_calls", set()).add(name)
        if len(found) > MAX_MODELS:
            frame.project.gap(frame.file, e.line, f"taint: `{text(e)}` was not tied to one of the {len(found)} models "
                                                  f"that define {name}; it is not followed")
            return None
        return Found(list(found), False, "class")

    def top(self, file: str, name: str) -> list:
        f = self.project.files.get(file)
        return [m for m in f.top_methods if m.name == name] if f is not None else []

    def enclosing(self, cls: str | None, file: str, line: int) -> MethodIR | None:
        for a in self.project.ancestors(cls) if cls else []:
            m = self.members(a)
            for table in (m.inst, m.sing):
                for name in table:
                    for meth in table[name]:
                        if meth.file == file and meth.line <= line <= meth.end_line:
                            return meth
        return None

    # -- resolution --------------------------------------------------------------------------------------------------
    def columns_only(self, frame, e: Expr, recv, target: tuple) -> bool:
        """`job.name`: a model's reader of a common name that asks nothing outside the record, on a receiver that is
        provably something else. Anything that may be the record is followed."""
        method, cls, _ = target
        if e.name not in _COMMON or e.args or e.kwargs or e.block is not None or cls is None \
                or not _is_model(SinkCtx(self.project, cls, "", str, False), cls) \
                or not self._no_record(frame, e.receiver, recv, cls):
            return False
        return not any(x.kind == "gvar" or x.kind == "call" and (
            x.receiver is None and x.name in _REQUEST or x.receiver is not None and x.receiver.kind == "const")
            for x in mentioned(default_stmts(method) + method.body))

    def _no_record(self, frame, r: Expr | None, recv, cls: str) -> bool:
        """Arel nodes, a class's own name, reflections and columns, a job, a subscriber's event."""
        if r is None or recv.tag == "record":
            return False
        if recv.tag in ("arel", "meta"):
            return True
        if r.kind == "call" and r.name == "class":
            return True
        x = r
        while x is not None and x.kind == "call":
            if x.name in _NOT_A_RECORD:
                return True
            x = x.receiver
        last = r.name if r.kind == "call" else str(r.value).lstrip("@$")
        if last == "job" or last.endswith("_job"):
            return not looks_like(self.project, last, cls)
        return last == "event" and frame.cls is not None \
            and any(a.endswith("Subscriber") for a in self.project.ancestors(frame.cls))

    def defines(self, cls: str, name: str) -> bool:
        """The class or an ancestor has a method or an accessor of this name."""
        return self.lookup(cls, name, False, 0) is not None or self.lookup(cls, name, True, 0) is not None \
            or any(name in self.members(a).declared for a in self.project.ancestors(cls))

    def bare(self, name: str, cls: str | None) -> list:
        """The methods a call without a receiver may reach by its name. In a controller that is no method of a class
        it is not related to; a module may be mixed in out of sight."""
        found = self.by_name(name)
        if not cls or not cls.endswith("Controller") or self.is_module(cls) or self._hands_on(cls):
            return found
        mine = set(self.project.ancestors(cls))
        if any(name in self.members(a).declared for a in mine):     # `def_delegators :runner, :run_it`
            return found
        return [f for f in found if f[1] is None or f[1] in mine or f[1] in _EVERY_OBJECT or self.is_module(f[1])
                or cls in self.project.ancestors(f[1])]

    def _hands_on(self, cls: str) -> bool:
        """Calls the class does not define go to another object."""
        return self.lookup(cls, "method_missing", False, 1) is not None or any(
            s.expr is not None and s.expr.kind == "call" and s.expr.name == "delegate_missing_to"
            for _, s in self.project.class_body(cls))

    def named(self, name: str, line: int, file: str, caller: str | None = None) -> Found | None:
        if name in _NO_NAME_MATCH or not (name[:1].isalpha() or name[:1] == "_"):
            return None
        found = self.bare(name, caller)
        if not found:
            return None
        if len(found) > MAX_CANDIDATES:
            self.project.gap(file, line, f"call to {name}: too many candidates")
            return None
        return Found(list(found), False, "obj")

    def _on(self, cls: str, name: str, singleton: bool, arity: int, mode: str) -> Found | None:
        hit = self.lookup(cls, name, singleton, arity)
        if hit is None:
            return None
        owner, defs = hit
        certain = len(defs) == 1 and self.clear(cls, owner, name)
        return Found([(m, cls, singleton) for m in defs], certain, mode)

    def resolve(self, frame, e: Expr, recv) -> Found | None:
        name, r, cls = e.name, e.receiver, frame.cls
        arity = len(e.args)
        if frame.view_helpers is not None and (r is None or r.kind == "self"):
            defs = frame.view_helpers.get(name)     # a template reaches its helpers and no other method by name
            return Found([(m, c, False) for m, c in defs], len(defs) == 1, "self") if defs else None
        if r is None or r.kind == "self":
            if r is None and name in frame.helpers:
                return Found([(frame.helpers[name], cls, False)])
            if cls is None:
                tops = self.top(frame.file, name)
                if tops:
                    return Found([(m, None, False) for m in tops], len(tops) == 1, "self")
            else:
                found = self._on(cls, name, frame.singleton, arity, "self")
                if found is not None:
                    if not frame.singleton and self.is_module(cls):
                        found.certain = False       # the class that includes the module may override
                    return found
                if frame.singleton and name == "new":
                    return Found(mode="new", cls=cls)
            return self.named(name, e.line, frame.file, cls) if r is None else None
        if r.kind == "const":
            full = self.const(str(r.value), cls)
            if full is not None:
                return self._constant(full, name, arity)
            if not recv.cls:
                return None
        if r.kind == "call" and r.name == "class" and cls and (r.receiver is None or r.receiver.kind == "self"):
            return self._constant(cls, name, arity)
        if recv.tag == "relation" and recv.cls:
            return self._on(recv.cls, name, True, arity, "class")
        if recv.cls:
            if recv.cls not in self.project.classes and recv.cls not in self.structs():
                return None
            return self._on(recv.cls, name, False, arity, "obj")
        if recv.tag in ("relation", "attr"):
            return self.on_records(frame, e, recv)
        if recv.tag in _PLAIN_TAGS or recv.literal is not None or self._foreign(r, cls):
            return None
        found, others = self.named(name, e.line, frame.file), self.on_records(frame, e, recv)
        if found is not None:
            found.targets = [t for t in found.targets if not self.columns_only(frame, e, recv, t)]
            found = found if found.targets else None
        if found is None or others is None:
            return found or others
        return Found(found.targets + others.targets, False, "obj")

    def _constant(self, full: str, name: str, arity: int) -> Found | None:
        if name == "new" and self.lookup(full, name, True, arity) is None:
            if self.is_module(full) or _is_model(SinkCtx(self.project, full, "", str, False), full):
                return None
            return Found(mode="new", cls=full)
        found = self._on(full, name, True, arity, "class")
        if found is not None:
            return found
        if self.is_module(full) and name in self.members(full).inst:
            defs = self.members(full).inst[name]
            return Found([(m, full, True) for m in defs], len(defs) == 1 and self.members(full).module_function,
                         "class")
        return None

    def _foreign(self, r: Expr, cls: str | None) -> bool:
        """A receiver that is request data, or a chain on a library's constant."""
        while r.kind == "call" and r.receiver is not None:
            r = r.receiver
        if r.kind == "call":
            return r.name in _REQUEST
        return r.kind in ("str", "interp", "array", "hash") or r.kind == "const" and self.const(str(r.value), cls) is None
