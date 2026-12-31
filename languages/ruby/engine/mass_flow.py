"""RB-MASS-001, what reaches a write: unfiltered parameters passed on directly, through
one local or through one `*_params` method. Certain only for an unconditional write to a record."""
from __future__ import annotations

import re

from languages.ruby.engine.code_walk import (const, ident, is_web_class, root_of, statements, subtree,
                                             unconditional, units, walk)
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.project import RubyProject

_SINKS = ("new", "create", "create!", "update", "update!", "assign_attributes", "update_columns",
          "update_attributes", "update_attributes!", "build")
_CHAIN = ("[]", "require", "fetch", "dig")
_AS_HASH = ("to_unsafe_h", "to_unsafe_hash", "to_h", "to_hash")
_KEEPS_ALL = ("with_indifferent_access", "symbolize_keys", "deep_symbolize_keys", "stringify_keys", "merge",
              "reverse_merge", "dup", "deep_dup")
_TRIMS = ("delete", "except!", "slice!", "extract!", "delete_if", "reject!", "select!", "keep_if")
# calls on the parameters that leave them as they are (`permit!` drops nothing either)
_READS = ("[]", "require", "permit", "permit!", "fetch", "dig", "key?", "has_key?", "include?", "present?", "blank?",
          "nil?", "empty?", "any?", "to_h", "to_hash", "to_unsafe_h", "to_unsafe_hash", "==", "!=", "===", "!", "=~",
          "slice", "except", "values", "keys", "each", "map", "to_s", "to_i", "inspect", "presence", "match?",
          "downcase", "strip", "split", "&&", "||", "and", "or")
_CALLBACK = re.compile(r"^(?:prepend_|append_)?(?:before|around)_(?:action|filter)$")
_LOGS = ("debug", "info", "warn", "error", "fatal")


def _params(e: Expr | None) -> bool:
    """`params`, or a part of it taken by key: nothing filtered yet."""
    while e is not None and e.kind == "call" and e.name in _CHAIN and e.receiver is not None:
        e = e.receiver
    return e is not None and e.kind == "call" and e.name == "params" and e.receiver is None and not e.args


def _all_columns(args: list[Expr]) -> bool:
    return any(x.kind == "call" and x.name in ("column_names", "attribute_names") and const(x.receiver)
               for a in args for x in subtree(a))


def _raw(project, u, e: Expr | None, local: bool = True, method: bool = True):
    """(unit, expression, untouched) where every attribute was let in, if `e` holds that; else None.
    `untouched` is False when keys are taken out of the local on the way."""
    if e is None:
        return None
    if e.kind == "call" and e.receiver is not None:
        if e.name == "permit!" and not e.args and _params(e.receiver):
            return u, e, True
        if e.name == "permit" and _params(e.receiver) and _all_columns(e.args):
            return u, e, True
        if e.name in _AS_HASH:
            return _raw(project, u, e.receiver, local, method) or ((u, e, True) if _params(e.receiver) else None)
        if e.name in _KEEPS_ALL:
            return _raw(project, u, e.receiver, local, method)
        return None
    name = ident(e)
    if local and e.kind == "lvar":
        trimmed = any(x.kind == "call" and x.name in _TRIMS and x.receiver is not None and ident(x.receiver) == name
                      for x, _ in walk(project, u.stmts))
        for s in statements(project, u.stmts):
            if s.kind == "assign" and s.target is not None and s.target.kind == "lvar" and s.target.value == name:
                got = _raw(project, u, s.expr, False, method)
                if got:
                    return got[0], got[1], got[2] and not trimmed
        return None
    if method and e.kind == "call" and name.endswith("_params") and u.cls:
        return _returned(project, u.cls, name, local)
    return None


def _returned(project, cls: str, name: str, local: bool = True):
    """What the `*_params` method `name` of `cls` gives back, when that is unfiltered."""
    m = project.find_method(cls, name)
    if m is None or not m.body:
        return None
    u = next((x for x in units(project) if x.method is m), None)
    if u is None:
        return None
    values = [m.body[-1].expr] + [s.expr for s in statements(project, m.body) if s.kind == "return"]
    for value in values:
        got = _raw(project, u, value, local, False)
        if got:
            return got
    return None


def _is_model(project, name: str) -> bool:
    cls = project.resolve_const(name, []) if name else None
    if cls is None:
        return False
    return any(a in ("ApplicationRecord", "ActiveRecord::Base") for a in project.ancestors(cls)[1:]) or any(
        s.expr is not None and s.expr.kind == "call" and s.expr.name == "include"
        and any(const(x) == "Mongoid::Document" for x in s.expr.args) for _, s in project.class_body(cls))


def _record(project, u, e: Expr | None, depth: int = 0) -> bool:
    """A model class, or a variable or chain that starts at one."""
    head = root_of(e)
    if head is None:
        return False
    if head.kind == "const":
        return _is_model(project, const(head))
    name = ident(head)
    if name.startswith("current_"):
        return _is_model(project, "".join(p.capitalize() for p in name[8:].split("_")))
    if depth or head.kind not in ("lvar", "ivar"):
        return False
    # a local of this method; an instance variable of any method of the class
    scope = [u] if head.kind == "lvar" else [x for x in units(project) if x.cls == u.cls and x.file == u.file]
    return any(s.kind in ("assign", "opassign") and s.target is not None and s.target.kind == head.kind
               and s.target.value == head.value and _record(project, x, s.expr, 1)
               for x in scope for s in statements(project, x.stmts))


def _exposed(project, cls: str) -> set[str]:
    """The resources a class declares with decent_exposure."""
    return {str(s.expr.args[0].value) for _, s in project.class_body(cls)
            if s.expr is not None and s.expr.kind == "call" and s.expr.name == "expose" and s.expr.args}


def _is_params(e: Expr | None, names: set) -> bool:
    """`params`, a part of it taken by key, or a variable that holds one: the object itself, not a copy."""
    while e is not None and e.kind == "call" and e.name in _CHAIN and e.receiver is not None:
        e = e.receiver
    if e is not None and e.kind in ("lvar", "ivar"):
        return str(e.value) in names
    return e is not None and e.kind == "call" and e.name == "params" and not e.args \
        and (e.receiver is None or e.receiver.kind == "self")


def _touches(project, cls, stmts, depth: int = 0) -> bool:
    """Can this code change the parameters?"""
    names: set = set()
    for s in statements(project, stmts):
        if s.kind in ("assign", "opassign") and s.target is not None and s.target.kind in ("lvar", "ivar"):
            if ident(s.target) == "params":
                return True
            if _is_params(s.expr, names):
                names.add(str(s.target.value))
    for e, _ in walk(project, stmts):
        if e.kind != "call":
            continue
        if e.receiver is not None and _is_params(e.receiver, names) and e.name not in _READS:
            return True
        if e.name == "params=":
            return True
        owner = cls if e.receiver is None or e.receiver.kind == "self" else \
            project.resolve_const(const(e.receiver), [])
        m = project.find_method(owner, e.name) or project.find_method(owner, e.name, True) if owner else None
        for a in (*e.args, *e.kwargs.values()):
            if not _is_params(a, names) or e.name in _LOGS:
                continue
            if m is not None or a.kind != "call" or a.name != "[]":     # `params` itself, or a part a method gets
                return True
        if m is not None and depth < 3 and e.name != "params" and _touches(project, owner, m.body, depth + 1):
            return True
    return False


def _may_be_filtered(project, cls: str | None) -> bool:
    """Does the controller, a parent or a child change `params` before an action reads them?"""
    if cls is None:
        return False
    hit = project.cache.setdefault("rb_filtered", {})
    if cls not in hit:
        hit[cls] = any(_filters(project, c) for c in project.classes if c == cls or cls in project.ancestors(c))
    return hit[cls]


def _filters(project, cls: str) -> bool:
    if project.find_method(cls, "params") is not None:
        return True
    for _, s in project.class_body(cls):
        for e, _ in walk(project, [s]):
            if not (e.kind == "call" and e.receiver is None and _CALLBACK.match(e.name)):
                continue
            if e.block is not None and _touches(project, cls, e.block.body):
                return True
            for a in e.args:
                if a.kind == "sym":
                    m = project.find_method(cls, str(a.value))
                    if m is not None and _touches(project, cls, m.body):
                        return True
                elif a.kind == "lambda":
                    if a.block is None or _touches(project, cls, a.block.body):
                        return True
                else:
                    return True                             # an object whose code is not followed
    return False


def mass_writes(project: RubyProject):
    """(unit, expression, its call name, certain) for each path from the request to a write."""
    seen: dict = {}

    def sure(u, e) -> bool:
        if id(u) not in seen:
            seen[id(u)] = {id(x): ctx for x, ctx in walk(project, u.stmts)}
        ctx = seen[id(u)].get(id(e))
        return ctx is not None and unconditional(project, u, ctx)

    def unfiltered(*found) -> bool:
        return not any(_may_be_filtered(project, u.cls) or _touches(project, u.cls, u.stmts) for u in found)

    for u in units(project):
        if not is_web_class(project, u.cls):          # elsewhere `params` is the object's own
            continue
        for e, ctx in walk(project, u.stmts):
            if not (e.kind == "call" and e.name in _SINKS and e.receiver is not None and e.args):
                continue
            got = _raw(project, u, e.args[0])
            if got:
                certain = (got[2] and unconditional(project, u, ctx) and _record(project, u, e.receiver)
                           and sure(got[0], got[1]) and unfiltered(u, got[0]))
                yield got[0], got[1], got[1].name, certain
    # decent_exposure builds the record from `<name>_params` without a call that says so
    for cls in sorted({u.cls for u in units(project) if is_web_class(project, u.cls)}):
        for name in _exposed(project, cls):
            got = _returned(project, cls, f"{name}_params")
            if got:
                ctxs = {id(x): ctx for x, ctx in walk(project, got[0].stmts)}
                yield got[0], got[1], got[1].name, (got[2] and not ctxs[id(got[1])].conds
                                                    and not _may_be_filtered(project, cls) and unfiltered(got[0]))
