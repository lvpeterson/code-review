"""JWT, password hashing, session and timing-comparison code rules.

  jwt_rules         PY-SESS-001 (verification off or weakened), PY-SESS-003 (token without `exp`)
  password_hashing  PY-SESS-002
  session_fixation  PY-SESS-004
  timing_compare    PY-SESS-005

Library names are matched only when the module imports them. A finding is cleared only on
evidence that covers the same object on the same path; what cannot be read is REVIEW.
"""
from __future__ import annotations

import ast
import re
import string
from dataclasses import replace
from typing import Optional

from checks.py import env
from checks.py.callgraph import _dotted
from checks.py.config_model import read_value
from checks.py.project import PyProject
from checks.py.rulebase import app_modules, call_sites
from checks.py.rules_crypto import (_FUNCS, _Out, _Tree, _arg, _callers, _kw, _lib, _returned, _splat,
                                    _targets, _tree, _weak_hash)

_SCOPE = _FUNCS + (ast.Module,)
_STAR_NAMES = {
    "jwt": ("decode", "decode_complete", "encode", "get_unverified_header"),
    "jose.jwt": ("decode", "encode", "get_unverified_header", "get_unverified_claims"),
    "flask": ("session",),
}


def _q(project: PyProject, module: str, expr) -> str:
    """`_lib`, plus the few names a star import of a JWT library or Flask brings in."""
    q = _lib(project, module, expr)
    if not q and isinstance(expr, ast.Name) and expr.id not in project.symbols(module):
        q = next((f"{s}.{expr.id}" for s in project._stars.get(module, ())
                  if expr.id in _STAR_NAMES.get(s, ())), "")
    return q


def _scope_of(tree: _Tree, node):
    return next((p for p in tree.up(node) if isinstance(p, _SCOPE)), None)


def _segs(name: str) -> list:
    return [s.lower() for s in env._SEGMENT.findall(name)]


def _const_str(node) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


# -- control flow -------------------------------------------------------------------------------

_LOOPS = (ast.For, ast.AsyncFor, ast.While)


def _fails_closed(block: list) -> bool:
    """True when an except block leaves the function without handing anything back."""
    last = block[-1]
    return isinstance(last, ast.Raise) or (
        isinstance(last, ast.Return)
        and (last.value is None or (isinstance(last.value, ast.Constant) and not last.value.value)))


def _conditions(tree: _Tree, node, stop) -> set:
    """The (ancestor, slot) pairs between `node` and `stop` under which `node` may not run."""
    out: set = set()
    child = node
    for p in tree.up(node):
        if p is stop:
            break
        if isinstance(p, (ast.If, ast.IfExp) + _LOOPS):
            for slot in ("body", "orelse"):
                part = getattr(p, slot)
                if child is part or (isinstance(part, list) and child in part):
                    out.add((id(p), slot))
        elif isinstance(p, ast.Try):
            if child in p.body and not all(_fails_closed(h.body) for h in p.handlers):
                out.add((id(p), "body"))
            elif child in p.handlers or child in p.orelse:
                out.add((id(child), "handler"))
        elif isinstance(p, (ast.With, ast.AsyncWith)):
            if any("suppress" in ast.dump(i.context_expr) for i in p.items):
                out.add((id(p), "body"))
        elif isinstance(p, ast.BoolOp) and child is not p.values[0]:
            out.add((id(p), "bool"))
        elif isinstance(p, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                            ast.match_case) + _FUNCS):
            out.add((id(p), "body"))
        child = p
    return out


def _loops(tree: _Tree, node) -> set:
    return {id(p) for p in tree.up(node) if isinstance(p, _LOOPS)}


# -- dict arguments ------------------------------------------------------------------------------


class _Map:
    """What a mapping expression may hold: every value each key can get, and whether part of it
    could not be read. A value is an expression node, or a `_Lit` for a resolved constant."""

    def __init__(self):
        self.entries: dict = {}
        self.unreadable = False

    def put(self, key: str, value) -> None:
        self.entries.setdefault(key, []).append(value)


class _Lit:
    def __init__(self, value):
        self.value = value


_HARMLESS = {"print", "len", "dict", "str", "repr", "bool", "isinstance", "sorted", "list"}


def _mutations(scope, name: str):
    """(node) for every statement or call of `scope` that can change the mapping `name`."""
    for n in ast.walk(scope):
        if isinstance(n, ast.Assign):
            if isinstance(n.value, ast.Name) and n.value.id == name:
                yield "alias", None, n.value  # changes through the other name are not followed
            for t in n.targets:
                if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == name:
                    yield "item", t.slice, n.value
        elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == name:
            yield "merge", None, n.value
        elif isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == name:
                if f.attr == "update":
                    for a in n.args:
                        yield "merge", None, a
                    for k in n.keywords:
                        if k.arg is None:
                            yield "merge", None, k.value
                        else:
                            yield "item", ast.Constant(k.arg), k.value
                elif f.attr == "setdefault" and len(n.args) == 2:
                    yield "item", n.args[0], n.args[1]
            else:
                yield "passed", n, None


def _read_map(project: PyProject, module: str, node, out: _Map, seen: set, safe=lambda call: False) -> _Map:
    """Merge every value `node` can hold into `out`. `safe(call)` says a call only reads it."""
    tree = _tree(project, module)
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            if k is None:
                _read_map(project, module, v, out, seen, safe)
                continue
            key = read_value(project, module, k)
            if key.state == "const" and isinstance(key.value, str):
                out.put(key.value, v)
            else:
                out.unreadable = True
    elif isinstance(node, ast.Call) and _dotted(node.func) == "dict":
        for a in node.args:
            _read_map(project, module, a, out, seen, safe)
        for k in node.keywords:
            if k.arg is None:
                _read_map(project, module, k.value, out, seen, safe)
            else:
                out.put(k.arg, k.value)
    elif isinstance(node, ast.IfExp):
        _read_map(project, module, node.body, out, seen, safe)
        _read_map(project, module, node.orelse, out, seen, safe)
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        _read_map(project, module, node.left, out, seen, safe)
        _read_map(project, module, node.right, out, seen, safe)
    elif isinstance(node, ast.Constant) and node.value is None:
        pass
    elif isinstance(node, ast.Name) and tree.bindings(node):
        if node.id in seen:
            return out
        seen.add(node.id)
        for value in tree.bindings(node):
            if value is None:
                out.unreadable = True
            else:
                _read_map(project, module, value, out, seen, safe)
        scope = _scope_of(tree, node)
        if not isinstance(scope, ast.Module) and not any(
                isinstance(n, ast.Name) and n.id == node.id and isinstance(n.ctx, ast.Store) for n in ast.walk(scope)):
            scope = project.module(module).pf.tree
        for kind, key, value in _mutations(scope, node.id):
            if kind == "alias":
                out.unreadable = True
            elif kind == "merge":
                _read_map(project, module, value, out, seen, safe)
            elif kind == "item":
                k = read_value(project, module, key)
                if k.state == "const" and isinstance(k.value, str):
                    out.put(k.value, value)
                else:
                    out.unreadable = True
            else:  # handed to other code, which may change it
                call = key
                args = list(call.args) + [k.value for k in call.keywords if k.arg is not None]
                if any(isinstance(a, ast.Name) and a.id == node.id for a in args) \
                        and _dotted(call.func) not in _HARMLESS and not safe(call):
                    out.unreadable = True
    else:
        v = read_value(project, module, node)
        if v.state == "const" and isinstance(v.value, dict):
            for k, item in v.value.items():
                out.put(str(k), _Lit(item))
        else:
            out.unreadable = True
    return out


def _flag(project: PyProject, module: str, values: list) -> str:
    """"off", "on" or "unknown" for a verification switch; "on" when it is never set."""
    states = set()
    for node in values:
        if isinstance(node, _Lit):
            states.add("on" if node.value else "off")
            continue
        v = read_value(project, module, node)
        states.add("unknown" if v.state != "const" else "on" if v.value else "off")
    return "off" if "off" in states else "unknown" if "unknown" in states else "on"


# -- JWT ----------------------------------------------------------------------------------------

_DECODE = {"jwt.decode", "jwt.decode_complete", "jwt.api_jwt.decode", "jwt.api_jwt.decode_complete",
           "jose.jwt.decode", "jose.jws.verify"}
_ENCODE = {"jwt.encode", "jwt.api_jwt.encode", "jose.jwt.encode"}
_PEEK = {"jwt.get_unverified_header", "jwt.api_jws.get_unverified_header",
         "jose.jwt.get_unverified_claims", "jose.jwt.get_unverified_header", "jose.jwt.get_unverified_headers",
         "jose.jws.get_unverified_claims", "jose.jws.get_unverified_header", "jose.jws.get_unverified_headers"}
_HEADER = {q for q in _PEEK if "header" in q}
_CODECS = {"jwt.PyJWT", "jwt.PyJWS", "jwt.api_jwt.PyJWT"}
_JWT_VERBS = {"decode", "decode_complete", "encode", "get_unverified_header"}


def _jwt_name(project: PyProject, module: str, func) -> str:
    """The JWT library function a callee refers to: imported name, local alias or PyJWT object."""
    tree = _tree(project, module)
    q = _q(project, module, func)
    if q:
        return q
    if isinstance(func, ast.Name):
        for value in tree.bindings(func):
            if value is not None and not isinstance(value, ast.Call):
                ref = _q(project, module, value)
                if ref in _DECODE | _ENCODE | _PEEK:
                    return ref
    elif isinstance(func, ast.Attribute) and func.attr in _JWT_VERBS and _codecs(project, module, func.value):
        return f"jwt.{func.attr}"
    return ""


def _made_by(project: PyProject, module: str, expr) -> list:
    """The calls whose result `expr` may hold."""
    tree = _tree(project, module)
    if isinstance(expr, ast.Call):
        return [expr]
    if isinstance(expr, ast.Name):
        made = tree.bindings(expr)
    elif isinstance(expr, ast.Attribute):  # `self.codec = jwt.PyJWT()`
        made = [n.value for n in tree.nodes if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Attribute) and t.attr == expr.attr for t in n.targets)]
    else:
        made = []
    return [m for m in made if isinstance(m, ast.Call)]


def _codecs(project: PyProject, module: str, expr) -> list:
    """The `PyJWT(...)` constructor calls behind `expr`."""
    return [m for m in _made_by(project, module, expr) if _q(project, module, m.func) in _CODECS]


def _partials(project: PyProject, module: str, func) -> list:
    """The `functools.partial(<decode>, ...)` calls a callee may be."""
    if not isinstance(func, (ast.Name, ast.Attribute)):
        return []
    return [m for m in _made_by(project, module, func) if _q(project, module, m.func) == "functools.partial"
            and m.args and _jwt_name(project, module, m.args[0]) in _DECODE]


def _merged_call(partial: ast.Call, call: ast.Call) -> ast.Call:
    """The decode that calling a partial makes: its arguments first, the call's keywords winning."""
    own = {k.arg for k in call.keywords if k.arg is not None}
    keywords = [k for k in partial.keywords if k.arg is None or k.arg not in own] + call.keywords
    return ast.copy_location(ast.Call(partial.args[0], partial.args[1:] + call.args, keywords), call)


def _from_header(project: PyProject, module: str, node, depth: int = 0) -> bool:
    """True when the value of `node` is taken out of an unverified token header."""
    if node is None or depth > 6:
        return False

    def again(x) -> bool:
        return _from_header(project, module, x, depth + 1)

    if isinstance(node, (ast.Subscript, ast.Attribute, ast.Starred, ast.Await)):
        return again(node.value)
    if isinstance(node, ast.Call):
        q = _jwt_name(project, module, node.func)
        if q in _HEADER:
            return True
        if q.endswith(".decode_complete"):
            return _verification(project, module, node)[0] == "off"
        if isinstance(node.func, ast.Attribute):
            return again(node.func.value)
        return _dotted(node.func) in ("str", "list", "tuple", "set") and any(again(a) for a in node.args)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(again(e) for e in node.elts)
    if isinstance(node, ast.BoolOp):
        return any(again(v) for v in node.values)
    if isinstance(node, ast.IfExp):
        return again(node.body) or again(node.orelse)
    if isinstance(node, ast.Name):
        return any(again(v) for v in _tree(project, module).bindings(node))
    return False


def _algorithms(project: PyProject, module: str, node, depth: int = 0) -> set:
    """What an `algorithms` expression can hold: "none", "header", "unknown", "ok", "absent"."""
    if isinstance(node, _Lit):
        items = node.value if isinstance(node.value, (list, tuple, set)) else [node.value]
        if node.value is None:
            return {"absent"}
        return {("none" if str(x).strip().lower() == "none" else "ok") if isinstance(x, str) else "unknown"
                for x in items} or {"ok"}
    if depth > 6:
        return {"unknown"}

    def again(x) -> set:
        return _algorithms(project, module, x, depth + 1)

    def union(nodes) -> set:
        return set().union(*[again(x) for x in nodes]) if nodes else {"ok"}

    if isinstance(node, ast.Constant):
        return _algorithms(project, module, _Lit(node.value))
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return union(node.elts)
    if isinstance(node, ast.Starred):
        return again(node.value)
    if isinstance(node, ast.IfExp):
        return union([node.body, node.orelse])
    if isinstance(node, ast.BoolOp):
        return union(node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return union([node.left, node.right])
    if _from_header(project, module, node):
        return {"header"}
    tree = _tree(project, module)
    if isinstance(node, ast.Name) and tree.bindings(node):
        values = tree.bindings(node)
        if any(v is None for v in values):
            return {"unknown"}
        out = union(values)
        scope = _scope_of(tree, node)
        for n in ast.walk(scope) if scope is not None else ():
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("append", "extend")
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == node.id):
                out |= union(n.args)
        return out
    v = read_value(project, module, node)
    if v.state == "env":  # the operator's value, with no default that ships
        return {"ok"}
    if v.state == "const" and (v.value is None or isinstance(v.value, (str, list, tuple, set))):
        return _algorithms(project, module, _Lit(v.value))
    return {"unknown"}


def _verification(project: PyProject, module: str, call: ast.Call, shift: int = 0) -> tuple:
    """(signature verification "on"/"off"/"unknown", algorithm states, options map) of a decode
    call. `shift` skips the leading arguments of `functools.partial`."""
    func = call.args[0] if shift else call.func
    q = _jwt_name(project, module, func)
    args = ast.Call(call.func, call.args[shift:], call.keywords)

    def reads_only(other: ast.Call) -> bool:
        return (_jwt_name(project, module, other.func) in _DECODE or _q(project, module, other.func) in _CODECS
                or bool(_partials(project, module, other.func)))

    spread = _Map()
    for k in call.keywords:
        if k.arg is None:
            _read_map(project, module, k.value, spread, set(), reads_only)
    starred = any(isinstance(a, ast.Starred) for a in args.args)
    hidden = starred or spread.unreadable

    def given(pos: Optional[int], name: str) -> list:
        node = _arg(args, pos, name)
        return ([node] if node is not None else []) + spread.entries.get(name, [])

    jws = q == "jose.jws.verify"
    positions = {"verify": 3 if jws else None, "algorithms": 2, "options": 3}
    third = _arg(args, 2)
    if q.startswith("jwt.") and third is not None:  # PyJWT 1.x: decode(token, key, verify, algorithms, options)
        v = read_value(project, module, third)
        if v.state == "const" and isinstance(v.value, bool):
            positions = {"verify": 2, "algorithms": 3, "options": 4}
    options = _Map()
    certain: set = set()  # keys a literal at the call site sets for sure
    for node in [] if jws else given(positions["options"], "options"):
        if isinstance(node, ast.Dict):
            certain |= {_const_str(k) for k in node.keys}
        if isinstance(node, _Lit):
            options.unreadable = True
        else:
            _read_map(project, module, node, options, set(), reads_only)
    if hidden and not jws and _arg(args, positions["options"], "options") is None:
        options.unreadable = True
    codecs = _codecs(project, module, func.value) if isinstance(func, ast.Attribute) else []
    for codec in codecs:  # options given to the decoder apply to every decode it makes
        ctor = _Map()
        node = _arg(codec, 1 if _q(project, module, codec.func).endswith("PyJWS") else 0, "options")
        if node is not None:
            _read_map(project, module, node, ctor, set(), reads_only)
        elif _splat(codec):
            ctor.unreadable = True
        for key, values in ctor.entries.items():
            if key not in certain:
                options.entries.setdefault(key, []).extend(values)
        if ctor.unreadable and "verify_signature" not in certain:
            options.unreadable = True
    verify = given(positions["verify"], "verify")
    states = {_flag(project, module, verify), _flag(project, module, options.entries.get("verify_signature", []))}
    signature = "off" if "off" in states else "unknown" if "unknown" in states or options.unreadable or (
        hidden and not verify) else "on"

    algorithms: set = set()
    for node in given(positions["algorithms"], "algorithms"):
        algorithms |= _algorithms(project, module, node)
    if not algorithms:
        algorithms = {"unknown"} if hidden else {"absent"}
    return signature, algorithms, options


_OFF_TITLE = "JWT signature verification is off"
_OFF_DESC = ("The token is accepted without checking its signature, so anyone can write their own claims. "
             "Verify with the key and an explicit algorithm list.")


def _judge_decode(project: PyProject, site, q: str, rel: str, out: _Out, shift: int = 0) -> None:
    call, module, line = site.call, site.module, site.call.lineno
    signature, algorithms, options = _verification(project, module, call, shift)

    def add(sev, title, desc, confidence=None):
        out.add("PY-SESS-001", sev, title, desc, rel, line, confidence)

    if signature == "off":
        add("high", _OFF_TITLE, _OFF_DESC)
    if "none" in algorithms:
        add("high", "JWT accepts the 'none' algorithm",
            "A token with alg 'none' has no signature. Remove it from `algorithms`.")
    if "header" in algorithms:
        add("high", "JWT algorithm is taken from the token",
            "The sender chooses how the token is verified. Pass a fixed `algorithms` list.")
    if signature == "off":
        return
    if signature == "unknown":
        add("medium", "JWT decode options could not be read",
            "Confirm that signature verification stays on.", "REVIEW")
    if "unknown" in algorithms:
        add("medium", "JWT algorithm list could not be read",
            "Confirm it is a fixed list without 'none' and cannot come from the token.", "REVIEW")
    if "absent" in algorithms and not shift:
        add("medium", "JWT decoded without an algorithm list",
            "Pass `algorithms=[...]` so the token cannot pick the verification method.")
    for claim in ("verify_exp", "verify_aud"):
        keyword = _kw(call, claim)  # PyJWT 1.x
        values = options.entries.get(claim, []) + ([keyword] if keyword is not None else [])
        if _flag(project, module, values) == "off":
            add("medium", f"JWT {claim[7:]} claim is not checked",
                f"`{claim}` is off, so a token that is expired or meant for another service is accepted.")


def _root_name(node) -> Optional[str]:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _covered(project: PyProject, module: str, peek: ast.Call, decodes: list) -> bool:
    """True when a verifying decode of the same token variable runs on every path from `peek`."""
    tree = _tree(project, module)
    token = _arg(peek, 0, "token", "jwt")
    if token is None or _root_name(token) is None:
        return False
    scope = _scope_of(tree, peek)
    for call, effective in decodes:  # `call` is in the tree; `effective` has a partial's arguments
        other = _arg(effective, 0, "jwt", "token")
        if other is None or ast.dump(other) != ast.dump(token) or _scope_of(tree, call) is not scope:
            continue
        signature, algorithms, _ = _verification(project, module, effective)
        if signature != "on" or algorithms & {"none", "header"}:
            continue
        if not _conditions(tree, call, scope) <= _conditions(tree, peek, scope) \
                or not _loops(tree, peek) <= _loops(tree, call):
            continue
        low, high = sorted((peek.lineno, call.lineno))
        between = [n for n in ast.walk(scope) if low < getattr(n, "lineno", 0) <= high]
        if any(isinstance(n, ast.Name) and n.id == _root_name(token) and isinstance(n.ctx, ast.Store)
               for n in between):
            continue
        if call.lineno > peek.lineno and any(
                isinstance(n, (ast.Break, ast.Continue))
                or (isinstance(n, ast.Return) and n.lineno < call.lineno and not _fails_closed([n]))
                for n in between):
            continue
        return True
    return False


# -- a header read only for its key id -----------------------------------------------------------


def _only_kid(tree: _Tree, peek: ast.Call) -> bool:
    """True when nothing but `kid` is ever taken out of the header `peek` returns."""
    def reads_kid(node) -> bool:
        parent = tree.parents.get(id(node))
        if isinstance(parent, ast.Subscript) and parent.value is node:
            return _const_str(parent.slice) == "kid" and isinstance(parent.ctx, ast.Load)
        call = tree.parents.get(id(parent))
        return (isinstance(parent, ast.Attribute) and parent.attr == "get" and isinstance(call, ast.Call)
                and call.func is parent and bool(call.args) and _const_str(call.args[0]) == "kid")

    if reads_kid(peek):
        return True
    held = tree.parents.get(id(peek))
    if not (isinstance(held, ast.Assign) and len(held.targets) == 1 and isinstance(held.targets[0], ast.Name)):
        return False
    name, scope = held.targets[0].id, _scope_of(tree, peek)
    if isinstance(scope, ast.Module):
        return False  # a module-level name can be read from anywhere
    uses = [n for n in ast.walk(scope) if isinstance(n, ast.Name) and n.id == name and n is not held.targets[0]]
    return all(isinstance(n.ctx, ast.Load) and reads_kid(n) for n in uses)


class _Paths:
    """Walks a function: does a path that read the header return without verifying the token?
    A state is "before" (not read yet), "read" or "verified"."""

    def __init__(self, peek: ast.Call, decodes: list):
        self.peek, self.decodes = peek, {id(d) for d in decodes}
        self.bad = False
        self.jumps: list = []  # states at `break` and `continue`, per loop

    def expr(self, node, states: set, certain: bool = True) -> set:
        """The states after evaluating `node`; a decode that may be skipped verifies nothing."""
        if node is None:
            return states
        inner = certain and not isinstance(node, (ast.BoolOp, ast.IfExp, ast.Lambda, ast.ListComp,
                                                  ast.SetComp, ast.DictComp, ast.GeneratorExp))
        for child in ast.iter_child_nodes(node):
            states = self.expr(child, states, inner)
        if node is self.peek:
            states = {"read" if x == "before" else x for x in states}
        elif certain and id(node) in self.decodes:
            states = {"verified"} if states else states
        return states

    def block(self, stmts: list, states: set, seen: Optional[set] = None) -> set:
        """The states that fall out of the end of `stmts`; `seen` collects every state on the way."""
        for stmt in stmts:
            if seen is not None:
                seen |= states
            states = self.stmt(stmt, states, seen)
            if seen is not None:
                seen |= states
        return states

    def stmt(self, stmt, states: set, seen) -> set:
        if not states or isinstance(stmt, _FUNCS + (ast.ClassDef,)):
            return states
        if isinstance(stmt, ast.Raise):
            self.expr(stmt, states)
            return set()
        if isinstance(stmt, ast.Return):
            self.bad = self.bad or "read" in self.expr(stmt.value, states)
            return set()
        if isinstance(stmt, (ast.Break, ast.Continue)):
            if self.jumps:
                self.jumps[-1] |= states
            return set()
        if isinstance(stmt, ast.If):
            states = self.expr(stmt.test, states)
            return self.block(stmt.body, states, seen) | self.block(stmt.orelse, states, seen)
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            states = self.expr(stmt.test if isinstance(stmt, ast.While) else stmt.iter, states)
            self.jumps.append(set())
            once = states | self.block(stmt.body, states, seen)
            twice = once | self.block(stmt.body, once | self.jumps[-1], seen)
            out = twice | self.jumps.pop()
            return out | self.block(stmt.orelse, out, seen)
        if isinstance(stmt, ast.Try):
            raised: set = set(states)  # a handler can start from any point of the body
            out = self.block(stmt.orelse, self.block(stmt.body, states, raised), seen)
            for handler in stmt.handlers:
                out |= self.block(handler.body, raised, seen)
            return self.block(stmt.finalbody, out, seen)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                states = self.expr(item.context_expr, states)
            inside: set = set(states)
            out = self.block(stmt.body, states, inside)
            if any("suppress" in ast.dump(i.context_expr) for i in stmt.items):
                out |= inside
            return out
        if isinstance(stmt, ast.Match):
            states = self.expr(stmt.subject, states)
            out = set(states)
            for case in stmt.cases:
                out |= self.block(case.body, states, seen)
            return out
        return self.expr(stmt, states)


def _key_lookup(project: PyProject, module: str, peek: ast.Call, decodes: list) -> bool:
    """True when the header only picks the key, and every path from reading it either verifies
    the same token with fixed algorithms or raises."""
    tree = _tree(project, module)
    token = _arg(peek, 0, "token", "jwt")
    scope = _scope_of(tree, peek)
    if token is None or _root_name(token) is None or not isinstance(scope, _FUNCS) \
            or not _only_kid(tree, peek):
        return False
    if any(isinstance(n, ast.Name) and n.id == _root_name(token) and isinstance(n.ctx, ast.Store)
           and n.lineno >= peek.lineno for n in ast.walk(scope)):
        return False
    good = []
    for call, effective in decodes:
        other = _arg(effective, 0, "jwt", "token")
        if other is None or ast.dump(other) != ast.dump(token) or _scope_of(tree, call) is not scope:
            continue
        signature, algorithms, _ = _verification(project, module, effective)
        if signature == "on" and algorithms == {"ok"}:
            good.append(call)
    paths = _Paths(peek, good)
    left = paths.block(scope.body, {"before"})
    return bool(good) and not paths.bad and "read" not in left


def _authlib(project: PyProject, site, rel: str, out: _Out) -> None:
    node = _arg(site.call, 0, "algorithms")
    if node is None:
        states = {"unknown"} if _splat(site.call) else set()
    else:
        states = _algorithms(project, site.module, node)
    if states & {"none", "header"}:
        out.add("PY-SESS-001", "high", "JWT accepts the 'none' algorithm or one the token chooses",
                "Give `JsonWebToken` a fixed list of signing algorithms.", rel, site.call.lineno)
    elif "unknown" in states:
        out.add("PY-SESS-001", "medium", "JWT algorithm list could not be read",
                "Confirm it is a fixed list without 'none'.", rel, site.call.lineno, "REVIEW")


# -- JWT expiry: does the payload have `exp` when it is encoded? ---------------------------------


def _join(states: set) -> str:
    if len(states) == 1:
        return next(iter(states))
    return "unknown" if "unknown" in states else "maybe"


class _Exp:
    """"exp", "noexp", "maybe" or "unknown" for a payload expression at a point of the module."""

    def __init__(self, project: PyProject, module: str):
        self.project, self.module = project, module
        self.tree = _tree(project, module)

    def value(self, node, at, depth: int = 0) -> str:
        if node is None or depth > 8:
            return "unknown"
        if isinstance(node, ast.Dict):
            parts, opaque = [], False
            for k, v in zip(node.keys, node.values):
                if k is None:
                    parts.append(self.value(v, at, depth + 1))
                    continue
                key = read_value(self.project, self.module, k)
                if key.state != "const":
                    opaque = True
                elif key.value == "exp":
                    return "exp"
            return self._spread(parts, opaque)
        if isinstance(node, ast.Call) and _dotted(node.func) == "dict":
            if any(k.arg == "exp" for k in node.keywords):
                return "exp"
            parts = [self.value(a, at, depth + 1) for a in node.args]
            parts += [self.value(k.value, at, depth + 1) for k in node.keywords if k.arg is None]
            return self._spread(parts, False)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "copy" and not node.args:
                return self.value(node.func.value, at, depth + 1)
            if _dotted(node.func) in ("copy.copy", "copy.deepcopy") and len(node.args) == 1:
                return self.value(node.args[0], at, depth + 1)
            return "unknown"
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self._spread([self.value(node.left, at, depth + 1), self.value(node.right, at, depth + 1)], False)
        if isinstance(node, ast.IfExp):
            return _join({self.value(node.body, at, depth + 1), self.value(node.orelse, at, depth + 1)})
        if isinstance(node, ast.Name):
            return self.name(node.id, at, depth)
        v = read_value(self.project, self.module, node)
        if v.state == "const" and isinstance(v.value, dict):
            return "exp" if "exp" in v.value else "noexp"
        return "unknown"

    @staticmethod
    def _spread(parts: list, opaque: bool) -> str:
        if "exp" in parts:
            return "exp"
        if opaque or "unknown" in parts:
            return "unknown"
        return "maybe" if "maybe" in parts else "noexp"

    def name(self, name: str, at, depth: int) -> str:
        """Walk back from `at` to the statement that last decides whether `name` has `exp`."""
        cond: set = set()
        child = at
        for parent in self.tree.up(at):
            for _, block in ast.iter_fields(parent):
                if not isinstance(block, list) or child not in block:
                    continue
                for stmt in reversed(block[:block.index(child)]):
                    effect = self.effect(stmt, name, depth, cond)
                    if effect is not None:
                        return self._settle(effect, cond)
            if isinstance(parent, _FUNCS):
                a = parent.args
                params = a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x is not None]
                if any(p.arg == name for p in params):
                    return self._settle("unknown", cond)
            child = parent
        return "unknown"

    @staticmethod
    def _settle(state: str, cond: set) -> str:
        if state == "exp":
            return "maybe" if "drop" in cond else "unknown" if "unknown" in cond else "exp"
        if state == "noexp":
            return "unknown" if "unknown" in cond else "maybe" if "add" in cond else "noexp"
        return state

    def effect(self, stmt, name: str, depth: int, cond: set) -> Optional[str]:
        """What `stmt` decides about `name`; what it only may do goes into `cond`."""
        if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Match)):
            if self.guarantees(stmt, name, depth):
                return "exp"
            for inner in ast.walk(stmt):
                if inner is stmt or not isinstance(inner, ast.stmt) or hasattr(inner, "body"):
                    continue
                got = self.effect(inner, name, depth, cond)
                if got is not None:
                    cond.add({"exp": "add", "noexp": "drop"}.get(got, "unknown"))
            return None
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return None

        def mine(x) -> bool:
            return isinstance(x, ast.Name) and x.id == name

        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            for t in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]):
                if mine(t):
                    return self.value(stmt.value, stmt, depth + 1)
                if isinstance(t, ast.Subscript) and mine(t.value):
                    key = read_value(self.project, self.module, t.slice)
                    if key.state != "const":
                        return "unknown"
                    if key.value == "exp":
                        return "exp"
                elif isinstance(t, (ast.Tuple, ast.List)) and any(mine(e) for e in t.elts):
                    return "unknown"
        if isinstance(stmt, ast.AugAssign) and mine(stmt.target):
            got = self.value(stmt.value, stmt, depth + 1)
            return None if got == "noexp" else "exp" if got == "exp" else "unknown"
        if isinstance(stmt, ast.Delete):
            if any(isinstance(t, ast.Subscript) and mine(t.value) and _const_str(t.slice) == "exp"
                   for t in stmt.targets):
                return "noexp"
        for call in (n for n in ast.walk(stmt) if isinstance(n, ast.Call)):
            f = call.func
            if isinstance(f, ast.Attribute) and mine(f.value):
                first = _const_str(call.args[0]) if call.args else None
                if f.attr == "setdefault" and first == "exp":
                    return "exp"
                if f.attr == "pop" and first == "exp":
                    return "noexp"
                if f.attr == "clear":
                    return "noexp"
                if f.attr == "update":
                    if any(k.arg == "exp" for k in call.keywords):
                        return "exp"
                    got = [self.value(a, stmt, depth + 1) for a in call.args]
                    got += [self.value(k.value, stmt, depth + 1) for k in call.keywords if k.arg is None]
                    if "exp" in got:
                        return "exp"
                    if any(g != "noexp" for g in got):
                        return "unknown"
                continue
            args = list(call.args) + [k.value for k in call.keywords]
            if any(mine(a) for a in args) and _dotted(f) not in _HARMLESS | {"json.dumps"} \
                    and _jwt_name(self.project, self.module, f) not in _ENCODE \
                    and not _dotted(f).startswith(("log.", "logger.", "logging.")):
                return "unknown"
        return None

    def guarantees(self, stmt, name: str, depth: int) -> bool:
        """True when every path through the compound statement leaves `name` with `exp`."""
        def block(stmts: list) -> bool:
            state = False
            for s in stmts:
                got = self.effect(s, name, depth + 1, set())
                if got is not None:
                    state = got == "exp"
            return state or (bool(stmts) and isinstance(stmts[-1], (ast.Raise, ast.Return)))

        if depth > 8:
            return False
        if isinstance(stmt, ast.If):
            return block(stmt.body) and block(stmt.orelse)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            return block(stmt.body)
        if isinstance(stmt, ast.Try):
            return block(stmt.finalbody) or (
                block(stmt.body + stmt.orelse) and all(block(h.body) for h in stmt.handlers))
        return False


def _judge_encode(project: PyProject, site, rel: str, out: _Out) -> None:
    call = site.call
    payload = _arg(call, 0, "payload", "claims")
    if payload is None:
        state = "unknown"
    else:
        state = _Exp(project, site.module).value(payload, _statement(_tree(project, site.module), payload))
    if state == "exp":
        return
    if state == "unknown":
        out.add("PY-SESS-003", "low", "JWT payload could not be read",
                "Confirm the token carries an `exp` claim.", rel, call.lineno, "REVIEW")
        return
    out.add("PY-SESS-003", "medium", "JWT issued without an expiry",
            "A token with no `exp` claim stays valid for ever once it leaks. Set `exp` on every token.",
            rel, call.lineno, "REVIEW" if state == "maybe" else None)


def _statement(tree: _Tree, node):
    """The innermost statement that holds `node`."""
    return node if isinstance(node, ast.stmt) else next((p for p in tree.up(node) if isinstance(p, ast.stmt)), node)


def _imports(project: PyProject, module: str, *libs: str) -> bool:
    bound = list(project._bindings.get(module, {}).values()) + list(project._stars.get(module, ()))
    return any(b.split(".")[0] in libs for b in bound)


def jwt_rules(project: PyProject) -> list:
    out = _Out()
    peeks: list = []
    decodes: dict = {}
    for site in call_sites(project):
        module, call = site.module, site.call
        if not _imports(project, module, "jwt", "jose", "authlib"):
            continue
        rel = project.module(module).pf.rel
        q = _jwt_name(project, module, call.func)
        partials = [] if q else _partials(project, module, call.func)
        if q in _DECODE:
            decodes.setdefault(module, []).append((call, call))
            _judge_decode(project, site, q, rel, out)
        elif partials:
            for partial in partials:
                merged = _merged_call(partial, call)
                decodes.setdefault(module, []).append((call, merged))
                _judge_decode(project, replace(site, call=merged), _jwt_name(project, module, merged.func), rel, out)
        elif q == "functools.partial" and call.args:
            target = _jwt_name(project, module, call.args[0])
            if target in _DECODE:
                _judge_decode(project, site, target, rel, out, shift=1)
        elif q in _PEEK:
            peeks.append((site, rel))
        elif q in _ENCODE:
            _judge_encode(project, site, rel, out)
        elif q in ("authlib.jose.JsonWebToken", "authlib.jose.rfc7519.JsonWebToken"):
            _authlib(project, site, rel, out)
    for site, rel in peeks:
        found = decodes.get(site.module, [])
        if not _covered(project, site.module, site.call, found) and not (
                _jwt_name(project, site.module, site.call.func) in _HEADER
                and _key_lookup(project, site.module, site.call, found)):
            out.add("PY-SESS-001", "medium", "Token read without verification",
                    "Claims and header of an unverified token are attacker input. Nothing in this function "
                    "verifies the same token on every path.", rel, site.call.lineno, "REVIEW")
    return out.list()


# -- password hashing ----------------------------------------------------------------------------

_FAST = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "blake2s",
         "sha3_224", "sha3_256", "sha3_384", "sha3_512")
_HMAC = ("hmac.new", "hmac.HMAC", "hmac.digest")
_PASSWORD = re.compile(r"passw|pwd|passphrase")
_ABOUT = {"token", "url", "link", "id", "len", "length", "type", "name", "count", "field", "policy", "hint",
          "file", "path", "reset"}  # a last segment that says the value is not the password itself
_HASH_VERBS = {"hash", "check", "verify", "set", "make", "encrypt", "encode", "validate", "compare"}
_MIN_ITERATIONS = 100000


def _password_segment(seg: str) -> bool:
    return seg == "pw" or bool(_PASSWORD.search(seg))


def _password_name(name: str) -> bool:
    segs = [s for s in _segs(name) if not s.isdigit()]
    return any(map(_password_segment, segs)) and segs[-1] not in _ABOUT


def _has_password(tree: _Tree, node, seen: set) -> bool:
    """True when a password-named value flows into `node`, through locals and joins."""
    if node is None or len(seen) > 40:
        return False

    def again(x) -> bool:
        return _has_password(tree, x, seen)

    if isinstance(node, ast.Name):
        if _password_name(node.id):
            return True
        if node.id in seen:
            return False
        seen.add(node.id)
        values = [v for v in tree.bindings(node) if v is not None]
        scope = _scope_of(tree, node)
        values += [n.value for n in ast.walk(scope) if scope is not None and isinstance(n, ast.AugAssign)
                   and isinstance(n.target, ast.Name) and n.target.id == node.id]
        return any(again(v) for v in values)
    if isinstance(node, ast.Attribute):
        return _password_name(node.attr) or (node.attr in ("data", "value") and again(node.value))
    if isinstance(node, ast.Subscript):
        key = _const_str(node.slice)
        return _password_name(key) if key is not None else again(node.value)
    if isinstance(node, ast.Call):
        f = node.func
        leaf = f.attr if isinstance(f, ast.Attribute) else _dotted(f)
        if leaf == "len":
            return False
        if leaf == "getattr" and len(node.args) > 1 and _const_str(node.args[1]) is not None:
            return _password_name(_const_str(node.args[1]))
        if leaf in ("get", "pop") and node.args and _const_str(node.args[0]) is not None:
            return _password_name(_const_str(node.args[0]))
        if _password_name(leaf):
            return True
        parts = list(node.args) + [k.value for k in node.keywords]
        if isinstance(f, ast.Attribute):
            parts.append(f.value)
        return any(again(p) for p in parts)
    if isinstance(node, (ast.Compare, ast.Constant, ast.Lambda)):
        return False
    return any(again(c) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr))


def _hash_data(project: PyProject, tree: _Tree, module: str, call: ast.Call, algorithm: str) -> list:
    """What is fed to the hash made by `call`: its argument and later `.update(...)` calls."""
    pos = 1 if algorithm == "new" or algorithm in _HMAC else 0
    names = ("msg",) if algorithm in _HMAC else ("data", "string")  # an HMAC key is not the data
    data = [x for x in [_arg(call, pos, *names)] if x is not None]
    targets = set(_targets(tree, call))
    scope = _scope_of(tree, call)
    for n in ast.walk(scope) if targets and scope is not None else ():
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "update"
                and isinstance(n.func.value, ast.Name) and n.func.value.id in targets):
            data.extend(n.args)
    return data


def _parameters(fn, data: list, tree: _Tree) -> list:
    """The parameters of `fn` that reach `data`."""
    a = fn.args
    names = [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs]
    used: set = set()
    todo = list(data)
    while todo:
        for n in ast.walk(todo.pop()):
            if isinstance(n, ast.Name) and n.id not in used:
                used.add(n.id)
                todo.extend(v for v in tree.bindings(n) if v is not None)
    return [n for n in names if n in used and n not in ("self", "cls")]


def _caller_passes_password(project: PyProject, module: str, fn, params: list) -> Optional[str]:
    """The text naming a caller that hands `fn` a password for one of `params`."""
    a = fn.args
    order = [p.arg for p in a.posonlyargs + a.args]
    if order and order[0] in ("self", "cls"):
        order = order[1:]
    for where, outer in _callers(project, module, fn):
        other = _tree(project, where)
        for name in params:
            node = _arg(outer, order.index(name) if name in order else None, name)
            if node is not None and _has_password(other, node, set()):
                caller = next((p.name for p in other.up(outer) if isinstance(p, _FUNCS)), "")
                return f" A password is passed in by {f'`{caller}`' if caller else 'module level code'}."
    return None


def _iterations(project: PyProject, site, rel: str, out: _Out) -> None:
    node = _arg(site.call, 3, "iterations")
    if node is None and not _splat(site.call):
        return
    v = read_value(project, site.module, node) if node is not None else None
    if v is not None and v.state == "env":
        return
    if v is not None and v.state == "const" and isinstance(v.value, int):
        if v.value < _MIN_ITERATIONS:
            out.add("PY-SESS-002", "medium", "PBKDF2 with too few iterations",
                    f"{v.value} iterations is cheap to brute force. Use at least {_MIN_ITERATIONS} "
                    "(600000 for SHA-256) or a password hasher such as argon2 or bcrypt.", rel, site.call.lineno)
        return
    out.add("PY-SESS-002", "low", "PBKDF2 iteration count could not be read",
            f"Confirm it is at least {_MIN_ITERATIONS}.", rel, site.call.lineno, "REVIEW")


def password_hashing(project: PyProject, reported: Optional[set] = None) -> list:
    """PY-SESS-002. `reported` collects the ids of the hash calls it reports."""
    out = _Out()
    for site in call_sites(project):
        module, call = site.module, site.call
        tree = _tree(project, module)
        rel = project.module(module).pf.rel
        q = _lib(project, module, call.func)
        if not q and isinstance(call.func, ast.Name):
            q = next((r for r in (_lib(project, module, x) for x in tree.bindings(call.func) if x is not None)
                      if r.startswith("hashlib.") or r in _HMAC), "")
        if not q.startswith("hashlib.") and q not in _HMAC:
            continue
        algorithm = q if q in _HMAC else q[len("hashlib."):]
        if algorithm == "pbkdf2_hmac":
            _iterations(project, site, rel, out)
            continue
        confidence = None
        if algorithm == "new":
            name = _arg(call, 0, "name")
            v = read_value(project, module, name) if name is not None else None
            if v is not None and v.state == "const" and isinstance(v.value, str):
                if not {v.value.lower().replace("-", ""), v.value.lower().replace("-", "_")} & set(_FAST):
                    continue
            else:
                confidence = "REVIEW"
        elif algorithm not in _FAST and algorithm not in _HMAC:
            continue
        data = _hash_data(project, tree, module, call, algorithm)
        fn = next((p for p in tree.up(call) if isinstance(p, _FUNCS)), None)
        via = ""
        if not any(_has_password(tree, d, set()) for d in data):
            params = _parameters(fn, data, tree) if fn is not None else []
            if not params:
                continue
            caller = _caller_passes_password(project, module, fn, params) if _returned(tree, call, fn) else None
            if caller is not None:
                via = caller
            elif any(_password_name(n) for n in _targets(tree, call)) or (
                    _password_name(fn.name) and _HASH_VERBS & set(_segs(fn.name))):
                confidence = "REVIEW"
            else:
                continue
        weak = _Out()  # PY-CRY-001 on this line gives way to this finding, which takes its certainty
        _weak_hash(project, tree, site, q, rel, weak)
        if any(f.confidence is None for f in weak.list()):
            confidence = None
        if reported is not None:
            reported.add(id(call))
        out.add("PY-SESS-002", "high", "Password hashed with a fast hash",
                "A general-purpose hash is cheap to brute force, salted or not. Use argon2, bcrypt, scrypt "
                "or PBKDF2 with many iterations." + via, rel, call.lineno, confidence)
    return out.list()


# -- session fixation ----------------------------------------------------------------------------

_AUTH_SEGMENTS = {"user", "users", "userid", "username", "uid", "account", "accountid", "auth", "authed",
                  "authenticated", "authentication", "loggedin"}
_LOGIN_WORDS = {"login", "signin", "authenticate"}
_CHECK_VERBS = {"check", "verify", "validate"}


def _login_name(name: str) -> bool:
    segs = _segs(name)
    return bool(_LOGIN_WORDS & set(segs)) or any(p in (("sign", "in"), ("log", "in")) for p in zip(segs, segs[1:]))


def _checks_password(tree: _Tree, fn) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            leaf = n.func.attr if isinstance(n.func, ast.Attribute) else _dotted(n.func)
            segs = _segs(leaf)
            if leaf in ("checkpw", "authenticate") or (
                    _CHECK_VERBS & set(segs) and any(map(_password_segment, segs))):
                return True
            if leaf == "verify" and any(_has_password(tree, a, set()) for a in n.args):
                return True
        elif isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
            sides = [n.left, n.comparators[0]]
            if not any(isinstance(s, ast.Constant) for s in sides) and any(
                    _has_password(tree, s, set()) for s in sides):
                return True
    return False


def _auth_key(project: PyProject, module: str, node) -> bool:
    """True for an identity key, and for a key that cannot be read."""
    v = read_value(project, module, node)
    readable = v.state == "const" and isinstance(v.value, str)
    name = v.value if readable else _dotted(node).rsplit(".", 1)[-1]
    segs = _segs(name)
    if _AUTH_SEGMENTS & set(segs) or ("logged", "in") in zip(segs, segs[1:]):
        return True
    return not readable and not (name.isupper() and len(segs) > 1)  # a named constant says what it is


def _is_session(project: PyProject, tree: _Tree, module: str, node) -> bool:
    """`flask.session`, and not a local or a parameter that shares the name."""
    if _q(project, module, node) != "flask.session":
        return False
    return not (isinstance(node, ast.Name) and tree.bindings(node))


def _session_stores(project: PyProject, tree: _Tree, module: str):
    """The nodes that put a signed-in identity into the Flask session."""
    def signs_in(key, value) -> bool:
        if isinstance(value, ast.Constant) and not value.value:
            return False
        return _auth_key(project, module, key)

    for node in tree.nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                if isinstance(t, ast.Subscript) and _is_session(project, tree, module, t.value) \
                        and signs_in(t.slice, node.value):
                    yield node
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("update", "setdefault") \
                and _is_session(project, tree, module, node.func.value):
            pairs = [(ast.Constant(k.arg), k.value) for k in node.keywords if k.arg is not None]
            if node.func.attr == "setdefault" and len(node.args) == 2:
                pairs.append((node.args[0], node.args[1]))
            for a in node.args:
                if isinstance(a, ast.Dict):
                    pairs += [(k, v) for k, v in zip(a.keys, a.values) if k is not None]
            if any(signs_in(k, v) for k, v in pairs):
                yield node


def _renews(project: PyProject, tree: _Tree, module: str, call: ast.Call) -> bool:
    f = call.func
    if not isinstance(f, ast.Attribute):
        return False
    if f.attr in ("clear", "regenerate") and _is_session(project, tree, module, f.value):
        return True
    return f.attr == "regenerate" and _dotted(f.value).endswith("session_interface") \
        and any(_is_session(project, tree, module, a) for a in call.args)


def session_fixation(project: PyProject) -> list:
    out = _Out()
    for mod in app_modules(project):
        module = mod.name
        if not _imports(project, module, "flask"):
            continue
        tree = _tree(project, module)
        for store in _session_stores(project, tree, module):
            fn = next((p for p in tree.up(store) if isinstance(p, _FUNCS)), None)
            if fn is None or not (_login_name(fn.name) or _checks_password(tree, fn)):
                continue
            held = _conditions(tree, store, fn)
            if any(isinstance(n, ast.Call) and _renews(project, tree, module, n) and n.lineno < store.lineno
                   and _conditions(tree, n, fn) <= held for n in ast.walk(fn)):
                continue
            out.add("PY-SESS-004", "medium", "Session not reset at sign-in",
                    "The session that existed before sign-in is kept, so a planted session can be fixed to the "
                    "account. Call `session.clear()` before storing the identity.", mod.pf.rel, store.lineno,
                    "REVIEW")
    return out.list()


# -- timing-unsafe comparison --------------------------------------------------------------------

_SECRET_SEGMENTS = {"token", "secret", "signature", "hmac", "digest", "apikey", "csrf", "otp"}
_NOT_VALUE = {"type", "name", "id", "count", "len", "status"}
# these describe a secret only as the last segment: `valid_token` is still a token
_NOT_VALUE_LAST = {"length", "size", "version", "valid", "expires", "expiry", "ttl", "kind", "use", "method"}
_CURSOR = {"next", "page", "continuation", "cursor", "sync"}  # before `token`: pagination, not a secret
_WORD = re.compile(r"^[a-z][a-z_-]{0,19}$")
_CAPWORDS = re.compile(r"^[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*$")
_PASS_THROUGH = {"encode", "decode", "strip", "lower", "upper", "hex"}


def _operand(project: PyProject, tree: _Tree, module: str, node, depth: int = 0) -> str:
    """The name that says what an operand holds ("hmac" for the digest of an HMAC)."""
    if depth > 4:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Await):
        return _operand(project, tree, module, node.value, depth + 1)
    if isinstance(node, ast.Subscript):
        key = _const_str(node.slice)
        return key if key is not None else _operand(project, tree, module, node.value, depth + 1)
    if isinstance(node, ast.Call):
        f = node.func
        if _lib(project, module, f).startswith("hmac.") and not _lib(project, module, f).endswith("compare_digest"):
            return "hmac"
        if not isinstance(f, ast.Attribute):
            return _dotted(f)
        if f.attr in ("get", "getenv", "pop") and node.args and _const_str(node.args[0]) is not None:
            return _const_str(node.args[0])
        if f.attr in ("digest", "hexdigest"):
            if isinstance(f.value, ast.Name):
                made = [_operand(project, tree, module, v, depth + 1)
                        for v in tree.bindings(f.value) if v is not None]
                return "hmac" if "hmac" in made else f.value.id
            return _operand(project, tree, module, f.value, depth + 1)
        if f.attr in _PASS_THROUGH:
            return _operand(project, tree, module, f.value, depth + 1)
        return f.attr
    return ""


def _secret_name(name: str) -> bool:
    segs = _segs(name)
    segs = [s for i, s in enumerate(segs) if not (s == "token" and i and segs[i - 1] in _CURSOR)]
    return bool(_SECRET_SEGMENTS & set(segs)) or ("api", "key") in zip(segs, segs[1:])


def _not_value(name: str) -> bool:
    segs = [s for s in _segs(name) if not s.isdigit()]
    return bool(_NOT_VALUE & set(segs)) or bool(segs) and segs[-1] in _NOT_VALUE_LAST


def _fixed_word(node) -> bool:
    """A protocol word, a punctuation mark, or a class or Enum member: not a secret to guess."""
    if isinstance(node, ast.Constant):
        v = node.value
        return isinstance(v, str) and (bool(_WORD.match(v)) or len(v) == 1 and v in string.punctuation)
    if isinstance(node, ast.Name):
        name = node.id if _CAPWORDS.match(node.id) else ""
    elif isinstance(node, ast.Attribute):
        owner = _dotted(node.value).rsplit(".", 1)[-1]
        name = node.attr if _CAPWORDS.match(owner) else ""
    else:
        return False
    return bool(name) and not _secret_name(name) and not {"key", "password", "passwd", "pwd"} & set(_segs(name))


def _secret_operand(project: PyProject, tree: _Tree, module: str, node, depth: int = 0) -> bool:
    name = _operand(project, tree, module, node)
    if _not_value(name):
        return False
    if _secret_name(name):
        return True
    if isinstance(node, ast.Name) and depth < 2:  # `expected = hmac.new(...).hexdigest()`
        return any(_secret_operand(project, tree, module, v, depth + 1)
                   for v in tree.bindings(node) if v is not None)
    return False


_REQUEST_PARTS = frozenset({"headers", "cookies", "args", "form", "GET", "POST", "META", "query_params", "json"})
_REQUEST_DEFAULTS = frozenset({"Header", "Cookie", "Query", "Form", "Body", "Path"})


def _from_request(tree: _Tree, node, depth: int = 0) -> bool:
    """The operand is read from a request: `request.x`, `.headers[..]`, a framework-injected parameter."""
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            if n.id in ("request", "req", "event") or _injected(tree, n):
                return True
            if depth < 2 and any(_from_request(tree, v, depth + 1) for v in tree.bindings(n) if v is not None):
                return True
        elif isinstance(n, ast.Attribute) and n.attr in _REQUEST_PARTS:
            return True
    return False


def _injected(tree: _Tree, name: ast.Name) -> bool:
    for fn in tree.up(name):
        if isinstance(fn, _FUNCS) and not isinstance(fn, ast.Lambda):
            a = fn.args
            pos = a.posonlyargs + a.args
            pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + list(zip(a.kwonlyargs, a.kw_defaults))
            marks = [d for p, d in pairs if p.arg == name.id and d is not None]
            marks += [p.annotation for p in pos + a.kwonlyargs if p.arg == name.id and p.annotation is not None]
            return any(isinstance(c, ast.Call) and _dotted(c.func).rsplit(".", 1)[-1] in _REQUEST_DEFAULTS
                       for m in marks for c in ast.walk(m))
    return False


def _local_compare(project: PyProject, tree: _Tree, module: str, sides: list) -> bool:
    """Neither side is read from a request, and one is a module-level string constant or both are
    results of the same function: unlikely to be a secret checked against a caller's guess."""
    if any(_from_request(tree, s) for s in sides):
        return False
    for s in sides:
        d = _dotted(s)
        sym = project.resolve(module, d) if d else None
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return True
    a, b = sides
    return isinstance(a, ast.Call) and isinstance(b, ast.Call) and _dotted(a.func) != "" \
        and _dotted(a.func) == _dotted(b.func)


def _presence(node) -> bool:
    return isinstance(node, ast.Constant) and (node.value is None or node.value in ("", b"")
                                               or isinstance(node.value, bool))


def _decides(tree: _Tree, node) -> bool:
    """True when the comparison is used by an if, while, return or assert."""
    child = node
    for p in tree.up(node):
        if isinstance(p, (ast.Return, ast.Assert, ast.Lambda)):
            return True
        if isinstance(p, (ast.If, ast.While, ast.IfExp)) and child is p.test:
            return True
        if isinstance(p, ast.comprehension) and child in p.ifs:
            return True
        if isinstance(p, ast.stmt):
            if not isinstance(p, (ast.Assign, ast.AnnAssign)):
                return False
            names = {_dotted(t) for t in (p.targets if isinstance(p, ast.Assign) else [p.target])} - {""}
            scope = _scope_of(tree, p)
            uses = [n.test for n in ast.walk(scope) if isinstance(n, (ast.If, ast.While, ast.IfExp, ast.Assert))]
            uses += [n.value for n in ast.walk(scope) if isinstance(n, ast.Return) and n.value is not None]
            return any(isinstance(n, (ast.Name, ast.Attribute)) and _dotted(n) in names
                       for u in uses for n in ast.walk(u))
        child = p
    return False


def timing_compare(project: PyProject) -> list:
    out = _Out()
    for mod in app_modules(project):
        tree = _tree(project, mod.name)
        for node in tree.nodes:
            if not (isinstance(node, ast.Compare) and len(node.ops) == 1
                    and isinstance(node.ops[0], (ast.Eq, ast.NotEq))):
                continue
            sides = [node.left, node.comparators[0]]
            if any(_presence(s) or _fixed_word(s) or _not_value(_operand(project, tree, mod.name, s))
                   for s in sides):
                continue
            if any(isinstance(s, ast.Call) and _dotted(s.func).endswith("compare_digest") for s in sides):
                continue
            if any(_secret_operand(project, tree, mod.name, s) for s in sides) and _decides(tree, node):
                local = _local_compare(project, tree, mod.name, sides)
                out.add("PY-SESS-005", "low" if local else "medium", "Secret compared with == or !=",
                        "The comparison stops at the first different byte, so response time leaks the value. "
                        "Use `hmac.compare_digest`." + (
                            " Both sides look like values of this code, so confirm that a caller controls one."
                            if local else ""), mod.pf.rel, node.lineno, "REVIEW" if local else None)
    return out.list()
