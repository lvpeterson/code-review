"""Middleware and handler classification for the degraded Go front end.

Name-resolved, flow-aware analysis of a function body: does it call the
framework's next function, does it deny, and is the deny tied to credentials.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import NamedTuple

from tree_sitter import Node

from languages.go.frontend_common import (_bare, _default_name, _imports, _params, _root,
                                          _stmts, _t, _walk)
from languages.go.tables import load_tables

_REQ_RE = re.compile(r"Header|Cookie|Query|FormValue|PostForm|Authorization|BasicAuth|"
                     r"[Bb]earer|[Tt]oken|[Ss]ession|[Jj][Ww][Tt]|[Aa]pi[_-]?[Kk]ey")
_CRED_RE = re.compile(r"Authorization|\.Cookies?\(|BasicAuth\(")
_NIL_CMP_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(!=|==)\s*nil")
_NAME_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_CRED_TOKENS = frozenset({"authorization", "auth", "bearer", "token", "jwt", "session",
                          "sessionid", "cookie", "apikey", "csrf"})
_CRED_PAIRS = frozenset({("api", "key"), ("x", "key"), ("access", "key"), ("secret", "key")})
_CRED_FIXED_RE = re.compile(r"Authorization|\.Cookies?\(|BasicAuth\(|[Bb]earer")
_CRED_ACCESS_RE = re.compile(
    r'(?:Header\.(?:Get|Values)|GetHeader|Query\(\)\.Get|Query|Form\.Get|FormValue|PostForm|Cookie|Param|'
    r'\b(?:md|meta|metadata)\.(?:Get|Values))\(\s*"([^"]*)"')
_AUTH_CALLEE_RE = re.compile(r"(?i)auth|token|session|jwt|permission|acl|login|credential")


# --------------------------------------------------------------------------
# middleware / handler classification

def _is_auth_status(text: str) -> bool:
    return text in ("401", "403") or text.endswith(
        ("StatusUnauthorized", "StatusForbidden", "codes.Unauthenticated", "codes.PermissionDenied"))


def _is_deny_call(call: Node, spec: dict, imports: dict[str, str]) -> bool:
    func = call.child_by_field_name("function")
    args_node = call.child_by_field_name("arguments")
    args = list(args_node.named_children) if args_node is not None else []
    if func is None:
        return False
    op = None
    if func.type == "selector_expression":
        op, name = func.child_by_field_name("operand"), _t(func.child_by_field_name("field"))
    elif func.type == "identifier":
        name = _t(func)
    else:
        return False
    is_pkg = op is not None and op.type == "identifier" and _t(op) in imports
    for d in spec["deny_calls"]:
        if d["name"] != name:
            continue
        kind = d["receiver_kind"]
        if kind == "package":
            ok = is_pkg and _default_name(imports[_t(op)]) == d["receiver"]
        elif kind == "type":
            ok = op is not None and not is_pkg
        else:
            ok = op is None
        if not ok:
            continue
        if d["kind"] == "redirect":
            return True
        sa = d["status_arg"]
        if sa is not None:
            return sa < len(args) and _is_auth_status(_t(args[sa]))
        if d["status"] is not None:
            return d["status"] in (401, 403)
        return True
    return False


def _deny_value(sel: Node, spec: dict, imports: dict[str, str]) -> bool:
    op, fld = sel.child_by_field_name("operand"), _t(sel.child_by_field_name("field"))
    if op is None or op.type != "identifier" or _t(op) not in imports:
        return False
    return any(d["name"] == fld and d["receiver"] == _default_name(imports[_t(op)])
               for d in spec["deny_values"])


def _name_is_cred(name: str) -> bool:
    """Header/param/cookie name by tokens: `X-Auth-Token` yes, `X-Author`/`keyword` no."""
    toks = [t.lower() for t in _NAME_TOKEN_RE.findall(name)]
    return bool(set(toks) & _CRED_TOKENS) or any(pair in _CRED_PAIRS for pair in zip(toks, toks[1:]))


def _latest(table: dict, name: str, pos: int):
    """Value of the most recent assignment to ``name`` at or before ``pos`` (None: untracked)."""
    found = None
    for p, v in table.get(name, ()):
        if p > pos:
            break
        found = v
    return found


def _cred_text(text: str) -> bool:
    """True if the text reads an Authorization/Cookie/API-key-like request value."""
    if _CRED_FIXED_RE.search(text):
        return True
    return any(_name_is_cred(m) for m in _CRED_ACCESS_RE.findall(text))


class _St(NamedTuple):
    """Path state: next reached, deny action done, a condition read request data,
    a condition read credentials, passed through an err-non-nil path."""
    n: bool
    d: bool
    g: bool
    c: bool
    e: bool


@dataclass
class _Analysis:
    deny_data: bool = False
    deny_general: bool = False
    deny_other: bool = False
    early: str | None = None
    next_found: bool = False
    fail_open: bool = False
    reads_creds: bool = False
    auth_calls: bool = False


def _analyze(fn_node: Node, framework: str, siblings: dict[str, Node] | None, middleware: bool) -> _Analysis:
    tables = load_tables()
    spec = tables.frameworks[framework]
    siblings = siblings or {}
    imports = _imports(_root(fn_node))
    a = _Analysis()

    def next_forms(node):
        forms = []
        for pname, ptype in _params(node):
            alias, _, tname = ptype.lstrip("*").partition(".")
            for nc in spec["next_calls"]:
                pk, ty = nc["param_type"].split(".", 1)
                if tname == ty and alias in imports and _default_name(imports[alias]) == pk:
                    forms.append((pname, nc["form"], nc["name"]))
        return forms

    def is_next(call, forms):
        func = call.child_by_field_name("function")
        for pname, form, mname in forms:
            if form == "call" and func is not None and func.type == "identifier" and _t(func) == pname:
                return True
            if form == "method" and func is not None and func.type == "selector_expression":
                opx = _t(func.child_by_field_name("operand"))
                if _t(func.child_by_field_name("field")) == mname and (opx == pname or opx.endswith("." + pname)):
                    return True
        return False

    work = fn_node
    forms = next_forms(fn_node)
    if middleware:
        for lit in _walk(fn_node):
            if lit.type == "func_literal" and lit is not fn_node and any(
                    c.type == "call_expression" and is_next(c, forms) for c in _walk(lit)):
                work = lit
                break
    forms = forms or next_forms(work)
    ctx_names = {n for n, ty in _params(fn_node) if "Request" in ty or "Context" in ty}
    a.next_found = any(c.type == "call_expression" and is_next(c, forms) for c in _walk(work))
    implicit_next = framework == "gin" and middleware

    tainted: set[str] = set()

    def reads_request(node: Node) -> bool:
        if _REQ_RE.search(_t(node)):
            return True
        for n in _walk(node):
            if n.type == "identifier" and _t(n) in tainted:
                return True
            if n.type == "call_expression":
                an = n.child_by_field_name("arguments")
                if an is not None and any(c.type == "identifier" and _t(c) in ctx_names
                                          for c in an.named_children):
                    return True
        return False

    for _ in range(5):
        before = len(tainted)
        for n in _walk(work):
            if n.type in ("short_var_declaration", "assignment_statement"):
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None and reads_request(right):
                    tainted.update(_t(c) for c in left.named_children)
            elif n.type == "var_spec":
                value = n.child_by_field_name("value")
                if value is not None and reads_request(value):
                    tainted.update(_t(c) for c in n.children_by_field_name("name"))
        if len(tainted) == before:
            break

    cassign: dict[str, list[tuple[int, bool]]] = {}
    eassign: dict[str, list[tuple[int, bool]]] = {}

    def reads_cred(node: Node) -> bool:
        if _cred_text(_t(node)):
            return True
        for n in _walk(node):
            if n.type == "identifier" and _latest(cassign, _t(n), node.start_byte):
                return True
            if n.type != "call_expression":
                continue
            func = n.child_by_field_name("function")
            if func is None:
                continue
            name = _bare(func)
            if func.type == "selector_expression":
                op = func.child_by_field_name("operand")
                if op is not None and op.type == "identifier" and _t(op) in imports:
                    if tables.catalog_entry(imports[_t(op)], name) is not None or tables.looks_like_auth(_t(op)):
                        return True
            if tables.looks_like_auth(name):
                return True
            an = n.child_by_field_name("arguments")
            if _AUTH_CALLEE_RE.search(name) and an is not None and any(
                    c.type == "identifier" and _t(c) in ctx_names for c in an.named_children):
                return True
        return False

    def record(table, name, pos, val):
        table.setdefault(name, []).append((pos, val))
        table[name].sort(key=lambda x: x[0])

    # straight-line, source-order tracking: the latest assignment before a use wins
    for n in _walk(work):
        if n.type in ("short_var_declaration", "assignment_statement"):
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            names = [_t(c) for c in left.named_children] if left is not None else []
        elif n.type == "var_spec":
            right = n.child_by_field_name("value")
            names = [_t(c) for c in n.children_by_field_name("name")]
        else:
            continue
        if right is None or not names:
            continue
        cred = reads_cred(right)
        single_call = len(right.named_children) == 1 and right.named_children[0].type == "call_expression"
        for i, nm in enumerate(names):
            record(cassign, nm, n.end_byte, cred)
            record(eassign, nm, n.end_byte, cred and single_call and i == len(names) - 1)

    def callee_denies(call):
        func = call.child_by_field_name("function")
        if func is None:
            return False
        if func.type == "selector_expression":
            op = func.child_by_field_name("operand")
            if op is not None and op.type == "identifier" and _t(op) in imports:
                return False
        elif func.type != "identifier":
            return False
        target = siblings.get(_bare(func))
        if target is None or target.id == fn_node.id:
            return False
        timp = _imports(_root(target))
        return any(c.type == "call_expression" and _is_deny_call(c, spec, timp) for c in _walk(target))

    def effects(s):
        nx = dn = False
        for n in _walk(s, skip_literals=True):
            if n.type == "call_expression":
                nx = nx or is_next(n, forms)
                dn = dn or _is_deny_call(n, spec, imports) or callee_denies(n)
            elif n.type == "selector_expression":
                dn = dn or _deny_value(n, spec, imports)
        return nx, dn

    exits: list[_St] = []

    def run_block(stmts, states):
        for s in stmts:
            if not states:
                break
            states = run_stmt(s, states)
        return states

    def run_stmt(s, states):
        t = s.type
        if t == "if_statement":
            init = s.child_by_field_name("initializer")
            if init is not None:
                states = run_stmt(init, states)
            cond = s.child_by_field_name("condition")
            reads = cond is not None and reads_request(cond)
            creds = cond is not None and reads_cred(cond)
            ctext = _t(cond)
            has_ne = has_eq = False
            for vname, op in _NIL_CMP_RE.findall(ctext):
                tracked = _latest(eassign, vname, cond.start_byte) if cond is not None else None
                is_err = tracked if tracked is not None else (
                    reads and "err" in vname.lower() and vname not in eassign)
                if is_err:
                    has_ne, has_eq = has_ne or op == "!=", has_eq or op == "=="
            mixed = (has_ne and "&&" in ctext) or (has_eq and "||" in ctext)
            err_cons = has_ne or (has_eq and mixed)
            err_other = has_eq or (has_ne and mixed)
            ins = {st._replace(g=st.g or reads, c=st.c or creds) for st in states}
            cons = run_block(_stmts(s.child_by_field_name("consequence")),
                             {st._replace(e=st.e or err_cons) for st in ins})
            alt = s.child_by_field_name("alternative")
            ins_o = {st._replace(e=st.e or err_other) for st in ins}
            if alt is None:
                other = {st._replace(e=st.e or err_other) for st in states}
            elif alt.type == "if_statement":
                other = run_stmt(alt, ins_o)
            else:
                other = run_block(_stmts(alt), ins_o)
            return cons | other
        if t == "block":
            return run_block(_stmts(s), states)
        if t in ("for_statement", "expression_switch_statement", "type_switch_statement", "select_statement"):
            out = set(states)
            for part in s.named_children:
                if part.type == "block" or part.type.endswith("_case") or part.type == "default_case":
                    out |= run_block(_stmts(part), set(states))
            return out
        nx, dn = effects(s)
        if t == "return_statement":
            exits.extend(st._replace(n=st.n or nx, d=st.d or dn) for st in states)
            return set()
        if t == "expression_statement" and _t(s).startswith("panic("):
            return set()
        return {st._replace(n=st.n or nx, d=st.d or dn) for st in states}

    body = work.child_by_field_name("body")
    ends = run_block(_stmts(body), {_St(False, False, False, False, False)})
    for st in ends:
        exits.append(st._replace(n=st.n or implicit_next))
        if middleware and not (st.n or implicit_next) and not st.d:
            a.early = "falls off the end without calling next"
    for st in exits:
        if not st.n and st.d and st.c:
            a.deny_data = True
        elif not st.n and st.d and st.g:
            a.deny_general = True
        elif not st.n and st.d:
            a.deny_other = True
        elif not st.n and not st.d and a.early is None:
            a.early = "early return without calling next"
    if a.deny_data and any(st.n and not st.d and st.e for st in exits):
        a.fail_open = True
    text = _t(fn_node)
    a.reads_creds = bool(_CRED_RE.search(text))
    for c in _walk(fn_node):
        if c.type != "call_expression":
            continue
        func = c.child_by_field_name("function")
        if func is None:
            continue
        if func.type == "selector_expression":
            op = func.child_by_field_name("operand")
            if op is not None and op.type == "identifier" and _t(op) in imports:
                if tables.catalog_entry(imports[_t(op)], _bare(func)) is not None:
                    a.reads_creds = True
                if tables.looks_like_auth(_t(op)):
                    a.auth_calls = True
        if tables.looks_like_auth(_bare(func)):
            a.auth_calls = True
    return a


def _classify_middleware(fn_node: Node, src: bytes, framework: str,
                         siblings: dict[str, Node] | None = None) -> tuple[str, bool, str | None]:
    """(behaviour, reads_credentials, reason) for a middleware function body."""
    a = _analyze(fn_node, framework, siblings, True)
    if a.deny_data:
        return ("fail_open" if a.fail_open else "denies"), a.reads_creds, None
    if a.deny_general:
        return "unknown", a.reads_creds, "deny not tied to credentials"
    if a.deny_other:
        return "unknown", a.reads_creds, "deny exit not conditioned on request data"
    if a.early:
        return "unknown", a.reads_creds, a.early
    if a.next_found or framework == "gin":
        return "never_denies", a.reads_creds, None
    return "unknown", a.reads_creds, "no next call found"


def _classify_handler(fn_node: Node, framework: str, siblings: dict[str, Node] | None) -> str:
    a = _analyze(fn_node, framework, siblings, False)
    if a.deny_data:
        return "denies"
    if a.deny_general or a.deny_other or a.auth_calls:
        return "unknown"
    return "none"
