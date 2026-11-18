"""Degraded Go front end: tree-sitter facts without type information.

Produces the same fact document (schema v1) as the go-ir helper, but resolves
everything by name, so every fact carries ``resolution: "name"``. It is used
when the helper cannot run, and it never raises: a file that does not parse
yields a diagnostic, and whatever still parses is extracted.

Scope of this module: core extraction plus net/http and gin. The framework
differences are table driven (``data/go_tables.json``); only the frameworks in
``_SUPPORTED`` are matched until the later front-end task widens the set.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import NamedTuple
from pathlib import Path

import tree_sitter_go as tsgo
from tree_sitter import Language, Node, Parser

from core.bodyscan import extract_request_field_names
from languages.go.files import is_skipped, iter_go_files, iter_go_mods
from languages.go.tables import load_tables

PRODUCER = "frontend_ts"
_SUPPORTED = ("net_http", "gin")
_GO = Language(tsgo.language())
_TYPE_KIND = {"Engine": "engine", "RouterGroup": "group", "IRouter": "group",
              "IRoutes": "group", "ServeMux": "mux"}
_COND_TYPES = {"if_statement", "expression_switch_statement", "type_switch_statement",
               "select_statement", "for_statement", "func_literal"}
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE")
_PATTERN_RE = re.compile(r"^(" + "|".join(_METHODS) + r")\s+(\S.*)$")
_METHOD_EQ_RE = re.compile(r"\.Method\s*==\s*(?:\"(\w+)\"|http\.Method(\w+))")
_METHOD_CASE_RE = re.compile(r"case\s+(?:\"(\w+)\"|http\.Method(\w+))")
_GEN_RE = re.compile(r"^// Code generated .* DO NOT EDIT\.?$")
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
    r'(?:Header\.(?:Get|Values)|GetHeader|Query\(\)\.Get|Query|Form\.Get|FormValue|PostForm|Cookie|Param)\(\s*"([^"]*)"')
_AUTH_CALLEE_RE = re.compile(r"(?i)auth|token|session|jwt|permission|acl|login|credential")
_JSON_RE = re.compile(r"\.\w*JSON\(|json\.NewEncoder")
_TEMPLATE_RE = re.compile(r"\.HTML\(|template\.|\.Execute(?:Template)?\(")
_VERSION_RE = re.compile(r"^v\d+$")
_INLINE_HANDLER = "<inline handler>"
_NONLIT = "\0nonliteral"
_INLINE_MW = "<inline middleware>"


# --------------------------------------------------------------------------
# tree-sitter helpers

def _t(node: Node | None) -> str:
    return node.text.decode("utf-8", errors="ignore") if node is not None else ""


def _line(node: Node) -> int:
    return node.start_point[0] + 1


def _walk(node: Node, skip_literals: bool = False):
    """Iterative pre-order walk (source order); optionally not entering func literals."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        if skip_literals and n.type == "func_literal" and n is not node:
            continue
        stack.extend(reversed(n.children))


def _str(node: Node | None) -> str | None:
    if node is None:
        return None
    if node.type == "interpreted_string_literal":
        return _t(node)[1:-1]
    if node.type == "raw_string_literal":
        return _t(node)[1:-1]
    return None


def _bare(node: Node) -> str:
    if node.type == "selector_expression":
        return _t(node.child_by_field_name("field"))
    return _t(node)


def _stmts(node: Node | None) -> list[Node]:
    if node is None:
        return []
    out: list[Node] = []
    for c in node.named_children:
        if c.type == "statement_list":
            out.extend(c.named_children)
        elif c.type not in ("comment",):
            out.append(c)
    return out


def _root(node: Node) -> Node:
    while node.parent is not None:
        node = node.parent
    return node


def _default_name(path: str) -> str:
    parts = path.split("/")
    name = parts[-1]
    if _VERSION_RE.match(name) and len(parts) > 1:
        name = parts[-2]
    return re.sub(r"\.v\d+$", "", name)


def _imports(tree, src: bytes | None = None) -> dict[str, str]:
    """local name -> import path (default name: last element, no major suffix)."""
    root = getattr(tree, "root_node", tree)
    out: dict[str, str] = {}
    for n in _walk(root):
        if n.type != "import_spec":
            continue
        path = _str(n.child_by_field_name("path"))
        if not path:
            continue
        name = n.child_by_field_name("name")
        local = _t(name) if name is not None else _default_name(path)
        if local not in ("_", "."):
            out[local] = path
    return out


def _params(node: Node) -> list[tuple[str, str]]:
    out = []
    for n in _walk(node):
        if n.type == "parameter_declaration":
            ty = _t(n.child_by_field_name("type"))
            for nm in n.children_by_field_name("name"):
                out.append((_t(nm), ty))
    return out


def _type_origin(type_text: str, imports: dict[str, str]) -> tuple[str, str] | None:
    t = type_text.strip().lstrip("*")
    alias, _, name = t.partition(".")
    path = imports.get(alias)
    if not name or not path:
        return None
    tables = load_tables()
    fw = tables.framework_for_import(path)
    if fw not in _SUPPORTED or name not in tables.frameworks[fw]["router_types"]:
        return None
    kind = _TYPE_KIND.get(name)
    return (fw, kind) if kind else None


def _assign_pairs(n: Node):
    """(identifier text, value node) pairs of one declaration/assignment node."""
    if n.type in ("short_var_declaration", "assignment_statement"):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is not None and right is not None:
            return list(zip([_t(c) for c in left.named_children], right.named_children))
    elif n.type == "var_spec":
        names = [_t(c) for c in n.children_by_field_name("name")]
        value = n.child_by_field_name("value")
        if value is not None:
            return list(zip(names, value.named_children))
    return []


def _value_origin(value: Node, scope: Node, imports: dict[str, str], depth: int,
                  ) -> tuple[str, str] | None:
    if depth > 4:
        return None
    tables = load_tables()
    if value.type == "call_expression":
        func = value.child_by_field_name("function")
        if func is not None and func.type == "selector_expression":
            op, fld = func.child_by_field_name("operand"), _t(func.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and _t(op) in imports:
                fw = tables.framework_for_import(imports[_t(op)])
                if fw in _SUPPORTED and fld in tables.frameworks[fw]["constructors"]:
                    return fw, tables.frameworks[fw]["constructors"][fld]
                return None
            base = _router_origin(_t(op), scope, imports, depth=depth + 1)
            if base and tables.frameworks[base[0]]["group_methods"].get(fld, {}).get("kind") == "group":
                return base[0], "group"
    elif value.type == "identifier":
        return _router_origin(_t(value), scope, imports, depth=depth + 1)
    return None


def _router_origin(ident: str, fn_node: Node, imports: dict[str, str],
                   fields: dict | None = None, recv: tuple[str, str] | None = None,
                   depth: int = 0) -> tuple[str, str] | None:
    """(framework, kind) of ``ident`` by following ``:=`` / ``=`` / ``var`` in the
    same function (or file-level vars) to a catalog constructor or Group-like
    call, or a parameter / field typed with a catalog router type."""
    if depth > 4:
        return None
    scopes = [fn_node, _root(fn_node)]
    for scope in scopes:
        for n in _walk(scope):
            if n.type == "parameter_declaration":
                if ident in [_t(c) for c in n.children_by_field_name("name")]:
                    o = _type_origin(_t(n.child_by_field_name("type")), imports)
                    if o:
                        return o
            elif n.type == "var_spec":
                if ident in [_t(c) for c in n.children_by_field_name("name")]:
                    ty = n.child_by_field_name("type")
                    o = _type_origin(_t(ty), imports) if ty is not None else None
                    if o:
                        return o
            for name, value in _assign_pairs(n):
                if name == ident:
                    o = _value_origin(value, scope, imports, depth)
                    if o:
                        return o
    if fields and recv and ident.startswith(recv[0] + "."):
        ty = fields.get((recv[1], ident.split(".", 1)[1]))
        if ty:
            return _type_origin(ty, imports)
    return None


# --------------------------------------------------------------------------
# middleware / handler classification

def _is_auth_status(text: str) -> bool:
    return text in ("401", "403") or text.endswith(("StatusUnauthorized", "StatusForbidden"))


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


# --------------------------------------------------------------------------
# indexes

@dataclass
class _File:
    rel: str
    pkg: str
    src: bytes
    tree: object
    imports: dict[str, str]


@dataclass
class _Ctx:
    f: _File
    fid: str | None
    node: Node
    recv: tuple[str, str] | None
    env: dict = field(default_factory=dict)
    seq: int = 0


@dataclass
class _Table:
    functions: dict[str, dict] = field(default_factory=dict)
    nodes: dict[str, tuple[Node, _File]] = field(default_factory=dict)
    by_pkg: dict[str, dict[str, str]] = field(default_factory=dict)
    methods: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    siblings: dict[str, dict[str, Node]] = field(default_factory=dict)
    fields: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)
    pkg_vars: dict[tuple[str, str], tuple[Node, _File]] = field(default_factory=dict)


def _recv_info(node: Node) -> tuple[str, str] | None:
    recv = node.child_by_field_name("receiver")
    if recv is None:
        return None
    for p in recv.named_children:
        if p.type == "parameter_declaration":
            ty = re.split(r"[\[\s]", _t(p.child_by_field_name("type")).lstrip("*"))[0]
            names = p.children_by_field_name("name")
            return (_t(names[0]) if names else "_"), ty
    return None


def _index_functions(files: list[_File]) -> _Table:
    tbl = _Table()
    for f in files:
        for node in f.tree.root_node.named_children:
            if node.type in ("function_declaration", "method_declaration") and not node.has_error:
                name = _t(node.child_by_field_name("name"))
                recv = _recv_info(node)
                fid = f"{f.pkg}.({recv[1]}).{name}" if recv else f"{f.pkg}.{name}"
                n = 1
                while fid in tbl.functions:
                    n += 1
                    fid = f"{fid.split('#')[0]}#{n}"
                tbl.functions[fid] = {
                    "id": fid, "name": name, "receiver": recv[1] if recv else None,
                    "file": f.rel, "start_line": _line(node), "end_line": node.end_point[0] + 1,
                    "body": _t(node),
                }
                tbl.nodes[fid] = (node, f)
                tbl.siblings.setdefault(f.pkg, {}).setdefault(name, node)
                if recv:
                    tbl.methods.setdefault(f.pkg, {}).setdefault(name, []).append(fid)
                else:
                    tbl.by_pkg.setdefault(f.pkg, {}).setdefault(name, fid)
            elif node.type == "type_declaration":
                for spec in _walk(node):
                    if spec.type == "type_spec" and spec.child_by_field_name("type") is not None \
                            and spec.child_by_field_name("type").type == "struct_type":
                        tname = _t(spec.child_by_field_name("name"))
                        for fd in _walk(spec):
                            if fd.type == "field_declaration":
                                ty = _t(fd.child_by_field_name("type"))
                                for nm in fd.children_by_field_name("name"):
                                    tbl.fields.setdefault((f.pkg, tname), {})[_t(nm)] = ty
            elif node.type == "var_declaration":
                for n in _walk(node):
                    for name, value in _assign_pairs(n):
                        tbl.pkg_vars.setdefault((f.pkg, name), (value, f))
    return tbl


def _function_index(files: list[_File]) -> dict[str, dict]:
    return _index_functions(files).functions


def _parse_gomod(text: str) -> dict:
    mod = {"path": "", "go": "", "toolchain": None, "requires": []}
    in_req = False
    for raw in text.splitlines():
        line = raw.split("//")[0].strip()
        if not line:
            continue
        if in_req:
            if line == ")":
                in_req = False
            elif len(line.split()) >= 2:
                mod["requires"].append(line.split()[:2])
            continue
        if line.startswith("module "):
            mod["path"] = line[7:].strip().strip('"')
        elif line.startswith("go "):
            mod["go"] = line[3:].strip()
        elif line.startswith("toolchain "):
            mod["toolchain"] = line[10:].strip()
        elif line.startswith("require"):
            rest = line[7:].strip()
            if rest == "(":
                in_req = True
            elif len(rest.split()) >= 2:
                mod["requires"].append(rest.split()[:2])
    return mod


def _is_generated(src: bytes) -> bool:
    for line in src.decode("utf-8", errors="ignore").splitlines():
        s = line.strip()
        if s.startswith("package "):
            return False
        if _GEN_RE.match(s):
            return True
    return False


# --------------------------------------------------------------------------
# scan

class _Scan:
    def __init__(self, root: Path, dirs: list[str] | None):
        self.root = root
        self.dirs = [d.strip("/").replace("\\", "/") for d in dirs] if dirs is not None else None
        self.tables = load_tables()
        self.diagnostics: list[str] = []
        self.notes: list[str] = []
        self.modules: list[dict] = []
        self.routers: list[dict] = []
        self.scope: dict[str, str | None] = {}
        self.routes: list[dict] = []
        self.uses: list[dict] = []
        self.wrappers: list[dict] = []
        self.call_routers: dict = {}
        self.pkg_routers: dict = {}
        self.field_routers: dict = {}
        self.default_mux: str | None = None
        self.mw_cache: dict = {}
        self.handler_cache: dict = {}
        self.tbl = _Table()

    # -- discovery ---------------------------------------------------------
    def _wanted(self, rel: Path) -> bool:
        if self.dirs is None or "." in self.dirs or "" in self.dirs:
            return True
        r = rel.as_posix()
        return any(r == d or r.startswith(d + "/") for d in self.dirs)

    def _load_modules(self) -> None:
        for p in iter_go_mods(self.root):
            rel = p.relative_to(self.root).parent
            if not self._wanted(rel / "go.mod"):
                continue
            try:
                mod = _parse_gomod(p.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                self.diagnostics.append(f"{(rel / 'go.mod').as_posix()}: unreadable")
                continue
            mod.update({"dir": rel.as_posix() or ".", "producer": PRODUCER})
            self.modules.append(mod)

    def _load_files(self) -> list[_File]:
        files = []
        for p in iter_go_files(self.root):
            rel = p.relative_to(self.root)
            if is_skipped(rel) or p.name.endswith("_test.go") or not self._wanted(rel):
                continue
            try:
                src = p.read_bytes()
                if _is_generated(src):
                    continue
                tree = Parser(_GO).parse(src)
            except Exception:
                self.diagnostics.append(f"{rel.as_posix()}: unreadable")
                continue
            if tree.root_node.has_error:
                self.diagnostics.append(f"{rel.as_posix()}: syntax error")
            files.append(_File(rel.as_posix(), rel.parent.as_posix() or ".", src, tree,
                               _imports(tree.root_node)))
        return files

    def _local_pkg_dir(self, import_path: str) -> str | None:
        for m in sorted(self.modules, key=lambda m: -len(m["path"])):
            if m["path"] and (import_path == m["path"] or import_path.startswith(m["path"] + "/")):
                parts = [x for x in (m["dir"], import_path[len(m["path"]):].strip("/")) if x and x != "."]
                return "/".join(parts) or "."
        return None

    # -- routers -------------------------------------------------------------
    def _new_router(self, ctx: _Ctx, fw: str, kind: str, parent: str | None, prefix: str,
                    middleware: list, complete: bool, node: Node, scope: str | None) -> str:
        rid = f"r{len(self.routers) + 1}"
        self.routers.append({
            "id": rid, "framework": fw, "kind": kind, "parent": parent, "prefix": prefix,
            "middleware": middleware, "complete": complete, "file": ctx.f.rel,
            "line": _line(node), "resolution": "name",
        })
        self.scope[rid] = scope
        return rid

    def _router(self, rid: str) -> dict:
        return self.routers[int(rid[1:]) - 1]

    def _default_mux_id(self, ctx: _Ctx, node: Node) -> str:
        if self.default_mux is None:
            self.default_mux = self._new_router(ctx, "net_http", "mux", None, "", [], True, node, None)
        return self.default_mux

    def _is_net_http(self, op: Node | None, ctx: _Ctx) -> bool:
        return (op is not None and op.type == "identifier" and _t(op) in ctx.f.imports
                and self.tables.framework_for_import(ctx.f.imports[_t(op)]) == "net_http")

    def _resolve_router(self, node: Node | None, ctx: _Ctx) -> str | None:
        if node is None:
            return None
        t = node.type
        if t == "parenthesized_expression" and node.named_children:
            return self._resolve_router(node.named_children[0], ctx)
        if t == "call_expression":
            return self._expr_router(node, ctx)
        if t == "identifier":
            name = _t(node)
            if name in ctx.env:
                return ctx.env[name]
            key = (ctx.f.pkg, name)
            if key in self.tbl.pkg_vars and name not in {p for p, _ in _params(ctx.node)}:
                if key not in self.pkg_routers:
                    value, vf = self.tbl.pkg_vars[key]
                    pctx = _Ctx(vf, None, value, None)
                    self.pkg_routers[key] = self._expr_router(value, pctx)
                    if self.pkg_routers[key]:
                        self.scope[self.pkg_routers[key]] = None
                if self.pkg_routers[key]:
                    return self.pkg_routers[key]
            o = None if name in ctx.f.imports else _router_origin(
                name, ctx.node, ctx.f.imports, self.tbl.fields, ctx.recv)
            rid = self._new_router(ctx, o[0], o[1], None, "", [], False, node, ctx.fid) if o else None
            ctx.env[name] = rid
            return rid
        if t == "selector_expression" and ctx.recv:
            op, fld = _t(node.child_by_field_name("operand")), _t(node.child_by_field_name("field"))
            if op == ctx.recv[0]:
                key = (ctx.f.pkg, ctx.recv[1], fld)
                if key not in self.field_routers:
                    ty = self.tbl.fields.get((ctx.f.pkg, ctx.recv[1]), {}).get(fld)
                    o = _type_origin(ty, ctx.f.imports) if ty else None
                    self.field_routers[key] = (self._new_router(ctx, o[0], o[1], None, "", [], False, node, None)
                                               if o else None)
                return self.field_routers[key]
        return None

    def _expr_router(self, node: Node, ctx: _Ctx) -> str | None:
        if node.type != "call_expression":
            if node.type in ("identifier", "selector_expression", "parenthesized_expression"):
                return self._resolve_router(node, ctx)
            return None
        key = (ctx.f.rel, node.start_byte, node.end_byte)
        if key in self.call_routers:
            return self.call_routers[key]
        func = node.child_by_field_name("function")
        args = self._args(node)
        rid = None
        if func is not None and func.type == "selector_expression":
            op, fld = func.child_by_field_name("operand"), _t(func.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and _t(op) in ctx.f.imports:
                fw = self.tables.framework_for_import(ctx.f.imports[_t(op)])
                if fw in _SUPPORTED and fld in self.tables.frameworks[fw]["constructors"]:
                    rid = self._new_router(ctx, fw, self.tables.frameworks[fw]["constructors"][fld],
                                           None, "", [], True, node, ctx.fid)
            else:
                base = self._resolve_router(op, ctx)
                gspec = (self.tables.frameworks[self._router(base)["framework"]]["group_methods"].get(fld)
                         if base else None)
                if gspec and gspec["kind"] == "group":
                    fw = self._router(base)["framework"]
                    lit = _str(args[gspec["prefix_arg"]]) if gspec["prefix_arg"] is not None \
                        and len(args) > gspec["prefix_arg"] else None
                    mwf = gspec["middleware_from"]
                    mws = [self._mw_ref(a, ctx, fw) for a in args[mwf:]] if mwf is not None else []
                    rid = self._new_router(ctx, fw, "group", base, lit or "", mws,
                                           self._router(base)["complete"] and lit is not None,
                                           node, self.scope.get(base))
        if rid is None and func is not None and func.type in ("identifier", "selector_expression"):
            rid = self._ctor_router(func, node, ctx)
        if rid:
            self.call_routers[key] = rid
        return rid

    def _ctor_router(self, func: Node, node: Node, ctx: _Ctx) -> str | None:
        """Router from a call of a local function declared to return a router type."""
        fid = self._resolve_fn(func, ctx)
        if not fid:
            return None
        decl, df = self.tbl.nodes[fid]
        res = decl.child_by_field_name("result")
        if res is None:
            return None
        if res.type == "parameter_list":
            first = next((c for c in res.named_children if c.type == "parameter_declaration"), None)
            res = first.child_by_field_name("type") if first is not None else None
        o = _type_origin(_t(res), df.imports) if res is not None else None
        if not o:
            return None
        return self._new_router(ctx, o[0], o[1], None, "", [], False, node, ctx.fid)

    # -- references ----------------------------------------------------------
    @staticmethod
    def _args(call: Node) -> list[Node]:
        an = call.child_by_field_name("arguments")
        return list(an.named_children) if an is not None else []

    def _resolve_fn(self, node: Node, ctx: _Ctx) -> str | None:
        pkg = ctx.f.pkg
        if node.type == "identifier":
            return self.tbl.by_pkg.get(pkg, {}).get(_t(node))
        if node.type == "selector_expression":
            op, fld = node.child_by_field_name("operand"), _t(node.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and _t(op) in ctx.f.imports:
                d = self._local_pkg_dir(ctx.f.imports[_t(op)])
                return self.tbl.by_pkg.get(d, {}).get(fld) if d is not None else None
            if ctx.recv and _t(op) == ctx.recv[0]:
                fid = f"{pkg}.({ctx.recv[1]}).{fld}"
                if fid in self.tbl.functions:
                    return fid
            cands = self.tbl.methods.get(pkg, {}).get(fld, [])
            return cands[0] if len(cands) == 1 else None
        return None

    def _mw_ref(self, node: Node, ctx: _Ctx, fw: str) -> dict:
        target = node.child_by_field_name("function") if node.type == "call_expression" else node
        ref = {"name": _INLINE_MW if node.type == "func_literal" else _bare(target), "function": None,
               "import_path": None, "symbol": None, "resolution": "name", "behaviour": "unknown",
               "reads_credentials": False, "reason": "middleware source not found",
               "file": ctx.f.rel, "line": _line(node)}
        analysed = None
        if node.type == "func_literal":
            analysed = node
        elif target is not None:
            if target.type == "selector_expression":
                op = target.child_by_field_name("operand")
                if op is not None and op.type == "identifier" and _t(op) in ctx.f.imports:
                    ref["import_path"], ref["symbol"] = ctx.f.imports[_t(op)], _bare(target)
            ref["function"] = self._resolve_fn(target, ctx)
            cat = self.tables.catalog_entry(ref["import_path"], ref["symbol"])
            if cat is not None:
                b = cat["behaviour"]
                ref["behaviour"] = "never_denies" if b == "benign" else b
                ref["reads_credentials"] = b == "denies"
                ref["reason"] = cat.get("note") or cat.get("caveat")
            elif ref["function"]:
                analysed = self.tbl.nodes[ref["function"]][0]
        if analysed is not None:
            key = (ref["function"], fw) if ref["function"] else None
            if key not in self.mw_cache or key is None:
                res = _classify_middleware(analysed, ctx.f.src, fw, self.tbl.siblings.get(ctx.f.pkg))
                if key:
                    self.mw_cache[key] = res
            else:
                res = self.mw_cache[key]
            ref["behaviour"], ref["reads_credentials"], ref["reason"] = res
        return ref

    def _unwrap(self, node: Node, ctx: _Ctx):
        """See through wrapping calls: (terminal node, wrapper call nodes outermost
        first, StripPrefix literal or None). Conversions like http.HandlerFunc(f)
        are not wrappers."""
        wrappers: list[Node] = []
        strip = None
        while node.type == "call_expression":
            func = node.child_by_field_name("function")
            args = self._args(node)
            name = _bare(func) if func is not None else ""
            is_http = (func is not None and func.type == "selector_expression"
                       and self._is_net_http(func.child_by_field_name("operand"), ctx))
            if is_http and name == "HandlerFunc" and args:
                node = args[-1]
                continue
            if not args:
                break
            pick = args[-1]
            if is_http:
                ms = self.tables.frameworks["net_http"]["mount_methods"].get(name)
                if ms and ms["kind"] == "wrapper":
                    pick = args[0]
            if pick.type not in ("identifier", "selector_expression", "call_expression", "func_literal"):
                break
            if name.startswith("New") and pick.type != "call_expression" \
                    and self._resolve_fn(pick, ctx) is None:
                break
            if is_http and name == "StripPrefix":
                strip = _str(args[0])
                if strip is None:
                    strip = _NONLIT
            wrappers.append(node)
            node = pick
        return node, wrappers, strip

    def _wrapper_refs(self, wrappers: list[Node], ctx: _Ctx, fw: str) -> list[dict]:
        refs = []
        for w in wrappers:
            func = w.child_by_field_name("function")
            if func is not None and _bare(func) == "StripPrefix":
                continue
            refs.append(self._mw_ref(w, ctx, fw))
        return refs

    # -- registrations ---------------------------------------------------------
    def _seq(self, ctx: _Ctx, rid: str) -> int | None:
        if ctx.fid is not None and self.scope.get(rid) == ctx.fid:
            ctx.seq += 1
            return ctx.seq - 1
        return None

    def _conditional(self, n: Node, ctx: _Ctx) -> bool:
        p = n.parent
        while p is not None and p.id != ctx.node.id:
            if p.type in _COND_TYPES:
                return True
            p = p.parent
        return False

    @staticmethod
    def _method_name(node: Node) -> str | None:
        lit = _str(node)
        if lit:
            return lit.upper()
        m = re.fullmatch(r"http\.Method(\w+)", _t(node))
        return m.group(1).upper() if m else None

    def _handler_info(self, terminal: Node, ctx: _Ctx, fw: str):
        if terminal.type == "func_literal":
            return None, _INLINE_HANDLER, terminal
        if terminal.type == "call_expression":
            func = terminal.child_by_field_name("function")
            return None, _bare(func) if func is not None else "?", None
        fid = self._resolve_fn(terminal, ctx)
        return fid, _bare(terminal), (self.tbl.nodes[fid][0] if fid else None)

    def _register(self, n: Node, args: list[Node], rid: str, verb: dict, ctx: _Ctx) -> None:
        router = self._router(rid)
        fw = router["framework"]
        spec = self.tables.frameworks[fw]
        if len(args) <= verb["path_arg"]:
            return
        path_node = args[verb["path_arg"]]
        path = _str(path_node)
        if path is None:
            path = _t(path_node)
            self.notes.append(f"{ctx.f.rel}:{_line(n)}: route path is not a string literal")
        methods = list(verb["methods"]) if verb["methods"] else None
        if verb["method_arg"] is not None and len(args) > verb["method_arg"]:
            m = self._method_name(args[verb["method_arg"]])
            methods = [m] if m else None
        hargs = args[verb["path_arg"] + 1:]
        if fw == "net_http":
            hargs = hargs[:1]
        if not hargs:
            return
        terminal, wrappers, strip = self._unwrap(hargs[-1], ctx)
        child = self._resolve_router(terminal, ctx) if terminal.type in ("identifier", "selector_expression") else None
        if child and child != rid:
            c = self._router(child)
            c["complete"] = c["complete"] and c["parent"] is None and router["complete"]
            c["parent"], c["prefix"] = rid, ("" if strip in (None, _NONLIT) else strip)
            if strip == _NONLIT or _str(path_node) is None:
                c["complete"] = False
            c["middleware"] = self._wrapper_refs(wrappers, ctx, fw) + c["middleware"]
            return
        if fw == "net_http" and spec["pattern_embeds_method"]:
            pm = _PATTERN_RE.match(path)
            if pm:
                methods, path = [pm.group(1)], pm.group(2)
        fid, hname, hnode = self._handler_info(terminal, ctx, fw)
        body = _t(hnode) if hnode is not None else ""
        if methods is None and fw == "net_http" and body:
            found = {(a or b).upper() for a, b in _METHOD_EQ_RE.findall(body) + (
                _METHOD_CASE_RE.findall(body) if ".Method" in body else [])}
            found &= set(_METHODS)
            methods = sorted(found) if found else None
        mws = [self._mw_ref(a, ctx, fw) for a in hargs[:-1]] + self._wrapper_refs(wrappers, ctx, fw)
        if hnode is None or hnode.has_error:
            auth = "unknown"
        else:
            hk = (fid, fw) if fid else None
            auth = self.handler_cache.get(hk) if hk else None
            if auth is None:
                auth = _classify_handler(hnode, fw, self.tbl.siblings.get(ctx.f.pkg))
                if hk:
                    self.handler_cache[hk] = auth
        kinds = (bool(_JSON_RE.search(body)), bool(_TEMPLATE_RE.search(body)))
        extra = list(dict.fromkeys(extract_request_field_names(body)))
        self.routes.append({
            "router": rid, "framework": fw, "methods": methods, "path": path, "handler": fid,
            "handler_name": hname, "middleware": mws, "seq": self._seq(ctx, rid),
            "file": ctx.f.rel, "line": _line(n), "resolution": "name",
            "snippet": " ".join(_t(n).split())[:120], "handler_auth": auth,
            "response_kind": {(True, True): "mixed", (True, False): "json",
                              (False, True): "template"}.get(kinds),
            "extra_params": extra,
        })

    def _register_uses(self, n: Node, name: str, args: list[Node], rid: str, ctx: _Ctx) -> None:
        fw = self._router(rid)["framework"]
        prefix = ""
        if args and _str(args[0]) is not None:
            prefix, args = _str(args[0]), args[1:]
        cond = self._conditional(n, ctx)
        for a in args:
            self.uses.append({
                "router": rid, "kind": "pre" if name == "Pre" else "use", "prefix": prefix,
                "middleware": self._mw_ref(a, ctx, fw), "seq": self._seq(ctx, rid),
                "conditional": cond, "file": ctx.f.rel, "line": _line(a),
            })

    def _on_serve(self, n: Node, args: list[Node], ctx: _Ctx) -> None:
        if len(args) < 2:
            return
        terminal, wrappers, _ = self._unwrap(args[1], ctx)
        refs = self._wrapper_refs(wrappers, ctx, "net_http")
        if not refs:
            return
        rid = self._resolve_router(terminal, ctx) if terminal.type in ("identifier", "selector_expression") else None
        if rid is None and _t(terminal) == "nil":
            rid = self._default_mux_id(ctx, n)
        if rid:
            self.wrappers.append({"router": rid, "middleware": refs,
                                  "conditional": self._conditional(n, ctx),
                                  "file": ctx.f.rel, "line": _line(n)})

    def _on_call(self, n: Node, ctx: _Ctx) -> None:
        func = n.child_by_field_name("function")
        if func is None or func.type != "selector_expression":
            return
        op, name = func.child_by_field_name("operand"), _t(func.child_by_field_name("field"))
        args = self._args(n)
        spec_nh = self.tables.frameworks["net_http"]
        if self._is_net_http(op, ctx):
            if name in spec_nh["serve_functions"]:
                self._on_serve(n, args, ctx)
            elif name in spec_nh["verbs"] and spec_nh["verbs"][name]["path_arg"] is not None:
                self._register(n, args, self._default_mux_id(ctx, n), spec_nh["verbs"][name], ctx)
            return
        rid = self._resolve_router(op, ctx)
        if rid is None:
            self._maybe_route_note(n, name, args, op, ctx)
            return
        spec = self.tables.frameworks[self._router(rid)["framework"]]
        verb = spec["verbs"].get(name)
        if verb is not None and verb["path_arg"] is not None:
            self._register(n, args, rid, verb, ctx)
        elif name in spec["use_methods"]:
            self._register_uses(n, name, args, rid, ctx)

    def _maybe_route_note(self, n: Node, name: str, args: list[Node], op: Node | None, ctx: _Ctx) -> None:
        """Never silent: a catalog verb call on an unresolved receiver is noted."""
        if op is None or (op.type == "identifier" and _t(op) in ctx.f.imports):
            return
        for fw in _SUPPORTED:
            verb = self.tables.frameworks[fw]["verbs"].get(name)
            if verb is None or verb["path_arg"] is None or len(args) <= verb["path_arg"] + 1:
                continue
            if _str(args[verb["path_arg"]]) is None:
                continue
            if args[verb["path_arg"] + 1].type in ("identifier", "selector_expression", "func_literal",
                                                    "call_expression"):
                self.notes.append(f"possible route on unresolved router at {ctx.f.rel}:{_line(n)}")
                return

    def _bind(self, n: Node, ctx: _Ctx) -> None:
        for name, value in _assign_pairs(n):
            if value.type in ("call_expression", "identifier", "selector_expression"):
                rid = self._expr_router(value, ctx)
                if rid:
                    ctx.env[name] = rid

    def _walk_function(self, fid: str) -> None:
        node, f = self.tbl.nodes[fid]
        ctx = _Ctx(f, fid, node, _recv_info(node))
        body = node.child_by_field_name("body")
        if body is None:
            return
        for n in _walk(body):
            if n.type in ("short_var_declaration", "assignment_statement", "var_spec"):
                self._bind(n, ctx)
            elif n.type == "call_expression":
                self._on_call(n, ctx)

    def run(self) -> dict:
        self._load_modules()
        files = self._load_files()
        self.tbl = _index_functions(files)
        for fid in list(self.tbl.nodes):
            try:
                self._walk_function(fid)
            except Exception as exc:  # never raise: degrade to a diagnostic
                self.diagnostics.append(f"{self.tbl.nodes[fid][1].rel}: analysis error in {fid} ({type(exc).__name__})")
        return {
            "schema_version": 1, "producer": PRODUCER, "go_version": None,
            "modules": self.modules, "unresolved_modules": [], "diagnostics": self.diagnostics,
            "functions": list(self.tbl.functions.values()), "routers": self.routers,
            "routes": self.routes, "middleware_uses": self.uses,
            "root_wrappers": self.wrappers, "notes": self.notes,
        }


def extract_facts(root: Path, dirs: list[str] | None = None) -> dict:
    """Fact document (schema v1) for the Go sources under ``root``.

    ``dirs`` limits the scan to those directories (module dirs, relative)."""
    return _Scan(Path(root), dirs).run()
