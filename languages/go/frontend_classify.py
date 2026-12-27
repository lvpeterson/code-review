"""Middleware and handler classification for the degraded Go front end.

Name-resolved, flow-aware analysis of a function body: does it call the
framework's next function, does it deny, and is the deny tied to credentials.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import NamedTuple

from tree_sitter import Node

from languages.go.facts import ONE_ERROR_REASON
from languages.go.frontend_common import (_assign_pairs, _bare, _default_name, _imports, _is_std, _params,
                                          _root, _stmts, _t, _walk)
from languages.go.tables import load_tables

_REQ_RE = re.compile(r"Header|Cookie|Query|FormValue|PostForm|Authorization|BasicAuth|"
                     r"[Bb]earer|[Tt]oken|[Ss]ession|[Jj][Ww][Tt]|[Aa]pi[_-]?[Kk]ey")
_CRED_RE = re.compile(r"Authorization|\.Cookies?\(|BasicAuth\(")
_NIL_CMP_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(!=|==)\s*nil")
_CMP_NIL_RE = re.compile(r"(?<![\w.])nil\s*(!=|==)\s*([A-Za-z_]\w*)\b(?!\s*[.(\[])")
_VALID_RE = re.compile(r"(?i)valid|verif|authentic|authoriz|allowed|^hmac\.Equal$")
# a test with such a name looks at the form of a value, or at something other than the login
_WEAK_RE = re.compile(r"(?i)format|syntax|length|prefix|scheme|bearer|email|origin|csrf|limit|visit|seen|split|strip|trim|^cut|extract")
# a call that only reads the credential from the request: its error says that there is none, nil says nothing
_READ_RE = re.compile(r"(?i)(?:cookie|header|bearer|bearertoken|rawtoken|tokenstring|token_?from\w+)$|^extract|^(?:get|read)\w*(?:token|key|credentials?)$")
# finds the account a name belongs to, which does not check the password or token
_ACCOUNT_RE = re.compile(r"(?i)^(?:find|get|load|lookup|fetch|query|select|read)\w*(?:user|account|member|client|customer|principal|byname|byusername|byemail|bylogin|byid)s?$")
# the last word of the name of a value that only the owner of the credential knows
_SECRET_WORDS = frozenset({"secret", "secrets", "key", "keys", "token", "tokens", "tok", "password", "passwd", "pass", "pwd", "psk", "apikey",
                           "hash", "digest", "sig", "signature", "mac", "hmac", "credential", "credentials"})
# a test of such a name is about what the user may do or what a value looks like, not about the credential
_ROLE_RE = re.compile(r"(?i)role|permission|scope")
_SOFT_RE = re.compile(r"(?i)role|permission|scope|allowed|authoriz|\.\w*verified$")
# a call of which no error says that the credential is good, and names that say otherwise
_VERIFY_RE = re.compile(r"(?i)verif|valid|authentic|log_?in|sign_?in|session|introspect|compare|(?:parse|check|decrypt|open)\w*(?:token|jwt|claims|password|passwd|credentials?|signature)")
_UNVERIFIED_RE = re.compile(r"(?i)unverified|format|rate|limit|csrf|email|origin|syntax")
# a call of such a name may check the login
_LOGIN_RE = re.compile(r"(?i)session|token|user|account|member|principal|identity|login|auth|apikey|whoami")
# reads one value straight from the request
_REQUEST_READ_RE = re.compile(r"(?:Header|Query\(\)|Form)\.(?:Get|Values)$|\.(?:GetHeader|Query|DefaultQuery|FormValue|"
                              r"PostForm|DefaultPostForm|PostFormValue|Cookie|Param)$")
_FORM_WORDS = {"hex", "unhex", "uuid", "atoi", "format", "syntax", "rate", "limit", "limiter", "ratelimit", "throttle"}
_CHECK_RE = re.compile(r"(?i)valid|verif|check|claims|session|user|authentic|authoriz")
_NAME_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_CRED_TOKENS = frozenset({"authorization", "auth", "bearer", "token", "jwt", "session",
                          "sessionid", "cookie", "apikey", "csrf"})
_CRED_PAIRS = frozenset({("api", "key"), ("x", "key"), ("access", "key"), ("secret", "key")})
_CRED_FIXED_RE = re.compile(r"Authorization|\.Cookies?\(|BasicAuth\(|[Bb]earer")
_CRED_ACCESS_RE = re.compile(
    r'(?:Header\.(?:Get|Values)|GetHeader|Query\(\)\.Get|Query|Form\.Get|FormValue|PostForm|Cookie|Param|'
    r'\b(?:md|meta|metadata)\.(?:Get|Values))\(\s*"([^"]*)"')
_SCOPED = "deny condition is conjunctive, path-scoped or inverted"
_BAD_TEST_RE = re.compile(r"(?i)expired|revoked|invalid|blocked|banned|disabled|denied|blacklist|denylist")
_QUIT_RE = re.compile(r"^(?:panic|Panic(?:f|ln)?|Fatal(?:f|ln)?|Exit|Goexit)$")
_NAMED_ERR_RE = re.compile(r"(?:^|\.)(?:[Ee]rr[A-Z]\w*|EOF|Nil)$")   # sql.ErrNoRows, io.EOF, ErrExpired, redis.Nil
_AUTH_CALLEE_RE = re.compile(r"(?i)auth|token|session|jwt|permission|acl|login|credential")


# --------------------------------------------------------------------------
# middleware / handler classification

def _is_auth_status(text: str) -> bool:
    return text in ("401", "403") or text.endswith(
        ("StatusUnauthorized", "StatusForbidden", "codes.Unauthenticated", "codes.PermissionDenied"))


def _is_deny_call(call: Node, spec: dict, imports: dict[str, str], min_kind: int = 1) -> bool:
    return _deny_kind(call, spec, imports) >= min_kind


def _deny_kind(call: Node, spec: dict, imports: dict[str, str], any_status: bool = False) -> int:
    """0 not a deny, 1 a deny that only writes a response, 2 a deny that also stops the
    chain (gin Abort family: the ``aborts`` flag of the table entry)."""
    func = call.child_by_field_name("function")
    args_node = call.child_by_field_name("arguments")
    args = list(args_node.named_children) if args_node is not None else []
    if func is None:
        return 0
    op = None
    if func.type == "selector_expression":
        op, name = func.child_by_field_name("operand"), _t(func.child_by_field_name("field"))
    elif func.type == "identifier":
        name = _t(func)
    else:
        return 0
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
        if any_status or d["kind"] == "redirect":
            hit = True
        elif d["status_arg"] is not None:
            sa = d["status_arg"]
            hit = sa < len(args) and _is_auth_status(_t(args[sa]))
        elif d["status"] is not None:
            hit = d["status"] in (401, 403)
        else:
            hit = True
        if not hit:
            return 0
        if d.get("aborts") and _copied_ctx(op, call):
            return 1   # an abort of c.Copy() stops nothing: it is no more than a response
        return 2 if d.get("aborts") else 1
    return 0


def _fake_abort(call: Node, spec: dict, imports: dict[str, str], min_kind: int) -> bool:
    """In a gin middleware, a deny on a copy of the context."""
    func = call.child_by_field_name("function")
    return (min_kind == 2 and func is not None and func.type == "selector_expression"
            and _copied_ctx(func.child_by_field_name("operand"), call) and _deny_kind(call, spec, imports) == 1)


def _is_copy_call(n: Node | None) -> bool:
    if n is None or n.type != "call_expression" or n.child_by_field_name("arguments").named_children:
        return False
    func = n.child_by_field_name("function")
    return func.type == "selector_expression" and _t(func.child_by_field_name("field")) == "Copy"


def _bare_expr(n: Node | None) -> Node | None:
    while n is not None and n.type == "parenthesized_expression" and n.named_children:
        n = n.named_children[0]
    return n


def _assigned(st: Node) -> list[tuple[list[str], list[Node]]]:
    """(names, values) of an assignment, a short declaration or each spec of a var declaration."""
    if st.type in ("short_var_declaration", "assignment_statement"):
        return [([_t(n) for n in st.child_by_field_name("left").named_children],
                 st.child_by_field_name("right").named_children)]
    out = []
    if st.type == "var_declaration":
        for spec in (n for n in _walk(st, skip_literals=True) if n.type == "var_spec"):
            value = spec.child_by_field_name("value")
            if value is not None:
                out.insert(0, ([_t(n) for n in spec.children_by_field_name("name")], value.named_children))
    return out


def _copied_ctx(op: Node | None, call: Node) -> bool:
    """op is x.Copy(), or a variable whose latest assignment before the call, in a block that holds the call, is
    x.Copy() or such a variable. gin: aborting a copy of the context does not stop the chain of the request."""
    op = _bare_expr(op)
    if op is None or op.type != "identifier":
        return _is_copy_call(op)
    name, inner = _t(op), call
    while inner.parent is not None:   # inner to outer: the first block that assigns the name decides
        block = inner.parent
        for st in reversed([c for c in block.named_children if c.end_byte <= inner.start_byte]):
            for names, vals in _assigned(st):
                if name in names:
                    i = names.index(name)
                    return i < len(vals) and _copied_ctx(vals[i], vals[i])
        if block.type in ("func_literal", "function_declaration", "method_declaration") and any(
                nm == name for nm, _ in _params(block)):
            return False
        inner = block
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
    a condition read credentials, passed through an err-non-nil path; ``db`` is a
    deny done before next with ``dc``/``de`` the credential/err context of that
    deny; ``u`` an uncertain deny (a helper that denies only on some paths)."""
    n: bool
    d: bool
    g: bool
    c: bool
    e: bool
    db: bool = False
    dc: bool = False
    de: bool = False
    u: bool = False
    w: bool = False    # gin: a response written without Abort
    wc: bool = False
    we: bool = False
    ic: bool = False   # innermost branch condition is a credential absence/invalid test
    x: bool = False    # an enclosing branch condition is not wholly credential-derived
    k: bool = False    # the first deny was credential-tied (ic and not x at that point)
    row: bool = False  # the error behind the last err branch is a token parse or session lookup (GO-ERR-004)
    drow: bool = False  # ... at the first deny (follows de)
    wrow: bool = False  # ... at the first gin response (follows we)
    h: bool = False    # gin: the context was handed to a callee that does not resolve (it may have aborted)
    hr: bool = False   # gin: ... and the path returned after that
    ab: bool = False   # gin: the path is known aborted
    ca: bool = False   # gin: the path called a local closure or stored method value that aborts
    pe: bool = False   # the innermost branch tests an error (any error, not only a credential one)
    ei: frozenset = frozenset()   # errors.Is branches the path went through whose error may still be there (see marks)
    ct: bool = False   # a continue was run with a mark: the rest of the loop body is skipped
    vv: bool = False   # past a check of the credential that held; a failed validity test is no error after it
    vs: bool = False   # past a lookup with the credential that found something; the same, for a test of a role or form
    vf: bool = False   # past an ``if err != nil`` on a credential error that always denied
    vl: bool = False   # past a test that settles the lo marks (see settles); it has no say over anything else
    eb: bool = False   # gin: inside the branch of a lookup error (or past an if whose other side left)
    ms: bool = False   # gin: a call in such a branch may have stopped the chain: nothing further here is proven
    br: bool = False   # a break was run: the rest of this switch, select or loop body is skipped
    lo: frozenset = frozenset()   # marks of a credential error known not to be one specific error, maybe not nil
    ln: bool = False   # ... next was reached with such a mark, or the path left it where the rest may be skipped


def _latch(q: _St) -> _St:
    """q, which reaches next or leaves a block early: with a mark in lo every other error goes this way too."""
    return q._replace(ln=True) if q.lo and not q.vl else q


def _apply(q: _St, nx: bool, dn: bool, un: bool, wr: bool = False) -> _St:
    if wr and not q.w:
        q = q._replace(w=True, wc=q.c, we=q.e or bool(q.ei), wrow=q.row)
    if dn and not q.n:
        if not q.db:
            q = q._replace(dc=q.c, de=q.e or bool(q.ei), drow=q.row)
        q = q._replace(db=True)
    if un and not q.d and not dn:
        q = q._replace(u=True)
    if dn and not q.d:
        q = q._replace(k=q.ic and not q.x)
    if nx:
        q = _latch(q)
    return q._replace(n=q.n or nx, d=q.d or dn, e=q.e or (nx and bool(q.ei)))


def _nil_cmps(text: str) -> list[tuple[str, str, int | None]]:
    """(name, operator, where the name starts) of each comparison with nil. The place is None for ``nil != err``, which
    never gives a proof."""
    return ([(m.group(1), m.group(2), m.start(1)) for m in _NIL_CMP_RE.finditer(text)]
            + [(m.group(2), m.group(1), None) for m in _CMP_NIL_RE.finditer(text)])


_LOOPS = ("for_statement", "expression_switch_statement", "type_switch_statement", "select_statement")


def _is_case_or_block(part: Node) -> bool:
    return part.type == "block" or part.type.endswith("_case") or part.type == "default_case"


def _helper_denies_on_all_paths(target: Node, spec: dict, min_kind: int = 1) -> bool:
    """True when every path of the helper denies before it leaves (one level, no callees)."""
    timp = _imports(_root(target))

    def has_deny(n: Node) -> bool:
        return any(c.type == "call_expression" and _is_deny_call(c, spec, timp, min_kind)
                   and not (min_kind == 2 and c.parent.type == "go_statement")   # nothing waits for a new goroutine
                   for c in _walk(n, skip_literals=True))

    def block(stmts):
        esc = False
        for st in stmts:
            d, e = stmt(st)
            esc = esc or e
            if d:
                return True, esc
        return False, esc

    def stmt(st):
        t = st.type
        if t == "if_statement":
            init = st.child_by_field_name("initializer")
            if init is not None and has_deny(init):
                return True, False
            cd, ce = block(_stmts(st.child_by_field_name("consequence")))
            alt = st.child_by_field_name("alternative")
            ad = ae = False
            if alt is not None:
                ad, ae = stmt(alt) if alt.type == "if_statement" else block(_stmts(alt))
            return cd and ad, ce or ae
        if t == "block":
            return block(_stmts(st))
        if t == "labeled_statement":
            inner = [c for c in st.named_children if c.type != "label_name"]
            return stmt(inner[-1]) if inner else (False, False)
        if t == "return_statement":
            return (True, False) if has_deny(st) else (False, True)
        if t in _LOOPS:
            esc = any(block(_stmts(part))[1] for part in st.named_children if _is_case_or_block(part))
            return False, esc
        return has_deny(st), False

    body = target.child_by_field_name("body")
    d, e = block(_stmts(body))
    return d and not e


class PkgFuncs(dict):
    """The functions of one package by name, with what ``func_fields`` read from its files (once per package)."""
    memo: tuple | None = None


@dataclass
class _Analysis:
    deny_data: bool = False
    deny_general: bool = False
    deny_other: bool = False
    deny_scoped: bool = False
    early: str | None = None
    factory: bool = False
    fall_open: bool = False
    fall_through: bool = False
    writer_through: bool = False
    uncertain: bool = False
    handed: bool = False        # gin: a return after the context went to a callee that may have aborted
    bypass: str | None = None   # requests can pass before the credential check (reason text)
    unmodelled: str | None = None
    next_found: bool = False
    fail_open: bool = False
    one_error: bool = False   # one specific credential error is denied, any other reaches next
    fail_open_row: bool = False   # fail_open, and the deciding error is a token parse or session lookup
    fail_return: bool = False   # gin: a return without Abort on a failed credential check or an error branch
    reads_creds: bool = False
    auth_calls: bool = False
    unread_deny: bool = False   # gin: a deny the walk does not see (closure, stored method value, goto)
    func_fields: set | None = None   # names read once per analysis, see func_fields() and calls_holder()
    pkg_vars: set = field(default_factory=set)
    func_vars: set = field(default_factory=set)      # the package variables that are known to hold a function
    func_types: set = field(default_factory=set)
    holders: set | None = None
    assigned: dict = field(default_factory=dict)     # scope -> name -> values, see lhs_values()


def _analyze(fn_node: Node, framework: str, siblings: dict[str, Node] | None, middleware: bool,
             file: str = "") -> _Analysis:
    tables = load_tables()
    spec = tables.frameworks[framework]
    siblings = siblings or {}
    imports = _imports(_root(fn_node))
    a = _Analysis()
    imports_by_root = {_root(fn_node).id: imports}

    def imports_of(node):
        """The imports of the file that holds node; a file is read once per analysis."""
        root = _root(node)
        if root.id not in imports_by_root:
            imports_by_root[root.id] = _imports(root)
        return imports_by_root[root.id]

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

    def own_next(n):
        return any(c.type == "call_expression" and is_next(c, forms) for c in _walk(n, skip_literals=True))

    def return_paths(level):
        """Returns of one factory level (not inside nested literals); returning the
        wrapped handler itself counts as one more path."""
        count = 0
        pnames = {f[0] for f in forms}
        for r in _walk(level, skip_literals=True):
            if r.type == "return_statement":
                count += 1
                for lst in r.named_children:
                    count += sum(1 for x in lst.named_children if x.type == "identifier" and _t(x) in pnames)
        return count

    if middleware:
        lits = [lit for lit in _walk(fn_node)
                if lit.type == "func_literal" and lit is not fn_node and own_next(lit)]
        if lits:
            chosen = lits[0]
            work = chosen
            # analysed on the returned literal only when that is the factory's single way out
            if len(lits) > 1 or own_next(fn_node):
                a.factory = True
            levels = [fn_node]
            p = chosen.parent
            while p is not None and p is not fn_node:
                if p.type == "func_literal":
                    levels.append(p)
                p = p.parent
            if any(return_paths(lv) != 1 for lv in levels):
                a.factory = True
    forms = forms or next_forms(work)
    ctx_names = {n for n, ty in _params(fn_node) if "Request" in ty or "Context" in ty}
    a.next_found = any(c.type == "call_expression" and is_next(c, forms) for c in _walk(work))
    implicit_next = framework == "gin" and middleware   # fiber stops without c.Next()
    min_kind = 2 if implicit_next else 1   # gin middleware: only the Abort family denies

    def gin_ctx(node):
        """Names of a function's own and nested parameters of a pointer type X.Context (context.Context is no pointer)."""
        return {n for n, ty in _params(node) if ty.startswith("*") and ty.endswith(".Context")}

    own_params = work.child_by_field_name("parameters")
    # a factory body that only returns a handler is not itself on the chain
    gin_body = implicit_next and own_params is not None and bool(gin_ctx(own_params))
    gin_names = gin_ctx(fn_node)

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

    row_at: dict[str, list[int]] = {}   # name -> end byte of each assignment to it
    all_set: list[tuple] = []   # (names, right side) of every assignment
    set_at: dict[str, list] = {}   # name -> (end byte, (its place, number of names, right side)) of each assignment
    beside: dict[str, list] = {}   # name -> the names each assignment to it sets with it
    row_err: dict[str, bool] = {}   # err name -> every assignment to it is one token parse or session lookup call

    def is_lookup_call(call):
        # no types here: only a package-qualified function resolves (through the import), never a method
        func = call.child_by_field_name("function")
        if func is None or func.type != "selector_expression":
            return False
        op = func.child_by_field_name("operand")
        return (op is not None and op.type == "identifier" and _t(op) in imports
                and tables.auth_lookup(imports[_t(op)], None, _bare(func)))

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
        all_set.append((names, right))
        cred = reads_cred(right)
        single_call = len(right.named_children) == 1 and right.named_children[0].type == "call_expression"
        is_row = single_call and is_lookup_call(right.named_children[0])
        for i, nm in enumerate(names):
            record(cassign, nm, n.end_byte, cred)
            set_at.setdefault(nm, []).append((n.end_byte, (i, len(names), right)))
            beside.setdefault(nm, []).append((n.end_byte, {x for x in names if x not in (nm, "_")}))
            record(eassign, nm, n.end_byte, cred and single_call and i == len(names) - 1)
            row = is_row and i == len(names) - 1
            row_err[nm] = (row_err[nm] and row) if nm in row_err else row
            row_at.setdefault(nm, []).append(n.end_byte)

    row_at = {k: sorted(v) for k, v in row_at.items()}
    for v in set_at.values():
        v.sort(key=lambda x: x[0])

    addr_taken = {_t(n.child_by_field_name("operand")).strip("()") for n in _walk(work)
                  if n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "&"}

    def callee_of(name, pos):
        """The name of the call whose result name is at pos."""
        got = _latest(set_at, name, pos)
        if not got or len(got[2].named_children) != 1 or got[2].named_children[0].type != "call_expression":
            return ""
        return _bare(got[2].named_children[0].child_by_field_name("function"))

    def only_read(name, pos):
        """Is name, at pos, the error of a call that only reads the credential (r.Cookie, extractToken)?"""
        callee = callee_of(name, pos)
        return bool(_READ_RE.search(callee)) and not _CHECK_RE.search(callee)
    ctl_at = []
    for n in _walk(work):
        if n.type == "if_statement":
            c = n.child_by_field_name("condition")
            ctl_at.append((c or n).start_byte)
        elif n.type == "expression_switch_statement":
            ctl_at.append(next((c.start_byte for c in n.children if c.type == "{"), n.start_byte))
        elif n.type in _LOOPS:
            ctl_at.append(n.start_byte)
        elif n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "&":
            # a taken address lets another function write the error: the name no longer proves a lookup
            x = n.child_by_field_name("operand")
            if x is not None and x.type == "identifier":
                row_err[_t(x)] = False

    def row_holds(name, test):
        # no if, switch, select or loop starts between the latest assignment to name and the if that tests it
        asg = None
        cond = test.child_by_field_name("condition")
        for e in row_at.get(name, ()):
            if cond is not None and e > cond.start_byte:
                break
            asg = e
        return asg is None or not any(asg <= p < test.start_byte for p in ctl_at)

    def callee_denies(call):
        """0 no deny, 1 the helper denies on every path, 2 only on some paths, 3 it only aborts a copy of the gin
        context, which stops nothing."""
        func = call.child_by_field_name("function")
        if func is None:
            return 0
        if func.type == "selector_expression":
            op = func.child_by_field_name("operand")
            if op is not None and op.type == "identifier" and _t(op) in imports:
                return 0
        elif func.type != "identifier":
            return 0
        target = siblings.get(_bare(func))
        if target is None or target.id == fn_node.id:
            return 0
        timp = imports_of(target)
        if not any(c.type == "call_expression" and _is_deny_call(c, spec, timp, min_kind)
                   for c in _walk(target)):
            return 3 if any(c.type == "call_expression" and _fake_abort(c, spec, timp, min_kind)
                            for c in _walk(target)) else 0
        return 1 if _helper_denies_on_all_paths(target, spec, min_kind) else 2

    def given_copy(call):
        """The call gets a copy of the gin context (and not the context itself too)."""
        if min_kind != 2:
            return False
        vals = [_bare_expr(v) for v in call.child_by_field_name("arguments").named_children]
        copies = [v for v in vals if _copied_ctx(v, call)]
        return bool(copies) and not any(v not in copies and v is not None and _t(v) in ctx_names for v in vals)

    def effects(s):
        nx = dn = un = wr = False
        for n in _walk(s, skip_literals=True):
            if n.type == "call_expression":
                nx = nx or is_next(n, forms)
                if min_kind == 2 and n.parent is not None and n.parent.type == "go_statement":
                    # the chain does not wait for a new goroutine: its abort is no more than a response
                    wr = (wr or _deny_kind(n, spec, imports) == 2 or _fake_abort(n, spec, imports, min_kind)
                          or callee_denies(n) != 0)
                    continue
                kind = _deny_kind(n, spec, imports)
                dn = dn or kind >= min_kind
                wr = wr or (min_kind == 2 and kind == 1)
                cd = callee_denies(n)
                if cd == 1 and given_copy(n):
                    wr, cd = True, 0
                wr = wr or cd == 3
                dn = dn or cd == 1
                un = un or cd == 2
            elif n.type == "selector_expression":
                dn = dn or _deny_value(n, spec, imports)
        return nx, dn, un, wr

    def on_ctx(sel, names):
        """A selector on a gin context parameter itself (c.Abort, not job.Abort or c.Copy().Abort)."""
        op = unparen(sel.child_by_field_name("operand"))
        return op is not None and op.type == "identifier" and _t(op) in names

    def has_abort(s):
        """gin: a call under s on the context aborts the chain whatever its status (a 429 abort is no auth deny);
        one in a new goroutine does not count."""
        for n in _walk(s, skip_literals=True):
            if n.type != "call_expression" or _deny_kind(n, spec, imports, True) != 2:
                continue
            func = n.child_by_field_name("function")
            if func.type != "selector_expression" or not on_ctx(func, gin_names):
                continue
            p = n.parent
            while p is not None and p.id != s.id and p.type != "go_statement":
                p = p.parent
            if s.type != "go_statement" and (p is None or p.type != "go_statement"):
                return True
        return False

    def abort_values(node, names):
        """An Abort method value under node (c.Abort that is stored, passed or returned, not called there)."""
        for n in _walk(node):
            if n.type == "selector_expression" and _bare(n).startswith("Abort") and on_ctx(n, names):
                p = n.parent
                func = p.child_by_field_name("function") if p is not None and p.type == "call_expression" else None
                if func is None or func.id != n.id:
                    return True
        return False

    def calls_abort(s):
        """s calls a local variable whose only value is an abort: c.Abort, or a literal that aborts before it
        can leave."""
        call = s.named_children[0] if s.type == "expression_statement" and s.named_children else None
        func = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
        if func is None or func.type != "identifier":
            return False
        vals = [v for n in _walk(fn_node) for nm, v in _assign_pairs(n) if nm == _t(func)]
        if len(vals) != 1:
            return False
        v = unparen(vals[0])
        if v.type == "selector_expression":
            return on_ctx(v, gin_names) and _bare(v).startswith("Abort")
        if v.type == "func_literal":
            for st in _stmts(v.child_by_field_name("body")):
                if st.type == "expression_statement" and has_abort(st):
                    return True
                if any(n.type in ("return_statement", "break_statement", "continue_statement", "goto_statement")
                       for n in _walk(st)):
                    return False
        return False

    def unread_deny():
        """A deny that the walk does not see: an Abort method value, a deny in a nested literal that is not
        deferred, or any deny when a goto can jump to it."""
        if abort_values(fn_node, gin_names):
            return True
        jump = any(n.type == "goto_statement" for n in _walk(fn_node))
        for n in _walk(fn_node):
            if n.type != "call_expression" or _deny_kind(n, spec, imports) != 2:
                continue
            in_lit, p = False, n.parent
            while p is not None and p.id != fn_node.id and p.type != "defer_statement":
                in_lit = in_lit or (p.type == "func_literal" and not own_next(p))
                p = p.parent
            if (p is None or p.type != "defer_statement") and (in_lit or jump):
                return True
        return False

    def quits(call):
        func = call.child_by_field_name("function")
        return func is not None and bool(_QUIT_RE.match(_bare(func)))

    def resolve(func, imps):
        """The same-package function a call reaches by name, or None."""
        if func is None or func.type not in ("identifier", "selector_expression"):
            return None
        op = func.child_by_field_name("operand") if func.type == "selector_expression" else None
        if op is not None and op.type == "identifier" and _t(op) in imps:
            return None
        return siblings.get(_bare(func))

    def passes_ctx(call, names):
        an = call.child_by_field_name("arguments")
        return an is not None and any(c.type == "identifier" and _t(c) in names for c in an.named_children)

    def stores_ctx(n, names):
        """The context itself is put in a struct or variable (resp.Gin{C: c}, g.C = c), returned or sent: a method
        of it may abort."""
        if n.type == "literal_element":
            vals = n.named_children
        elif n.type == "var_spec":
            value = n.child_by_field_name("value")
            vals = value.named_children if value is not None else []
        elif n.type == "return_statement":
            vals = [v for lst in n.named_children for v in lst.named_children]
        elif n.type == "send_statement":
            vals = [v for v in (n.child_by_field_name("value"),) if v is not None]
        elif n.type in ("short_var_declaration", "assignment_statement"):
            right = n.child_by_field_name("right")
            vals = right.named_children if right is not None else []
        else:
            return False
        return any(v.type == "identifier" and _t(v) in names for v in vals)

    def closure_aborts(call):
        """The call runs, or is given, a function literal (in place, or held in a local variable) that aborts or
        hands the context on, or an abort method value (c.Abort, deny := c.AbortWithStatusJSON)."""
        func, an = unparen(call.child_by_field_name("function")), call.child_by_field_name("arguments")
        exprs = [unparen(c) for c in an.named_children] if an is not None else []
        if func is not None and func.type != "selector_expression":   # c.Abort() itself is an abort, see has_abort
            exprs.append(func)
        vals = []
        for e in exprs:
            if e.type == "identifier":
                vals += [v for n in _walk(fn_node) for nm, v in _assign_pairs(n) if nm == _t(e)]
            else:
                vals.append(e)
        for v in vals:
            if v.type == "func_literal" and aborts_below(v, 4, set()):
                return True
            if v.type == "selector_expression" and _bare(v).startswith("Abort"):
                op = v.child_by_field_name("operand")
                if op is not None and op.type == "identifier" and _t(op) in ctx_names:
                    return True
        return False

    def std_call(call, imps):
        """The call names a function of an imported standard library package, which cannot abort gin."""
        func = unparen(call.child_by_field_name("function"))
        if func is None or func.type != "selector_expression":
            return False
        op = func.child_by_field_name("operand")
        return op.type == "identifier" and _is_std(imps.get(_t(op)) or ".")

    def aborts_below(target, depth, seen, proof=False):
        """A same-package function reached by at most depth calls holds an Abort call of any status, or hands the
        gin context to a function that does not resolve, or holds an Abort method value, or can panic."""
        timp = imports_of(target)
        names = gin_names if target.type == "func_literal" else gin_ctx(target)
        if abort_values(target, names):
            return True
        for n in _walk(target):
            if stores_ctx(n, names):
                return True
            if n.type != "call_expression":
                continue
            if _deny_kind(n, spec, timp, True) == 2 or quits(n):
                return True
            func = n.child_by_field_name("function")
            t = resolve(func, timp)
            if t is None and passes_ctx(n, names) and not (proof and std_call(n, timp)):
                return True
            if t is not None and depth > 0 and t.id != fn_node.id and t.id not in seen:
                seen.add(t.id)
                if aborts_below(t, depth - 1, seen, proof):
                    return True
        return False

    def hands_ctx(s, proof=False):
        """gin: s hands the context to a function whose body is not in the file, or makes an Abort method value or a
        literal that aborts (wherever it is kept), or may end in a panic or exit. The chain may be stopped, so a
        later return is not proven to leave it running. proof: the standard library may get the context."""
        if abort_values(s, gin_names) or any(n.type == "func_literal" and aborts_below(n, 4, set(), proof)
                                             for n in _walk(s)):
            return True
        for n in _walk(s, skip_literals=True):
            if stores_ctx(n, gin_names) or (n.type == "call_expression" and (closure_aborts(n) or quits(n))):
                return True
            if n.type != "call_expression" or is_next(n, forms) or _deny_kind(n, spec, imports) > 0:
                continue
            func = n.child_by_field_name("function")
            if func is not None and func.type in ("identifier", "selector_expression"):
                op = func.child_by_field_name("operand") if func.type == "selector_expression" else None
                if not (op is not None and op.type == "identifier" and _t(op) in imports):
                    t = siblings.get(_bare(func))
                    if t is not None:
                        # a resolved callee that aborts in some form (not an auth deny) may stop the chain
                        if t.id != fn_node.id and aborts_below(t, 4, set(), proof):
                            return True
                        continue
            if proof and std_call(n, imports):
                continue
            an = n.child_by_field_name("arguments")
            if an is not None and any(c.type == "identifier" and _t(c) in ctx_names
                                      for c in an.named_children):
                return True
        return False

    # The proof of GO-ERR-004: an error branch without a return is a proven fail-open only when nothing in it may
    # stop the chain (or end the request with a panic or exit). Same model as stop.go of the go-ir helper, by name.

    def lhs_values(name, scope):
        """The values given to a variable under scope; None for one that is not a plain value of its own."""
        if scope.id not in a.assigned:
            a.assigned[scope.id] = table = {}
            empty = []
            for n in _walk(scope):
                if n.type in ("short_var_declaration", "assignment_statement"):
                    left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                    names = [_t(c) for c in left.named_children] if left is not None else []
                elif n.type == "var_spec":
                    right = n.child_by_field_name("value")
                    names = [_t(c) for c in n.children_by_field_name("name")]
                    if right is None:   # var f func(): the later assignments count, if there are any
                        empty += names
                        continue
                elif n.type == "range_clause":   # a loop variable holds an element, not a plain value
                    left, right = n.child_by_field_name("left"), None
                    names = [_t(c) for c in left.named_children] if left is not None else []
                else:
                    continue
                vs = right.named_children if right is not None else []
                for i, nm in enumerate(names):
                    table.setdefault(nm, []).append(vs[i] if i < len(vs) else None)
            for nm in empty:
                table.setdefault(nm, [None])
        return a.assigned[scope.id].get(name, [])

    def calls_literal(lit, depth, seen):
        """calls_value of a closure, read once (a closure that calls itself is being read already)."""
        if lit.id in seen:
            return False
        seen.add(lit.id)
        return calls_value(lit, depth, seen)

    def func_type(text):
        return text.startswith("func(") or text in a.func_types or bool(re.fullmatch(r"\w+\.\w*Func", text))

    def func_fields():
        """Names of struct fields of the package that can hold a function (a func type, a named func type)."""
        if a.func_fields is None:
            memo = getattr(siblings, "memo", None)
            if memo is not None and _root(fn_node).id in memo[0]:
                _, a.func_fields, a.pkg_vars, a.func_vars, a.func_types = memo
                return a.func_fields
            roots = {}
            for nd in (fn_node, *siblings.values()):
                root = _root(nd)
                roots[root.id] = root
            named, fields, pkg_specs = set(), [], []
            for root in roots.values():
                for n in _walk(root):
                    if n.type == "type_spec":
                        ty = n.child_by_field_name("type")
                        if ty is not None and ty.type == "function_type":
                            named.add(_t(n.child_by_field_name("name")))
                    elif n.type == "field_declaration":
                        fields.append(n)
                    elif n.type == "var_spec" and n.parent.type != "block":
                        top = n.parent if n.parent.type == "var_declaration" else n.parent.parent
                        if top is not None and top.parent is not None and top.parent.type == "source_file":
                            names = {_t(c) for c in n.children_by_field_name("name")}
                            a.pkg_vars |= names
                            pkg_specs.append((n, names))
            a.func_types, a.func_fields = named, set()
            for n in fields:
                ty = n.child_by_field_name("type")
                if ty is not None and func_type(_t(ty)):
                    a.func_fields |= {_t(c) for c in n.children_by_field_name("name")}
            for n, names in pkg_specs:
                ty, value = n.child_by_field_name("type"), n.child_by_field_name("value")
                if (ty is not None and func_type(_t(ty))) or (
                        value is not None and any(v.type == "func_literal" for v in value.named_children)):
                    a.func_vars |= names
            if isinstance(siblings, PkgFuncs):
                siblings.memo = (set(roots), a.func_fields, a.pkg_vars, a.func_vars, a.func_types)
        return a.func_fields

    def unknown_value(name, scope, depth, seen):
        """name is a function variable that may hold something other than a literal that calls no value itself."""
        vals = lhs_values(name, scope)
        if vals:
            return any(v is None or unparen(v).type != "func_literal" or depth == 0
                       or calls_literal(unparen(v), depth - 1, seen) for v in vals)
        func_fields()
        outer = scope   # a parameter, a variable of an enclosing function, or a package variable
        while outer is not None:
            if outer.type in ("func_literal", "function_declaration", "method_declaration") and (
                    any(nm == name for nm, _ in _params(outer)) or lhs_values(name, outer)):
                return True
            outer = outer.parent
        return name in a.pkg_vars

    def calls_value(node, depth, seen):
        """A call under node, or in a same-package function it reaches, runs a function value (a field, a map
        element, a package variable, a parameter). A local that only ever holds literals is read through."""
        scope = node
        while scope.parent is not None and scope.type not in ("function_declaration", "method_declaration") \
                and scope.id != fn_node.id:
            scope = scope.parent
        timp = imports_of(node)
        for n in _walk(node):
            if n.type != "call_expression":
                continue
            func = unparen(n.child_by_field_name("function"))
            if func is None:
                continue
            t = resolve(func, timp)
            if func.type == "identifier" and t is None and unknown_value(_t(func), scope, depth, seen):
                return True
            if func.type == "selector_expression":
                op = func.child_by_field_name("operand")
                if not (op.type == "identifier" and (_t(op) in timp or _t(op) in gin_names)) \
                        and _bare(func) in func_fields():
                    return True
            if func.type == "index_expression":   # a generic call f[T]() names a function, m["k"]() does not
                op = func.child_by_field_name("operand")
                if not (resolve(op, timp) is not None or (
                        op.type == "selector_expression" and _t(op.child_by_field_name("operand")) in timp)):
                    return True
            if func.type in ("call_expression", "type_assertion_expression"):
                return True
            if t is not None and depth > 0 and t.id != fn_node.id and t.id not in seen:
                seen.add(t.id)
                if calls_value(t, depth - 1, seen):
                    return True
            an = n.child_by_field_name("arguments")
            if an is not None and any(stop_value(c, scope, timp, depth, seen) for c in an.named_children):
                return True
        return False

    def stop_value(e, scope, imps, depth, seen):
        """The argument e is a function that may stop the chain when the callee runs it (once.Do(d.fail),
        lib.Run(die)). A literal in place is read by calls_value and hands_ctx."""
        e = unparen(e)
        if e.type not in ("identifier", "selector_expression"):
            return False
        fields, name = func_fields(), _bare(e)
        if e.type == "selector_expression":
            op = e.child_by_field_name("operand")
            if op.type == "identifier" and _t(op) in imps:
                return bool(_QUIT_RE.match(name))
            if op.type == "identifier" and _t(op) in gin_names:
                return False
            if name in fields:
                return True
        else:
            vals = [unparen(v) for v in lhs_values(name, scope) if v is not None]
            if vals:
                return any(calls_literal(v, depth - 1, seen) if v.type == "func_literal" and depth > 0
                           else v.type == "selector_expression" and _bare(v) in fields
                           or resolve(v, imps) is not None for v in vals)
            outer = scope
            while outer is not None:
                own = outer.child_by_field_name("parameters") if outer.type in (
                    "func_literal", "function_declaration", "method_declaration") else None
                for nm, ty in _params(own) if own is not None else ():
                    if nm == name:
                        return func_type(ty)
                outer = outer.parent
            if name in a.pkg_vars:
                return name in a.func_vars
        t = resolve(e, imps)
        return t is not None and t.id != fn_node.id and depth > 0 and (
            aborts_below(t, depth, set(), True) or calls_value(t, depth - 1, seen))

    def keeps_ctx(node, names, depth, seen):
        """node stores the context, or gives it to a function that does not resolve or that stores it."""
        timp = imports_of(node)
        for n in _walk(node):
            if stores_ctx(n, names):
                return True
            if n.type != "call_expression" or not passes_ctx(n, names):
                continue
            t = resolve(n.child_by_field_name("function"), timp)
            if t is None:
                return True
            if depth > 0 and t.id not in seen:
                seen.add(t.id)
                if keeps_ctx(t, gin_ctx(t), depth - 1, seen):
                    return True
        return False

    def root_of(n):
        while n is not None and n.type in ("selector_expression", "index_expression", "call_expression",
                                           "parenthesized_expression", "unary_expression"):
            n = (n.child_by_field_name("operand") or n.child_by_field_name("function")
                 or (n.named_children[0] if n.named_children else None))
        return n

    def wraps_ctx(e):
        """e is c, (c), &c or *c for a gin context c."""
        while e is not None and (e.type == "parenthesized_expression"
                                 or (e.type == "unary_expression" and _t(e)[0] in "&*")):
            e = e.named_children[0] if e.named_children else None
        return e is not None and e.type == "identifier" and _t(e) in ctx_names

    def calls_holder(node):
        """A call under node has a receiver or an argument that was made from the gin context (g := lib.Wrap(c),
        g := resp.Gin{C: c}): it may abort the chain through it. The standard library cannot. The same holds
        for the context in brackets or behind & or *."""
        if a.holders is None:
            a.holders = set()
            for n in _walk(fn_node):
                if n.type in ("short_var_declaration", "assignment_statement"):
                    left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                    names = [_t(c) for c in left.named_children] if left is not None else []
                elif n.type == "var_spec":
                    right, names = n.child_by_field_name("value"), [_t(c) for c in n.children_by_field_name("name")]
                else:
                    continue
                vals = right.named_children if right is not None else []
                for i, nm in enumerate(names):
                    v = vals[0] if len(vals) == 1 else (vals[i] if i < len(vals) else None)
                    if v is None or "err" in nm.lower():
                        continue
                    v = unparen(v)
                    if _t(v) in gin_names if v.type == "identifier" else keeps_ctx(v, gin_names, 4, set()):
                        a.holders.add(nm.split(".", 1)[0])
            a.holders -= {"_"} | gin_names
        for n in _walk(node):
            if n.type != "call_expression":
                continue
            func, an = unparen(n.child_by_field_name("function")), n.child_by_field_name("arguments")
            args = [unparen(c) for c in an.named_children] if an is not None else []
            if not std_call(n, imports) and resolve(func, imports) is None and any(
                    c.type != "identifier" and wraps_ctx(c) for c in (an.named_children if an is not None else ())):
                return True
            if func is not None and func.type == "selector_expression":
                if std_call(n, imports):
                    continue
                args.append(root_of(func.child_by_field_name("operand")))
            for e in args:
                if e is not None and e.type == "unary_expression" and _t(e).startswith("&"):
                    e = unparen(e.child_by_field_name("operand"))
                if e is not None and e.type == "identifier" and _t(e) in a.holders:
                    return True
        return False

    def may_stop(node):
        return hands_ctx(node, True) or calls_value(node, 4, set()) or calls_holder(node)

    def stopped(states, *nodes):
        """Mark the paths of an error branch that run nodes when one of them may stop the chain. A path that
        reached next already keeps its proof."""
        if min_kind != 2 or not any(st.eb and not st.n and not st.ms for st in states) \
                or not any(n is not None and may_stop(n) for n in nodes):
            return states
        return {st._replace(ms=True, row=False, wrow=False) if st.eb and not st.n else st for st in states}

    def header(st):
        """A call with an effect (next, deny) in a loop or switch header is not modelled."""
        for part in st.named_children:
            if not _is_case_or_block(part) and part.type != "comment" and any(effects(part)):
                a.unmodelled = "call in a loop or switch header is not modelled"

    def unparen(n):
        while n is not None and n.type == "parenthesized_expression" and n.named_children:
            n = n.named_children[0]
        return n

    def is_err_var(vname, pos, reads):
        tracked = _latest(eassign, vname, pos)
        return tracked if tracked is not None else (
            reads and "err" in vname.lower() and vname not in eassign)

    def err_is_inside(n):
        """The tests in the arguments of another call, or in a function literal: taken as written."""
        return [x for c in n.named_children for x in err_is(c)]

    def err_is(n):
        """(variable, negated) of each errors.Is(err, X) and errors.As(err, &x) a condition is made of: such a test is
        true only on an error, so without a negation there is one where the condition holds."""
        n = unparen(n)
        if n is None:
            return []
        if n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "!":
            return [(v, not neg) for v, neg in err_is(n.child_by_field_name("operand"))]
        if n.type == "binary_expression":
            op = _t(n.child_by_field_name("operator"))
            left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
            if op in ("&&", "||"):
                return err_is(left) + err_is(right)
            for side, lit in ((left, right), (right, left)):
                if op in ("==", "!=") and _t(lit) in ("true", "false"):
                    flip = (op == "==") != (_t(lit) == "true")
                    return [(v, neg != flip) for v, neg in err_is(side)]
        if n.type != "call_expression":
            return err_is_inside(n)
        func, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
        an = [c for c in args.named_children if c.type != "comment"] if args is not None else []
        if (func is None or func.type != "selector_expression" or _bare(func) not in ("Is", "As") or len(an) != 2
                or _default_name(imports.get(_t(func.child_by_field_name("operand")), "")) not in ("errors", "xerrors")):
            return err_is_inside(n)
        var = unparen(an[0])
        return [(_t(var), _t(an[1]) == "nil")] if var.type == "identifier" else []   # Is(err, nil) is err == nil

    def assigned(n):
        """(names, right side) of an assignment, None for another node."""
        if n.type in ("short_var_declaration", "assignment_statement"):
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            return ([_t(c) for c in left.named_children] if left is not None else []), right
        if n.type == "var_spec":
            return [_t(c) for c in n.children_by_field_name("name")], n.child_by_field_name("value")
        return None

    # The branch where errors.Is(err, X) holds is an error branch, but a later test of err may still deny. The path keeps
    # a mark (_St.ei) from there on: a key of this table, with the variable, the if or switch, and the values that came
    # with the error and are replaced in the branch. The mark goes where the path shows that err is nil. A path that
    # reaches next with a mark is an error path, and so is one on which err is set to something else.
    marks: dict[tuple, tuple] = {}

    def mark(vnames, s, body):
        """The marks of a branch (statements body) of s, where errors.Is of vnames holds."""
        out = set()
        repairs = any(n.type == "assignment_statement" for st in body for n in _walk(st, skip_literals=True))
        for v in vnames:
            if v[0] == "!" and repairs:
                continue
            came_with = _latest(beside, v, s.start_byte) or set()
            new = set()
            for st in body:
                if st.type == "assignment_statement" and _t(st.child_by_field_name("operator")) == "=":
                    names, right = assigned(st)
                    if (one_call(right) or (len(names) == 1 and reads_request(right))) and "_" not in names and not any(
                            c.type == "identifier" and _t(c) == v for c in _walk(right)):
                        new |= came_with & set(names)
            key = (v, s.start_byte, body[0].start_byte if body else -1)
            marks[key] = (v, s, new, came_with)
            out.add(key)
        return frozenset(out)

    def one_call(right):
        return right is not None and len(right.named_children) == 1 and right.named_children[0].type == "call_expression"

    def still_error(right):
        """An error made on the spot (errors.New, fmt.Errorf) or a named one (ErrExpired): not nil."""
        if right is None or len(right.named_children) != 1:
            return False
        v = right.named_children[0]
        if v.type == "call_expression":
            return bool(re.match(r"(?:errors\.New|fmt\.Errorf)\s*\(", _t(v)))
        return v.type in ("identifier", "selector_expression") and _t(v) not in cassign and bool(
            re.search(r"(?:^|\.)[Ee]rr[A-Z]\w*$", _t(v)))

    def lose(states, *nodes):
        """States after nodes ran: a marked error that is replaced (or whose address is taken) is lost for good, unless
        the branch itself puts the result of one more call with the credential there."""
        if not any(st.ei or st.lo for st in states):
            return states
        gone = []   # (name, node or None for a replacement that never counts)
        for node in nodes:
            for n in _walk(node) if node is not None else ():
                got = assigned(n)
                if n.type == "range_clause" or n.type == "receive_statement":
                    left = n.child_by_field_name("left")
                    got = ([_t(c) for c in left.named_children] if left is not None else [], None)
                if got is not None:   # var err error hides the marked one
                    p = n
                    while p is not None and p.id != node.id and p.type != "func_literal":
                        p = p.parent
                    inner = p is not None and p.type == "func_literal"
                    gone += [(v, None if inner else (n, got)) for v in got[0]]
                elif n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "&":
                    gone.append((_t(unparen(n.child_by_field_name("operand"))), None))
        out = set()
        for st in states:
            lost = False
            for key in st.ei:
                v, s, _, came_with = marks[key]
                for name, how in gone:
                    if name != v:
                        continue
                    if how is None:
                        lost = True
                        continue
                    n, (names, right) = how
                    inside = s is not None and s.start_byte <= n.start_byte < s.end_byte
                    again = one_call(right) and (reads_cred(right) or bool(
                        set(names) & came_with))
                    lost = lost or not (inside and (again or still_error(right)))
            st = st._replace(lo=frozenset(replaced(k, gone) for k in st.lo))
            out.add(st._replace(e=True) if lost else st)
        return out

    # errors.Is(err, X), errors.As and err == ErrX that do not hold say only that err is not X: every other error is
    # still there. The path keeps a mark (_St.lo) in the same table: ("=" + variable, None, (callee, it is a token
    # parse), the values that came with the error). The mark goes where the path shows that err is nil, or that such a
    # value is good. When the error is replaced, the name becomes "#" + variable, which no test of the new one matches.

    def lo_mark(name, came_with, info):
        key = (name, info, tuple(sorted(came_with)))
        marks[key] = (name, None, info, came_with)
        return key

    def replaced(key, gone):
        """The lo mark after the assignments gone: without the values set again, and unclearable by name when the
        error is one of them, unless its new value is non-nil or comes from another check of the credential."""
        name, _, info, came_with = marks[key]
        var, came = name[1:], set(came_with)
        for gname, how in gone:
            if gname != var and gname not in came:
                continue
            if how is not None:
                n, (names, right) = how
                # a value of the error is set again with it: a retry. Set alone, it says nothing about that error
                if var in names and (still_error(right) or (one_call(right) and reads_cred(right) and (
                        verifies(var, n.end_byte) or callee_of(var, n.end_byte) == info[0]))):
                    continue
            if gname == var:
                name = "#" + var
            else:
                came.discard(gname)
        return lo_mark(name, came, info)

    def not_x(var, cookie=False):
        """A leaf for shows: the part having this value shows that var is not one specific error. cookie: only
        http.ErrNoCookie counts, the one error r.Cookie returns, so that not being it means there is no error."""
        def leaf(n, truth):
            if n.type == "binary_expression":
                op = _t(n.child_by_field_name("operator"))
                if op not in ("==", "!="):
                    return False
                left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
                for x, y in ((left, right), (right, left)):
                    if _t(y) in ("true", "false"):
                        return shows(x, truth == ((op == "==") == (_t(y) == "true")), leaf)
                    if _t(x) == var and named_err(y):
                        return (op == "!=") == truth and (not cookie or _t(y).endswith("ErrNoCookie"))
                return False
            if truth or n.type != "call_expression" or (var, False) not in err_is(n):
                return False
            func = n.child_by_field_name("function")
            if func.type != "selector_expression" or _bare(func) not in ("Is", "As"):
                return False   # a test in the arguments of another call
            target = [c for c in n.child_by_field_name("arguments").named_children if c.type != "comment"][1]
            return not cookie or _t(target).endswith("ErrNoCookie")
        return leaf

    def named_err(x):
        return x.type in ("identifier", "selector_expression") and _t(x) not in cassign and bool(
            _NAMED_ERR_RE.search(_t(x)))

    def cred_errors(nodes, at, reads):
        names = {_t(c) for n in nodes for c in _walk(n) if c.type == "identifier"}
        return [v for v in sorted(names) if is_err_var(v, at, reads)]

    def one_mark(var, at):
        """The lo mark of the credential error var at the byte offset at."""
        came_with = _latest(beside, var, at) or set()
        callee, token = callee_of(var, at), False
        if callee.startswith("Parse"):
            # a token parse returns the token with its error: a nil test of it says nothing
            call = _latest(set_at, var, at)[2].named_children[0]
            op = call.child_by_field_name("function").child_by_field_name("operand")
            token = is_lookup_call(call) or (callee in ("Parse", "ParseWithClaims", "ParseSigned") and op is not None
                                             and not (op.type == "identifier" and _t(op) in imports))
        return lo_mark("=" + var, set(came_with) - {var, "_"}, (callee, token))

    def lo_clears(m, cond, truth):
        """Does the lo mark m go where cond has the value truth: err is nil, or a value that came with it is good?"""
        name, _, (_, token), came_with = m

        def valid(n, value):
            return n.type == "selector_expression" and value and _bare(n) == "Valid" and _t(
                n.child_by_field_name("operand")) in came_with

        def rooted(x):
            while x is not None and x.type == "selector_expression":
                x = x.child_by_field_name("operand")
            return x is not None and x.type == "identifier" and _t(x) in came_with

        def good(n, value):   # user != nil, ok, user.ID != ""
            if n.type in ("identifier", "selector_expression"):
                return value and rooted(n) and not _BAD_TEST_RE.search(_t(n))
            if n.type != "binary_expression":
                return False
            op = _t(n.child_by_field_name("operator"))
            left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
            for x, y in ((left, right), (right, left)):
                length = is_len_call(x) and any(rooted(c) for c in x.child_by_field_name("arguments").named_children)
                if op in ("==", "!=") and _t(y) in ("true", "false"):
                    return shows(x, value == ((op == "==") == (_t(y) == "true")), good)
                if op in ("==", "!=") and _t(y) in ("nil", '""', "``", "0") and (rooted(x) or length):
                    return value == (op == "!=")
                if op == ">" and x.id == left.id and length and _t(y) == "0":
                    return value
            return False

        return shows(cond, truth, valid) or (name[0] == "=" and shows(cond, truth, nil_leaf(name[1:]))) or (
            not token and shows(cond, truth, good))

    def shows(n, truth, leaf, stored=None):
        """Does the condition n being truth show what leaf(part, truth of that part) accepts? stored: what is known of
        the variables already followed (None: do not follow them, see given)."""
        n = unparen(n)
        if n is None:
            return False
        op = _t(n.child_by_field_name("operator")) if n.type in ("unary_expression", "binary_expression") else ""
        if n.type == "unary_expression" and op == "!":
            return shows(n.child_by_field_name("operand"), not truth, leaf, stored)
        if n.type == "binary_expression" and op in ("&&", "||"):
            x, y = (shows(n.child_by_field_name(f), truth, leaf, stored) for f in ("left", "right"))
            return (x or y) if (op == "&&") == truth else (x and y)
        if leaf(n, truth):
            return True
        if stored is None:
            return False
        if n.type == "identifier":
            return truth and given(_t(n), ("false",), leaf, stored)
        if n.type == "binary_expression" and op in ("==", "!=") and truth == (op == "!="):   # role != ""
            left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
            for x, y in ((left, right), (right, left)):
                if x.type == "identifier" and _t(y) in ("nil", '""'):
                    return given(_t(x), ("nil", '""'), leaf, stored)
        return False

    def given(name, empty, leaf, stored):
        """Does the variable name having another value than empty show what leaf accepts? Every assignment of such a
        value shows it, or stands where it is shown."""
        key = (name, len(empty))
        if key not in stored:
            stored[key] = False   # while it is being followed
            vals = [(v.named_children[0] if count == 1 and len(v.named_children) == 1 else None, v)
                    for _, (_, count, v) in set_at.get(name, ())]
            vals = [(v, right) for v, right in vals if v is None or _t(v) not in empty]
            stored[key] = name not in addr_taken and bool(vals) and all(
                (v is not None and len(empty) == 1 and shows(v, True, leaf, stored)) or placed(right, leaf, stored)
                for v, right in vals)
        return stored[key]

    def placed(n, leaf, stored):
        """Does n stand where leaf is shown: in a branch of an if or a case, or after an if that leaves otherwise?"""
        while n.parent is not None and n.id != work.id and n.type != "func_literal":
            up = n.parent
            if up.type == "if_statement":
                cond = up.child_by_field_name("condition")
                for field, truth in (("consequence", True), ("alternative", False)):
                    side = up.child_by_field_name(field)
                    if side is not None and side.id == n.id and shows(cond, truth, leaf, stored):
                        return True
            elif up.type == "expression_case" and up.parent.child_by_field_name("value") is None:
                vals = up.child_by_field_name("value")
                if vals is not None and vals.id != n.id and all(
                        shows(v, True, leaf, stored) for v in vals.named_children if v.type != "comment"):
                    return True
            for prev in up.named_children:
                if prev.id == n.id:
                    break
                if prev.type == "if_statement" and prev.child_by_field_name("alternative") is None:
                    then = _stmts(prev.child_by_field_name("consequence"))
                    if then and then[-1].type in ("return_statement", "continue_statement", "break_statement") and shows(
                            prev.child_by_field_name("condition"), False, leaf, stored):
                        return True
            n = up
        return False

    def nil_leaf(v):
        def leaf(n, truth):
            if n.type == "binary_expression":
                sides = sorted(_t(unparen(n.child_by_field_name(f))) for f in ("left", "right"))
                return _t(n.child_by_field_name("operator")) == ("==" if truth else "!=") and sides == sorted((v, "nil"))
            return n.type == "call_expression" and truth and (v, True) in err_is(n)   # errors.Is(err, nil)
        return leaf

    def valid_leaf(n):
        """(text, the value it has for a good credential) of a test of whether the credential is valid: tok.Valid,
        validToken(raw), hmac.Equal(..), subtle.ConstantTimeCompare(..) == 1. None for another test."""
        if n.type == "binary_expression":
            op = _t(n.child_by_field_name("operator"))
            left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
            for x, y in ((left, right), (right, left)):
                if op not in ("==", "!="):
                    break
                if _t(y) in ("true", "false"):
                    got = valid_leaf(x)
                    return got and (got[0], got[1] == ((op == "==") == (_t(y) == "true")))
                if (_t(y) in ("0", "1") and x.type == "call_expression" and reads_cred(x)
                        and _bare(x.child_by_field_name("function")) == "ConstantTimeCompare"):
                    return _t(x), (op == "==") == (_t(y) == "1")
            return None
        if n.type == "selector_expression":
            good = _bare(n) == "Valid" and n.child_by_field_name("operand").type == "identifier"
        else:
            func = n.child_by_field_name("function") if n.type == "call_expression" else None
            good = func is not None and _VALID_RE.search(_t(func)) and not _BAD_TEST_RE.search(_t(func))
        if not (good and reads_cred(n)):
            return None
        if n.type == "call_expression" and any(req_value(a)[0] for a in call_args(n)):
            hard.add(_t(n))
        return _t(n), True

    def weak(n):
        return bool(_WEAK_RE.search(_t(n)))

    def last_word(n):
        toks = _NAME_TOKEN_RE.findall(_bare(n) if n.type == "selector_expression" else _t(n))
        return toks[-1].lower() if toks else ""

    def verifies(name, pos):
        """Is name, at pos, the error of a call that checks the credential? A row of auth_lookups, or one named so."""
        callee = callee_of(name, pos)
        if not callee or _UNVERIFIED_RE.search(callee) or _ACCOUNT_RE.search(callee) or only_read(name, pos):
            return False
        call = _latest(set_at, name, pos)[2].named_children[0]
        op = call.child_by_field_name("function").child_by_field_name("operand")
        method = op is not None and not (op.type == "identifier" and _t(op) in imports)
        return bool(is_lookup_call(call) or _VERIFY_RE.search(callee) or (
            method and callee in ("Parse", "ParseWithClaims", "ParseSigned")))

    def held(n, value):
        """Does the test n, having this value, show that the credential is good? A validity test, the credential compared
        with a secret, or no error of a call that checks it (not one that only reads it or finds the account)."""
        got = valid_leaf(n)
        if got is not None:
            func = n.child_by_field_name("function") if n.type == "call_expression" else None
            return got[1] == value and not (func is not None and (weak(func) or _ROLE_RE.search(_t(func))))
        if n.type != "binary_expression":
            return False
        at = n.start_byte
        for x, _, _ in _nil_cmps(_t(n)):
            if nil_leaf(x)(n, value):
                return bool(is_err_var(x, at, reads_request(n))) and verifies(x, at)
        if _t(n.child_by_field_name("operator")) != ("==" if value else "!="):
            return False
        left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
        for x, y in ((left, right), (right, left)):
            base = x.child_by_field_name("operand") if x.type in ("index_expression", "slice_expression") else x
            index = x.child_by_field_name("index") if x.type == "index_expression" else None
            if index is not None and "string_literal" in index.type:
                continue   # claims["typ"]
            if last_word(x) in ("typ", "type", "kind", "use", "alg", "scheme", "kid"):
                continue
            if (base is not None and base.type in ("identifier", "call_expression") and reads_request(x) and reads_cred(x)
                    and not re.search(r"\b(?:len|Count|Index)\(", _t(n))
                    and not uses(y, set(tainted) | set(ctx_names) | addr_taken) and any(
                        m.type in ("identifier", "selector_expression") and last_word(m) in _SECRET_WORDS
                        and not (m.parent.type == "selector_expression" and m.id != y.id) for m in _walk(y))):
                return True
        return False

    def call_args(call):
        an = call.child_by_field_name("arguments")
        return [c for c in an.named_children if c.type != "comment"] if an is not None else []

    req_memo: dict[int, tuple[bool, bool]] = {}

    def req_value(n):
        """(is n a value read straight from the request, also through a plain re-assignment, a slice, a conversion or
        strings.*, is it the user name of BasicAuth)."""
        n = unparen(n)
        if n is None:
            return False, False
        if n.type in ("slice_expression", "index_expression", "selector_expression", "type_conversion_expression"):
            return req_value(n.child_by_field_name("operand"))
        if n.type == "call_expression":
            text = _t(n.child_by_field_name("function"))
            if text.startswith("strings.") or text in ("string", "[]byte"):
                return next((got for got in map(req_value, call_args(n)) if got[0]), (False, False))
            return bool(_REQUEST_READ_RE.search(text)), False
        if n.type != "identifier":
            return False, False
        if n.start_byte in req_memo:
            return req_memo[n.start_byte]
        out = False, False
        got = _latest(set_at, _t(n), n.start_byte)
        if got:
            i, count, right = got
            values = [c for c in right.named_children if c.type != "comment"]
            if len(values) == count:
                out = req_value(values[i])
            elif values[0].type == "call_expression":
                func = values[0].child_by_field_name("function")
                if _bare(func) == "BasicAuth":
                    out = i < 2, i == 0
                elif _t(func).startswith("strings."):
                    out = i < count - 1 and req_value(values[0])[0], False
                else:
                    out = i == 0 and bool(_REQUEST_READ_RE.search(_t(func))), False
        req_memo[n.start_byte] = out
        return out

    def only_user_name(args):
        """Of the arguments that hold a credential, each is the user name of BasicAuth."""
        got = [req_value(a)[1] for a in args if reads_request(a) and reads_cred(a)]
        return bool(got) and all(got)

    def one_call_args(name, pos):
        got = _latest(set_at, name, pos)
        if not got or len(got[2].named_children) != 1 or got[2].named_children[0].type != "call_expression":
            return []
        return call_args(got[2].named_children[0])

    def decodes(name, pos):
        """Is name, at pos, the error of a call that only decodes a value, checks its form or counts requests?"""
        got = _latest(set_at, name, pos)
        if not callee_of(name, pos):
            return False
        func = got[2].named_children[0].child_by_field_name("function")
        w = [x.lower() for x in _NAME_TOKEN_RE.findall(_bare(func))]
        op = func.child_by_field_name("operand")
        if op is not None and op.type == "identifier" and _t(op) in imports:
            w = [x.lower() for x in _NAME_TOKEN_RE.findall(_t(op))] + w
        if _FORM_WORDS & set(w) or any(a == "base" and b == "64" or a == "parse" and b in ("int", "uint")
                                       for a, b in zip(w, w[1:])):
            return True
        return any(x.startswith("decode") for x in w) and not {"token", "jwt", "claims"} & set(w)

    def settles(n, value):
        """Does the test n, having this value, settle the one-error marks? held, the second result of a lookup as in
        found, or no error of a call that is known to check the login. An unknown name does not."""
        if held(n, value):
            return True
        if n.type == "identifier":
            return value and found_another(n, value)
        if n.type != "binary_expression":
            return False
        at = n.start_byte
        for x, _, _ in _nil_cmps(_t(n)):
            if not (nil_leaf(x)(n, value) and is_err_var(x, at, reads_request(n))):
                continue
            callee = re.sub(r"(?i)authorization", "", callee_of(x, at))
            if only_user_name(one_call_args(x, at)):
                continue
            if verifies(x, at) or _ACCOUNT_RE.search(callee) or (
                    not _READ_RE.search(callee) and _LOGIN_RE.search(callee) and not only_read(x, at) and not decodes(x, at)):
                return True
        return False

    def found_another(n, value):
        """found, but looking up the user name of BasicAuth is no second way to log in."""
        return found(n, value, False)

    def found(n, value, by_name=True):
        """held, no error of any call with the credential but a read or a decoding, or the second result of a lookup
        with it."""
        if n.type != "identifier" or not value:
            return held(n, value) or (n.type == "binary_expression" and any(
                nil_leaf(x)(n, value) and is_err_var(x, n.start_byte, reads_request(n)) and not only_read(x, n.start_byte)
                and not decodes(x, n.start_byte) and (by_name or not only_user_name(one_call_args(x, n.start_byte)))
                for x, _, _ in _nil_cmps(_t(n))))
        got = _latest(set_at, _t(n), n.start_byte)
        if (not got or got[1] < 2 or got[0] != got[1] - 1 or len(got[2].named_children) != 1 or _t(n) in addr_taken
                or any(count == 1 and _t(right) == "true" for _, (_, count, right) in set_at[_t(n)])):
            return False
        v = got[2].named_children[0]
        if v.type == "index_expression":
            key = v.child_by_field_name("index")
            return (key is not None and reads_request(key) and reads_cred(key) and not weak(v.child_by_field_name("operand"))
                    and (by_name or not only_user_name([key])))
        if v.type != "call_expression":
            return False
        func, an = v.child_by_field_name("function"), v.child_by_field_name("arguments")
        if not by_name and only_user_name(call_args(v)):
            return False
        return not weak(func) and not re.match(r"(?:strings|bytes)\.", _t(func)) and not _READ_RE.search(_bare(func)) and any(
            x.type == "identifier" and _t(x) not in ctx_names and reads_request(x) and reads_cred(x) for x in an.named_children)

    def checks(cond, truth, leaf=held):
        return cond is not None and shows(cond, truth, leaf, {})

    def soft(name):
        """A failed validity test about a role or the form of a value (validEmail(raw))."""
        callee = name.split("(")[0]
        # allowed, authoriz and verified say nothing of the kind when the call is handed a value of the request
        return "(" in name and bool(_WEAK_RE.search(callee) or _ROLE_RE.search(callee) or (
            _SOFT_RE.search(callee) and name[1:] not in hard))

    hard: set[str] = set()   # validity tests that are handed a value of the request

    def fresh_marks(keys, st, vv, vs):
        """Those of keys that a path sets: no failed validity test past a check, no other error past a denied one."""
        return frozenset(k for k in keys if not (vv or (vs and soft(k[0])) if k[0][0] == "!" else st.vf))

    clear_memo: dict[tuple, bool] = {}

    def valid_tests(n):
        """(name of the mark, it is a failed test where the condition holds) of each validity test in a condition."""
        n = unparen(n)
        if n is None:
            return []
        if n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "!":
            return [(v, not bad) for v, bad in valid_tests(n.child_by_field_name("operand"))]
        if n.type == "binary_expression" and _t(n.child_by_field_name("operator")) in ("&&", "||"):
            return valid_tests(n.child_by_field_name("left")) + valid_tests(n.child_by_field_name("right"))
        got = valid_leaf(n)
        return [("!" + got[0], not got[1])] if got else []

    def uses(n, names):
        return n is not None and any(c.type == "identifier" and _t(c) in names for c in _walk(n))

    def clears(m, cond, truth, denied=False):
        """Does the mark m go where cond has the value truth? denied: the other side always denied."""
        v, _, names, came_with = m
        if v[0] in "=#":
            return lo_clears(m, cond, truth)
        if v[0] not in "!?~":
            def valid(n, value):   # tok.Valid is true only when the error that came with tok is nil
                return n.type == "selector_expression" and value and _bare(n) == "Valid" and _t(
                    n.child_by_field_name("operand")) in came_with
            return shows(cond, truth, valid) or shows(cond, truth, nil_leaf(v)) or (denied and not truth and empty_test(cond, names))
        at = cond.start_byte
        if v[0] == "!":
            # still in the if that set it, a lookup is another way to log in
            key = (2 if m[1] is not None else int(soft(v)), cond.id, truth)
            if key not in clear_memo:
                clear_memo[key] = checks(cond, truth, (held, found, found_another)[key[0]])
            return clear_memo[key]

        def good(n, value):   # another credential test that holds
            got = valid_leaf(n)
            if got is not None:
                return held(n, value) and (v[0] == "~" or got[0] == v[1:] or uses(n, names))
            return any((row_err.get(x) if v[0] == "?" else is_err_var(x, at, reads_request(n)) and not only_read(x, at))
                       and nil_leaf(x)(n, value) for x, _, _ in _nil_cmps(_t(n)))
        if shows(cond, truth, good, {}):
            return True
        if v[0] != "~" or not uses(cond, names):
            return False
        n = unparen(cond)   # a test of what the lookup returned; where it is empty nothing is known
        op = _t(n.child_by_field_name("operator")) if n.type == "binary_expression" else ""
        empty = any(_t(unparen(n.child_by_field_name(f))) in ("nil", '""') for f in ("left", "right")) if op in ("==", "!=") else False
        return not (empty and (op == "==") == truth)

    def ignored(states, s):
        """States after s, when it throws away the error of a token parse or session lookup (tok, _ := jwt.Parse(raw, kf)):
        a mark that goes where the result is found to be good. golang-jwt returns the token with the error, so there only
        tok.Valid tells; a nil test or the type of the claims does not."""
        for n in [s] + [c for c in _walk(s, skip_literals=True) if c.type == "var_spec"]:
            got = assigned(n)
            if got is None or len(got[0]) < 2 or got[0][-1] != "_" or not one_call(got[1]):
                continue
            call = got[1].named_children[0]
            if not is_lookup_call(call):
                continue
            names = {x for x in got[0] if x != "_"}
            if not names:
                return {st if st.vf else st._replace(e=True) for st in states}
            pkg = imports[_t(call.child_by_field_name("function").child_by_field_name("operand"))]
            jwt = bool(re.search(r"golang-jwt/jwt|dgrijalva/jwt-go", pkg))
            first = got[0][0]
            while not jwt:   # what is made from the result
                more = {x for left, right in all_set if uses(right, names) for x in left if x != "_"} - names
                if not more:
                    break
                names |= more
            key = (("?" + first + ".Valid") if jwt else "~", s.start_byte, -1)
            marks[key] = (key[0], s, names, set())
            states = {st if st.vf else st._replace(ei=st.ei | {key}) for st in states}
        return states

    def checked(states, s):
        """A call that is handed the context and the result of a lookup may check it."""
        for n in _walk(s, skip_literals=True) if any(st.ei for st in states) else ():
            an = n.child_by_field_name("arguments") if n.type == "call_expression" else None
            args = {_t(x) for x in an.named_children if x.type == "identifier"} if an is not None else set()
            if args & set(ctx_names):
                states = {unmark(st, lambda m: m[0] == "~" and bool(args & m[2])) for st in states}
        return states

    def empty_test(n, names):
        """n, or a part of n joined with ||, tests that one of names is empty, or a negation about it."""
        n = unparen(n)
        if n is None or not names:
            return False
        if n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "!":
            return unparen(n.child_by_field_name("operand")).type != "binary_expression" and uses(n, names)
        if n.type != "binary_expression":
            return False
        op = _t(n.child_by_field_name("operator"))
        left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
        if op == "||":
            return empty_test(left, names) or empty_test(right, names)
        for x, y in ((left, right), (right, left)):
            if op == "==" and (_t(x) in names and _t(y) in ('""', "``", "nil")
                               or _t(y) == "0" and _t(x) in {f"len({m})" for m in names}):
                return True
        return False

    def left(states, s=None):
        """The states after the if or switch s (None: a loop). Where s set a mark only matters inside, so equal ones become one; when
        there are still very many, a marked path counts as an error path, which bounds the work."""
        out = set()
        for st in states:
            if st.ei:
                keys = set()
                for k in st.ei:
                    v, inside, names, came_with = marks[k]
                    if inside is not None and s is not None and inside.id != s.id and inside.start_byte < s.start_byte:
                        keys.add(k)   # set by an if around s
                        continue
                    if inside is not None and s is None:
                        keys.add(k)
                        continue
                    key = (v, tuple(sorted(names)), tuple(sorted(came_with)))
                    marks[key] = (v, None, names, came_with)
                    keys.add(key)
                st = st._replace(ei=frozenset(keys))
            out.add(st)
        if len(out) > 64:
            out = {st._replace(e=True, ei=frozenset()) if st.ei else st for st in out}
            out = {_latch(st)._replace(lo=frozenset()) for st in out}
        return out

    def unmark(st, gone):
        """st without the marks whose key and table row gone accepts."""
        return st._replace(ei=frozenset(k for k in st.ei if not gone(marks[k]))) if st.ei else st

    def is_len_call(n):
        func = n.child_by_field_name("function") if n is not None and n.type == "call_expression" else None
        return func is not None and func.type == "identifier" and _t(func) == "len"

    def leaf_polarity(n, reads):
        """"abs" when the leaf is true on an absent or invalid credential, "pres" when it is
        true on a present or valid one, None when the direction is not known."""
        if n.type == "call_expression" and any(is_err_var(v, n.start_byte, reads) for v, _ in err_is(n)):
            return "abs"
        if n.type != "binary_expression":
            return "pres"   # a bare boolean (ok, valid, validate(tok)) is true when valid
        op = _t(n.child_by_field_name("operator"))
        left, right = unparen(n.child_by_field_name("left")), unparen(n.child_by_field_name("right"))
        if op in ("==", "!="):
            for val, lit in ((left, right), (right, left)):
                if _t(lit) in ('""', "``", "nil"):
                    if _t(lit) == "nil" and val.type == "identifier" and is_err_var(_t(val), n.start_byte, reads):
                        return "abs" if op == "!=" else "pres"
                    return "abs" if op == "==" else "pres"
            if (is_len_call(left) and _t(right) == "0") or (is_len_call(right) and _t(left) == "0"):
                return "abs" if op == "==" else "pres"
            return "pres" if op == "==" else "abs"
        if op in (">", ">=", "<", "<=") and is_len_call(left) and right.type == "int_literal":
            return "pres" if op in (">", ">=") else "abs"
        return None

    def cond_info(n, reads):
        """(every term credential-derived, the true branch means a credential is absent or
        invalid, the false branch means the same) for a branch condition."""
        n = unparen(n)
        if n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "!":
            a_, c_, e_ = cond_info(n.child_by_field_name("operand"), reads)
            return a_, e_, c_
        if n.type == "binary_expression" and _t(n.child_by_field_name("operator")) in ("&&", "||"):
            lt, rt = (cond_info(n.child_by_field_name(f), reads) for f in ("left", "right"))
            return lt[0] and rt[0], lt[1] and rt[1], lt[2] and rt[2]
        pol = leaf_polarity(n, reads)
        return reads_cred(n), pol == "abs", pol == "pres"

    def aborted_cond(n):
        """(the true branch, the false branch) of a condition is on a path known to be aborted."""
        n = unparen(n)
        if n is None:
            return False, False
        if n.type == "call_expression":
            func = n.child_by_field_name("function")
            return (func is not None and func.type == "selector_expression" and _bare(func) == "IsAborted"
                    and on_ctx(func, gin_names)), False
        if n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "!":
            t_, f_ = aborted_cond(n.child_by_field_name("operand"))
            return f_, t_
        if n.type == "binary_expression" and _t(n.child_by_field_name("operator")) in ("&&", "||"):
            (lt, lf), (rt, rf) = (aborted_cond(n.child_by_field_name(f)) for f in ("left", "right"))
            if _t(n.child_by_field_name("operator")) == "&&":
                return lt or rt, lf and rf
            return lt and rt, lf or rf
        return False, False

    def bad_test(n):
        """expired(tok), claims.Revoked: true on a bad credential."""
        return "!" not in _t(n) and bool(_BAD_TEST_RE.search(_t(n)))

    def case_fails(s, case):
        """The case is entered on an error or a failed credential test."""
        tag, val = s.child_by_field_name("value"), case.child_by_field_name("value")
        vals = val.named_children if val is not None else []
        if tag is not None:   # switch err { case errExpired: ... }
            return "err" in _t(tag).lower() and bool(vals) and all(_t(v) != "nil" for v in vals)
        for v in vals:
            if any(op == "!=" and "err" in name.lower() for name, op, _ in _nil_cmps(_t(v))):
                return True
            if any(not neg and "err" in name.lower() for name, neg in err_is(v)):
                return True
            all_cred, absent, _ = cond_info(v, reads_request(v))
            if all_cred and (absent or bad_test(v)):
                return True
        return False

    def err_name(name):
        """A switch is often on the credential or on what was looked up with it (switch scheme { ... }, case user ==
        nil), so what it tests is an error only when it is called one."""
        return name == "e" or any(w == "errors" or w.startswith("err") or w.endswith(("err", "errs", "error"))
                                  for w in (t.lower() for t in _NAME_TOKEN_RE.findall(name)))

    def err_operand(n):
        """The switched value is an error variable, or errors.Unwrap (or the like) of one: (the error comes from a
        credential call, it is called an error)."""
        n = unparen(n)
        if n is not None and n.type == "call_expression":
            func, an = n.child_by_field_name("function"), n.child_by_field_name("arguments").named_children
            if func.type == "selector_expression" and len(an) == 1 and _default_name(
                    imports.get(_t(func.child_by_field_name("operand")), "")) == "errors":
                n = unparen(an[0])
        if n is None or n.type != "identifier":
            return False, False
        named = err_name(_t(n))
        return named and bool(is_err_var(_t(n), n.start_byte, reads_request(n))), named

    def clause_err(tag, case, at):
        """What a switch clause says about the error: (its body runs with one, there is one when it does not match,
        it matches only when there is none, there is an error of any origin when it does not match).
        The error is the one at ``at``, the start of the switch, whatever an earlier clause assigns."""
        if case.type == "type_case":
            vals = case.children_by_field_name("type")
        else:
            value = case.child_by_field_name("value")
            vals = value.named_children if value is not None else []
        vals = [v for v in vals if v.is_named and v.type != "comment"]
        if tag is not None and _t(unparen(tag)) != "true":   # switch err { case nil: ... }, switch err.(type) { ... }
            cred, named = err_operand(tag)
            nils = sum(_t(v) == "nil" for v in vals)
            return (cred and nils < len(vals), cred and nils > 0, (cred or named) and nils == len(vals),
                    named and nils > 0, False, False, set())
        inside = after = clear = pe = is_in = is_after = False
        on = set()   # the errors an errors.Is of the clause tests
        for v in vals:
            text, reads, ne, eq = _t(v), reads_request(v), False, False
            ms = _nil_cmps(text)
            for name, op, _ in ms:
                pe = pe or (op == "==" and err_name(name))
                if err_name(name) and is_err_var(name, at, reads):
                    ne, eq = ne or op == "!=", eq or op == "=="
            is_, is_not = False, False
            for name, neg in err_is(v):
                if is_err_var(name, at, reads):
                    is_, is_not = is_ or not neg, is_not or neg
                    on.add(name)
            for name, bad in valid_tests(v):
                is_, is_not = is_ or bad, is_not or not bad
                on.add(name)
            alt = "||" in text or len(vals) > 1
            is_in, is_after = is_in or is_, is_after or is_not
            inside = inside or ne or (eq and alt)
            after = after or eq or (ne and "&&" in text)
            clear = eq and not ne and not is_ and not is_not and not alt and len(ms) == 1
        return inside, after, clear, pe, is_in, is_after, on

    def clause_body(parts, i):
        """The body of clause i, followed by the next one when it ends in fallthrough."""
        out = []
        for part in parts[i:]:
            stmts = _stmts(part)
            if not stmts or stmts[-1].type != "fallthrough_statement":
                return out + stmts
            out += stmts[:-1]
        return out

    def run_cases(s, states, poison):
        """The clauses of an expression or type switch. A clause that is entered on a credential error, and what runs
        when an earlier clause matched only the nil error, is an error branch (e) as the branches of an if are. It
        never gives the proof of a definite finding (row)."""
        tag = s.child_by_field_name("value")
        parts = [p for p in s.named_children if p.type.endswith("_case")]
        after = pe_after = is_after = False
        known, is_err, on = {}, {}, set()   # is_err: clauses entered on an error only an errors.Is speaks of
        for i, part in enumerate(parts):
            if part.type != "default_case":
                inside, aft, clear, pe, is_in, is_aft, names = clause_err(tag, part, parts[0].start_byte)
                is_err[part.id] = mark((names if is_in else set()) | on, s, clause_body(parts, i))
                fails = part.type == "expression_case" and case_fails(s, part)
                known[part.id] = ((inside or after) and not clear, (fails or pe_after) and not clear)
                after, pe_after, is_after = after or aft, pe_after or pe, is_after or is_aft
                on |= names if is_aft else set()
        def values(part):
            got = part.children_by_field_name("type") if part.type == "type_case" else [part.child_by_field_name("value")]
            got = got if part.type == "type_case" else got[0].named_children if got[0] is not None else []
            return [v for v in got if v.is_named and v.type != "comment"]

        def only_one(part):
            """The lo marks of the clause part (None: of what runs when no clause matches)."""
            at = parts[0].start_byte
            clauses = [p for p in parts if p.type != "default_case"]
            if tag is not None and _t(unparen(tag)) != "true":   # switch err { case ErrX: }, switch err.(type) { }
                if not err_operand(tag)[0]:
                    return set()
                n = unparen(tag)
                if n.type == "call_expression":
                    n = unparen(n.child_by_field_name("arguments").named_children[0])
                earlier = parts[:parts.index(part)] if part in clauses else clauses
                specific = [x for p in earlier if p in clauses for x in values(p)
                            if (_t(x) != "nil" if p.type == "type_case" else named_err(x))]
                if not specific or any(_t(x).endswith("ErrNoCookie") for p in clauses for x in values(p)):
                    return set()
                return {one_mark(_t(n), at)}
            found_vals = [v for p in clauses for v in values(p)]
            return {one_mark(var, at)
                    for var in cred_errors(found_vals, at, any(reads_request(v) for v in found_vals))
                    if shows_nil(part, None, lambda x, truth, var=var: shows(x, truth, not_x(var)))
                    and not shows_nil(part, None, lambda x, truth, var=var: shows(x, truth, not_x(var, True)))}

        def lo_after(st, part):
            keys = st.lo if st.vl else st.lo | only_one(part)
            return frozenset(k for k in keys if not shows_nil(part, marks[k]))

        def shows_nil(part, m, test=None):
            """The mark m goes where the clause part runs (None: where no clause does). test: another test of a
            condition and its value, in place of clears(m, ..)."""
            v = m[0] if m else ""
            test = test or (lambda x, truth: clears(m, x, truth))
            vals = [] if part is None or part.type == "default_case" else values(part)
            if tag is not None and _t(unparen(tag)) != "true":
                if m is None:
                    return False
                if v == "~":
                    return uses(tag, m[2])
                return v in (_t(unparen(tag)), "=" + _t(unparen(tag))) and bool(vals) and all(_t(x) == "nil" for x in vals)
            if vals and all(test(x, True) for x in vals):
                return True
            before = parts[:parts.index(part)] if vals else [p for p in parts if p.type != "default_case"]
            return any(test(x, False) for p in before if p.type != "default_case" for x in values(p))

        exhaustive = False
        for part in parts:   # default runs when no clause matches, wherever it is written
            if part.type == "default_case":
                exhaustive, known[part.id] = True, (after, pe_after)
                is_err[part.id] = mark(on, s, _stmts(part))
        if exhaustive:
            out = {st._replace(ei=frozenset(), lo=frozenset(), wrow=st.wrow and not st.eb) for st in states}   # a clause always runs
        else:
            rest = mark(on, s, [])
            out = {unmark(st, lambda m: shows_nil(None, m))._replace(lo=lo_after(st, None)) for st in states}
            past, past_s, past_l = (shows_nil(None, None, lambda x, truth, f=f: checks(x, truth, f))
                                    for f in (held, found, settles))
            out = {st._replace(e=st.e or after, vv=st.vv or past, vs=st.vs or past_s, vl=st.vl or past_l,
                               ei=st.ei if after else st.ei | fresh_marks(rest, st, st.vv or past, st.vs or past_s)) for st in out}
        for i, part in enumerate(parts):
            err, fails = known[part.id]
            past, past_s, past_l = (shows_nil(part, None, lambda x, truth, f=f: checks(x, truth, f))
                                    for f in (held, found, settles))
            for st in states:
                run = unmark(st, lambda m, part=part: shows_nil(part, m))
                run = run._replace(lo=lo_after(st, part), x=st.x or poison, pe=st.pe or fails, e=st.e or err, vv=st.vv or past, vs=st.vs or past_s,
                                   vl=st.vl or past_l, ei=run.ei if err else run.ei | fresh_marks(is_err[part.id], st, st.vv or past, st.vs or past_s))
                out |= {q._replace(x=st.x, pe=st.pe, eb=st.eb, br=False) for q in run_block(clause_body(parts, i), {run})}
        return left(out, s)

    def switch_clean(s):
        tag = s.child_by_field_name("value")
        if tag is not None:
            return reads_cred(tag)
        vals = [c.child_by_field_name("value") for c in s.named_children if c.type == "expression_case"]
        return bool(vals) and all(v is not None and reads_cred(v) for v in vals)

    byp = {"open": False, "open_row": False, "through": False, "writer": False}

    def note_exit(st):
        if st.w and not st.d:   # gin: a response without Abort leaves the chain running
            if st.wc or st.we:
                byp["open"] = True
                byp["open_row"] = byp["open_row"] or (st.we and st.wrow)
            else:
                byp["writer"] = True
        if st.n and st.db:
            byp["open" if (st.dc or st.de) else "through"] = True
            if st.dc or st.de:
                byp["open_row"] = byp["open_row"] or (st.de and st.drow)

    exits: list[_St] = []
    exit_at: list[tuple[int, int]] = []   # (byte offset, line) of each exit

    def run_block(stmts, states):
        done = set()
        for s in stmts:
            done |= {st for st in states if st.br or st.ct}
            states = {st for st in states if not (st.br or st.ct)}
            if not states:
                break
            states = run_stmt(s, states)
        return states | done

    def run_stmt(s, states):
        t = s.type
        if t == "if_statement":
            init = s.child_by_field_name("initializer")
            if init is not None:
                states = run_stmt(init, states)
            cond = s.child_by_field_name("condition")
            if min_kind == 2 and cond is not None and hands_ctx(cond):
                states = {st._replace(h=True) for st in states}
            if cond is not None:
                states = stopped(states, cond)
            reads = cond is not None and reads_request(cond)
            creds = cond is not None and reads_cred(cond)
            ctext = _t(cond)
            has_ne = has_eq = pe_ne = pe_eq = has_check = False
            ne_row = eq_row = True   # every err variable compared that way is a lookup error
            for vname, op, where in _nil_cmps(ctext):
                # a field (st.err) is not the lookup variable of that name; a control statement or an
                # address-of between the lookup and this test also ends the proof
                proof = where is not None and (where == 0 or ctext[where - 1] != ".") and row_holds(vname, s)
                tracked = _latest(eassign, vname, cond.start_byte) if cond is not None else None
                if "err" in vname.lower():
                    pe_ne, pe_eq = pe_ne or op == "!=", pe_eq or op == "=="
                is_err = tracked if tracked is not None else (
                    reads and "err" in vname.lower() and vname not in eassign)
                if is_err:
                    has_ne, has_eq = has_ne or op == "!=", has_eq or op == "=="
                    has_check = has_check or (op == "!=" and not only_read(vname, cond.start_byte))
                    if op == "!=":
                        ne_row = ne_row and proof and row_err.get(vname, False)
                    else:
                        eq_row = eq_row and proof and row_err.get(vname, False)
            if "!(" in ctext or (min_kind == 2 and (has_ne or has_eq) and may_stop(cond)):
                ne_row = eq_row = False   # a negated test, or one that may itself stop the chain
            mixed = (has_ne and "&&" in ctext) or (has_eq and "||" in ctext)
            err_cons = has_ne or (has_eq and mixed)
            err_other = has_eq or (has_ne and mixed)
            is_cons = is_other = False   # an error only an errors.Is speaks of: never a proof
            on = set()
            for name, neg in err_is(cond):
                if "err" in name.lower():
                    pe_ne, pe_eq = pe_ne or not neg, pe_eq or neg
                if is_err_var(name, cond.start_byte, reads):
                    is_cons, is_other = is_cons or not neg, is_other or neg
                    on.add(name)
            for name, bad in valid_tests(cond):
                is_cons, is_other = is_cons or bad, is_other or not bad
                on.add(name)
            row_cons = has_ne and ne_row and not (has_eq and mixed)
            row_other = has_eq and eq_row and not (has_ne and mixed)
            all_cred, abs_cons, abs_else = (cond_info(cond, reads) if cond is not None
                                            else (False, False, False))
            pe_ne = pe_ne or (cond is not None and all_cred and bad_test(cond))
            cons_stmts = _stmts(s.child_by_field_name("consequence"))
            alt = s.child_by_field_name("alternative")
            alt_stmts = [] if alt is None else [alt] if alt.type == "if_statement" else _stmts(alt)
            is_cons, is_other = is_cons and not err_cons, is_other and not err_other
            mark_cons = mark(on, s, cons_stmts) if is_cons else frozenset()
            mark_other = mark(on, s, alt_stmts) if is_other else frozenset()
            states = lose(states, cond)
            errs = [] if cond is None else cred_errors([cond], cond.start_byte, reads)
            lo_sides = [{one_mark(v, cond.start_byte) for v in errs
                         if shows(cond, truth, not_x(v)) and not shows(cond, truth, not_x(v, True))}
                        for truth in (True, False)]
            ck_cons, ck_other = checks(cond, True), checks(cond, False)
            fd_cons, fd_other = checks(cond, True, found), checks(cond, False, found)
            lk_cons, lk_other = checks(cond, True, settles), checks(cond, False, settles)
            # gin: the branch of a c.IsAborted() test that holds is on an aborted path
            ab_cons, ab_other = aborted_cond(cond) if min_kind == 2 else (False, False)
            result: set[_St] = set()
            for st in states:
                base = st._replace(g=st.g or reads, c=st.c or creds, x=st.x or not all_cred)
                c_row = row_cons and not st.x and not st.ms
                o_row = row_other and not st.x and not st.ms
                c_ei = unmark(st, lambda m: clears(m, cond, True)).ei | fresh_marks(mark_cons, st, st.vv or ck_cons, st.vs or fd_cons)
                c_lo, o_lo = (frozenset(k for k in (st.lo if st.vl else st.lo | new)
                                        if not clears(marks[k], cond, truth))
                              for new, truth in zip(lo_sides, (True, False)))
                n_exits = len(exits)
                cons = run_block(cons_stmts, {base._replace(
                    lo=c_lo, e=st.e or err_cons, ei=c_ei, ic=all_cred and abs_cons, row=c_row, eb=st.eb or c_row,
                    ab=st.ab or ab_cons, pe=pe_ne, vv=st.vv or ck_cons, vs=st.vs or fd_cons,
                    vl=st.vl or lk_cons)})
                # the other side of a plain err != nil that always denied: the credential was checked
                denied = not cons and len(exits) > n_exits and all(q.d and not q.n for q in exits[n_exits:])
                vf, vv = st.vf or (has_check and not mixed and denied), st.vv or ck_other
                vs = st.vs or fd_other
                o_ei = unmark(st, lambda m: clears(m, cond, False, denied)).ei
                o_ei |= fresh_marks(mark_other, st, vv, vs)
                vl = st.vl or lk_other
                ins_o = base._replace(lo=o_lo, vf=vf, vv=vv, vs=vs, vl=vl, e=st.e or err_other, ei=o_ei, ic=all_cred and abs_else,
                                      row=o_row, eb=st.eb or o_row, ab=st.ab or ab_other, pe=pe_eq)
                if alt is None:
                    other = {st._replace(lo=o_lo, vf=vf, vv=vv, vs=vs, vl=vl, e=st.e or err_other, ei=o_ei, row=o_row, eb=st.eb or o_row,
                                         ab=st.ab or ab_other)}
                elif alt.type == "if_statement":
                    other = run_stmt(alt, {ins_o})
                else:
                    other = run_block(_stmts(alt), {ins_o})
                # when one side never leaves the if, the rest of the block belongs to the other side
                for side, alt_side in ((cons, other), (other, cons)):
                    result |= {q._replace(ic=st.ic, x=st.x, pe=st.pe, eb=st.eb or (q.eb and not alt_side))
                               for q in side}
            return left(result, s)
        if t == "block":
            return run_block(_stmts(s), states)
        if t == "labeled_statement":
            inner = [c for c in s.named_children if c.type != "label_name"]
            if inner and (inner[-1].type in _LOOPS or inner[-1].type in ("block", "if_statement")):
                a.unmodelled = "labelled control flow is not modelled"
                return states
            return run_stmt(inner[-1], states) if inner else states
        if t in _LOOPS:
            header(s)
            states = lose(states, *(c for c in s.named_children if not _is_case_or_block(c)),
                          *(c.child_by_field_name(f) for c in s.named_children if c.type.endswith("_case")
                            for f in ("communication", "value")))
            if t.endswith("switch_statement") and s.child_by_field_name("initializer") is not None:
                states = ignored(states, s.child_by_field_name("initializer"))
            if min_kind == 2 and t == "expression_switch_statement":
                heads = [s.child_by_field_name("initializer"), s.child_by_field_name("value")]
                heads += [c.child_by_field_name("value") for c in s.named_children if c.type == "expression_case"]
            else:   # for, range and type switch headers
                heads = [c for c in s.named_children if not _is_case_or_block(c)]
            if min_kind == 2 and any(h is not None and hands_ctx(h) for h in heads):
                states = {st._replace(h=True) for st in states}
            states = stopped(states, *heads)
            if t == "for_statement":   # the path that never enters the loop proves nothing when its body may stop
                states = stopped(states, s.child_by_field_name("body"))
            poison = t in ("type_switch_statement", "select_statement") or (
                t == "expression_switch_statement" and not switch_clean(s))
            states = {st._replace(row=False) for st in states}
            if t != "select_statement" and t != "for_statement":
                return run_cases(s, states, poison)
            out = set(states)   # the path that takes no case: with a default, or in a select, there is none
            if t == "select_statement":
                out = {st._replace(ei=frozenset(), lo=frozenset(), wrow=st.wrow and not st.eb) for st in out}
            for part in s.named_children:
                if part.type == "block" or part.type.endswith("_case") or part.type == "default_case":
                    for st in states:
                        run = st._replace(x=st.x or (poison and part.type != "block"))
                        out |= {q._replace(x=st.x, pe=st.pe, eb=st.eb, br=False) for q in run_block(_stmts(part), {run})}
            return left({st._replace(ct=False) for st in out} if t == "for_statement" else out)
        nx, dn, un, wr = effects(s)
        if t in ("break_statement", "continue_statement", "goto_statement") or (min_kind == 2 and (dn or un)):
            states = {st._replace(row=False) for st in states}
        if t in ("break_statement", "continue_statement", "goto_statement") and any(st.ei or st.lo for st in states):
            # the rest of the block does not run, so a test there decides nothing
            if t == "goto_statement" or s.named_children:
                states = {_latch(st._replace(e=st.e or bool(st.ei))) for st in states}
            elif t == "continue_statement":
                states = {st._replace(ct=bool(st.ei or st.lo)) for st in states}
        states = checked(ignored(lose(states, s), s), s)
        if t == "break_statement" and not s.named_children:
            return {st._replace(br=True) for st in states}
        if t == "return_statement":
            hd = min_kind == 2 and hands_ctx(s)
            for st in states:
                q = _apply(st, nx, dn, un, wr)
                if gin_body and not q.n and not q.d and not q.ab:
                    # gin: the return leaves the chain running unless the path aborted
                    if q.h or hd:
                        q = q._replace(hr=True)
                    else:
                        q = _latch(q)._replace(n=True)
                        a.fail_return = a.fail_return or q.ic or q.pe
                note_exit(q)
                exits.append(q._replace(e=q.e or bool(q.ei)))
                exit_at.append((s.start_byte, s.start_point[0] + 1))
            return set()
        if t == "expression_statement" and _t(s).startswith("panic("):
            return set()
        hd = min_kind == 2 and hands_ctx(s)
        ab = min_kind == 2 and has_abort(s)
        ca = min_kind == 2 and calls_abort(s)
        states = stopped(states, s)
        return {_apply(st, nx, dn, un, wr)._replace(h=st.h or hd, ab=st.ab or ab, ca=st.ca or ca)
                for st in states}

    body = work.child_by_field_name("body")
    ends = run_block(_stmts(body), {_St(False, False, False, False, False)})
    for st in ends:
        note_exit(st)   # explicit next only: an implicit next follows an abort
        if implicit_next and not st.n and not st.d and not st.ab and not st.ca:
            st = _latch(st)
        exits.append(st._replace(e=st.e or bool(st.ei), n=st.n or (implicit_next and not st.d and not st.ab and not st.ca),
                                 hr=st.hr or (st.ca and not st.n and not st.d and not st.ab)))
        exit_at.append((body.end_byte, body.end_point[0] + 1))
        if middleware and not (st.n or implicit_next) and not st.d:
            a.early = ("fiber middleware ends without Next" if framework == "fiber"
                       else "falls off the end without calling next")
    for st in exits:
        if not st.n and st.d and st.k:
            a.deny_data = True
        elif not st.n and st.d and st.c:
            a.deny_scoped = True
        elif not st.n and st.d and st.g:
            a.deny_general = True
        elif not st.n and st.d:
            a.deny_other = True
        elif not st.n and not st.d and a.early is None:
            a.early = ("fiber middleware ends without Next" if framework == "fiber"
                       else "early return without calling next")
    if any(st.u for st in exits):
        a.uncertain = True
    a.handed = any(st.hr for st in exits)
    a.unread_deny = implicit_next and unread_deny()
    if middleware:
        # the earliest exit that reaches next (gin: leaves the chain running) without a deny,
        # with a deny exit after it in source order: requests on it skip the later check
        # (err-branch passes are the fail_open case and are left to it)
        first = None
        for st, at in zip(exits, exit_at):
            if st.d or st.e or st.ln or (st.ab and not st.n) or not (st.n or implicit_next):
                continue
            if any(not o.n and o.d and oa[0] > at[0] for o, oa in zip(exits, exit_at)):
                if first is None or at[0] < first[0]:
                    first = at
        if first is not None:
            a.bypass = f"requests can pass before the credential check at {file}:{first[1]}"
    a.fall_open, a.fall_through, a.writer_through = byp["open"], byp["through"], byp["writer"]
    a.fail_open_row = byp["open_row"]
    if (a.deny_data or a.deny_scoped) and any(st.n and not st.d and st.e for st in exits):
        a.fail_open = True
        a.fail_open_row = a.fail_open_row or any(st.n and not st.d and st.e and st.row for st in exits)
    a.one_error = any(st.n and not st.d and st.ln for st in exits)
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
                         siblings: dict[str, Node] | None = None,
                         file: str = "") -> tuple[str, bool, str | None, bool | None]:
    """(behaviour, reads_credentials, reason, fail_open) for a middleware function body; ``file`` is the
    scan-relative path of the file that holds it (named in the pass-before-check reason)."""
    a = _analyze(fn_node, framework, siblings, True, file)
    behaviour, creds, reason = _middleware_verdict(a, framework)
    if behaviour in ("denies", "never_denies"):
        fail_open = False
    elif behaviour == "fail_open":
        fail_open = True if a.fail_open_row and reason != ONE_ERROR_REASON else None
    else:
        fail_open = None
    return behaviour, creds, reason, fail_open


def _middleware_verdict(a: _Analysis, framework: str) -> tuple[str, bool, str | None]:
    if a.unmodelled:
        return "unknown", a.reads_creds, a.unmodelled
    if a.factory:
        return "unknown", a.reads_creds, "factory has multiple return paths"
    if a.fall_open:
        return "fail_open", a.reads_creds, None
    if a.fall_through:
        return "unknown", a.reads_creds, "deny falls through to next"
    if a.writer_through:
        return "unknown", a.reads_creds, "gin response without Abort continues the chain"
    if a.uncertain or (a.handed and not a.fail_open):   # another path that is proven open is still reported
        return "unknown", a.reads_creds, "helper denies on some paths only"
    if a.deny_data:
        if a.fail_open:
            return "fail_open", a.reads_creds, None
        if a.bypass:
            return "unknown", a.reads_creds, a.bypass
        if a.fail_return:
            return "fail_open", a.reads_creds, None
        if a.one_error:
            return "fail_open", a.reads_creds, ONE_ERROR_REASON
        return "denies", a.reads_creds, None
    if a.deny_scoped:
        if a.fail_open:
            return "fail_open", a.reads_creds, None
        return "unknown", a.reads_creds, _SCOPED
    if a.deny_general:
        return "unknown", a.reads_creds, "deny not tied to credentials"
    if a.deny_other:
        return "unknown", a.reads_creds, "deny exit not conditioned on request data"
    if a.early:
        return "unknown", a.reads_creds, a.early
    if a.unread_deny:
        return "unknown", a.reads_creds, "an abort in a closure, a stored value or behind a goto is not modelled"
    if a.next_found or framework == "gin":
        return "never_denies", a.reads_creds, None
    return "unknown", a.reads_creds, "no next call found"


def _classify_handler(fn_node: Node, framework: str, siblings: dict[str, Node] | None) -> str:
    a = _analyze(fn_node, framework, siblings, False)
    if a.unmodelled or a.uncertain:
        return "unknown"
    if a.deny_data:
        return "denies"
    if a.deny_scoped or a.deny_general or a.deny_other or a.auth_calls:
        return "unknown"
    return "none"
