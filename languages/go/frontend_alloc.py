"""Upper-bound proofs of the degraded Go front end for the ``alloc`` class (GO-RES-004).

A request number that reaches a query limit or an allocation size is dangerous until an UPPER bound is proven
for it. The Go helper proves bounds on SSA values; this module proves the same ones on syntax, inside one
function (plus the plain clamp helpers of the same package). A value is bounded when, on every path to the sink:

* ``if n > C { return }`` (any early exit: return, panic, os.Exit, log.Fatal*, continue, break, goto) came before
  it, or the sink sits in ``if n <= C { .. }``, or in the else branch of ``if n > C``;
* ``if n > C { n = C }`` or ``n = C`` or ``n = min(n, C)`` came before it;
* the sink argument is ``min(n, C)`` itself, or arithmetic and conversions of bounded values.

C must be a constant (HARD: the value is cleaned). A bound that is not a constant and not request controlled
(``cfg.MaxLimit``) is WEAK: the flow stays, as a review item. A request controlled bound proves nothing. A lower
bound (``n < 1``), an equality, a check whose violating branch falls through, a check on another variable, a check
after the sink, and ``max(n, C)`` prove nothing.

Anything the walk does not understand loses the proof (state 0): a loop that assigns the variable, the address
of the variable taken, a call on the struct that holds the field, an assignment of an unbounded value.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from languages.go.frontend_common import _t

NONE, WEAK, HARD = 0, 1, 2
_EXIT = 9                       # the path does not continue (return, panic, ...)
_BLOCKY = frozenset({"block", "statement_list", "expression_case", "default_case", "type_case",
                     "communication_case", "source_file"})
_ARITH = frozenset({"+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "&^"})
_NUMERIC_TYPES = frozenset({"int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32",
                            "uint64", "uintptr", "float32", "float64", "rune", "byte"})
_EXIT_METHODS = ("Fatal", "Panic", "FailNow", "Exit", "Goexit", "SkipNow")
_MAX_DEPTH = 5


def _contains(outer: Node, inner: Node) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _par(n: Node | None) -> Node | None:
    while n is not None and n.type == "parenthesized_expression" and n.named_child_count == 1:
        n = n.named_children[0]
    return n


def _stmts(n: Node | None) -> list:
    """The statements of a block, a case clause or a lone statement."""
    if n is None:
        return []
    if n.type == "block":
        sl = [c for c in n.named_children if c.type == "statement_list"]
        return list(sl[0].named_children) if sl else list(n.named_children)
    if n.type in ("statement_list",):
        return list(n.named_children)
    return [n]


class AllocProver:
    """Bound proofs for one declaration. ``da`` is its DeclAnalyzer (constants, taint of leaves)."""

    def __init__(self, da, all_tainted: bool = False, param_bounds: dict | None = None):
        self.da = da
        self.all_tainted = all_tainted          # a callee body: every non-constant leaf is a parameter value
        self.param_bounds = param_bounds or {}
        self.memo: dict = {}
        self.clamp_memo: dict = {}
        # ``const maxLimit = 100`` inside the function
        self.local_consts = {_t(nm) for x in da.nodes if x.type == "const_spec" for nm in x.children_by_field_name("name")}

    # ------------------------------------------------------------------ constants and keys
    def is_const(self, n: Node | None, depth: int = 0) -> bool:
        n = _par(n)
        if n is None or depth > 6:
            return False
        t = n.type
        if t in ("int_literal", "float_literal", "rune_literal", "imaginary_literal"):
            return True
        if t == "identifier":
            name = _t(n)
            if name in ("iota",):
                return True
            if name in self.local_consts:
                return True
            if name in self.da.declared or name not in self.da.pkg.consts:
                return False
            v = self.da.pkg.consts[name]
            return v is None or self.is_const(v, depth + 1)
        if t == "selector_expression":
            op = n.child_by_field_name("operand")
            fld = n.child_by_field_name("field")
            return op is not None and op.type == "identifier" and _t(op) == "math" and \
                _t(op) in self.da.fi.imports and fld is not None and _t(fld).startswith(("Max", "Min", "Pi"))
        if t == "unary_expression":
            return _t(n.child_by_field_name("operator")) in ("-", "+", "^") and \
                self.is_const(n.child_by_field_name("operand"), depth + 1)
        if t == "binary_expression":
            return _t(n.child_by_field_name("operator")) in _ARITH and \
                self.is_const(n.child_by_field_name("left"), depth + 1) and \
                self.is_const(n.child_by_field_name("right"), depth + 1)
        if t in ("call_expression", "type_conversion_expression"):
            arg = self._conv_operand(n)
            return arg is not None and self.is_const(arg, depth + 1)
        return False

    def _conv_operand(self, n: Node) -> Node | None:
        """The operand of a numeric conversion ``int(x)`` / ``int64(x)`` / ``uint32(x)``, else None."""
        if n.type == "type_conversion_expression":
            return n.child_by_field_name("operand")
        fn = _par(n.child_by_field_name("function"))
        if fn is not None and fn.type == "identifier" and _t(fn) in _NUMERIC_TYPES and _t(fn) not in self.da.declared:
            args = n.child_by_field_name("arguments")
            if args is not None and args.named_child_count == 1:
                return args.named_children[0]
        return None

    def key_of(self, n: Node | None) -> str | None:
        """``n`` or ``q.Limit``: the text key of a variable or a field path; conversions are looked through."""
        n = _par(n)
        if n is None:
            return None
        if n.type == "identifier":
            return _t(n)
        if n.type == "selector_expression":
            base = self.key_of(n.child_by_field_name("operand"))
            fld = n.child_by_field_name("field")
            return base + "." + _t(fld) if base is not None and fld is not None else None
        if n.type == "unary_expression" and _t(n.child_by_field_name("operator")) == "*":
            return self.key_of(n.child_by_field_name("operand"))
        if n.type in ("call_expression", "type_conversion_expression"):
            inner = self._conv_operand(n)
            return self.key_of(inner) if inner is not None else None
        return None

    def request_controlled(self, n: Node | None) -> bool:
        if n is None:
            return False
        return any(o.kind in ("request", "outbound") for (o, _cl) in self.da.ev(n))

    def tainted(self, n: Node) -> bool:
        if self.all_tainted:
            return not self.is_const(n)
        return self.request_controlled(n)

    def bound_kind(self, n: Node | None) -> int:
        """HARD for a constant bound, WEAK for a value nobody on the request side controls, NONE otherwise."""
        n = _par(n)
        if n is None:
            return NONE
        if self.is_const(n):
            return HARD
        if n.type == "identifier" and _t(n) in self.param_bounds:
            return self.param_bounds[_t(n)]
        if self.all_tainted and n.type == "identifier":
            return WEAK
        return NONE if self.request_controlled(n) else WEAK

    # ------------------------------------------------------------------ the value of an expression
    def bounded(self, expr: Node | None, at: Node, depth: int = 0) -> int:
        """HARD, WEAK or NONE: how far the value of ``expr``, read at ``at``, is bounded from above."""
        n = _par(expr)
        if n is None or depth > _MAX_DEPTH:
            return NONE
        if self.is_const(n):
            return HARD
        t = n.type
        if t in ("identifier", "selector_expression") or (
                t == "unary_expression" and _t(n.child_by_field_name("operator")) == "*"):
            key = self.key_of(n)
            if not self.tainted(n):
                return HARD
            if key is None:
                return NONE
            # a parameter of a clamp helper is what the caller passed (its bound), plus whatever the body proves
            return max(self.param_bounds.get(key, NONE) if t == "identifier" else NONE,
                       self.state_at(key, at, depth + 1))
        if t in ("call_expression", "type_conversion_expression"):
            inner = self._conv_operand(n)
            if inner is not None:
                return self.bounded(inner, at, depth + 1)
            return self._call_bound(n, at, depth)
        if t == "binary_expression":
            op = _t(n.child_by_field_name("operator"))
            if op in _ARITH:
                return self._min_states([n.child_by_field_name("left"), n.child_by_field_name("right")], at, depth)
            return NONE
        if t == "unary_expression":
            if _t(n.child_by_field_name("operator")) in ("-", "+", "^"):
                return self.bounded(n.child_by_field_name("operand"), at, depth + 1)
            return NONE
        if not self.tainted(n):
            return HARD
        return NONE

    def _min_states(self, parts: list, at: Node, depth: int) -> int:
        """Arithmetic: every value that comes from the request must be bounded; the others do not matter."""
        out = HARD
        for p in parts:
            p = _par(p)
            if p is None:
                continue
            if not self.is_const(p) and not self.tainted(p):
                continue
            out = min(out, self.bounded(p, at, depth + 1))
        return out

    def _call_bound(self, n: Node, at: Node, depth: int) -> int:
        fn = _par(n.child_by_field_name("function"))
        args = n.child_by_field_name("arguments")
        alist = list(args.named_children) if args is not None else []
        if fn is not None and fn.type == "identifier" and _t(fn) not in self.da.declared:
            name = _t(fn)
            if name == "min" and name not in self.da.pkg.funcs:
                return self._min_call(alist, at, depth)
            if name == "max" and name not in self.da.pkg.funcs:
                return self._min_states(alist, at, depth)       # max(n, C) is no upper bound
            if name in ("len", "cap"):
                return HARD
            ent = self.da.pkg.funcs.get(name)
            if ent is not None and not self.all_tainted:
                st = self._local_clamp(ent, alist)
                if st:
                    return st
        elif fn is not None and fn.type == "selector_expression":
            op = fn.child_by_field_name("operand")
            fld = _t(fn.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and _t(op) in self.da.fi.imports and \
                    self.da.fi.imports[_t(op)] == "math" and fld == "Min":
                return self._min_call(alist, at, depth)
        if not self.tainted(n):
            return HARD
        return NONE

    def _min_call(self, alist: list, at: Node, depth: int) -> int:
        """``min(a, b, ..)``: the smallest bound of any argument bounds the result."""
        best = NONE
        for a in alist:
            if self.is_const(a):
                v = HARD
            elif self.tainted(a):
                v = self.bounded(a, at, depth + 1)
            else:
                v = WEAK                         # nobody on the request side controls it, but it is no constant
            best = max(best, v)
        return best

    # ------------------------------------------------------------------ plain clamp helpers of the package
    def _local_clamp(self, ent, alist: list) -> int:
        """The bound a package function proves for its result: the weakest bound of its return statements."""
        node = ent[0]
        params = self._param_names(node)
        pb = {}
        for i, pname in enumerate(params):
            if i < len(alist):
                a = alist[i]
                k = self.bound_kind(a)
                pb[pname] = k
        key = (node.id, tuple(sorted(pb.items())))
        if key in self.clamp_memo:
            return self.clamp_memo[key]
        self.clamp_memo[key] = NONE            # a recursive call proves nothing
        sub = self.da.sub_analyzer(ent)
        if sub is None:
            return NONE
        prover = AllocProver(sub, all_tainted=True, param_bounds=pb)
        body = node.child_by_field_name("body")
        if body is None:
            return NONE
        rets = [r for r in self._descend(body) if r.type == "return_statement"]
        if not rets:
            return NONE
        out = HARD
        for r in rets:
            exprs = [c for c in r.named_children if c.type == "expression_list"]
            elems = list(exprs[0].named_children) if exprs else []
            if not elems:
                return NONE                 # a bare return of named results
            out = min(out, prover.bounded(elems[0], r))
            if out == NONE:
                break
        self.clamp_memo[key] = out
        return out

    @staticmethod
    def _descend(body: Node):
        """Nodes of a function body without the func literals inside it."""
        stack = [body]
        while stack:
            x = stack.pop()
            yield x
            for c in x.children:
                if c.type != "func_literal":
                    stack.append(c)

    @staticmethod
    def _param_names(fn: Node) -> list:
        out = []
        plist = fn.child_by_field_name("parameters")
        if plist is None:
            return out
        for p in plist.named_children:
            if p.type == "parameter_declaration":
                names = [_t(c) for c in p.children_by_field_name("name")]
                out.extend(names if names else ["_"])
            elif p.type == "variadic_parameter_declaration":
                out.append(_t(p.child_by_field_name("name")) if p.child_by_field_name("name") else "_")
        return out

    # ------------------------------------------------------------------ conditions
    def _atom(self, cond: Node, key: str) -> tuple | None:
        """('v', bound) when ``cond`` true means key is above the bound, ('o', bound) when it is at or below."""
        if cond.type != "binary_expression":
            return None
        op = _t(cond.child_by_field_name("operator"))
        if op not in ("<", "<=", ">", ">="):
            return None
        left, right = cond.child_by_field_name("left"), cond.child_by_field_name("right")
        if self.key_of(left) == key and self.key_of(right) != key:
            bound, big = right, op in (">", ">=")
        elif self.key_of(right) == key and self.key_of(left) != key:
            bound, big = left, op in ("<", "<=")
        else:
            return None
        kind = self.bound_kind(bound)
        if kind == NONE:
            return None
        return ("v" if big else "o", kind)

    def pos_ok(self, cond: Node | None, key: str) -> int:
        """The bound the key has where ``cond`` is true."""
        c = _par(cond)
        if c is None:
            return NONE
        if c.type == "binary_expression":
            op = _t(c.child_by_field_name("operator"))
            l, r = c.child_by_field_name("left"), c.child_by_field_name("right")
            if op == "&&":
                return max(self.pos_ok(l, key), self.pos_ok(r, key))
            if op == "||":
                return min(self.pos_ok(l, key), self.pos_ok(r, key))
            a = self._atom(c, key)
            return a[1] if a and a[0] == "o" else NONE
        if c.type == "unary_expression" and _t(c.child_by_field_name("operator")) == "!":
            return self.neg_ok(c.child_by_field_name("operand"), key)
        return NONE

    def neg_ok(self, cond: Node | None, key: str) -> int:
        """The bound the key has where ``cond`` is false (the early exit was not taken)."""
        c = _par(cond)
        if c is None:
            return NONE
        if c.type == "binary_expression":
            op = _t(c.child_by_field_name("operator"))
            l, r = c.child_by_field_name("left"), c.child_by_field_name("right")
            if op == "||":
                return max(self.neg_ok(l, key), self.neg_ok(r, key))
            if op == "&&":
                return min(self.neg_ok(l, key), self.neg_ok(r, key))
            a = self._atom(c, key)
            return a[1] if a and a[0] == "v" else NONE
        if c.type == "unary_expression" and _t(c.child_by_field_name("operator")) == "!":
            return self.pos_ok(c.child_by_field_name("operand"), key)
        return NONE

    # ------------------------------------------------------------------ statements
    def terminates(self, s: Node) -> bool:
        t = s.type
        if t in ("return_statement", "continue_statement", "break_statement", "goto_statement"):
            return True
        if t == "expression_statement" and s.named_children:
            call = s.named_children[0]
            if call.type == "call_expression":
                fn = _par(call.child_by_field_name("function"))
                if fn is not None and fn.type == "identifier":
                    return _t(fn) == "panic" and "panic" not in self.da.declared
                if fn is not None and fn.type == "selector_expression":
                    name = _t(fn.child_by_field_name("field"))
                    return name.startswith(_EXIT_METHODS)
            return False
        if t == "block":
            st = _stmts(s)
            return bool(st) and self.terminates(st[-1])
        if t == "if_statement":
            alt = s.child_by_field_name("alternative")
            return alt is not None and self.terminates(s.child_by_field_name("consequence")) and \
                self.terminates(alt)
        return False

    def _matches(self, lhs: Node, key: str) -> str | None:
        """'same' when ``lhs`` is the key, 'prefix' when it is the struct that holds it (or the key holds it)."""
        k = self.key_of(lhs)
        if k is None:
            return None
        if k == key:
            return "same"
        if key.startswith(k + ".") or k.startswith(key + "."):
            return "prefix"
        return None

    def kills(self, s: Node, key: str) -> bool:
        """Anything in ``s`` that may change the key without a proof: an assignment, an increment, its address
        taken, a call that is handed the struct that holds it."""
        dotted = "." in key
        stack = [s]
        while stack:
            x = stack.pop()
            t = x.type
            if t in ("assignment_statement", "short_var_declaration"):
                left = x.child_by_field_name("left")
                for l in (left.named_children if left is not None else []):
                    if self._matches(l, key):
                        return True
            elif t in ("inc_statement", "dec_statement"):
                if x.named_children and self._matches(x.named_children[0], key):
                    return True
            elif t == "range_clause":
                left = x.child_by_field_name("left")
                for l in (left.named_children if left is not None else []):
                    if self._matches(l, key):
                        return True
            elif t == "var_spec":
                if any(_t(nm) == key for nm in x.children_by_field_name("name")):
                    return True
            elif t == "unary_expression" and _t(x.child_by_field_name("operator")) == "&":
                if self._matches(x.child_by_field_name("operand"), key):
                    return True
            elif t == "call_expression" and dotted:
                fn = _par(x.child_by_field_name("function"))
                if fn is not None and fn.type == "selector_expression":
                    rk = self.key_of(fn.child_by_field_name("operand"))
                    if rk is not None and (key == rk or key.startswith(rk + ".")):
                        return True
                args = x.child_by_field_name("arguments")
                for a in (args.named_children if args is not None else []):
                    ak = self.key_of(a)
                    if ak is not None and ak != key and key.startswith(ak + "."):
                        return True
            stack.extend(x.children)
        return False

    def _assign_state(self, s: Node, key: str, state: int) -> int | None:
        """The state after an assignment statement that writes the key, or None when it does not."""
        t = s.type
        left = s.child_by_field_name("left")
        right = s.child_by_field_name("right")
        if left is None or right is None:
            return None
        ls, rs = list(left.named_children), list(right.named_children)
        hit = [(i, self._matches(l, key)) for i, l in enumerate(ls)]
        hit = [(i, m) for i, m in hit if m]
        if not hit:
            return None
        op = _t(s.child_by_field_name("operator")) if t == "assignment_statement" else ":="
        out = state
        for i, m in hit:
            if m == "prefix" or op not in ("=", ":=") or len(ls) != len(rs):
                out = NONE                      # a whole struct, a compound assignment, a tuple from one call
            else:
                out = self.bounded(rs[i], s)
        return out

    def exec_stmt(self, s: Node, key: str, state: int) -> int:
        """The state of the key after statement ``s`` ran, given the state before it."""
        if self.terminates(s):
            return _EXIT
        t = s.type
        if t in ("assignment_statement", "short_var_declaration"):
            st = self._assign_state(s, key, state)
            if st is not None:
                return st
            return NONE if self.kills(s, key) else state
        if t == "var_declaration":
            out = state
            for spec in s.named_children:
                if spec.type != "var_spec":
                    continue
                names = [_t(nm) for nm in spec.children_by_field_name("name")]
                if key in names:
                    val = spec.child_by_field_name("value")
                    vs = list(val.named_children) if val is not None else []
                    idx = names.index(key)
                    out = self.bounded(vs[idx], s) if len(vs) == len(names) else (HARD if not vs else NONE)
                elif self.kills(spec, key):
                    out = NONE
            return out
        if t == "if_statement":
            return self._exec_if(s, key, state)
        if t == "block":
            return self._exec_block(_stmts(s), key, state)
        return NONE if self.kills(s, key) else state

    def _exec_block(self, stmts: list, key: str, state: int) -> int:
        for s in stmts:
            state = self.exec_stmt(s, key, state)
            if state == _EXIT:
                return _EXIT
        return state

    def _exec_if(self, s: Node, key: str, state: int) -> int:
        init = s.child_by_field_name("initializer")
        if init is not None:
            state = self.exec_stmt(init, key, state)
            if state == _EXIT:
                return _EXIT
        cond = s.child_by_field_name("condition")
        cons = s.child_by_field_name("consequence")
        alt = s.child_by_field_name("alternative")
        t_in = max(state, self.pos_ok(cond, key))
        e_in = max(state, self.neg_ok(cond, key))
        t_out = self._exec_block(_stmts(cons), key, t_in)
        if alt is None:
            e_out = e_in
        elif alt.type == "if_statement":
            e_out = self._exec_if(alt, key, e_in)
        else:
            e_out = self._exec_block(_stmts(alt), key, e_in)
        return min(t_out, e_out)

    # ------------------------------------------------------------------ the state at a node
    def state_at(self, key: str, at: Node, depth: int = 0) -> int:
        """The bound the key has when execution reaches ``at``: the weakest over every path."""
        mk = (key, at.id)
        if mk in self.memo:
            return self.memo[mk]
        self.memo[mk] = NONE                    # a cycle (``n = n + 1`` in a loop) proves nothing
        top = self.da.node
        body = top.child_by_field_name("body") if top.type in ("function_declaration", "method_declaration") else top
        out = NONE if body is None else self._walk_to(key, body, at, NONE, depth)
        self.memo[mk] = out
        return out

    def _walk_to(self, key: str, node: Node, at: Node, state: int, depth: int) -> int:
        if node.id == at.id or not _contains(node, at):
            return state
        t = node.type
        if t == "if_statement":
            init = node.child_by_field_name("initializer")
            if init is not None and _contains(init, at):
                return state
            if init is not None:
                state = self.exec_stmt(init, key, state)
                if state == _EXIT:
                    return NONE
            cond = node.child_by_field_name("condition")
            cons = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            if cons is not None and _contains(cons, at):
                return self._walk_to(key, cons, at, max(state, self.pos_ok(cond, key)), depth)
            if alt is not None and _contains(alt, at):
                return self._walk_to(key, alt, at, max(state, self.neg_ok(cond, key)), depth)
            return state
        if t in ("for_statement", "func_literal"):
            if self.kills(node, key):
                state = NONE                    # an earlier turn of the loop may have changed it
        if t in _BLOCKY:
            stmts = list(node.named_children)
            if t == "block":
                stmts = _stmts(node)
            for s in stmts:
                if _contains(s, at):
                    return self._walk_to(key, s, at, state, depth)
                if s.start_byte >= at.start_byte:
                    break
                state = self.exec_stmt(s, key, state)
                if state == _EXIT:
                    return NONE
            return state
        for c in node.named_children:
            if _contains(c, at):
                return self._walk_to(key, c, at, state, depth)
        return state


# ------------------------------------------------------------------------------------------------ SQL LIMIT
def mask_sql(q: str) -> str:
    """The query with string literals and comments blanked out (same length)."""
    b = list(q)
    i, n = 0, len(b)
    while i < n:
        c = b[i]
        if c in "'\"`":
            j = i + 1
            while j < n:
                if b[j] == c:
                    if j + 1 < n and b[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            for k in range(i, min(j + 1, n)):
                b[k] = " "
            i = j + 1
        elif c == "-" and i + 1 < n and b[i + 1] == "-":
            while i < n and b[i] != "\n":
                b[i] = " "
                i += 1
        elif c == "/" and i + 1 < n and b[i + 1] == "*":
            j = i + 2
            while j + 1 < n and not (b[j] == "*" and b[j + 1] == "/"):
                j += 1
            for k in range(i, min(j + 2, n)):
                b[k] = " "
            i = j + 2
        else:
            i += 1
    return "".join(b)


_LIMIT = re.compile(r"\bLIMIT\b", re.I | re.A)
_TOK = re.compile(r"\s*(\?|\$[0-9]+|[0-9]+|[A-Za-z_@:$][A-Za-z0-9_]*|\()", re.A)


def limit_refs(query: str) -> list:
    """One entry per LIMIT clause whose row count is not a literal: the index of the placeholder argument, or
    None when the position cannot be told (a named parameter, an expression)."""
    m = mask_sql(query)
    out: list = []
    for loc in _LIMIT.finditer(m):
        first = _TOK.match(m, loc.end())
        if first is None:
            out.append(None)
            continue
        tok, tok_at, end = first.group(1), first.start(1), first.end(1)
        tail = m[end:].lstrip(" \t\r\n")
        if tail.startswith(","):                 # MySQL: LIMIT offset, count
            after = tail[1:].lstrip(" \t\r\n")
            second = _TOK.match(m, len(m) - len(after))
            if second is None:
                out.append(None)
                continue
            tok, tok_at = second.group(1), second.start(1)
        if tok == "?":
            out.append(m[:tok_at].count("?"))
        elif tok[0] == "$" and len(tok) > 1 and tok[1].isdigit():
            k = int(tok[1:])
            out.append(None if k < 1 else k - 1)
        elif tok[0].isdigit():
            continue                              # a literal row count
        elif tok.upper() in ("ALL", "NULL"):
            continue
        else:
            out.append(None)
    return out
