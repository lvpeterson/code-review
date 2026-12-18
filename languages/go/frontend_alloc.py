"""Upper-bound proofs of the degraded Go front end for the ``alloc`` class (GO-RES-004).

A request number that reaches a query limit or an allocation size is dangerous until an UPPER bound is proven
for it. The Go helper proves bounds on SSA values; this module proves the same ones on syntax, inside one
function (plus the plain clamp helpers of the same package). A value is bounded when, on every path to the sink:

* ``if n > C { return }`` (any early exit: return, panic, os.Exit, log.Fatal*, continue, break, goto) came before
  it, or the sink sits in ``if n <= C { .. }``, or in the else branch of ``if n > C``;
* ``if n > C { n = C }`` or ``n = C`` or ``n = min(n, C)`` came before it;
* the sink argument is ``min(n, C)`` itself, or arithmetic and conversions of bounded values.

Every sink value is graded in three levels (the same design rule as the helper):

* HARD (CLEAR, no finding): C is a constant up to ``alloc_max_bound`` (table value, 1,000,000) and the proof holds
  on every path, in a function where the value is a plain local of one scope (no second declaration of the name, no
  alias made with ``&``, not assigned in a closure, no ``goto``);
* WEAK (SEEN, REVIEW with the text "a limit check was seen but not proven"): any other upper-bound evidence: a bound
  that is not a constant and not request controlled (``cfg.MaxLimit``), a constant that is too large or whose value
  is unknown, a check on a narrowed value, a value that may have been changed after the check (a call that is handed
  its address, a loop or a closure that assigns it), the conditions above not met;
* NONE (no bound seen): the flow is reported as it is.

When in doubt between HARD and WEAK the answer is WEAK. A query limit also needs a lower bound (a negative limit
means no limit in GORM and SQLite): see ``LowProver``. A request controlled bound, a lower bound alone, an equality,
a check whose violating branch falls through, a check on another variable, a check after the sink, and ``max(n, C)``
prove nothing about the upper bound.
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
_UNSIGNED = frozenset({"uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte"})
_WIDE_OK = frozenset({"int64", "uint64"})       # a check on one of these proves the value it converts
_EXIT_PKG = {"os": {"Exit"}, "runtime": {"Goexit"},
             "log": {"Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln"}}
_MAX_DEPTH = 5
_MATH_MAX = {"MaxInt8": 2**7 - 1, "MaxInt16": 2**15 - 1, "MaxInt32": 2**31 - 1, "MaxInt64": 2**63 - 1,
             "MaxInt": 2**63 - 1, "MaxUint8": 2**8 - 1, "MaxUint16": 2**16 - 1, "MaxUint32": 2**32 - 1,
             "MaxUint64": 2**64 - 1, "MaxUint": 2**64 - 1}
_DEFAULT_MAX_BOUND = 1_000_000
_max_bound_cache: list = []


def max_bound() -> int:
    """The table value ``alloc_max_bound``: the largest constant that counts as an upper bound."""
    if not _max_bound_cache:
        try:
            from languages.go.tables import load_tables
            _max_bound_cache.append(int(load_tables().taint.get("alloc_max_bound", _DEFAULT_MAX_BOUND)))
        except Exception:                      # the catalog is not available: the default
            _max_bound_cache.append(_DEFAULT_MAX_BOUND)
    return _max_bound_cache[0]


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
        self._unsafe_memo: dict = {}
        self._facts: dict | None = None
        self._low_prover: "AllocProver | None" = None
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

    def const_int(self, n: Node | None, depth: int = 0) -> int | None:
        """The value of a constant integer expression, or None when it cannot be worked out."""
        n = _par(n)
        if n is None or depth > 6:
            return None
        t = n.type
        if t == "int_literal":
            txt = _t(n).replace("_", "").lower()
            try:
                if txt.startswith("0") and len(txt) > 1 and txt[1].isdigit():
                    return int(txt, 8)
                return int(txt, 0)
            except ValueError:
                return None
        if t == "rune_literal":
            return None
        if t == "identifier":
            name = _t(n)
            if name in self.local_consts or name in self.da.declared or name not in self.da.pkg.consts:
                return self._local_const_value(name, depth)
            v = self.da.pkg.consts[name]
            return None if v is None else self.const_int(v, depth + 1)
        if t == "selector_expression":
            op = n.child_by_field_name("operand")
            fld = n.child_by_field_name("field")
            if op is not None and op.type == "identifier" and self.da.fi.imports.get(_t(op)) == "math" \
                    and fld is not None:
                return _MATH_MAX.get(_t(fld))
            return None
        if t == "unary_expression":
            v = self.const_int(n.child_by_field_name("operand"), depth + 1)
            op = _t(n.child_by_field_name("operator"))
            if v is None:
                return None
            return -v if op == "-" else v if op == "+" else None
        if t == "binary_expression":
            a = self.const_int(n.child_by_field_name("left"), depth + 1)
            b = self.const_int(n.child_by_field_name("right"), depth + 1)
            if a is None or b is None:
                return None
            op = _t(n.child_by_field_name("operator"))
            try:
                if op == "+":
                    return a + b
                if op == "-":
                    return a - b
                if op == "*":
                    return a * b
                if op == "<<":
                    return a << b if 0 <= b < 128 else None
                if op == ">>":
                    return a >> b if 0 <= b < 128 else None
                if op == "/":
                    return a // b if b else None
            except (ValueError, OverflowError):
                return None
            return None
        if t in ("call_expression", "type_conversion_expression"):
            inner = self._conv_operand(n)
            return self.const_int(inner, depth + 1) if inner is not None else None
        return None

    def _local_const_value(self, name: str, depth: int) -> int | None:
        for x in self.da.nodes:
            if x.type == "const_spec" and any(_t(nm) == name for nm in x.children_by_field_name("name")):
                names = [_t(nm) for nm in x.children_by_field_name("name")]
                val = x.child_by_field_name("value")
                vs = list(val.named_children) if val is not None else []
                if len(vs) == len(names):
                    return self.const_int(vs[names.index(name)], depth + 1)
        return None

    def small_const(self, n: Node | None) -> bool:
        """A constant that counts as an upper bound: its value is known and at most ``alloc_max_bound``."""
        v = self.const_int(n)
        return v is not None and v <= max_bound()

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
            return HARD if self.small_const(n) else WEAK     # a constant that is too large only counts as seen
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
            st = max(self.param_bounds.get(key, NONE) if t == "identifier" else NONE,
                     self.state_at(key, at, depth + 1))
            if st == HARD and self.unsafe(key):
                return WEAK                       # not a plain local of one scope: the proof is only seen
            return st
        if t in ("call_expression", "type_conversion_expression"):
            inner = self._conv_operand(n)
            if inner is not None:
                b = self.bounded(inner, at, depth + 1)
                # a negative number turns into a huge one when it is converted to an unsigned type
                if b == HARD and self.conv_target(n) in _UNSIGNED and not self.lower_ok(inner, at):
                    return WEAK
                return b
            return self._call_bound(n, at, depth)
        if t == "binary_expression":
            op = _t(n.child_by_field_name("operator"))
            if op in _ARITH:
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                b = self._min_states([left, right], at, depth)
                if b == HARD and op == "-" and not self.is_const(right):
                    return WEAK                   # 100-n, end-start: a bound of the operands bounds nothing
                if b == HARD and op == "^" and not (self.is_const(left) and self.is_const(right)):
                    return WEAK
                return b
            return NONE
        if t == "unary_expression":
            op = _t(n.child_by_field_name("operator"))
            if op in ("-", "+", "^"):
                b = self.bounded(n.child_by_field_name("operand"), at, depth + 1)
                return min(b, WEAK) if op in ("-", "^") else b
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
                v = HARD if self.small_const(a) else WEAK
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
        prover = type(self)(sub, all_tainted=True, param_bounds=pb)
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
        if out == HARD and self._tampers(body, params):
            out = WEAK                      # a parameter is reassigned other than by the clamp itself
        self.clamp_memo[key] = out
        return out

    def _tampers(self, body: Node, params: list) -> bool:
        """True when the body assigns a parameter anything but a constant or another parameter, changes it with a
        compound assignment or an increment, or takes its address."""
        names = set(params)
        for x in self._descend(body):
            if x.type == "assignment_statement":
                left, right = x.child_by_field_name("left"), x.child_by_field_name("right")
                op = _t(x.child_by_field_name("operator"))
                ls = [l for l in (left.named_children if left is not None else []) if _t(l) in names]
                if not ls:
                    continue
                rs = list(right.named_children) if right is not None else []
                if op != "=" or len(rs) != len(left.named_children):
                    return True
                for l, r in zip(left.named_children, rs):
                    if _t(l) in names and not (self.is_const(r) or (_par(r) is not None and _par(r).type == "identifier"
                                                                    and _t(_par(r)) in names)):
                        return True
            elif x.type in ("inc_statement", "dec_statement"):
                if x.named_children and _t(x.named_children[0]) in names:
                    return True
            elif x.type == "unary_expression" and _t(x.child_by_field_name("operator")) == "&":
                if self.key_of(x.child_by_field_name("operand")) in names:
                    return True
        return False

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
        lk, ln = self._cond_key(left)
        rk, rn = self._cond_key(right)
        if lk == key and rk != key:
            bound, big, narrowed = right, op in (">", ">="), ln
        elif rk == key and lk != key:
            bound, big, narrowed = left, op in ("<", "<="), rn
        else:
            return None
        kind = self.bound_kind(bound)
        if kind == NONE:
            return None
        if narrowed:
            kind = min(kind, WEAK)               # int8(n) > 100 says nothing sure about n
        return ("v" if big else "o", kind)

    def _cond_key(self, n: Node | None) -> tuple:
        """(key, narrowed): the key a side of a comparison stands for. A conversion to anything but int64 or
        uint64 may change the value (narrow it, wrap its sign), so what it proves is only seen."""
        n = _par(n)
        narrowed = False
        for _ in range(4):
            if n is None or n.type not in ("call_expression", "type_conversion_expression"):
                break
            inner = self._conv_operand(n)
            if inner is None:
                break
            if self.conv_target(n) not in _WIDE_OK:
                narrowed = True
            n = _par(inner)
        return self.key_of(n), narrowed

    def conv_target(self, n: Node) -> str:
        """The type name of a numeric conversion node."""
        if n.type == "type_conversion_expression":
            ty = n.child_by_field_name("type")
            return _t(ty) if ty is not None else ""
        fn = _par(n.child_by_field_name("function"))
        return _t(fn) if fn is not None else ""

    # ------------------------------------------------------------------ is the variable a plain local?
    def unsafe(self, key: str) -> bool:
        """True when the key is not a plain local of one scope in this function: its name is declared twice (a
        shadowing ``:=``, a ``var``, a parameter), its address is kept in another variable, a closure assigns it,
        or the function uses ``goto``. A proof for it is only seen, never complete."""
        base = key.split(".")[0]
        if base in self._unsafe_memo:
            return self._unsafe_memo[base]
        decls, alias, closure_write, goto = 0, False, False, False
        top = self.da.node
        in_lit: list = []

        def walk(x: Node, lit: bool) -> None:
            nonlocal decls, alias, closure_write, goto
            t = x.type
            if t == "goto_statement":
                goto = True
            elif t == "short_var_declaration":
                left = x.child_by_field_name("left")
                decls += sum(1 for c in (left.named_children if left is not None else []) if _t(c) == base)
            elif t == "var_spec":
                decls += sum(1 for nm in x.children_by_field_name("name") if _t(nm) == base)
            elif t in ("parameter_declaration", "variadic_parameter_declaration"):
                decls += sum(1 for nm in x.children_by_field_name("name") if _t(nm) == base)
            elif t == "range_clause":
                left = x.child_by_field_name("left")
                decls += sum(1 for c in (left.named_children if left is not None else []) if _t(c) == base)
            elif t in ("assignment_statement", "inc_statement", "dec_statement") and lit:
                targets = []
                if t == "assignment_statement":
                    left = x.child_by_field_name("left")
                    targets = list(left.named_children) if left is not None else []
                elif x.named_children:
                    targets = [x.named_children[0]]
                for tg in targets:
                    k = self.key_of(tg)
                    if k is not None and (k == key or k.startswith(base + ".") or k == base):
                        closure_write = True
            elif t == "unary_expression" and _t(x.child_by_field_name("operator")) == "&":
                k = self.key_of(x.child_by_field_name("operand"))
                par = x.parent
                if k is not None and (k == base or k.startswith(base + ".")) and par is not None and \
                        par.type in ("expression_list", "var_spec", "composite_literal", "literal_element",
                                     "keyed_element", "return_statement", "short_var_declaration",
                                     "assignment_statement", "send_statement"):
                    alias = True
            for c in x.children:
                walk(c, lit or c.type == "func_literal")

        walk(top, False)
        out = decls > 1 or alias or closure_write or goto
        self._unsafe_memo[base] = out
        return out

    def _written_after(self, key: str, lit: Node) -> bool:
        """True when the key is assigned in the function after the func literal starts (the literal may read the
        new value when it runs)."""
        top = self.da.node
        stack = [top]
        while stack:
            x = stack.pop()
            if x.start_byte > lit.start_byte and x.type in ("assignment_statement", "inc_statement", "dec_statement"):
                targets = []
                if x.type == "assignment_statement":
                    left = x.child_by_field_name("left")
                    targets = list(left.named_children) if left is not None else []
                elif x.named_children:
                    targets = [x.named_children[0]]
                if any(self._matches(tg, key) for tg in targets):
                    return True
            stack.extend(x.children)
        return False

    def lower_ok(self, expr: Node, at: Node) -> bool:
        """True when the value of ``expr`` at ``at`` is proven not negative."""
        if self._low_prover is None:
            self._low_prover = LowProver(self.da, self.all_tainted, self.param_bounds)
        try:
            return self._low_prover.bounded(expr, at) == HARD
        except RecursionError:
            return False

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
        if t in ("return_statement", "continue_statement", "break_statement"):
            return True
        if t == "expression_statement" and s.named_children:
            call = s.named_children[0]
            if call.type == "call_expression":
                fn = _par(call.child_by_field_name("function"))
                if fn is not None and fn.type == "identifier":
                    return _t(fn) == "panic" and "panic" not in self.da.declared
                if fn is not None and fn.type == "selector_expression":
                    op = fn.child_by_field_name("operand")
                    pkg = self.da.fi.imports.get(_t(op)) if op is not None and op.type == "identifier" else None
                    return pkg in _EXIT_PKG and _t(fn.child_by_field_name("field")) in _EXIT_PKG[pkg]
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
            return min(state, WEAK) if self.kills(s, key) else state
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
                    out = min(out, WEAK)
            return out
        if t == "if_statement":
            return self._exec_if(s, key, state)
        if t == "block":
            return self._exec_block(_stmts(s), key, state)
        return min(state, WEAK) if self.kills(s, key) else state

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
            if self.kills(node, key) or (t == "func_literal" and self._written_after(key, node)):
                state = min(state, WEAK)        # an earlier turn of the loop, or a later write, may have changed it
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


class LowProver(AllocProver):
    """The same walk over the same statements, for the other question: is the value proven not negative on every
    path? A query limit needs it beside the upper bound (a negative limit means no limit in GORM and SQLite), and so
    does a conversion to an unsigned type. HARD means proven; WEAK is not used."""

    def small_const(self, n):
        v = self.const_int(n)
        return v is not None and v >= 0

    def bound_kind(self, n):
        n = _par(n)
        if n is not None and self.is_const(n):
            return HARD if self.small_const(n) else NONE
        return NONE

    def _declared_unsigned(self, name: str) -> bool:
        if self._facts is None:
            names = set()
            for x in self.da.nodes:
                if x.type in ("parameter_declaration", "var_spec"):
                    ty = x.child_by_field_name("type")
                    if ty is not None and _t(ty) in _UNSIGNED:
                        names.update(_t(nm) for nm in x.children_by_field_name("name"))
            self._facts = {"unsigned": names}
        return name in self._facts["unsigned"]

    def bounded(self, expr, at, depth=0):
        n = _par(expr)
        if n is None or depth > _MAX_DEPTH:
            return NONE
        if self.is_const(n):
            return HARD if self.small_const(n) else NONE
        t = n.type
        if t in ("identifier", "selector_expression") or (
                t == "unary_expression" and _t(n.child_by_field_name("operator")) == "*"):
            key = self.key_of(n)
            if not self.tainted(n):
                return HARD
            if key is None:
                return NONE
            if t == "identifier" and self._declared_unsigned(key):
                return HARD
            st = self.state_at(key, at, depth + 1)
            if st == HARD and self.unsafe(key):
                return NONE
            return st
        if t in ("call_expression", "type_conversion_expression"):
            inner = self._conv_operand(n)
            if inner is not None:
                if self.conv_target(n) in _UNSIGNED:
                    return HARD
                return self.bounded(inner, at, depth + 1)
            return self._low_call(n, at, depth)
        if t == "binary_expression":
            op = _t(n.child_by_field_name("operator"))
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if op in ("+", "*", "/", ">>", "<<", "|", "^", "&^"):
                return self._min_states([left, right], at, depth)
            if op == "%":
                return self.bounded(left, at, depth + 1)
            if op == "&":
                return max(self.bounded(left, at, depth + 1), self.bounded(right, at, depth + 1))
            return NONE
        if t == "unary_expression" and _t(n.child_by_field_name("operator")) == "+":
            return self.bounded(n.child_by_field_name("operand"), at, depth + 1)
        return HARD if not self.tainted(n) else NONE

    def _low_call(self, n, at, depth):
        fn = _par(n.child_by_field_name("function"))
        args = n.child_by_field_name("arguments")
        alist = list(args.named_children) if args is not None else []
        if fn is not None and fn.type == "identifier" and _t(fn) not in self.da.declared:
            name = _t(fn)
            if name == "max" and name not in self.da.pkg.funcs:
                return max([self.bounded(a, at, depth + 1) for a in alist] or [NONE])
            if name == "min" and name not in self.da.pkg.funcs:
                return self._min_states(alist, at, depth)
            if name in ("len", "cap"):
                return HARD
            ent = self.da.pkg.funcs.get(name)
            if ent is not None and not self.all_tainted:
                return self._local_clamp(ent, alist)
        elif fn is not None and fn.type == "selector_expression":
            op = fn.child_by_field_name("operand")
            fld = _t(fn.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and self.da.fi.imports.get(_t(op)) == "math" \
                    and fld in ("Min", "Abs"):
                return self._min_states(alist, at, depth) if fld == "Min" else HARD
        return HARD if not self.tainted(n) else NONE

    def _atom(self, cond, key):
        if cond.type != "binary_expression":
            return None
        op = _t(cond.child_by_field_name("operator"))
        if op not in ("<", "<=", ">", ">="):
            return None
        left, right = cond.child_by_field_name("left"), cond.child_by_field_name("right")
        lk, ln = self._cond_key(left)
        rk, rn = self._cond_key(right)
        if lk == key and rk != key:
            c, bound, narrowed = op, right, ln
        elif rk == key and lk != key:
            c, bound, narrowed = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}[op], left, rn
        else:
            return None
        if narrowed:
            return None
        v = self.const_int(bound)
        if v is None:
            return None
        # key c bound: '>' and '>=' are ok when true; '<' and '<=' are ok when false
        if c == ">" and v >= -1 or c == ">=" and v >= 0:
            return ("o", HARD)
        if c == "<" and v >= 0 or c == "<=" and v >= -1:
            return ("v", HARD)
        return None

    def _assign_state(self, s, key, state):
        left, right = s.child_by_field_name("left"), s.child_by_field_name("right")
        if left is not None and right is not None:
            ls, rs = list(left.named_children), list(right.named_children)
            if len(rs) == 1 and len(ls) > 1 and self._matches(ls[0], key) == "same":
                call = _par(rs[0])
                fn = _par(call.child_by_field_name("function")) if call is not None and call.type == "call_expression" else None
                if fn is not None and fn.type == "selector_expression":
                    op = fn.child_by_field_name("operand")
                    if op is not None and op.type == "identifier" and self.da.fi.imports.get(_t(op)) == "strconv" \
                            and _t(fn.child_by_field_name("field")) == "ParseUint":
                        return HARD
        return super()._assign_state(s, key, state)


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
