"""Bound proofs of the degraded Go front end for the ``alloc`` class (GO-RES-004).

A request number that reaches a query limit or an allocation size is graded in three levels (the same design as the
Go helper, which judges the SSA value that reaches the sink, see tools/go-ir/internal/taint/alloc_prove.go):

* HARD (CLEAR, no finding): the value is proven small. This front end proves it only for a PLAIN LOCAL variable
  (declared once in the function, no ``&x``, not used in a closure, no ``goto`` or ``fallthrough`` in the function,
  no switch or select around the sink, no loop that writes it), with the check or the ``min`` directly on it and
  no write between the check and the sink: ``if n > C { return }``, ``if n > C { n = C }``, ``n = min(n, C)``,
  a sink inside ``if n <= C {``, or ``min(..)``, a constant, or a package function whose every return is proven
  (``clampTo(n, 100)``). C is a constant up to ``alloc_max_bound`` (table value, 1,000,000). A query limit also
  needs the lower bound (``n < 0``, ``max(n, 0)``, an unsigned type).
* WEAK (SEEN, low severity, REVIEW): not HARD, and a comparison, ``min``/``max`` or a Validate/Check/Clamp/Normalize/
  Sanitize call touches the value in the function (or a function it calls), or a binding or validate tag with a
  bound is on its field. This only changes severity and text, never silence.
* NONE: neither. The flow is reported as it is (always REVIEW: this front end has no types).

A struct field, a pointer, a captured variable, arithmetic, a conversion of a value that is not proven in range and
anything else that is not listed is never HARD.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from languages.go.frontend_common import _t

NONE, WEAK, HARD = 0, 1, 2
_EXIT_PKG = {"os": {"Exit"}, "runtime": {"Goexit"},
             "log": {"Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln"}}
_ARITH = frozenset({"+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "&^"})
_NUMERIC_TYPES = frozenset({"int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32",
                            "uint64", "uintptr", "float32", "float64", "rune", "byte"})
_UNSIGNED = frozenset({"uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte"})
_SMALL = frozenset({"int8", "int16", "uint8", "uint16", "byte"})            # their type maximum is at most 65535
_WIDE = frozenset({"int", "int32", "int64", "uint", "uint32", "uint64", "uintptr"})   # hold 0..1,000,000
_MATH_MAX = {"MaxInt8": 2**7 - 1, "MaxInt16": 2**15 - 1, "MaxInt32": 2**31 - 1, "MaxInt64": 2**63 - 1,
             "MaxInt": 2**63 - 1, "MaxUint8": 2**8 - 1, "MaxUint16": 2**16 - 1, "MaxUint32": 2**32 - 1,
             "MaxUint64": 2**64 - 1, "MaxUint": 2**64 - 1}
_CHECK_PREFIXES = ("validate", "check", "clamp", "normalize", "sanitize")
_BOUND_TAG = re.compile(r"\b(?:max|lte|lt|min|gte|gt|len|oneof)=")
_DEFAULT_MAX_BOUND = 1_000_000
_max_bound_cache: list = []
_MAX_DEPTH = 3
_MAX_STEPS = 2000                  # proof steps for one sink, all readers together: past it, not proven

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
    """Bound proofs for one declaration. ``da`` is its DeclAnalyzer (constants, taint of leaves). A prover that reads
    a package function called from another one has ``subst`` (parameter name -> (calling prover, argument node))."""

    def __init__(self, da, subst: dict | None = None, site: Node | None = None, depth: int = 0, stack: tuple = (),
                 steps: list | None = None):
        self.da = da
        self.steps = steps if steps is not None else [0]      # shared with the readers of called functions
        self.subst = subst or {}
        self.site = site
        self.depth = depth
        self.stack = stack
        self._plain: dict = {}
        self._flags: dict | None = None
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
            if name in self.subst:
                outer, arg = self.subst[name]
                return outer.const_int(arg, depth + 1) if self.stands_for_arg(name) else None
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
        e = self._decls().get(name) if name != "goto" else None
        if e and e["n"]:
            return None                          # the function also declares a variable of this name
        specs = [x for x in self.da.nodes if x.type == "const_spec"
                 and any(_t(nm) == name for nm in x.children_by_field_name("name"))]
        if len(specs) != 1:
            return None                          # which one is meant is not worked out
        for x in specs:
            up = x.parent
            while up is not None and up.type in ("const_declaration", "statement_list"):
                up = up.parent
            if up == self.da.node.child_by_field_name("body"):      # not a constant of an inner block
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


    # ------------------------------------------------------------------ the grade
    def bounded(self, expr: Node | None, at: Node) -> int:
        """HARD when the value of ``expr`` read at ``at`` is proven small, WEAK when a limit check touches it, else
        NONE. ``self.big`` is the largest constant that such a check compares with when it is above the bound."""
        self.big = 0
        self.steps[0] = 0
        if self.prove(expr, at)[0]:
            return HARD
        return WEAK if self.touched(expr) else NONE

    def lower_ok(self, expr: Node | None, at: Node) -> bool:
        return self.prove(expr, at)[1]

    def prove(self, expr: Node | None, at: Node, depth: int = 0) -> tuple:
        """(upper, lower): what is proven of the value: at most ``alloc_max_bound``, not negative."""
        n = _par(expr)
        if n is None or depth > 6:
            return False, False
        self.steps[0] += 1
        if self.steps[0] > _MAX_STEPS:
            return False, False                 # a chain of reads that grows too fast is not proven
        v = self.const_int(n)
        if v is not None:
            return v <= max_bound(), v >= 0
        if n.type == "identifier":
            hi, lo, start = self.local(n, at)
            name = _t(n)
            if start and name in self.subst and self.stands_for_arg(name):
                outer, arg = self.subst[name]
                h, l = outer.prove(arg, self.site, depth + 1)
                hi, lo = hi or h, lo or l
            return hi, lo
        if n.type in ("call_expression", "type_conversion_expression"):
            return self.call(n, at, depth)
        return False, False

    def conv_target(self, n: Node) -> str:
        if n.type == "type_conversion_expression":
            ty = n.child_by_field_name("type")
            return _t(ty) if ty is not None else ""
        fn = _par(n.child_by_field_name("function"))
        return _t(fn) if fn is not None else ""

    def call(self, n: Node, at: Node, depth: int) -> tuple:
        inner = self._conv_operand(n)
        if inner is not None:                       # T(x): only what the conversion cannot change is kept
            h, l = self.prove(inner, at, depth + 1)
            t = self.conv_target(n)
            if h and l and t in _WIDE:
                return True, True
            if t in _SMALL:
                return True, t in _UNSIGNED
            if t in ("int", "int64"):
                return h, h and l      # back to a signed type: not negative only when the value cannot wrap
            return False, t in _UNSIGNED
        fn = _par(n.child_by_field_name("function"))
        args = n.child_by_field_name("arguments")
        alist = list(args.named_children) if args is not None else []
        if fn is None or fn.type != "identifier" or _t(fn) in self.da.declared:
            return False, False
        name = _t(fn)
        if name in ("min", "max") and name not in self.da.pkg.funcs and alist:
            rs = [self.prove(a, at, depth + 1) for a in alist]
            if name == "min":
                return any(r[0] for r in rs), all(r[1] for r in rs)
            return all(r[0] for r in rs), any(r[1] for r in rs)
        ent = self.da.pkg.funcs.get(name)
        if ent is not None and self.depth < _MAX_DEPTH and id(ent[0]) not in self.stack:
            return self.helper(ent, n, alist)
        return False, False

    def helper(self, ent, call: Node, alist: list) -> tuple:
        """A package function called directly: every return must be proven, with its parameters standing for the
        arguments of this call."""
        fn = ent[0]
        sub = self.da.sub_analyzer(ent)
        body = fn.child_by_field_name("body")
        params = self._param_names(fn)
        if sub is None or body is None or len(params) != len(alist) or "_" in params:
            return False, False
        callee = AllocProver(sub, {p: (self, a) for p, a in zip(params, alist)}, call, self.depth + 1,
                             self.stack + (id(fn),), self.steps)
        hi = lo = False
        found = False
        if any(x.type == "defer_statement" for x in self._descend(body)):
            return False, False                  # a deferred closure may change the named result
        for x in self._descend(body):
            if x.type != "return_statement":
                continue
            res = [c for c in x.named_children]
            if len(res) == 1 and res[0].type == "expression_list":
                res = list(res[0].named_children)
            if len(res) != 1:
                return False, False
            h, l = callee.prove(res[0], x)
            hi, lo = (h, l) if not found else (hi and h, lo and l)
            found = True
        return (hi, lo) if found else (False, False)

    # ------------------------------------------------------------------ a plain local variable
    def _decls(self) -> dict:
        """Per name: how often the function declares it, whether its address is taken or a closure uses it."""
        if self._flags is not None:
            return self._flags
        info: dict = {"goto": False}
        stack = [(self.da.node, False)]
        while stack:
            x, lit = stack.pop()
            t = x.type
            if t in ("goto_statement", "fallthrough_statement"):
                info["goto"] = True
            names: list = []
            if t == "short_var_declaration" or t == "range_clause":
                left = x.child_by_field_name("left")
                if left is not None and (t == "range_clause" and ":=" in _t(x)[:_t(x).find("range") if "range" in _t(x) else 0]
                                         or t == "short_var_declaration"):
                    names = [_t(c) for c in left.named_children] if left.type == "expression_list" else [_t(left)]
            elif t == "var_spec":
                names = [_t(c) for c in x.children_by_field_name("name")]
            elif t in ("parameter_declaration", "variadic_parameter_declaration"):
                names = [_t(c) for c in x.children_by_field_name("name")]
            for nm in names:
                info.setdefault(nm, {"n": 0, "addr": False, "lit": False})["n"] += 1
            if t == "unary_expression" and _t(x.child_by_field_name("operator")) == "&":
                r = self._root(x.child_by_field_name("operand"))
                if r:
                    info.setdefault(r, {"n": 0, "addr": False, "lit": False})["addr"] = True
            if t == "identifier" and lit:
                info.setdefault(_t(x), {"n": 0, "addr": False, "lit": False})["lit"] = True
            for c in x.children:
                stack.append((c, lit or c.type == "func_literal"))
        self._flags = info
        return info

    def _root(self, n: Node | None) -> str | None:
        k = self.key_of(n)
        return k.split(".")[0] if k else None

    def plain(self, name: str) -> bool:
        """Declared once in the function, its address never taken, never used in a closure, no goto or
        fallthrough in the function."""
        info = self._decls()
        e = info.get(name)
        return bool(e) and e["n"] == 1 and not e["addr"] and not e["lit"] and not info["goto"]

    def stands_for_arg(self, name: str) -> bool:
        """A parameter that is plain and never written in the function stands for the argument of the call."""
        if not self.plain(name):
            return False
        body = self.da.node.child_by_field_name("body")
        return body is not None and not self.writes(body, name)

    def writes(self, s: Node, name: str) -> bool:
        """Anything in ``s`` that may change the variable: an assignment, an increment, a declaration, a receive."""
        stack = [s]
        while stack:
            x = stack.pop()
            t = x.type
            if t in ("assignment_statement", "short_var_declaration", "receive_statement", "range_clause"):
                left = x.child_by_field_name("left")
                if left is not None:
                    parts = left.named_children if left.type == "expression_list" else [left]
                    if any(self._root(c) == name for c in parts):
                        return True
            elif t == "inc_dec_statement":
                if x.named_children and self._root(x.named_children[0]) == name:
                    return True
            elif t == "var_spec":
                if any(_t(c) == name for c in x.children_by_field_name("name")):
                    return True
            stack.extend(x.children)
        return False

    def _terms(self, cond: Node | None, op: str) -> list:
        """The operands of a chain of ``op`` (&& or ||) at the top of a condition."""
        cond = _par(cond)
        if cond is None:
            return []
        if cond.type == "binary_expression" and _t(cond.child_by_field_name("operator")) == op:
            return self._terms(cond.child_by_field_name("left"), op) + self._terms(cond.child_by_field_name("right"), op)
        return [cond]

    def _term(self, term: Node, name: str, truth: bool) -> tuple:
        """(upper, lower) that the comparison ``term`` proves of the variable when it is ``truth``."""
        if term.type != "binary_expression":
            return False, False
        op = _t(term.child_by_field_name("operator"))
        if op not in ("<", "<=", ">", ">="):
            return False, False
        left, right = _par(term.child_by_field_name("left")), _par(term.child_by_field_name("right"))
        flip = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}
        if left is not None and left.type == "identifier" and _t(left) == name and self.const_int(right) is not None:
            c = self.const_int(right)
        elif right is not None and right.type == "identifier" and _t(right) == name and self.const_int(left) is not None:
            c, op = self.const_int(left), flip[op]
        else:
            if self._compares(term, name):
                self._note_big(term)
            return False, False
        if not truth:
            op = {"<": ">=", "<=": ">", ">": "<=", ">=": "<"}[op]
        self._note_big(term)
        if op == "<":
            return c - 1 <= max_bound(), False
        if op == "<=":
            return c <= max_bound(), False
        if op == ">":
            return False, c + 1 >= 0
        return False, c >= 0

    def _compares(self, term: Node, name: str) -> bool:
        return any(c.type == "identifier" and _t(c) == name for c in (term.child_by_field_name("left"),
                                                                       term.child_by_field_name("right")) if c is not None)

    def _note_big(self, term: Node) -> None:
        """A check against a constant above the bound is seen but proves nothing: its constant is named."""
        for side in (term.child_by_field_name("left"), term.child_by_field_name("right")):
            v = self.const_int(side)
            if v is not None and v > max_bound():
                self.big = max(self.big, v)

    def _facts(self, cond: Node | None, name: str, truth: bool) -> tuple:
        hi = lo = False
        for t in self._terms(cond, "&&" if truth else "||"):
            h, l = self._term(t, name, truth)
            hi, lo = hi or h, lo or l
        return hi, lo

    def local(self, ident: Node, at: Node) -> tuple:
        """(upper, lower, at_start) of a plain local read at ``at``: the checks that must have run, scanned from the
        use outwards. at_start is true when no write was met on the way up to the start of the function."""
        name = _t(ident)
        if not self.plain(name):
            return False, False, False
        st = {"hi": False, "lo": False, "okhi": True, "oklo": True}

        def add(h: bool, l: bool) -> None:
            st["hi"] = st["hi"] or (h and st["okhi"])
            st["lo"] = st["lo"] or (l and st["oklo"])

        node = at
        while node is not None and node is not self.da.node:
            par = node.parent
            if par is None:
                break
            t = par.type
            if t in ("expression_switch_statement", "type_switch_statement", "select_statement"):
                return False, False, False          # a switch or select around the sink
            if t in ("statement_list", "block"):
                stmts = _stmts(par) if t == "block" else list(par.named_children)
                if node in stmts or node.type != "statement_list":
                    prior = [x for x in stmts if x.end_byte <= node.start_byte]
                    for s in reversed(prior):
                        if not self.writes(s, name):
                            g = self._guard(s, name)
                            if g:
                                add(*g)
                            continue
                        c = self._clamp(s, name)
                        if c is not None:                 # if n > C { n = C }
                            h, l, cv = c
                            add(h, l)
                            st["okhi"] = st["okhi"] and cv <= max_bound()
                            st["oklo"] = st["oklo"] and cv >= 0
                            continue
                        a = self._assign(s, name)
                        if a is not None:                 # n = e, n := e: the value of e is what counts from here
                            add(*self.prove(a, s))
                        return st["hi"], st["lo"], False
            elif t == "if_statement":
                cons, alt = par.child_by_field_name("consequence"), par.child_by_field_name("alternative")
                cond = par.child_by_field_name("condition")
                if cons is not None and _contains(cons, node):
                    add(*self._facts(cond, name, True))
                elif alt is not None and _contains(alt, node):
                    add(*self._facts(cond, name, False))
                init = par.child_by_field_name("initializer")
                if init is not None and self.writes(init, name):
                    # ``if n, err = f(); ..``: the write runs before the condition, nothing from before it holds
                    return st["hi"], st["lo"], False
            elif t == "for_statement" and self.writes(par, name):
                return st["hi"], st["lo"], False       # a loop that writes it: nothing from before it holds
            node = par
        return st["hi"], st["lo"], True

    def _guard(self, s: Node, name: str) -> tuple | None:
        """``if n > C { return }`` (any exit): after it the condition is false."""
        if s.type != "if_statement" or s.child_by_field_name("consequence") is None:
            return None
        if not self.terminates(s.child_by_field_name("consequence")):
            return None
        return self._facts(s.child_by_field_name("condition"), name, False)

    def _clamp(self, s: Node, name: str) -> tuple | None:
        """``if n > C { n = C }``: (upper, lower, C) after it."""
        if s.type != "if_statement" or s.child_by_field_name("alternative") is not None:
            return None
        init = s.child_by_field_name("initializer")
        if init is not None and self.writes(init, name):
            return None                          # ``if n, err = f(); ..``: nothing from before it holds
        body = _stmts(s.child_by_field_name("consequence"))
        if len(body) != 1 or body[0].type != "assignment_statement":
            return None
        a = body[0]
        left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
        if _t(a.child_by_field_name("operator")) != "=" if a.child_by_field_name("operator") is not None else False:
            return None
        ls = list(left.named_children) if left is not None and left.type == "expression_list" else [left]
        rs = list(right.named_children) if right is not None and right.type == "expression_list" else [right]
        if len(ls) != 1 or len(rs) != 1 or ls[0] is None or ls[0].type != "identifier" or _t(ls[0]) != name:
            return None
        cv = self.const_int(rs[0])
        if cv is None:
            return None
        h, l = self._facts(s.child_by_field_name("condition"), name, False)
        return h and cv <= max_bound(), l and cv >= 0, cv

    def _assign(self, s: Node, name: str) -> Node | None:
        """The right side of ``n = e`` or ``n := e`` (one name on each side); None for any other write."""
        if s.type not in ("assignment_statement", "short_var_declaration"):
            return None
        if s.type == "assignment_statement" and s.child_by_field_name("operator") is not None \
                and _t(s.child_by_field_name("operator")) != "=":
            return None
        left, right = s.child_by_field_name("left"), s.child_by_field_name("right")
        ls = list(left.named_children) if left is not None and left.type == "expression_list" else [left]
        rs = list(right.named_children) if right is not None and right.type == "expression_list" else [right]
        if len(ls) != 1 or len(rs) != 1 or ls[0] is None or ls[0].type != "identifier" or _t(ls[0]) != name:
            return None
        return rs[0]

    # ------------------------------------------------------------------ SEEN: a limit check touches the value
    def tagged_fields(self) -> set:
        ix = self.da.ix
        cache = ix.__dict__.get("_alloc_tags")
        if cache is None:
            cache = set()
            for f in ix.files:
                stack = [f.tree.root_node]
                while stack:
                    x = stack.pop()
                    if x.type == "field_declaration":
                        tag = x.child_by_field_name("tag")
                        if tag is not None and re.search(r"(?:binding|validate):\"[^\"]*\b(?:max|lte|lt|min|gte|gt|len|oneof)=",
                                                         _t(tag)):
                            cache.update(_t(c) for c in x.children_by_field_name("name"))
                    stack.extend(x.children)
            ix.__dict__["_alloc_tags"] = cache
        return cache

    def touched(self, expr: Node | None) -> bool:
        n = _par(expr)
        if n is None:
            return False
        key = self.key_of(n)
        stack = [n]
        tagged = self.tagged_fields()
        while stack:
            x = stack.pop()
            if x.type == "selector_expression" and _t(x.child_by_field_name("field")) in tagged:
                return True
            stack.extend(x.children)
        if self._touch_in(self.da.node, key, True):
            return True
        names = set()
        for x in self.da.nodes:
            if x.type == "call_expression":
                fn = _par(x.child_by_field_name("function"))
                if fn is not None and fn.type == "identifier" and _t(fn) in self.da.pkg.funcs:
                    names.add(_t(fn))
        for nm in sorted(names):
            ent = self.da.pkg.funcs[nm]
            if self._touch_in(ent[0], None, False):
                return True
        return False

    def _touch_in(self, node: Node, key: str | None, req: bool) -> bool:
        params = set() if req else set(self._param_names(node))

        def hit(x: Node | None) -> bool:
            if x is None:
                return False
            if key is not None and self.key_of(x) == key:
                return True
            if req and self.request_controlled(x):
                return True
            return not req and (self.key_of(x) or "").split(".")[0] in params

        found = False
        stack = [node]
        while stack and not found:
            x = stack.pop()
            if x.type == "binary_expression" and _t(x.child_by_field_name("operator")) in ("<", "<=", ">", ">="):
                if hit(x.child_by_field_name("left")) or hit(x.child_by_field_name("right")):
                    self._note_big(x)
                    found = True
            elif x.type == "call_expression":
                fn = _par(x.child_by_field_name("function"))
                args = x.child_by_field_name("arguments")
                alist = list(args.named_children) if args is not None else []
                name = ""
                recv = None
                if fn is not None and fn.type == "identifier":
                    name = _t(fn)
                elif fn is not None and fn.type == "selector_expression":
                    name = _t(fn.child_by_field_name("field"))
                    recv = fn.child_by_field_name("operand")
                if name in ("min", "max", "Min", "Max") or name.lower().startswith(_CHECK_PREFIXES):
                    if any(hit(a) for a in alist) or hit(recv):
                        for a in alist:
                            v = self.const_int(a)
                            if v is not None and v > max_bound():
                                self.big = max(self.big, v)
                        found = True
            stack.extend(x.children)
        return found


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
