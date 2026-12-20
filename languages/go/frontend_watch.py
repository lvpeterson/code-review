"""Degraded Go front end: the four fact kinds of schema v3 (watched calls, composites, secret comparisons and
secret-named literal assignments), from tree-sitter, without type information.

It mirrors ``tools/go-ir/internal/watch``. Every fact is ``resolution: "name"``: a callee, a type or a method is
matched by import path plus name, never skipped because a type is unknown. A value is ``const`` only when it is
a literal, a constant, or a package variable that nothing writes (the package index spans every file of the
directory); a value from another package is ``const: null`` (an unknown value is never a different one). A
method row matches by the declared type of its receiver, or by method name alone when that type is unknown:
noise at REVIEW is accepted, a miss is not.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from languages.go.frontend_common import _line, _t, _walk
from languages.go.tables import Tables, pkg_candidates

_FUNCS = ("function_declaration", "method_declaration")
_PKG_VALUES = {"crypto/tls": {"VersionSSL30": "768", "VersionTLS10": "769", "VersionTLS11": "770",
                              "VersionTLS12": "771", "VersionTLS13": "772"}}
_NUM = frozenset({"int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64",
                  "uintptr", "byte", "rune"})
_BASIC = _NUM | {"string", "bool", "float32", "float64"}
_UNIVERSE = _BASIC | {"nil", "true", "false", "iota", "any", "error", "len", "cap", "make", "new", "append",
                      "copy", "delete", "clear", "min", "max", "panic", "print", "println", "recover", "close",
                      "complex", "real", "imag", "complex64", "complex128", "_"}
_READ_ONLY = frozenset({"len", "cap", "make", "new", "min", "max", "panic", "print", "println", "recover",
                        "complex", "real", "imag", "close"}) | _BASIC
_NO_ERROR = frozenset({("net/http", "", "Error")})     # watched functions known to have no error result
_VERB = re.compile(r"%[-+# 0-9.*\[\]]*[vsqxXw]")
_ESC = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'",
        '"': '"'}
_DECL_PARENTS = frozenset({"function_declaration", "method_declaration", "parameter_declaration", "var_spec",
                           "const_spec", "type_spec", "type_alias", "label_name"})
# Watched functions that store into an argument: the others only read theirs.
_WRITERS = frozenset({("crypto/rand", "", "Read"), ("io", "", "ReadFull")})
_CONV_TYPES = frozenset({"slice_type", "array_type", "map_type", "channel_type", "function_type", "struct_type",
                         "pointer_type", "interface_type"})


def _unparen(n: Node | None) -> Node | None:
    while n is not None and n.type in ("parenthesized_expression", "literal_element") and n.named_children:
        n = n.named_children[0]
    return n


def _unquote(tok: str) -> str | None:
    if tok.startswith("`"):
        return tok[1:-1].replace("\r", "")
    body, out, i = tok[1:-1], [], 0
    try:
        while i < len(body):
            c = body[i]
            if c != "\\":
                out.append(c)
                i += 1
                continue
            e = body[i + 1:i + 2]
            if e in _ESC:
                out.append(_ESC[e])
                i += 2
            elif e in ("u", "U"):
                k = 4 if e == "u" else 8
                out.append(chr(int(body[i + 2:i + 2 + k], 16)))
                i += 2 + k
            elif e == "x" or e in "01234567":
                v = int(body[i + 2:i + 4], 16) if e == "x" else int(body[i + 1:i + 4], 8)
                if v >= 0x80:
                    return None
                out.append(chr(v))
                i += 4
            else:
                return None
    except ValueError:
        return None
    return "".join(out)


def _int(tok: str) -> int | None:
    s = tok.replace("_", "").lower()
    try:
        if len(s) > 1 and s[0] == "0" and s.isdigit():
            return int(s, 8)
        return int(s, 0)
    except ValueError:
        return None


def _fn_root(n: Node) -> Node | None:
    """The outermost function declaration around a node, else its outermost function literal, else None."""
    lit = None
    while n is not None:
        if n.type in _FUNCS:
            return n
        if n.type == "func_literal":
            lit = n
        n = n.parent
    return lit


def _callee_name(fun: Node | None) -> str:
    fun = _unparen(fun)
    while fun is not None and fun.type in ("index_expression", "type_instantiation_expression", "generic_type"):
        fun = fun.child_by_field_name("operand") or fun.child_by_field_name("type") or fun.named_children[0]
    if fun is None:
        return ""
    if fun.type == "selector_expression":
        return _t(fun.child_by_field_name("field"))
    if fun.type == "qualified_type":
        return _t(fun.child_by_field_name("name"))
    return _t(fun) if fun.type in ("identifier", "type_identifier") else ""


def _fun_parts(fun: Node):
    """(operand node or None, name) of a callee expression: ``pkg.Name``, ``recv.Name`` or ``Name``."""
    fun = _unparen(fun)
    while fun is not None and fun.type in ("index_expression", "type_instantiation_expression", "generic_type"):
        fun = fun.child_by_field_name("operand") or fun.child_by_field_name("type") or fun.named_children[0]
    if fun is None:
        return None, ""
    if fun.type == "selector_expression":
        return _unparen(fun.child_by_field_name("operand")), _t(fun.child_by_field_name("field"))
    if fun.type == "qualified_type":
        return fun.child_by_field_name("package"), _t(fun.child_by_field_name("name"))
    return None, _callee_name(fun)


def _lit_type(e: Node | None) -> Node | None:
    """The type node of a composite literal (or of ``&literal``), else None."""
    e = _unparen(e)
    if e is not None and e.type == "unary_expression" and _t(e.child_by_field_name("operator")) == "&":
        e = _unparen(e.child_by_field_name("operand"))
    return e.child_by_field_name("type") if e is not None and e.type == "composite_literal" else None


def _type_name(te: Node | None) -> tuple[str, bool]:
    """(name, package-qualified) of a declared type, looking through pointers and instantiations."""
    while te is not None:
        if te.type in ("pointer_type", "parenthesized_type") and te.named_children:
            te = te.named_children[0]
        elif te.type == "generic_type":
            te = te.child_by_field_name("type")
        elif te.type == "qualified_type":
            return _t(te.child_by_field_name("name")), True
        elif te.type == "type_identifier":
            return _t(te), False
        else:
            break
    return "", False


def _args(call: Node) -> list[Node]:
    an = call.child_by_field_name("arguments")
    out = []
    for a in an.named_children if an is not None else []:
        out.append(a.named_children[0] if a.type == "variadic_argument" and a.named_children else a)
    return out


class _Pkg:
    """What one package directory declares at package level, and which variables are written at run time."""

    def __init__(self, tables: Tables):
        self.t = tables
        self.call_names = {r["name"] for r in tables.watch["calls"]}
        self.consts: dict[str, Node] = {}
        self.vars: dict[str, tuple[Node | None, Node | None]] = {}   # name -> (initialiser, declared type)
        self.types: dict[str, Node] = {}
        self.mutated: set[str] = set()
        self.passed: set[str] = set()
        self.imports: dict[int, tuple[dict, list]] = {}               # file root id -> (imports, dot imports)
        self._locals: dict[int, dict] = {}
        self._writes: dict[int, tuple[set, set]] = {}

    @classmethod
    def build(cls, files: list[tuple[Node, dict]], tables: Tables) -> "_Pkg":
        p = cls(tables)
        for root, imports in files:
            dots = [_t(s.child_by_field_name("path"))[1:-1] for s in _walk(root)
                    if s.type == "import_spec" and any(c.type == "dot" for c in s.children)]
            p.imports[root.id] = (imports, dots)
            p._decls(root)
        for root, _ in files:
            p._sweep(root)
        return p

    def _decls(self, root: Node) -> None:
        for d in root.named_children:
            if d.type == "const_declaration":
                last: list[Node] = []
                for s in _walk(d):
                    if s.type != "const_spec":
                        continue
                    v = s.child_by_field_name("value")
                    last = list(v.named_children) if v is not None else last
                    for i, nm in enumerate(s.children_by_field_name("name")):
                        if i < len(last):
                            self.consts[_t(nm)] = last[i]
            elif d.type == "var_declaration":
                for s in _walk(d):
                    if s.type == "var_spec":
                        v = s.child_by_field_name("value")
                        vals = list(v.named_children) if v is not None else []
                        names = s.children_by_field_name("name")
                        ty = s.child_by_field_name("type")
                        for i, nm in enumerate(names):
                            val = vals[i] if len(vals) == len(names) else None
                            self.vars[_t(nm)] = (val, ty or _lit_type(val))
            elif d.type == "type_declaration":
                for s in d.named_children:
                    if s.type in ("type_spec", "type_alias"):
                        self.types[_t(s.child_by_field_name("name"))] = s

    # -- writes ------------------------------------------------------------
    def _mark(self, e: Node | None, into: set) -> None:
        while e is not None:
            if e.type in ("parenthesized_expression", "slice_expression", "index_expression"):
                e = e.child_by_field_name("operand") or e.named_children[0]
            elif e.type == "selector_expression":
                e = e.child_by_field_name("operand")
            elif e.type == "unary_expression":
                e = e.child_by_field_name("operand")
            elif e.type == "variadic_argument" and e.named_children:
                e = e.named_children[0]
            else:
                if e.type == "identifier":
                    into.add(_t(e))
                return

    def _sweep(self, root: Node, mutated: set | None = None, passed: set | None = None) -> None:
        """Mark the names written under ``root``: into the package sets, or into the two sets given (one function)."""
        mutated = self.mutated if mutated is None else mutated
        passed = self.passed if passed is None else passed
        for n in _walk(root):
            t = n.type
            if t == "assignment_statement":
                for c in n.child_by_field_name("left").named_children:
                    self._mark(c, mutated)
            elif t in ("inc_statement", "dec_statement"):
                self._mark(n.named_children[0], mutated)
            elif t == "unary_expression" and _t(n.child_by_field_name("operator")) == "&":
                self._mark(n.child_by_field_name("operand"), mutated)
            elif t in ("range_clause", "receive_statement") and any(c.type == "=" for c in n.children):
                for c in n.child_by_field_name("left").named_children:
                    self._mark(c, mutated)
            elif t == "call_expression":
                self._call_writes(n, passed)

    def fn_writes(self, fn: Node) -> tuple[set, set]:
        """(names written, names handed to a call that may write through them) anywhere in one function."""
        r = self._writes.get(fn.id)
        if r is None:
            r = self._writes[fn.id] = (set(), set())
            self._sweep(fn, r[0], r[1])
        return r

    def _call_writes(self, call: Node, passed: set) -> None:
        fun = _unparen(call.child_by_field_name("function"))
        args = _args(call)
        if fun.type == "identifier":
            nm = _t(fun)
            if nm in ("copy", "append", "delete", "clear"):
                if args:
                    self._mark(args[0], passed)
                return
            if nm in _READ_ONLY:
                return
        elif fun.type in _CONV_TYPES:
            return
        if _callee_name(fun) in self.call_names:
            ks = self.callees(fun)
            if ks and not any((k[0], k[1], k[2]) in _WRITERS for k in ks):
                return
        for a in args:
            self._mark(a, passed)
        if fun.type == "selector_expression":
            self._mark(fun.child_by_field_name("operand"), passed)

    # -- names -------------------------------------------------------------
    def locs(self, fn: Node | None) -> dict:
        """name -> [(kind, declared type, value)] of every local declaration in a function (shadowing is
        decided per function, not per block: a name declared anywhere in it is local everywhere in it)."""
        if fn is None:
            return {}
        r = self._locals.get(fn.id)
        if r is not None:
            return r
        r = self._locals[fn.id] = {}

        def put(nm: Node, kind: str, ty=None, val=None) -> None:
            if nm.type == "identifier":
                r.setdefault(_t(nm), []).append((kind, ty, val))

        for n in _walk(fn):
            t = n.type
            if t in ("parameter_declaration", "variadic_parameter_declaration"):
                for nm in n.children_by_field_name("name"):
                    put(nm, "param", n.child_by_field_name("type"))
            elif t == "short_var_declaration":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                rs = right.named_children if right is not None else []
                for i, nm in enumerate(left.named_children):
                    same = len(rs) == len(left.named_children)
                    put(nm, "var", _lit_type(rs[i]) if same else None, rs[i] if same else None)
            elif t in ("var_spec", "const_spec"):
                v = n.child_by_field_name("value")
                vals = v.named_children if v is not None else []
                names = n.children_by_field_name("name")
                for i, nm in enumerate(names):
                    val = vals[i] if len(vals) == len(names) else None
                    if t == "const_spec":
                        put(nm, "const", None, val)
                    else:
                        put(nm, "var", n.child_by_field_name("type") or _lit_type(val), val)
            elif t == "range_clause":
                for nm in n.child_by_field_name("left").named_children:
                    put(nm, "var")
            elif t == "type_switch_statement" and n.child_by_field_name("alias") is not None:
                for nm in n.child_by_field_name("alias").named_children:
                    put(nm, "var")
        return r

    def file_info(self, n: Node):
        return self.imports.get(_root_id(n), ({}, []))

    # -- constants ---------------------------------------------------------
    def lit(self, n: Node | None, depth: int = 0) -> tuple[str, bool] | None:
        """(value, is_string) of a constant expression, or None. ``[]byte("lit")`` is a string."""
        n = _unparen(n)
        if n is None or depth > 8:
            return None
        t = n.type
        if t in ("interpreted_string_literal", "raw_string_literal"):
            s = _unquote(_t(n))
            return (s, True) if s is not None else None
        if t == "int_literal":
            v = _int(_t(n))
            return (str(v), False) if v is not None else None
        if t in ("true", "false"):
            return t, False
        if t == "identifier":
            return self._ident(n, depth)
        if t == "selector_expression":
            op, fld = _unparen(n.child_by_field_name("operand")), _t(n.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and not self.locs(_fn_root(n)).get(_t(op)):
                path = self.file_info(n)[0].get(_t(op))
                v = _PKG_VALUES.get(path or "", {}).get(fld)
                return (v, False) if v is not None else None
            return None
        if t == "unary_expression":
            r = self.lit(n.child_by_field_name("operand"), depth + 1)
            op = _t(n.child_by_field_name("operator"))
            if r and not r[1] and op == "-" and re.fullmatch(r"\d+", r[0]):
                return str(-int(r[0])), False
            if r and op == "!" and r[0] in ("true", "false"):
                return ("false" if r[0] == "true" else "true"), False
            return None
        if t == "binary_expression":
            return self._binary(n, depth)
        if t == "type_conversion_expression":
            ty = n.child_by_field_name("type")
            if ty is not None and ty.type == "slice_type" and _t(ty.child_by_field_name("element")) in ("byte", "uint8"):
                r = self.lit(n.child_by_field_name("operand"), depth + 1)
                return r if r and r[1] else None
            return None
        if t == "call_expression":
            fun, args = _unparen(n.child_by_field_name("function")), _args(n)
            if fun is not None and fun.type == "identifier" and len(args) == 1:
                r = self.lit(args[0], depth + 1)
                if _t(fun) == "string" and r and r[1]:
                    return r
                if _t(fun) in _NUM and r and not r[1] and re.fullmatch(r"-?\d+", r[0]):
                    return r
        return None

    def _binary(self, n: Node, depth: int):
        a, b = self.lit(n.child_by_field_name("left"), depth + 1), self.lit(n.child_by_field_name("right"), depth + 1)
        op = _t(n.child_by_field_name("operator"))
        if not a or not b:
            return None
        if a[1] and b[1]:
            return (a[0] + b[0], True) if op == "+" else None
        if a[1] or b[1] or not (re.fullmatch(r"-?\d+", a[0]) and re.fullmatch(r"-?\d+", b[0])):
            return None
        x, y = int(a[0]), int(b[0])
        ops = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "|": lambda: x | y, "&": lambda: x & y,
               "^": lambda: x ^ y, "<<": lambda: x << y if 0 <= y < 64 else None, ">>": lambda: x >> y if 0 <= y < 64 else None}
        v = ops.get(op, lambda: None)()
        return (str(v), False) if v is not None else None

    def _ident(self, n: Node, depth: int):
        name = _t(n)
        loc = self.locs(_fn_root(n)).get(name)
        if loc:
            return self._local(n, name, loc, depth)
        if name in self.consts:
            return self.lit(self.consts[name], depth + 1)
        if name in self.vars and self.vars[name][0] is not None and name not in self.mutated:
            val, ty = self.vars[name]
            if name in self.passed and self._is_ref(val, ty):
                return None     # a slice, map or pointer that a call may write through
            return self.lit(val, depth + 1)
        return None

    def _local(self, n: Node, name: str, loc: list, depth: int):
        """A local constant, or a local variable that is declared from a constant expression and never written: not
        assigned, not address-taken, not index-assigned, and (a slice, map or pointer) not handed to a call that may
        write through it. Every declaration of the name in the function must give the same constant."""
        found = None
        mutated, passed = self.fn_writes(_fn_root(n))
        for kind, ty, val in loc:
            if kind not in ("const", "var") or val is None:
                return None
            if kind == "var" and (name in mutated or (name in passed and self._is_ref(val, ty))):
                return None
            r = self.lit(val, depth + 1)
            if r is None or (found is not None and r != found):
                return None
            found = r
        return found

    @staticmethod
    def _is_ref(val: Node, ty: Node | None) -> bool:
        core = _unparen(val)
        if ty is not None and not (ty.type == "type_identifier" and _t(ty) in _BASIC):
            return True
        if core.type == "unary_expression":
            return _t(core.child_by_field_name("operator")) == "&"
        return core.type in ("type_conversion_expression", "composite_literal", "identifier", "selector_expression")

    # -- callees -----------------------------------------------------------
    def callees(self, fun: Node) -> list[tuple[str, str, str]]:
        """(import path, receiver type, name) of the watch.calls rows a call or function value may stand for."""
        op, name = _fun_parts(fun)
        if not name:
            return []
        imports, dots = self.file_info(fun)
        if op is None:
            return [(p, "", name) for p in dots if self.t.watch_call(p, None, name)][:1]
        if op.type in ("identifier", "package_identifier") and _t(op) in imports \
                and not self.locs(_fn_root(fun)).get(_t(op)):
            p = imports[_t(op)]
            return [(p, "", name)] if self.t.watch_call(p, None, name) else []
        return self._methods(op, name)

    def _decl_type(self, op: Node) -> Node | None:
        if op.type == "composite_literal" or op.type == "unary_expression":
            return _lit_type(op)
        if op.type != "identifier":
            return None
        ents = self.locs(_fn_root(op)).get(_t(op))
        if ents:
            return next((e[1] for e in reversed(ents) if e[1] is not None), None)
        return self.vars.get(_t(op), (None, None))[1]

    def _methods(self, op: Node, name: str) -> list[tuple[str, str, str]]:
        rows = [r for r in self.t.watch["calls"] if r["name"] == name and r.get("recv")]
        if not rows:
            return []
        rname, qualified = _type_name(self._decl_type(op))
        td = self.types.get(rname) if rname and not qualified else None
        if td is not None:
            ty = td.child_by_field_name("type")
            embeds = td.type == "type_spec" and ty is not None and ty.type == "struct_type" and any(
                f.type == "field_declaration" and not f.children_by_field_name("name") for f in _walk(ty))
            if not embeds and td.type == "type_spec":
                return []   # a local type: its own methods, nothing promoted from a watched package
        narrow = bool(rname) and (qualified or any(r["recv"] == rname for r in rows))
        rows = [r for r in rows if not narrow or r["recv"] == rname]
        # the package imports some candidates' packages: the receiver is a value of one of them (a logger may be
        # declared in another file of the package, so the whole package counts). None imported: keep all
        # (the value may come from a package this one never names), fail closed.
        seen = {p for imps, dots in self.imports.values() for p in (*imps.values(), *dots)}
        have = {c for p in seen for c in pkg_candidates(p)}
        near = [r for r in rows if r["pkg"] in have]
        return [(r["pkg"], r["recv"], name) for r in (near or rows)]


def _root_id(n: Node) -> int:
    while n.parent is not None:
        n = n.parent
    return n.id


class _Walk:
    """The facts of one file."""

    def __init__(self, root: Node, src: bytes, rel: str, pkg: _Pkg, fids: dict | None):
        self.root, self.src, self.rel, self.p, self.t = root, src, rel, pkg, pkg.t
        self.fids = fids or {}
        self.dir = rel.rpartition("/")[0] or "."
        self.imports, self.dots = pkg.file_info(root)
        self.secret: dict[str, bool] = {}
        self.lits: dict[tuple, tuple[str | None, str]] = {}
        self.calls: list = []
        self.comps: list = []
        self.cmps: list = []
        self.asg: list = []

    def run(self) -> None:
        for n in _walk(self.root):
            t = n.type
            if t == "call_expression":
                self.call(n)
            elif t == "type_conversion_expression" and n.child_by_field_name("type").type == "generic_type":
                self.call(n)        # Parse[T](x) parses as a conversion
            elif t in ("selector_expression", "identifier", "index_expression"):
                self.func_value(n)
            elif t == "composite_literal":
                self.composite(n)
            elif t in ("assignment_statement", "short_var_declaration"):
                self.assign_stmt(n)
            elif t == "binary_expression":
                self.compare(n)
            elif t in ("var_spec", "const_spec"):
                self.value_spec(n)
            elif t == "keyed_element":
                self.field_init(n)

    # -- helpers -------------------------------------------------------------
    def text(self, n: Node) -> str:
        return " ".join(self.src[n.start_byte:n.end_byte].decode("utf-8", errors="ignore").split())[:120]

    def is_secret(self, name: str) -> bool:
        if name not in self.secret:
            self.secret[name] = self.t.is_secret_name(name)
        return self.secret[name]

    def any_secret(self, names: list[str]) -> bool:
        return any(self.is_secret(x) for x in names)

    def where(self, n: Node):
        closure, n = None, n.parent
        while n is not None:
            if n.type == "func_literal" and closure is None:
                closure = _line(n)
            elif n.type in _FUNCS:
                return self.fid(n), closure
            n = n.parent
        return None, closure

    def fid(self, n: Node) -> str:
        if n.start_byte in self.fids:
            return self.fids[n.start_byte]
        name = _t(n.child_by_field_name("name"))
        recv = n.child_by_field_name("receiver")
        if n.type == "method_declaration" and recv is not None:
            pd = next((c for c in recv.named_children if c.type == "parameter_declaration"), None)
            ty = re.split(r"[\[\s]", _t(pd.child_by_field_name("type")).lstrip("*"))[0] if pd is not None else ""
            return f"{self.dir}.({ty}).{name}"
        return f"{self.dir}.{name}"

    def point(self, n: Node, line_node: Node | None = None) -> dict:
        fn, cl = self.where(n)
        return {"file": self.rel, "line": _line(line_node or n), "function": fn, "closure_line": cl}

    # -- values --------------------------------------------------------------
    def names(self, e: Node) -> list[str]:
        out: list[str] = []

        def visit(n: Node) -> None:
            t = n.type
            if t == "func_literal":
                b = n.child_by_field_name("body")
                if b is not None:
                    visit(b)
            elif t == "composite_literal":
                if n.child_by_field_name("type") is not None:
                    visit(n.child_by_field_name("type"))
            elif t == "selector_expression":
                visit(n.child_by_field_name("operand"))
                out.append(_t(n.child_by_field_name("field")))
            elif t in ("identifier", "field_identifier", "type_identifier", "package_identifier"):
                if _t(n) not in _UNIVERSE:
                    out.append(_t(n))
            elif t not in ("interpreted_string_literal", "raw_string_literal", "int_literal", "rune_literal"):
                for c in n.children:
                    visit(c)

        visit(e)
        return out

    def value(self, e: Node) -> dict:
        v = {"kind": "other", "text": self.text(e), "const": None, "items": [], "names": self.names(e),
             "type": None, "error_text": self.error_text(e), "returns": None, "span": None}
        core = _unparen(e)
        if core.type == "unary_expression" and _t(core.child_by_field_name("operator")) == "&" \
                and _unparen(core.child_by_field_name("operand")).type == "composite_literal":
            core = _unparen(core.child_by_field_name("operand"))
        if core.type == "func_literal":
            v.update(kind="func", span=[_line(core), core.end_point[0] + 1], returns=self.returns(core))
        elif core.type in ("composite_literal", "literal_value"):
            v["kind"] = "composite"
            ty = core.child_by_field_name("type") if core.type == "composite_literal" else None
            if ty is not None and ty.type in ("slice_type", "array_type", "map_type", "implicit_length_array_type"):
                body = core.child_by_field_name("body")
                for el in body.named_children if body is not None else []:
                    val = el.child_by_field_name("value") if el.type == "keyed_element" else el
                    v["items"].append(self.value(val))
        elif core.type == "nil":
            v["kind"] = "nil"
        else:
            r = self.p.lit(core)
            if r is not None:
                v.update(kind="const", const=r[0])
        return v

    def returns(self, fl: Node) -> list[str] | None:
        out: list[str] = []
        for n in _walk(fl.child_by_field_name("body"), skip_literals=True):
            if n.type != "return_statement":
                continue
            if not n.named_children:
                return None
            for res in n.named_children[0].named_children if n.named_children[0].type == "expression_list" \
                    else n.named_children:
                if _unparen(res).type == "nil":
                    out.append("nil")
                else:
                    r = self.p.lit(res)
                    if r is None:
                        return None
                    out.append(r[0])
        return out

    # -- error text ----------------------------------------------------------
    def err_like(self, a: Node) -> bool:
        """An argument that may hold an error: named like one, declared ``error``, or an error literal."""
        a = _unparen(a)
        if a.type == "unary_expression":
            a = _unparen(a.child_by_field_name("operand"))
        if a.type == "composite_literal":
            return bool(re.search(r"err", _t(a.child_by_field_name("type")), re.I))
        if a.type == "selector_expression":
            a = a.child_by_field_name("field")
        if a.type not in ("identifier", "field_identifier"):
            return False
        n = _t(a).lower()
        if n in ("e", "ex", "exc") or "err" in n:
            return True
        ents = self.p.locs(_fn_root(a)).get(_t(a), []) if a.type == "identifier" else []
        return any(e[1] is not None and _t(e[1]) == "error" for e in ents)

    def error_text(self, e: Node) -> bool:
        e = _unparen(e)
        t = e.type
        if t == "binary_expression":
            return _t(e.child_by_field_name("operator")) == "+" and (
                self.error_text(e.child_by_field_name("left")) or self.error_text(e.child_by_field_name("right")))
        if t in ("slice_expression", "index_expression", "type_conversion_expression"):
            return self.error_text(e.child_by_field_name("operand"))
        if t != "call_expression":
            return False
        fun, args = _unparen(e.child_by_field_name("function")), _args(e)
        if fun.type == "selector_expression" and _t(fun.child_by_field_name("field")) == "Error" and not args:
            return True     # the receiver's type is unknown: assume the usual meaning
        op, name = _fun_parts(fun)
        if op is not None and self.imports.get(_t(op)) == "fmt":
            first = {"Sprintf": 0, "Errorf": 0, "Printf": 0, "Fprintf": 1, "Appendf": 1}.get(name)
            plain = {"Sprint": 0, "Sprintln": 0, "Print": 0, "Println": 0, "Fprint": 1, "Fprintln": 1,
                     "Append": 1, "Appendln": 1}.get(name)
            if first is not None or plain is not None:
                start = plain if plain is not None else first + 1
                if first is not None:
                    if first >= len(args):
                        return False
                    f = self.p.lit(args[first])
                    if f and f[1] and not _VERB.search(f[0].replace("%%", "")):
                        return False
                    start = first       # the format string itself may hold the text
                return any(self.err_like(a) or self.error_text(a) for a in args[start:]) or \
                    (first is not None and self.error_text(args[first]))
        return any(self.error_text(a) for a in args)

    # -- calls ---------------------------------------------------------------
    def call(self, n: Node) -> None:
        fun = n.child_by_field_name("function") if n.type == "call_expression" else n.child_by_field_name("type")
        if _callee_name(fun) not in self.p.call_names:
            return
        args = _args(n) if n.type == "call_expression" else [n.child_by_field_name("operand")]
        _, name = _fun_parts(fun)
        pos = fun.child_by_field_name("field") if fun.type == "selector_expression" else fun
        for k in self.p.callees(fun):
            self.emit_call(n, k, args, pos)

    def func_value(self, n: Node) -> None:
        if _callee_name(n) not in self.p.call_names:
            return
        if n.type == "identifier":
            if not self.dots or self._is_decl(n):
                return
        elif n.type == "index_expression":
            return      # the operand is visited on its own
        child, p = n, n.parent
        while p is not None and (p.type == "parenthesized_expression" or (
                p.type in ("index_expression", "type_instantiation_expression") and p.named_children[0] == child)):
            child, p = p, p.parent
        if p is not None and p.type == "call_expression" and p.child_by_field_name("function") == child:
            return          # a call: call() has it
        if p is not None and p.type == "type_conversion_expression":
            return
        if n.type == "identifier" and p is not None and p.type == "selector_expression":
            return
        pos = n.child_by_field_name("field") if n.type == "selector_expression" else n
        for k in self.p.callees(n):
            self.emit_call(n, k, None, pos)

    @staticmethod
    def _is_decl(n: Node) -> bool:
        p = n.parent
        if p is None:
            return True
        if p.type in _DECL_PARENTS or p.type == "keyed_element":
            return True
        if p.type == "literal_element" and p.parent is not None and p.parent.type == "keyed_element":
            return p.parent.child_by_field_name("key") == p
        return p.type == "expression_list" and p.parent is not None and p.parent.type in (
            "short_var_declaration", "assignment_statement", "range_clause") \
            and p.parent.child_by_field_name("left") == p

    def emit_call(self, node: Node, k: tuple, args: list | None, pos: Node) -> None:
        pkg, recv, name = k
        parent, child = node.parent, node
        while parent is not None and parent.type in ("parenthesized_expression", "expression_list"):
            child, parent = parent, parent.parent
        pt = parent.type if parent is not None else ""
        lhs: list[Node] = []
        if pt in ("short_var_declaration", "assignment_statement") and _t(parent.child_by_field_name("operator")) in ("", "="):
            left, right = parent.child_by_field_name("left"), parent.child_by_field_name("right")
            if right is not None and len(right.named_children) == 1 and right == child:
                lhs = list(left.named_children)
        elif pt == "var_spec":
            v = parent.child_by_field_name("value")
            if v is not None and len(v.named_children) == 1 and v == child:
                lhs = list(parent.children_by_field_name("name"))
        call = args is not None
        dropped = call and pt in ("expression_statement", "go_statement", "defer_statement")
        ignored = False
        if dropped:
            ignored = (pkg, recv, name) not in _NO_ERROR
        elif call and lhs:
            ignored = _t(lhs[-1]) == "_"
        self.calls.append({
            "pkg": pkg, "recv": recv or None, "name": name,
            "args": [self.value(a) for a in args or []], "assigned_to": [self.text(x) for x in lhs],
            "error_ignored": ignored, "in_go": call and pt == "go_statement", "deferred": call and pt == "defer_statement",
            **self.point(node, pos), "resolution": "name"})

    # -- composites ----------------------------------------------------------
    def watched_type(self, cl: Node):
        """(pkg, name, is_map) of a watched literal type, or None."""
        ty = cl.child_by_field_name("type")
        if ty is None:
            return None
        if ty.type == "qualified_type":
            path = self.imports.get(_t(ty.child_by_field_name("package")))
            name = _t(ty.child_by_field_name("name"))
            return (path, name, False) if path and self.t.watch_type(path, name) else None
        if ty.type == "type_identifier":
            return next(((p, _t(ty), False) for p in self.dots if self.t.watch_type(p, _t(ty))), None)
        if ty.type == "map_type" and _t(ty.child_by_field_name("key")) == "string":
            return None, "map", True
        return None

    def stored_in(self, n: Node):
        """(name of the variable or field the value is stored in, plain identifier node or None)."""
        child, p = n, n.parent
        while p is not None:
            if p.type == "parenthesized_expression" or (p.type == "unary_expression" and _t(p.child_by_field_name("operator")) == "&"):
                child, p = p, p.parent
                continue
            if p.type == "expression_list" and p.parent is not None:
                gp = p.parent
                if gp.type in ("short_var_declaration", "assignment_statement") and gp.child_by_field_name("right") == p:
                    left = gp.child_by_field_name("left").named_children
                    rs = p.named_children
                elif gp.type == "var_spec" and gp.child_by_field_name("value") == p:
                    left, rs = gp.children_by_field_name("name"), p.named_children
                else:
                    return None, None
                if len(left) != len(rs):
                    return None, None
                tgt = left[next(i for i, r in enumerate(rs) if r == child)]
                if _t(tgt) == "_":
                    return None, None
                return self.text(tgt), (tgt if tgt.type == "identifier" else None)
            if p.type == "literal_element" and p.parent is not None and p.parent.type == "keyed_element" \
                    and p.parent.child_by_field_name("value") == p:
                key = _unparen(p.parent.child_by_field_name("key"))
                return (_t(key), None) if key is not None and key.type == "identifier" else (None, None)
            return None, None
        return None, None

    def composite(self, cl: Node) -> None:
        w = self.watched_type(cl)
        if w is None:
            return
        pkg, tname, is_map = w
        fields: dict = {}
        secret_key = False
        body = cl.child_by_field_name("body")
        for el in body.named_children if body is not None else []:
            if el.type != "keyed_element":
                continue
            key, val = _unparen(el.child_by_field_name("key")), el.child_by_field_name("value")
            if is_map:
                r = self.p.lit(key)
                if r and r[1]:
                    fields[r[0]] = self.value(val)
                    secret_key = secret_key or self.is_secret(r[0])
            elif key.type in ("identifier", "field_identifier"):
                fields[_t(key)] = self.value(val)
        if is_map and not secret_key:
            return
        var, ident = self.stored_in(cl)
        if ident is not None and not is_map:
            self.lits[(_fn_root(cl) and _fn_root(cl).id, _t(ident))] = (pkg, tname)
        self.comps.append({"pkg": pkg, "type_name": tname, "origin": "literal", "var": var, "fields": fields,
                           **self.point(cl, cl), "resolution": "name"})

    def field_assign(self, sel: Node, rhs: Node) -> None:
        op = _unparen(sel.child_by_field_name("operand"))
        if op is None or op.type != "identifier":
            return
        fn = _fn_root(sel)
        hit = self.lits.get((fn and fn.id, _t(op))) or (None if fn is None else self.lits.get((None, _t(op))))
        if hit is None:
            q = self.p._decl_type(op)
            while q is not None and q.type in ("pointer_type", "parenthesized_type") and q.named_children:
                q = q.named_children[0]
            if q is not None and q.type == "qualified_type":
                path = self.imports.get(_t(q.child_by_field_name("package")))
                name = _t(q.child_by_field_name("name"))
                if path and self.t.watch_type(path, name):
                    hit = (path, name)
        if hit is None:
            return
        self.comps.append({"pkg": hit[0], "type_name": hit[1], "origin": "assign", "var": self.text(op),
                           "fields": {_t(sel.child_by_field_name("field")): self.value(rhs)},
                           **self.point(sel, sel), "resolution": "name"})

    # -- assignments ---------------------------------------------------------
    def assign_stmt(self, n: Node) -> None:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        define = n.type == "short_var_declaration"
        if left is None or right is None or not (define or _t(n.child_by_field_name("operator")) == "="):
            return
        ls, rs = left.named_children, right.named_children
        if len(ls) != len(rs):
            return
        for l, r in zip(ls, rs):
            l = _unparen(l)
            if l.type == "selector_expression" and not define:
                self.field_assign(l, r)
            if l.type == "identifier":
                scope = "local"
                if not define and not self.p.locs(_fn_root(n)).get(_t(l)) and _t(l) in self.p.vars:
                    scope = "package"
                self.assign(r, _t(l), scope)
            elif l.type == "selector_expression":
                op = _unparen(l.child_by_field_name("operand"))
                is_pkg = op.type == "identifier" and _t(op) in self.imports and not self.p.locs(_fn_root(n)).get(_t(op))
                self.assign(r, _t(l.child_by_field_name("field")), "package" if is_pkg else "field")

    def value_spec(self, vs: Node) -> None:
        top = vs.parent is not None and (vs.parent.type in ("var_declaration", "const_declaration")
                                         and vs.parent.parent is not None and vs.parent.parent.type == "source_file"
                                         or vs.parent.type in ("var_spec_list",) and vs.parent.parent.parent.parent.type == "source_file")
        scope = "package" if top else "local"
        names = vs.children_by_field_name("name")
        v = vs.child_by_field_name("value")
        vals = v.named_children if v is not None else []
        if vs.type == "const_spec" and v is None:
            sib = vs.prev_named_sibling
            while sib is not None and sib.child_by_field_name("value") is None:
                sib = sib.prev_named_sibling
            if sib is not None and sib.type == "const_spec":
                vals = sib.child_by_field_name("value").named_children
                for i, nm in enumerate(names):
                    r = self.p.lit(vals[i]) if len(vals) == len(names) else None
                    if r and r[1] and r[0] and self.is_secret(_t(nm)):
                        val = {"kind": "const", "text": _t(nm), "const": r[0], "items": [], "names": [_t(nm)],
                               "type": None, "error_text": False, "returns": None, "span": None}
                        self.asg.append({"target": _t(nm), "scope": scope, "value": val, **self.point(nm, nm),
                                         "resolution": "name"})
            return
        if len(vals) == len(names):
            for nm, val in zip(names, vals):
                if _t(nm) != "_":
                    self.assign(val, _t(nm), scope)

    def field_init(self, kv: Node) -> None:
        key = _unparen(kv.child_by_field_name("key"))
        lv = kv.parent
        if key is None or key.type != "identifier" or not self.is_secret(_t(key)) or lv is None or lv.type != "literal_value":
            return
        cl = lv.parent
        if cl is not None and cl.type == "composite_literal" and cl.child_by_field_name("type") is not None \
                and cl.child_by_field_name("type").type == "map_type":
            return
        self.assign(kv.child_by_field_name("value"), _t(key), "field")

    def assign(self, value: Node, target: str, scope: str) -> None:
        if not self.is_secret(target):
            return
        r = self.p.lit(value)
        if r is None or not r[1] or r[0] == "":
            return
        self.asg.append({"target": target, "scope": scope, "value": self.value(value), **self.point(value, value),
                         "resolution": "name"})

    def compare(self, b: Node) -> None:
        if _t(b.child_by_field_name("operator")) not in ("==", "!="):
            return
        l, r = b.child_by_field_name("left"), b.child_by_field_name("right")
        if not self.any_secret(self.names(l)) and not self.any_secret(self.names(r)):
            return
        self.cmps.append({"op": _t(b.child_by_field_name("operator")), "left": self.value(l), "right": self.value(r),
                          **self.point(b, b), "resolution": "name"})


def watch_facts(tree, src: bytes, rel: str, imports: dict[str, str], tables: Tables, *,
                scope: _Pkg | None = None, fids: dict | None = None):
    """(calls, composites, compares, assigns) of one parsed file, as fact dicts, every one ``resolution: "name"``.

    ``scope`` is the package index of the file's directory (built with ``package_scope``); without it the file
    is its own package. ``fids`` maps a declaration's start byte to its function id."""
    root = getattr(tree, "root_node", tree)
    if scope is None or root.id not in scope.imports:
        scope = _Pkg.build([(root, imports)], tables)
    w = _Walk(root, src, rel, scope, fids)
    w.run()
    key = lambda f: f["line"]
    return (sorted(w.calls, key=key), sorted(w.comps, key=key), sorted(w.cmps, key=key), sorted(w.asg, key=key))


def package_scope(files: list[tuple[Node, dict]], tables: Tables) -> _Pkg:
    """The index of one package directory: ``files`` is (root node, import map) of each of its files."""
    return _Pkg.build(files, tables)
