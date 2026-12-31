"""tree-sitter -> Ruby IR lowering. The only module in the engine that
touches tree-sitter; see `ir.py` for the conventions the output follows."""
from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_ruby as tsrb
from tree_sitter import Language, Node, Parser

from core.fsutil import read_text_safe
from languages.ruby.engine.ir import (
    Block, ClassIR, Expr, FileIR, MethodIR, Rescue, Stmt,
)

_PARSER = Parser(Language(tsrb.language()))

_SKIP = {"comment", "heredoc_body", "heredoc_end"}
_VIS = ("public", "private", "protected")
_CLASS_VIS = {"private_class_method": "private", "public_class_method": "public"}
_CONTAINERS = {
    "program", "body_statement", "then", "else", "do", "block_body", "begin",
    "ensure", "parenthesized_statements", "elsif",
}
_TEXT_PARTS = {"string_content", "heredoc_content", "escape_sequence"}


def _compact_name(raw: str, prefix: str, scopes: list[str]) -> str:
    """Full name of `class <raw>` declared inside `prefix`. A compact name
    whose first segment(s) repeat an enclosing lexical scope (its full name,
    or its last segment; innermost first) is anchored at that scope, so
    `module Admin; class Admin::Users` is "Admin::Users", not
    "Admin::Admin::Users"."""
    segs = raw.split("::")
    for scope in reversed(scopes):
        sl = scope.split("::")
        if len(segs) > len(sl) and segs[:len(sl)] == sl:
            return scope + "::" + "::".join(segs[len(sl):])
        if len(segs) > 1 and segs[0] == sl[-1]:
            return scope + "::" + "::".join(segs[1:])
    return f"{prefix}::{raw}" if prefix else raw


def _line(n: Node) -> int:
    return n.start_point[0] + 1


def _end_line(n: Node) -> int:
    return n.end_point[0] + 1


def _other(value: str, line: int, args: list[Expr] | None = None) -> Expr:
    return Expr("other", line, value=value, args=args or [])


class _Lowerer:
    def __init__(self, src: bytes, rel: str):
        self.src = src
        self.rel = rel
        self.out = FileIR(path=rel)
        self.locals: list[set[str]] = [set()]
        self.cref: list[str] = []  # full names of enclosing module/class blocks
        self.heredocs: dict[int, Node] = {}
        self.degraded: list[int] = []

    # -- helpers ---------------------------------------------------------
    def text(self, n: Node) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", errors="ignore")

    def const_path(self, n: Node) -> str:
        t = "".join(self.text(n).split())
        return t[2:] if t.startswith("::") else t

    def kids(self, n: Node | None) -> list[Node]:
        return [c for c in (n.named_children if n else []) if c.type not in _SKIP]

    def pair_heredocs(self, root: Node) -> None:
        """Starts and bodies are paired in source order within one nesting level (the enclosing heredoc body). A
        start with no body at its level stays unpaired and is lowered as unknown, never as an empty string."""
        levels: dict[int, tuple[list[Node], list[Node]]] = {}
        stack = [(root, -1)]
        while stack:
            n, level = stack.pop()
            if n.type == "heredoc_beginning":
                levels.setdefault(level, ([], []))[0].append(n)
            elif n.type == "heredoc_body":
                levels.setdefault(level, ([], []))[1].append(n)
                level = n.start_byte
            stack.extend((c, level) for c in n.children)
        for begins, bodies in levels.values():
            begins.sort(key=lambda x: x.start_byte)
            bodies.sort(key=lambda x: x.start_byte)
            for b, body in zip(begins, bodies):
                self.heredocs[b.start_byte] = body

    def scan_errors(self, root: Node) -> None:
        stack = [root]
        while stack:
            n = stack.pop()
            if not n.has_error:
                continue
            if n.type == "ERROR" or n.is_missing:
                self.out.errors.append(_line(n))
                self.out.partial_regions.append((_line(n), _end_line(n)))
            stack.extend(n.children)
        self.out.errors.sort()

    # -- parameters ------------------------------------------------------
    def params(self, n: Node | None) -> list[str]:
        out: list[str] = []
        for c in self.kids(n):
            t = c.type
            nm = c.child_by_field_name("name")
            nm_t = self.text(nm) if nm else ""
            if t == "identifier":
                out.append(self.text(c))
            elif t == "optional_parameter":
                out.append(nm_t)
            elif t == "splat_parameter":
                out.append("*" + nm_t)
            elif t == "hash_splat_parameter":
                out.append("**" + nm_t)
            elif t == "block_parameter":
                out.append("&" + nm_t)
            elif t == "keyword_parameter":
                out.append(nm_t + ":")
            elif t == "destructured_parameter":
                out.extend(self.params(c))
            else:
                out.append(self.text(c))
        return out

    def param_defaults(self, n: Node | None) -> dict[str, Expr]:
        """Optional and keyword parameters with a default value: plain name -> lowered default expression."""
        out: dict[str, Expr] = {}
        for c in self.kids(n):
            if c.type in ("optional_parameter", "keyword_parameter"):
                nm, v = c.child_by_field_name("name"), c.child_by_field_name("value")
                if nm is not None and v is not None:
                    out[self.text(nm)] = self.expr(v)
            elif c.type == "destructured_parameter":
                out.update(self.param_defaults(c))
        return out

    @staticmethod
    def _plain(params: list[str]) -> set[str]:
        return {p.lstrip("*&").rstrip(":") for p in params}

    # -- statements ------------------------------------------------------
    def split(self, container: Node | None):
        main: list[Stmt] = []
        rescues: list[Rescue] = []
        orelse: list[Stmt] = []
        ensure: list[Stmt] = []
        has = False
        for c in self.kids(container):
            if c.type == "rescue":
                has = True
                rescues.append(self.rescue(c))
            elif c.type == "else":
                has = True
                orelse = self.stmts(c)
            elif c.type == "ensure":
                has = True
                ensure = self.stmts(c)
            else:
                main.append(self.stmt(c))
        return main, rescues, orelse, ensure, has

    def stmts(self, n: Node | None) -> list[Stmt]:
        """Statements of a body-ish node (or a single statement node)."""
        if n is None:
            return []
        if n.type not in _CONTAINERS:
            return [self.stmt(n)]
        main, rescues, orelse, ensure, has = self.split(n)
        if has:
            return [Stmt("begin", _line(n), then=main, orelse=orelse, rescues=rescues, ensure=ensure)]
        return main

    def rescue(self, n: Node) -> Rescue:
        ex = n.child_by_field_name("exceptions")
        classes = [self.const_path(c) for c in self.kids(ex)]
        var = n.child_by_field_name("variable")
        vname = None
        if var is not None:
            inner = self.kids(var)
            vname = self.text(inner[0]) if inner else self.text(var)
            self.locals[-1].add(vname)
        return Rescue(classes, vname, self.stmts(n.child_by_field_name("body")), _line(n))

    def stmt(self, n: Node) -> Stmt:
        try:
            return self._stmt(n)
        except RecursionError:
            self.degraded.append(_line(n))
            self.out.errors.append(_line(n))
            return Stmt("expr", _line(n), expr=_other("<too-deep>", _line(n)))

    def _stmt(self, n: Node) -> Stmt:
        t, ln = n.type, _line(n)
        if t == "assignment":
            right = n.child_by_field_name("right")
            expr = self.rhs(right)
            return Stmt("assign", ln, target=self.target(n.child_by_field_name("left")), expr=expr)
        if t == "operator_assignment":
            op = n.child_by_field_name("operator")
            return Stmt("opassign", ln, target=self.target(n.child_by_field_name("left")),
                        expr=self.expr(n.child_by_field_name("right")), op=self.text(op) if op else "")
        if t in ("if", "unless", "elsif"):
            return self.if_stmt(n, t == "unless")
        if t in ("if_modifier", "unless_modifier"):
            body = self.stmts(n.child_by_field_name("body"))       # first: a local assigned in the condition is none here
            return Stmt("if", ln, cond=self.expr(n.child_by_field_name("condition")), then=body,
                        negated=t == "unless_modifier")
        if t == "rescue_modifier":
            body = self.stmts(n.child_by_field_name("body"))
            handler = self.stmts(n.child_by_field_name("handler"))
            return Stmt("begin", ln, then=body, rescues=[Rescue([], None, handler, ln)])
        if t in ("case", "case_match"):
            return self.case_stmt(n)
        if t in ("while", "until", "for"):
            return self.loop_stmt(n)
        if t in ("while_modifier", "until_modifier"):
            node = n.child_by_field_name("body")
            body = self.stmts(node)       # first, as for `if_modifier`
            return Stmt("loop", ln, cond=self.expr(n.child_by_field_name("condition")), then=body,
                        negated=t == "until_modifier", op="do" if node is not None and node.type == "begin" else "")
        if t == "begin":
            main, rescues, orelse, ensure, _ = self.split(n)
            return Stmt("begin", ln, then=main, orelse=orelse, rescues=rescues, ensure=ensure)
        if t in ("return", "break", "next", "yield"):
            return self.jump(n)
        return Stmt("expr", ln, expr=self.expr(n))

    def jump(self, n: Node) -> Stmt:
        ln = _line(n)
        args = [self.expr(c) for a in n.named_children if a.type == "argument_list" for c in self.kids(a)]
        if n.type == "yield":
            return Stmt("yield", ln, expr=Expr("call", ln, name="yield", args=args))
        value = None if not args else args[0] if len(args) == 1 else Expr("array", ln, args=args)
        return Stmt(n.type, ln, expr=value)

    def if_stmt(self, n: Node, negated: bool) -> Stmt:
        alt = n.child_by_field_name("alternative")
        orelse: list[Stmt] = []
        if alt is not None:
            orelse = [self.if_stmt(alt, False)] if alt.type == "elsif" else self.stmts(alt)
        return Stmt("if", _line(n), cond=self.expr(n.child_by_field_name("condition")),
                    then=self.stmts(n.child_by_field_name("consequence")), orelse=orelse, negated=negated)

    def case_stmt(self, n: Node) -> Stmt:
        ln = _line(n)
        subject = n.child_by_field_name("value")
        clauses: list[Stmt] = []
        orelse: list[Stmt] = []
        for c in self.kids(n):
            if c.type == "when":
                pats = [self.expr(p.named_children[0]) if p.named_children else _other("pattern", _line(p))
                        for p in c.children_by_field_name("pattern")]
                clauses.append(Stmt("if", _line(c), cond=Expr("array", _line(c), value="when", args=pats),
                                    then=self.stmts(c.child_by_field_name("body"))))
            elif c.type == "in_clause":
                pat = c.child_by_field_name("pattern")
                self.bind_pattern(pat)
                pats = [self.expr(pat)] if pat is not None else []
                guard = c.child_by_field_name("guard")
                if guard is not None:
                    pats.append(self.expr(guard))
                clauses.append(Stmt("if", _line(c), cond=Expr("array", _line(c), value="in", args=pats),
                                    then=self.stmts(c.child_by_field_name("body"))))
            elif c.type == "else":
                orelse = self.stmts(c)
        return Stmt("case", ln, expr=self.expr(subject) if subject is not None else None,
                    then=clauses, orelse=orelse)

    def loop_stmt(self, n: Node) -> Stmt:
        ln = _line(n)
        if n.type == "for":     # the variable is a local inside the body
            inner = self.kids(n.child_by_field_name("value"))
            cond = self.expr(inner[0]) if inner else None
            target = self.target(n.child_by_field_name("pattern"))
            return Stmt("loop", ln, target=target, cond=cond, then=self.stmts(n.child_by_field_name("body")))
        body = self.stmts(n.child_by_field_name("body"))
        return Stmt("loop", ln, cond=self.expr(n.child_by_field_name("condition")), then=body,
                    negated=n.type == "until")

    # -- assignment targets ----------------------------------------------
    def rhs(self, n: Node | None) -> Expr | None:
        if n is None:
            return None
        if n.type == "right_assignment_list":
            return Expr("array", _line(n), args=[self.expr(c) for c in self.kids(n)])
        return self.expr(n)

    def target(self, n: Node | None) -> Expr | None:
        if n is None:
            return None
        t = n.type
        if t == "identifier":
            self.locals[-1].add(self.text(n))
            return Expr("lvar", _line(n), value=self.text(n))
        if t in ("left_assignment_list", "destructured_left_assignment"):
            return Expr("array", _line(n), args=[self.target(c) for c in self.kids(n)])
        if t == "rest_assignment":
            return _other("rest_assignment", _line(n), [self.target(c) for c in self.kids(n)])
        return self.expr(n)

    # -- expressions -----------------------------------------------------
    def block(self, n: Node, params_node: Node | None = None) -> Block:
        pnode = params_node if params_node is not None else n.child_by_field_name("parameters")
        params = self.params(pnode)
        self.locals.append(set(self.locals[-1]) | self._plain(params))
        try:
            defaults = self.param_defaults(pnode)
            body = self.stmts(n.child_by_field_name("body"))
        finally:
            self.locals.pop()
        return Block(params, body, _line(n), _end_line(n), defaults)

    def interp_inner(self, n: Node) -> Expr:
        k = self.kids(n)
        if not k:
            return Expr("str", _line(n), value="")
        return self.expr(k[0]) if len(k) == 1 else _other("interpolation", _line(n), [self.expr(c) for c in k])

    def text_or_interp(self, children: list[Node], ln: int, strip_nl: bool = False) -> Expr:
        parts: list[Expr] = []
        buf: list[str] = []
        first = True
        for c in children:
            if c.type == "interpolation":
                if buf:
                    parts.append(Expr("str", ln, value="".join(buf)))
                    buf = []
                parts.append(self.interp_inner(c))
            elif c.type in _SKIP:
                continue
            else:
                s = self.text(c)
                if first and strip_nl and s.startswith("\n"):
                    s = s[1:]
                buf.append(s)
            first = False
        if not any(p for p in parts):
            return Expr("str", ln, value="".join(buf))
        if buf:
            parts.append(Expr("str", ln, value="".join(buf)))
        return Expr("interp", ln, parts=parts)

    def key_name(self, k: Node, used: dict) -> str:
        if k.type in ("hash_key_symbol", "simple_symbol"):
            return self.text(k).lstrip(":")
        if k.type == "string":
            e = self.expr(k)
            if e.kind == "str":
                return str(e.value)
        if k.type in ("constant", "scope_resolution"):
            # `mount Sidekiq::Web => "/x"`: keep the constant (leading `::` stripped)
            base = f"<const:{self.text(k).lstrip(':')}>"
        else:
            base = f"<expr:{_line(k)}>"
        name, i = base, 2
        while name in used:
            name, i = f"{base}#{i}", i + 1
        return name

    def pair(self, c: Node, owner: Expr) -> None:
        into = owner.kwargs
        if c.type == "pair":
            k = c.child_by_field_name("key")
            v = c.child_by_field_name("value")
            name = self.key_name(k, into)
            if name.startswith("<expr:"):
                owner.dyn_keys.append(self.expr(k))
            into[name] = self.expr(v) if v is not None else self.ident(self.text(k).rstrip(":"), _line(k))
        else:  # hash_splat_argument inside a hash / call
            name = self.key_name(c, into)
            into[name] = _other("hash_splat", _line(c), [self.expr(x) for x in self.kids(c)])

    def ident(self, name: str, ln: int) -> Expr:
        if name in self.locals[-1]:
            return Expr("lvar", ln, value=name)
        return Expr("call", ln, name=name)

    # -- names that Ruby binds without an assignment statement ------------
    def pattern_names(self, n: Node | None) -> list[str]:
        """Every name a pattern (`in` / `=>` / `in` test) binds: a bare identifier, `*rest` / `**rest`, `pat => name`
        and a `key:` shorthand. A pinned reference (`^x`, `^(expr)`) reads and binds nothing. Anything else in
        the subtree is looked through, so a pattern form that is not listed here still binds its identifiers."""
        out: list[str] = []
        stack = [n] if n is not None else []
        while stack:
            x = stack.pop()
            if x.type in ("variable_reference_pattern", "expression_reference_pattern"):
                continue
            if x.type == "identifier":
                out.append(self.text(x))
                continue
            if x.type == "keyword_pattern" and x.child_by_field_name("value") is None:
                key = x.child_by_field_name("key")
                if key is not None and key.type == "hash_key_symbol":
                    out.append(self.text(key).rstrip(":"))
                continue
            stack.extend(x.named_children)
        return out

    def bind_pattern(self, n: Node | None) -> None:
        for name in self.pattern_names(n):
            self.locals[-1].add(name)

    def bind_captures(self, regex: Node) -> None:
        """`/(?<who>..)/ =~ text` assigns the local `who` (only for a literal regex on the left, without
        interpolation)."""
        if any(c.type == "interpolation" for c in regex.named_children):
            return
        for m in re.finditer(r"\(\?<([A-Za-z_]\w*)>", self.text(regex)):
            self.locals[-1].add(m.group(1))

    def expr(self, n: Node | None) -> Expr:
        if n is None:
            return Expr("nil", 0)
        try:
            return self._expr(n)
        except RecursionError:
            self.degraded.append(_line(n))
            self.out.errors.append(_line(n))
            return _other("<too-deep>", _line(n))

    def _expr(self, n: Node) -> Expr:
        t, ln = n.type, _line(n)
        if t == "identifier":
            return self.ident(self.text(n), ln)
        if t == "string":
            return self.text_or_interp(n.named_children, ln)
        if t == "chained_string":
            es = [self.expr(c) for c in self.kids(n)]
            if all(e.kind == "str" for e in es):
                return Expr("str", ln, value="".join(str(e.value) for e in es))
            return Expr("interp", ln, parts=es)
        if t == "heredoc_beginning":
            body = self.heredocs.get(n.start_byte)
            if body is None:
                return _other("heredoc", ln)
            return self.text_or_interp(body.named_children, ln, strip_nl=True)
        if t == "simple_symbol":
            return Expr("sym", ln, value=self.text(n).lstrip(":"))
        if t == "hash_key_symbol":
            return Expr("sym", ln, value=self.text(n))
        if t == "delimited_symbol":
            e = self.text_or_interp(n.named_children, ln)
            return Expr("sym", ln, value=e.value) if e.kind == "str" else Expr("interp", ln, value="sym", parts=e.parts)
        if t == "integer":
            return Expr("int", ln, value=self.int_value(self.text(n)))
        if t == "float":
            try:
                return Expr("float", ln, value=float(self.text(n).replace("_", "")))
            except ValueError:
                return Expr("float", ln, value=self.text(n))
        if t in ("nil", "true", "false", "self"):
            return Expr(t, ln)
        if t == "regex":
            e = self.text_or_interp(n.named_children, ln)
            flags = re.search(r"[a-z]*$", self.text(n)).group()      # `name` keeps the options
            return Expr("regex", ln, value=e.value if e.kind == "str" else None, parts=e.parts, name=flags)
        if t == "subshell":
            return Expr("call", ln, name="`", args=[self.text_or_interp(n.named_children, ln)])
        if t == "string_array":
            return Expr("array", ln, args=[self.text_or_interp(b.named_children, _line(b)) for b in self.kids(n)])
        if t == "symbol_array":
            return Expr("array", ln, args=[Expr("sym", _line(b), value=self.text(b)) for b in self.kids(n)])
        if t == "array":
            return Expr("array", ln, args=[self.expr(c) for c in self.kids(n)])
        if t == "hash":
            e = Expr("hash", ln)
            for c in self.kids(n):
                self.pair(c, e)
            return e
        if t == "constant":
            return Expr("const", ln, value=self.text(n))
        if t == "scope_resolution":
            sc = n.child_by_field_name("scope")
            if sc is None or sc.type in ("constant", "scope_resolution"):
                return Expr("const", ln, value=self.const_path(n))
            return _other("scope_resolution", ln, [self.expr(sc)])
        if t == "instance_variable":
            return Expr("ivar", ln, value=self.text(n))
        if t == "class_variable":
            return Expr("cvar", ln, value=self.text(n))
        if t == "global_variable":
            return Expr("gvar", ln, value=self.text(n))
        if t == "call":
            return self.call(n)
        if t == "element_reference":
            obj = n.child_by_field_name("object")
            return Expr("call", ln, name="[]", receiver=self.expr(obj),
                        args=[self.expr(c) for c in self.kids(n) if c.id != obj.id])
        if t == "binary":
            op = n.child_by_field_name("operator")
            left = n.child_by_field_name("left")
            if op is not None and self.text(op) == "=~" and left is not None and left.type == "regex":
                self.bind_captures(left)
            return Expr("call", ln, name=self.text(op) if op else "", receiver=self.expr(n.child_by_field_name("left")),
                        args=[self.expr(n.child_by_field_name("right"))])
        if t == "unary":
            op = n.child_by_field_name("operator")
            return Expr("call", ln, name=self.text(op) if op else "", receiver=self.expr(n.child_by_field_name("operand")))
        if t == "lambda":
            blk = n.child_by_field_name("body")
            params = n.child_by_field_name("parameters")
            return Expr("lambda", ln, block=self.block(blk, params) if blk is not None else Block([], [], ln, _end_line(n)))
        if t == "range":
            return Expr("range", ln, value="beginless" if n.child_by_field_name("begin") is None else None,
                        args=[self.expr(c) for c in (n.child_by_field_name("begin"), n.child_by_field_name("end")) if c is not None])
        if t in ("method", "singleton_method"):
            return self.nested_def(n)
        if t == "parenthesized_statements":
            k = self.kids(n)
            if len(k) == 1:
                return self.expr(k[0])
        if t in ("assignment", "operator_assignment"):      # as a value: `if (user = find)`
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                value = self.rhs(right)
                return _other(t, ln, [self.target(left), value])
        if t == "splat_argument":
            return _other("splat", ln, [self.expr(c) for c in self.kids(n)])
        if t in ("match_pattern", "test_pattern"):
            self.bind_pattern(n.child_by_field_name("pattern"))
        if t == "keyword_pattern" and n.child_by_field_name("value") is None:
            key = n.child_by_field_name("key")
            if key is not None and key.type == "hash_key_symbol":
                name = self.text(key).rstrip(":")
                return _other(t, ln, [Expr("sym", ln, value=name), Expr("lvar", ln, value=name)])
        if t == "ERROR":
            self.out.errors.append(ln)
        return _other(t, ln, [self.expr(c) for c in self.kids(n)])

    @staticmethod
    def int_value(t: str):
        s = t.replace("_", "")
        try:
            if len(s) > 1 and s[0] == "0" and s[1:].isdigit():
                return int(s, 8)
            return int(s, 0)
        except ValueError:
            return t

    def nested_def(self, n: Node) -> Expr:
        nm = n.child_by_field_name("name")
        params = n.child_by_field_name("parameters")
        plist = self.params(params)
        self.locals.append(self._plain(plist))
        try:
            defaults = self.param_defaults(params)
            body = self.stmts(n.child_by_field_name("body"))
        finally:
            self.locals.pop()
        return Expr("lambda", _line(n), value="def", name=self.text(nm) if nm else "",
                    block=Block(plist, body, _line(n), _end_line(n), defaults))

    def call(self, n: Node) -> Expr:
        ln = _line(n)
        recv = n.child_by_field_name("receiver")
        meth = n.child_by_field_name("method")
        e = Expr("call", ln, name=self.text(meth) if meth is not None else "call",
                 receiver=self.expr(recv) if recv is not None else None,
                 safe_nav=any(c.type == "&." for c in n.children))
        args = n.child_by_field_name("arguments")
        for c in self.kids(args):
            if c.type in ("pair", "hash_splat_argument"):
                self.pair(c, e)
            elif c.type == "block_argument":
                inner = self.kids(c)
                e.block_pass = self.expr(inner[0]) if inner else None
            else:
                e.args.append(self.expr(c))
        blk = n.child_by_field_name("block")
        if blk is not None:
            e.block = self.block(blk)
        return e

    # -- methods and classes ---------------------------------------------
    def method(self, n: Node, owner: str, singleton: bool, vis: str) -> MethodIR:
        nm = n.child_by_field_name("name")
        pnode = n.child_by_field_name("parameters")
        plist = self.params(pnode)
        self.locals.append(self._plain(plist))
        try:
            defaults = self.param_defaults(pnode)
            body = self.stmts(n.child_by_field_name("body"))
        finally:
            self.locals.pop()
        partial = n.has_error or any(_line(n) <= d <= _end_line(n) for d in self.degraded)
        return MethodIR(owner=owner, name=self.text(nm) if nm else "", singleton=singleton or n.type == "singleton_method",
                        params=plist, body=body, file=self.rel, line=_line(n), end_line=_end_line(n),
                        visibility=vis, partial=partial, defaults=defaults)

    def walk_top(self, children: list[Node], prefix: str) -> None:
        for c in children:
            t = c.type
            if t in _SKIP:
                continue
            if t in ("class", "module"):
                self.klass(c, prefix)
            elif t in ("method", "singleton_method"):
                self.out.top_methods.append(self.method(c, "", False, "public"))
            elif t == "ERROR":
                self.salvage(c, prefix)
            else:
                self.out.top.append(self.stmt(c))

    def salvage(self, n: Node, prefix: str, cls: ClassIR | None = None, vis: list[str] | None = None,
                singleton: bool = False) -> None:
        """ERROR node: tree-sitter leaves a flat token stream. Recover
        `class X < Y` / `module X` / `def name` headers, balanced by `end`
        tokens, as best-effort partial ClassIR / MethodIR; real sub-nodes
        (complete methods, classes, statements) are lowered normally."""
        self.out.errors.append(_line(n))
        items = list(n.children)
        stack: list[tuple[str, object]] = []
        vis = vis if vis is not None else ["public"]

        def cur() -> ClassIR | None:
            return next((o for k, o in reversed(stack) if k == "class"), cls)

        def close(tok: Node) -> None:
            if stack:
                kind, obj = stack.pop()
                if obj is None:
                    return
                obj.end_line = _line(tok) if kind == "def" else _end_line(tok)

        def emit(st: Stmt) -> None:
            (cur().body if cur() else self.out.top).append(st)

        i = 0
        while i < len(items):
            c = items[i]
            t = c.type
            i += 1
            nxt = items[i] if i < len(items) else None
            if t in _SKIP or c.is_extra:
                continue
            owner = cur().name if cur() else prefix
            holder = cur().methods if cur() else self.out.top_methods
            sing = singleton or any(k == "sing" for k, _ in stack)
            if not c.is_named and t == "class" and nxt is not None and nxt.type == "<<":
                stack.append(("sing", None))
                i += 2
            elif not c.is_named and t in ("class", "module") and nxt is not None and nxt.type in ("constant", "scope_resolution"):
                sup = items[i + 1] if i + 1 < len(items) and items[i + 1].type == "superclass" else None
                stack.append(("class", self.new_class(c, t, nxt, sup, owner, partial=True,
                                                          nesting=self.cref + [o.name for k, o in stack if k == "class"])))
                vis[0] = "public"
                i += 1 if sup is None else 2
            elif not c.is_named and t == "def" and nxt is not None:
                single = nxt.type == "self" and i + 2 < len(items) and items[i + 1].type == "."
                name_node = items[i + 2] if single else nxt
                if name_node.type in ("identifier", "constant"):
                    m = MethodIR(owner=owner, name=self.text(name_node), singleton=single or sing, params=[], body=[],
                                 file=self.rel, line=_line(c), end_line=_line(c), visibility=vis[0], partial=True)
                    holder.append(m)
                    stack.append(("def", m))
                    i += 3 if single else 1
            elif self.text(c) == "end" and t in ("identifier", "end"):
                close(c)
            elif t in ("method", "singleton_method"):
                holder.append(self.method(c, owner, sing, vis[0]))
            elif t in ("class", "module") and c.is_named:
                self.klass(c, owner)
            elif t == "call" and c.child_by_field_name("method") is not None and self.text(c.child_by_field_name("method")) == "end":
                close(c.child_by_field_name("method"))
                a = c.child_by_field_name("arguments")
                items[i:i] = a.children if a is not None else []
            elif (stack and stack[-1][0] == "def") or not c.is_named:
                continue  # garbage inside an unparsable def, or punctuation
            elif t == "identifier" and self.text(c) in _VIS:
                vis[0] = self.text(c)
            elif t == "identifier":
                args = []
                while i < len(items) and items[i].is_named and items[i].type != "identifier" and _line(items[i]) == _line(c):
                    args.append(self.expr(items[i]))
                    i += 1
                emit(Stmt("expr", _line(c), expr=Expr("call", _line(c), name=self.text(c), args=args)))
            elif t == "call" and c.child_by_field_name("receiver") is None and cur() and \
                    self.class_call(cur(), c, vis, False, False):
                continue
            else:
                emit(self.stmt(c))
        for kind, obj in stack:
            if kind == "class":
                obj.end_line = max(obj.end_line, _end_line(n))

    def new_class(self, n: Node, kind: str, name_node: Node, sup: Node | None, prefix: str,
                  partial: bool = False, nesting: list[str] | None = None) -> ClassIR:
        raw = "".join(self.text(name_node).split())
        scopes = list(self.cref) if nesting is None else nesting
        name = raw[2:] if raw.startswith("::") else _compact_name(raw, prefix, scopes)
        superclass = None
        if sup is not None:
            sk = self.kids(sup)
            superclass = self.const_path(sk[0]) if sk else None
        cls = ClassIR(name=name, kind=kind, superclass=superclass, file=self.rel, line=_line(n), end_line=_end_line(n), partial=partial,
                       nesting=list(scopes))
        self.out.classes.append(cls)
        return cls

    def klass(self, n: Node, prefix: str) -> None:
        cls = self.new_class(n, n.type, n.child_by_field_name("name"), n.child_by_field_name("superclass"), prefix)
        self.locals.append(set())
        self.cref.append(cls.name)
        try:
            self.walk_class(cls, self.kids(n.child_by_field_name("body")), False)
        finally:
            self.cref.pop()
            self.locals.pop()

    def is_concern_extend(self, c: Node) -> bool:
        if c.type != "call" or c.child_by_field_name("receiver") is not None:
            return False
        m = c.child_by_field_name("method")
        if m is None or self.text(m) != "extend":
            return False
        return any(self.const_path(a).endswith("Concern") for a in self.kids(c.child_by_field_name("arguments")))

    def walk_class(self, cls: ClassIR, children: list[Node], singleton: bool) -> None:
        vis = [_VIS[0]]
        concern = cls.kind == "module" and any(self.is_concern_extend(c) for c in children)
        for c in children:
            t = c.type
            if t in _SKIP:
                continue
            if t in ("method", "singleton_method"):
                cls.methods.append(self.method(c, cls.name, singleton, vis[0]))
            elif t == "singleton_class":
                self.walk_class(cls, self.kids(c.child_by_field_name("body")), True)
            elif t in ("class", "module"):
                self.klass(c, cls.name)
            elif t == "ERROR":
                self.salvage(c, cls.name, cls, vis, singleton)
            elif t == "identifier" and self.text(c) in _VIS:
                vis[0] = self.text(c)
            elif t == "call" and c.child_by_field_name("receiver") is None and self.class_call(cls, c, vis, singleton, concern):
                continue
            else:
                cls.body.append(self.stmt(c))

    def class_call(self, cls: ClassIR, c: Node, vis: list[str], singleton: bool, concern: bool) -> bool:
        """Handle class-level macro calls. True when fully consumed."""
        name = self.text(c.child_by_field_name("method"))
        args = self.kids(c.child_by_field_name("arguments"))
        blk = c.child_by_field_name("block")
        if name in ("include", "extend", "prepend"):
            tgt = {"include": cls.includes, "extend": cls.extends, "prepend": cls.prepends}[name]
            # `include A, B` processes its arguments right to left (B first), so the list is kept in
            # processing order: a later entry sits earlier in the ancestors.
            tgt.extend(reversed([self.const_path(a) for a in args if a.type in ("constant", "scope_resolution")]))
            return False  # also kept in body
        if concern and blk is not None and name == "included":
            cls.concern_included = self.stmts(blk.child_by_field_name("body"))
            return True
        if concern and blk is not None and name == "class_methods":
            for d in self.kids(blk.child_by_field_name("body")):
                if d.type in ("method", "singleton_method"):
                    cls.concern_class_methods.append(self.method(d, cls.name, True, "public"))
            return True
        new_vis = _CLASS_VIS.get(name, name if name in _VIS else None)
        if new_vis is None:
            return False
        only_singleton = name in _CLASS_VIS
        if not args:
            if not only_singleton:
                vis[0] = new_vis
                return True
            return False
        if all(a.type in ("method", "singleton_method") for a in args):
            for a in args:
                cls.methods.append(self.method(a, cls.name, singleton or only_singleton, new_vis))
            return True
        names = []
        dynamic = False
        for a in args:
            if a.type == "simple_symbol":
                names.append(self.text(a).lstrip(":"))
            elif a.type == "string" and self.expr(a).kind == "str":
                names.append(str(self.expr(a).value))
            else:
                dynamic = True
        for m in cls.methods:
            if m.name in names and (m.singleton or not only_singleton):
                m.visibility = new_vis
        if dynamic:
            # `private *NAMES` / `private attr_name`: any earlier method may be
            # affected, so its visibility is unknown rather than silently public
            for m in cls.methods:
                if m.visibility == "public" and (m.singleton or not only_singleton):
                    m.visibility = "unknown"
            return False
        return True


def parse_source(src: str, rel: str = "<mem>") -> FileIR:
    data = src.encode("utf-8", errors="ignore")
    tree = _PARSER.parse(data)
    lw = _Lowerer(data, rel)
    root = tree.root_node
    lw.pair_heredocs(root)
    lw.scan_errors(root)
    if root.type == "ERROR":
        lw.salvage(root, "")
    else:
        lw.walk_top(lw.kids(root), "")
    lw.out.errors = sorted(set(lw.out.errors))
    lw.out.partial_regions = sorted(set(lw.out.partial_regions))
    def _mark(m: MethodIR) -> None:
        if any(a <= m.end_line and m.line <= b for a, b in lw.out.partial_regions):
            m.partial = True

    for cls in lw.out.classes:
        if any(a <= cls.end_line and cls.line <= b for a, b in lw.out.partial_regions):
            cls.partial = True
        for m in cls.methods + cls.concern_class_methods:
            _mark(m)
    for m in lw.out.top_methods:
        _mark(m)
    return lw.out


def without_comment(code: str) -> str:
    """A fragment of Ruby without a comment on its last line, which would swallow what is written after it."""
    if "#" not in code:
        return code
    data = code.encode("utf-8", errors="ignore")
    end = data.rstrip()
    stack = [_PARSER.parse(data).root_node]
    while stack:
        n = stack.pop()
        if n.type == "comment" and n.end_byte >= len(end):
            return data[:n.start_byte].decode("utf-8", errors="ignore")
        stack += n.children
    return code


def parse_file(root: Path, path: Path) -> FileIR:
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    return parse_source(read_text_safe(path), rel)
