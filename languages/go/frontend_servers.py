"""net/http server handling for the degraded Go front end: ``http.ListenAndServe``
and friends, and ``(*http.Server)`` methods whose handler is the server's
``Handler``. Mixed into ``frontend_ts._Scan``; relies on its reference helpers."""
from __future__ import annotations

from tree_sitter import Node

from languages.go.frontend_common import _line, _t, _walk


def _unparen(node: Node | None) -> Node | None:
    while node is not None and node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


class ServerOps:
    def _on_serve(self, n: Node, handler: Node | None, ctx, extra_cond: bool = False) -> None:
        """A served handler: wrappers around a router become a root wrapper of it (an empty
        one when the router is served bare). No handler node at all (an http.Server whose
        Handler is unset) or a nil one is the default mux served bare; it is the router the
        package-level HandleFunc routes use."""
        if handler is None:
            terminal, wrappers = None, []
        else:
            terminal, wrappers, _ = self._unwrap(handler, ctx)
        cond = extra_cond or any(self._ambig_key(w, ctx) in self.ambig for w in wrappers)
        refs = self._wrapper_refs(wrappers, ctx, "net_http")
        rid = (self._resolve_router(terminal, ctx)
               if terminal is not None and terminal.type in ("identifier", "selector_expression") else None)
        if rid is None and (terminal is None or _t(terminal) == "nil"):
            rid = self._default_mux_id(ctx, n)
        # a serve call without a wrapper is recorded too (empty middleware list): a router
        # served both bare and wrapped is not protected by the wrapper alone
        if rid:
            self.wrappers.append({"router": rid, "middleware": refs,
                                  "conditional": cond or self._conditional(n, ctx),
                                  "file": ctx.f.rel, "line": _line(n)})

    # -- definitions of a local name --------------------------------------------
    @staticmethod
    def _defs(name: str, ctx) -> list[Node | None]:
        """Every definition of ``name`` in the function: its value node when it is a
        plain one-to-one assignment, else None (parameter, tuple, range, ...)."""
        out: list[Node | None] = []
        for n in _walk(ctx.node):
            t = n.type
            if t == "parameter_declaration":
                if name in [_t(c) for c in n.children_by_field_name("name")]:
                    out.append(None)
            elif t in ("short_var_declaration", "assignment_statement"):
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is None:
                    continue
                ls = list(left.named_children)
                rs = list(right.named_children) if right is not None else []
                plain = len(ls) == len(rs) and (t == "short_var_declaration"
                                                or _t(n.child_by_field_name("operator")) == "=")
                out.extend(rs[i] if plain else None for i, x in enumerate(ls)
                           if x.type == "identifier" and _t(x) == name)
            elif t == "var_spec":
                names = n.children_by_field_name("name")
                value = n.child_by_field_name("value")
                vs = list(value.named_children) if value is not None else []
                out.extend(vs[i] if len(vs) == len(names) else None for i, x in enumerate(names)
                           if _t(x) == name)
            elif t == "range_clause":
                left = n.child_by_field_name("left")
                if left is not None and name in [_t(c) for c in left.named_children]:
                    out.append(None)
        return out

    def _single_def(self, ident: Node, ctx) -> Node | None:
        defs = self._defs(_t(ident), ctx)
        return defs[0] if len(defs) == 1 else None

    # -- http.Server values --------------------------------------------------------
    def _is_http_server_type(self, type_text: str, imports: dict[str, str]) -> bool:
        alias, _, name = type_text.strip().lstrip("*").partition(".")
        return (name == "Server" and alias in imports
                and self.tables.framework_for_import(imports[alias]) == "net_http")

    def _server_literal(self, e: Node | None, ctx, depth: int = 0) -> Node | None:
        """The ``http.Server{...}`` composite literal a value is built from."""
        e = _unparen(e)
        if e is None or depth > 4:
            return None
        if e.type == "unary_expression" and _t(e.child_by_field_name("operator")) == "&":
            return self._server_literal(e.child_by_field_name("operand"), ctx, depth + 1)
        if e.type == "composite_literal":
            ty = e.child_by_field_name("type")
            return e if ty is not None and self._is_http_server_type(_t(ty), ctx.f.imports) else None
        if e.type == "identifier":
            return self._server_literal(self._single_def(e, ctx), ctx, depth + 1)
        return None

    def _declared_type(self, op: Node, ctx) -> str | None:
        """Declared type text of a parameter, ``var`` or receiver field, or of the
        result of a local function a variable is assigned from."""
        if op.type == "selector_expression" and ctx.recv:
            base = op.child_by_field_name("operand")
            if base is not None and _t(base) == ctx.recv[0]:
                return self.tbl.fields.get((ctx.f.pkg, ctx.recv[1]), {}).get(
                    _t(op.child_by_field_name("field")))
            return None
        if op.type != "identifier":
            return None
        name = _t(op)
        for n in _walk(ctx.node):
            if n.type in ("parameter_declaration", "var_spec") and \
                    name in [_t(c) for c in n.children_by_field_name("name")]:
                ty = n.child_by_field_name("type")
                if ty is not None:
                    return _t(ty)
        value = self._single_def(op, ctx)
        if value is not None and value.type == "call_expression":
            func = value.child_by_field_name("function")
            fid = self._resolve_fn(func, ctx) if func is not None else None
            res = self.tbl.nodes[fid][0].child_by_field_name("result") if fid else None
            if res is not None and res.type != "parameter_list":
                return _t(res)
        return None

    def _is_http_server(self, op: Node, ctx) -> bool:
        op = _unparen(op)
        if op is None:
            return False
        if self._server_literal(op, ctx) is not None:
            return True
        ty = self._declared_type(op, ctx)
        return ty is not None and self._is_http_server_type(ty, ctx.f.imports)

    def _server_handlers(self, op: Node, ctx) -> tuple[list[tuple[Node, bool]], bool]:
        """Values the server's Handler gets: the keyed field of its literal and every
        ``srv.Handler = h`` in the function, each with whether it sits in a branch.
        The flag is False when the server is not built in this function. A ``None`` handler
        stands for the default mux served bare (Handler never set on some path)."""
        out: list[tuple[Node | None, bool]] = []
        lit = self._server_literal(op, ctx)
        keyed = False
        if lit is not None:
            body = next((c for c in lit.named_children if c.type == "literal_value"), None)
            for el in (body.named_children if body is not None else []):
                parts = [c for c in el.named_children if c.type == "literal_element"]
                if el.type == "keyed_element" and len(parts) == 2 and _t(parts[0]) == "Handler" \
                        and parts[1].named_children:
                    keyed = True
                    out.append((parts[1].named_children[0], self._conditional(lit, ctx)))
        ident = _unparen(op)
        if ident is not None and ident.type == "identifier":
            target = _t(ident) + ".Handler"
            for n in _walk(ctx.node):
                if n.type != "assignment_statement":
                    continue
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                ls = list(left.named_children) if left is not None else []
                rs = list(right.named_children) if right is not None else []
                if len(ls) == len(rs):
                    out.extend((r, self._conditional(n, ctx)) for l, r in zip(ls, rs) if _t(l) == target)
        if lit is not None and not keyed and all(c for _, c in out):
            # Handler unset in the literal and every assignment conditional: on some path the
            # server serves the default mux bare (None marks that serve)
            out.append((None, False))
        return out, lit is not None

    def _on_server_method(self, n: Node, op: Node | None, name: str, ctx) -> bool:
        """``srv.ListenAndServe()`` and the other serve methods of an http.Server."""
        if op is None or name not in self.tables.frameworks["net_http"]["serve_functions"] \
                or not self._is_http_server(op, ctx):
            return False
        handlers, known = self._server_handlers(op, ctx)
        if not known:
            self.notes.append(f"server handler not followed at {ctx.f.rel}:{_line(n)}")
            return True
        for h, cond in handlers:
            self._on_serve(n, h, ctx, cond or len(handlers) > 1)
        return True
