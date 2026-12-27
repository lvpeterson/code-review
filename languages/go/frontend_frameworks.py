"""Framework knowledge for the degraded Go front end: router origins by type
and constructor, plus the per-framework extraction steps (echo, chi,
gorilla/mux, fiber, gRPC) that ``_Scan`` mixes in."""
from __future__ import annotations

import re

from tree_sitter import Node

from languages.go.frontend_common import _assign_pairs, _bare, _line, _root, _str, _t, _walk
from languages.go.tables import load_tables

_SUPPORTED = ("net_http", "gin", "echo", "chi", "gorilla_mux", "fiber", "grpc")
# router type name -> router kind, per framework (types not listed are not routers)
_TYPE_KINDS = {
    "net_http": {"ServeMux": "mux"},
    "gin": {"Engine": "engine", "RouterGroup": "group", "IRouter": "group", "IRoutes": "group"},
    "echo": {"Echo": "app", "Group": "group"},
    "chi": {"Mux": "mux", "Router": "mux", "Routes": "mux"},
    "gorilla_mux": {"Router": "mux"},
    "fiber": {"App": "app", "Router": "group", "Group": "group"},
    "grpc": {"Server": "grpc_server", "ServiceRegistrar": "grpc_server"},
}
# group-like methods that return a router sharing the receiver's registrations
_GROUP_KINDS = ("group", "inline_group", "subrouter_fn", "with")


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
    kind = _TYPE_KINDS.get(fw, {}).get(name)
    return (fw, kind) if kind else None


def _value_origin(value: Node, scope: Node, imports: dict[str, str], depth: int, memo: dict | None = None,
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
            root = op
            while root is not None and root.type == "call_expression":
                rf = root.child_by_field_name("function")
                root = rf.child_by_field_name("operand") if rf is not None and rf.type == "selector_expression" else None
            base = _router_origin(_t(root), scope, imports, depth=depth + 1, memo=memo) if root is not None else None
            if base:
                spec = tables.frameworks[base[0]]
                if spec["group_methods"].get(fld, {}).get("kind") in _GROUP_KINDS:
                    return base[0], "group"
                if base[0] == "gorilla_mux" and fld == "Subrouter":
                    return base[0], "subrouter"
    elif value.type == "identifier":
        return _router_origin(_t(value), scope, imports, depth=depth + 1, memo=memo)
    return None


def _router_origin(ident: str, fn_node: Node, imports: dict[str, str],
                   fields: dict | None = None, recv: tuple[str, str] | None = None,
                   depth: int = 0, memo: dict | None = None) -> tuple[str, str] | None:
    """(framework, kind) of ``ident`` by following ``:=`` / ``=`` / ``var`` in the
    same function (or file-level vars) to a catalog constructor or Group-like
    call, or a parameter / field typed with a catalog router type."""
    if depth > 4:
        return None
    # many c := c.Copy() in one file ask the same question again and again; the memo lives for one lookup
    memo = {} if memo is None else memo
    key = (ident, fn_node.id, depth)
    if key not in memo:
        memo[key] = _router_origin_of(ident, fn_node, imports, depth, memo)
    if memo[key]:
        return memo[key]
    if fields and recv and ident.startswith(recv[0] + "."):
        ty = fields.get((recv[1], ident.split(".", 1)[1]))
        if ty:
            return _type_origin(ty, imports)
    return None


def _router_origin_of(ident: str, fn_node: Node, imports: dict[str, str], depth: int,
                      memo: dict) -> tuple[str, str] | None:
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
                    o = _value_origin(value, scope, imports, depth, memo)
                    if o:
                        return o
    return None


# --------------------------------------------------------------------------
# per-framework extraction steps (mixed into frontend_ts._Scan)

_REGISTER_RE = re.compile(r"^Register(\w+)Server$")
_SERVICE_DESC_RE = re.compile(r"^(\w+)_ServiceDesc$")
# server-side stream parameter types: grpc.ServerStream, generated pb.Svc_MethodServer and the
# generic grpc.ServerStreamingServer / ClientStreamingServer / BidiStreamingServer
_STREAM_TYPE_RE = re.compile(r"(?:^|\.)(?:ServerStream|\w+_\w+Server|(?:Server|Client|Bidi)StreamingServer)(?:\[|$)")
_PLAIN_TYPE_RE = re.compile(r"^[A-Za-z_]\w*$")
_LITERAL_PARENTS = ("inline_group", "subrouter_fn")


def _plain_type(text: str) -> str | None:
    t = text.strip().lstrip("*&")
    return t if _PLAIN_TYPE_RE.match(t) else None


class FrameworkOps:
    """Methods of the scan that encode framework semantics. They rely on the
    scan's router table and reference helpers (``_new_router``, ``_mw_ref``,
    ``_register`` ...), so this class is only usable as a mixin of ``_Scan``."""

    # -- inline sub-routers: chi Route/Group, fiber Route ---------------------
    @staticmethod
    def _lit_params(lit: Node) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        params = lit.child_by_field_name("parameters")
        for d in (params.named_children if params is not None else []):
            if d.type == "parameter_declaration":
                ty = _t(d.child_by_field_name("type"))
                out.extend((_t(nm), ty) for nm in d.children_by_field_name("name"))
        return out

    def _shadow(self, node: Node, name: str, ctx) -> tuple[str | None] | None:
        """If an enclosing func literal declares ``name`` as a parameter: ``(rid,)``
        with the router it stands for (rid None when not a router); else None."""
        p = node.parent
        while p is not None and p.id != ctx.node.id:
            if p.type == "func_literal":
                for pname, ptype in self._lit_params(p):
                    if pname != name:
                        continue
                    key = (p.id, name)
                    if key not in ctx.lit_env:
                        o = _type_origin(ptype, ctx.f.imports)
                        ctx.lit_env[key] = (self._new_router(ctx, o[0], o[1], None, "", [], False, node, ctx.fid)
                                            if o else None)
                    return (ctx.lit_env[key],)
            p = p.parent
        return None

    def _bind_literal(self, lit: Node, rid: str, ctx) -> None:
        params = self._lit_params(lit)
        if params:
            ctx.lit_env[(lit.id, params[0][0])] = rid
            ctx.inline_lits.add(lit.id)

    def _derived_router(self, base: str, gspec: dict, node: Node, args: list[Node], ctx) -> str | None:
        """Router returned by a group-like call on ``base`` (see ``_GROUP_KINDS``)."""
        kind = gspec["kind"]
        b = self._router(base)
        fw = b["framework"]
        inherited = self.with_mw.get(base, [])
        lit_fn = None
        if kind in _LITERAL_PARENTS:
            lit_fn = next((a for a in args if a.type == "func_literal"), None)
            if lit_fn is None:
                fn_arg = args[0 if gspec["prefix_arg"] is None else gspec["prefix_arg"] + 1:][:1]
                if fn_arg and fn_arg[0].type in ("identifier", "selector_expression"):
                    self.notes.append(f"sub-router function {_bare(fn_arg[0])} not followed at "
                                      f"{ctx.f.rel}:{_line(node)}")
                return None
        pa = gspec["prefix_arg"]
        prefix = _str(args[pa]) if pa is not None and len(args) > pa else None
        if kind == "inline_group":
            prefix = ""
        mwf = gspec["middleware_from"]
        refs = [self._mw_ref(a, ctx, fw) for a in args[mwf:]] if mwf is not None else []
        if kind == "with":
            # route registrations on the returned router carry these as route-level middleware
            rid = self._new_router(ctx, fw, "group", base, "", list(inherited), b["complete"], node,
                                   self.scope.get(base))
            self.with_mw[rid] = inherited + refs
            return rid
        rid = self._new_router(ctx, fw, "subrouter" if kind == "subrouter_fn" else "group", base,
                               prefix or "", list(inherited) + refs, b["complete"] and prefix is not None,
                               node, self.scope.get(base))
        if lit_fn is not None:
            self._bind_literal(lit_fn, rid, ctx)
        return rid

    # -- mounts: chi / fiber ----------------------------------------------------
    def _mount(self, n: Node, args: list[Node], rid: str, mspec: dict, ctx) -> None:
        pa = mspec["prefix_arg"]
        if pa is None or len(args) <= pa + 1:
            return
        prefix = _str(args[pa])
        terminal, wrappers, _ = self._unwrap(args[pa + 1], ctx)
        child = None
        if terminal.type in ("identifier", "selector_expression", "call_expression", "parenthesized_expression"):
            child = self._resolve_router(terminal, ctx)
        if not child or child == rid:
            self.notes.append(f"{ctx.f.rel}:{_line(n)}: mounted handler at "
                              f"{prefix if prefix is not None else '<dynamic>'} is not a known router")
            return
        parent = self._router(rid)
        c = self._router(child)
        c["complete"] = c["complete"] and c["parent"] is None and parent["complete"] and prefix is not None
        c["parent"], c["prefix"] = rid, prefix or ""
        c["middleware"] = self._merge_mw(self._wrapper_refs(wrappers, ctx, parent["framework"]),
                                         self.with_mw.get(rid, []), c["middleware"])

    # -- gorilla/mux route chains -------------------------------------------------
    def _chain(self, node: Node) -> tuple[Node, list[Node]]:
        """(root node, chain calls innermost first) of ``root.A(..).B(..)`` where A, B
        are matcher or terminal methods of a gorilla route."""
        names = set(self.tables.frameworks["gorilla_mux"]["route_chain_methods"])
        chain: list[Node] = []
        cur = node
        while cur is not None and cur.type == "call_expression":
            f = cur.child_by_field_name("function")
            if f is None or f.type != "selector_expression" or _t(f.child_by_field_name("field")) not in names:
                break
            chain.append(cur)
            cur = f.child_by_field_name("operand")
        chain.reverse()
        return cur, chain

    @staticmethod
    def _chain_name(call: Node) -> str:
        return _t(call.child_by_field_name("function").child_by_field_name("field"))

    def _gorilla_subrouter(self, node: Node, ctx) -> str | None:
        root, chain = self._chain(node)
        if not chain or chain[-1].id != node.id:
            return None
        base = self._resolve_router(root, ctx)
        if base is None or self._router(base)["framework"] != "gorilla_mux":
            return None
        prefixes: list[str] = []
        known = True
        for c in chain[:-1]:
            nm, a = self._chain_name(c), self._args(c)
            if nm == "PathPrefix":
                lit = _str(a[0]) if a else None
                if lit is None:
                    known = False
                else:
                    prefixes.append(lit)
            elif nm == "Path":
                known = False
        b = self._router(base)
        return self._new_router(ctx, "gorilla_mux", "subrouter", base, prefixes[0] if prefixes else "",
                                list(self.with_mw.get(base, [])),
                                b["complete"] and known and len(prefixes) <= 1, node, self.scope.get(base))

    def _gorilla_chain_call(self, n: Node, ctx) -> bool:
        """Handle the outermost call of a gorilla matcher/terminal chain. True when the
        chain was recognised (its inner calls are then skipped)."""
        root, chain = self._chain(n)
        if not chain or chain[-1].id != n.id:
            return False
        spec = self.tables.frameworks["gorilla_mux"]
        names = [self._chain_name(c) for c in chain]
        if root.type == "call_expression":
            rf = root.child_by_field_name("function")
            verb = (spec["verbs"].get(_t(rf.child_by_field_name("field")))
                    if rf is not None and rf.type == "selector_expression" else None)
            rid = self._resolve_router(rf.child_by_field_name("operand"), ctx) if verb is not None else None
            if rid is None or self._router(rid)["framework"] != "gorilla_mux":
                return False
            ctx.done.update(c.id for c in chain)
            ctx.done.add(root.id)
            route = self._register(root, self._args(root), rid, verb, ctx)
            for c, nm in zip(chain, names):
                if nm == "Methods" and route is not None:
                    route["methods"] = self._literal_methods(self._args(c))
            return True
        rid = self._resolve_router(root, ctx)
        if rid is None or self._router(rid)["framework"] != "gorilla_mux":
            return False
        ctx.done.update(c.id for c in chain)
        if "Subrouter" in names:
            self._expr_router(n, ctx)
            return True
        path_node = prefix_node = handler = None
        methods = None
        for c, nm in zip(chain, names):
            a = self._args(c)
            if nm == "Path" and a:
                path_node = a[0]
            elif nm == "PathPrefix" and a:
                prefix_node = a[0]
            elif nm == "Methods":
                methods = self._literal_methods(a)
            elif nm in ("Handler", "HandlerFunc") and a:
                handler = a[0]
        if handler is None:
            return True
        lit_p, lit_pp = _str(path_node), _str(prefix_node)
        path = None
        if path_node is not None and prefix_node is not None and lit_p is not None and lit_pp is not None:
            path, anchor = lit_pp + lit_p, path_node
        else:
            anchor = path_node if path_node is not None else prefix_node
        if anchor is None:
            self.notes.append(f"{ctx.f.rel}:{_line(n)}: gorilla route without a path matcher")
            return True
        verb = {"methods": methods, "path_arg": 0, "method_arg": None}
        self._register(n, [anchor, handler], rid, verb, ctx, path=path)
        return True

    def _literal_methods(self, args: list[Node]) -> list[str] | None:
        ms = [self._method_name(a) for a in args]
        return ms if ms and None not in ms else None

    # -- gRPC -----------------------------------------------------------------------
    def _grpc_options(self, node: Node, rid: str, args: list[Node], ctx) -> None:
        """Interceptor options of a ``grpc.NewServer`` call become one RootWrapper; any
        option that is not a recognisable ``grpc.X(...)`` call leaves the server incomplete."""
        opts = self.tables.frameworks["grpc"]["interceptor_options"]
        refs: list[dict] = []
        kinds: set[str] = set()
        complete = True
        for a in args:
            f = a.child_by_field_name("function") if a.type == "call_expression" else None
            o = f.child_by_field_name("operand") if f is not None and f.type == "selector_expression" else None
            if o is None or o.type != "identifier" or _t(o) not in ctx.f.imports \
                    or self.tables.framework_for_import(ctx.f.imports[_t(o)]) != "grpc":
                complete = False
                continue
            if _bare(f) in opts:
                kinds.add(opts[_bare(f)])
                for ia in self._args(a):
                    if ia.type == "variadic_argument":
                        complete = False
                    else:
                        refs.append(self._mw_ref(ia, ctx, "grpc"))
        self._router(rid)["complete"] = complete
        if refs:
            wrapper = {"router": rid, "middleware": refs,
                       "conditional": self._conditional(node, ctx),
                       "file": ctx.f.rel, "line": _line(node)}
            self.wrappers.append(wrapper)
            self.grpc_cover[rid] = (kinds, wrapper)

    def _impl_type(self, node: Node | None, ctx, depth: int = 0) -> str | None:
        """Name of the same-package type a registered gRPC implementation expression has."""
        if node is None or depth > 4:
            return None
        t = node.type
        if t == "parenthesized_expression" and node.named_children:
            return self._impl_type(node.named_children[0], ctx, depth + 1)
        if t == "unary_expression":
            return self._impl_type(node.child_by_field_name("operand"), ctx, depth + 1)
        if t == "composite_literal":
            return _plain_type(_t(node.child_by_field_name("type")))
        if t == "call_expression":
            f = node.child_by_field_name("function")
            a = self._args(node)
            if f is not None and f.type == "identifier" and _t(f) == "new" and a:
                return _plain_type(_t(a[0]))
            fid = self._resolve_fn(f, ctx) if f is not None else None
            res = self.tbl.nodes[fid][0].child_by_field_name("result") if fid else None
            if res is not None and res.type == "parameter_list":
                first = next((c for c in res.named_children if c.type == "parameter_declaration"), None)
                res = first.child_by_field_name("type") if first is not None else None
            return _plain_type(_t(res)) if res is not None else None
        if t == "identifier":
            name = _t(node)
            for n in _walk(ctx.node):
                if n.type == "parameter_declaration" and name in [_t(c) for c in n.children_by_field_name("name")]:
                    return _plain_type(_t(n.child_by_field_name("type")))
                if n.type == "var_spec" and name in [_t(c) for c in n.children_by_field_name("name")]:
                    ty = n.child_by_field_name("type")
                    if ty is not None:
                        return _plain_type(_t(ty))
                for nm, value in _assign_pairs(n):
                    if nm == name:
                        r = self._impl_type(value, ctx, depth + 1)
                        if r:
                            return r
        return None

    def _grpc_service(self, n: Node, rid: str, alias: str, svc: str, impl: Node, ctx) -> None:
        tname = self._impl_type(impl, ctx)
        line = f"{ctx.f.rel}:{_line(n)}"
        if not tname:
            self.notes.append(f"{line}: grpc service {svc} implementation type not resolved")
            return
        prefix = f"{ctx.f.pkg}.({tname})."
        fids = sorted((fid for fid, fn in self.tbl.functions.items()
                       if fid.startswith(prefix) and fn["name"][:1].isupper()),
                      key=lambda x: (self.tbl.functions[x]["file"], self.tbl.functions[x]["start_line"]))
        if not fids:
            self.notes.append(f"{line}: grpc service {svc} has no methods on {tname}")
            return
        for fid in fids:
            name = self.tbl.functions[fid]["name"]
            self.grpc_kinds.setdefault(rid, set()).add(self._rpc_kind(self.tbl.nodes[fid][0]))
            self._emit(n, rid, None, f"/{alias}.{svc}/{name}", fid, name, self.tbl.nodes[fid][0], [], ctx)

    @staticmethod
    def _rpc_kind(decl: Node) -> str:
        """"stream" when a parameter is a server stream, "unary" for (ctx context.Context, req)
        with two results, otherwise "unknown" (never covered by any interceptor)."""
        def count(lst: Node | None) -> int:
            if lst is None:
                return 0
            if lst.type != "parameter_list":
                return 1
            return sum(max(1, len(d.children_by_field_name("name"))) for d in lst.named_children
                       if d.type in ("parameter_declaration", "variadic_parameter_declaration"))
        params = decl.child_by_field_name("parameters")
        decls = [d for d in (params.named_children if params is not None else [])
                 if d.type == "parameter_declaration"]
        if any(_STREAM_TYPE_RE.search(_t(d.child_by_field_name("type")).lstrip("*")) for d in decls):
            return "stream"
        first_ty = _t(decls[0].child_by_field_name("type")) if decls else ""
        unary = (count(params) == 2 and first_ty.endswith("context.Context")
                 and count(decl.child_by_field_name("result")) == 2)
        return "unary" if unary else "unknown"

    def _finish_grpc(self) -> None:
        """Interceptors only run for the RPC kinds they were registered for."""
        for rid, (covered, wrapper) in self.grpc_cover.items():
            need = self.grpc_kinds.get(rid, set())
            if need - covered:
                wrapper["conditional"] = True
                self.notes.append(f"gRPC interceptors cover only {'/'.join(sorted(covered))} RPCs; "
                                  f"{wrapper['file']}:{wrapper['line']}")

    def _register_service(self, n: Node, args: list[Node], rid: str, ctx) -> None:
        desc = args[0].child_by_field_name("operand") if args and args[0].type == "unary_expression" else None
        m = _SERVICE_DESC_RE.match(_bare(desc)) if desc is not None and desc.type == "selector_expression" else None
        if m is None or len(args) < 2:
            self.notes.append(f"{ctx.f.rel}:{_line(n)}: grpc RegisterService descriptor not resolved")
            return
        self._grpc_service(n, rid, _t(desc.child_by_field_name("operand")), m.group(1), args[1], ctx)

    def _on_package_call(self, n: Node, op: Node, name: str, args: list[Node], ctx) -> bool:
        """``pb.RegisterXServer(s, impl)`` and ``reflection.Register(s)``."""
        path = ctx.f.imports.get(_t(op))
        if path is None:
            return False
        if name == "Register" and path.endswith("/reflection") and self.tables.framework_for_import(path) == "grpc":
            self.notes.append(f"grpc reflection registered at {ctx.f.rel}:{_line(n)}")
            return True
        m = _REGISTER_RE.match(name)
        if not m or len(args) < 2:
            return False
        srv = self._resolve_router(args[0], ctx)
        if srv is None:
            self.notes.append(f"possible grpc service registration on unresolved server at {ctx.f.rel}:{_line(n)}")
        elif self._router(srv)["framework"] == "grpc":
            self._grpc_service(n, srv, _t(op), m.group(1), args[1], ctx)
        return True

    # -- completeness ----------------------------------------------------------------
    def _mark_escaping(self, ctx, body: Node) -> None:
        """A router a function returns is wired up by its caller: never complete."""
        for n in _walk(body, skip_literals=True):
            if n.type != "return_statement":
                continue
            for i in _walk(n):
                if i.type == "identifier" and ctx.env.get(_t(i)):
                    self._router(ctx.env[_t(i)])["complete"] = False

    def _propagate_incomplete(self) -> None:
        changed = True
        while changed:
            changed = False
            for r in self.routers:
                if r["complete"] and r["parent"] and not self._router(r["parent"])["complete"]:
                    r["complete"] = False
                    changed = True
