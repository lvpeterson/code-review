"""Degraded Go front end: tree-sitter facts without type information.

Produces the same fact document (schema v2) as the go-ir helper, but resolves
everything by name, so every fact carries ``resolution: "name"``. It is used
when the helper cannot run, and it never raises: a file that does not parse
yields a diagnostic, and whatever still parses is extracted.

Layout: this module holds the scan (indexes, router table, registrations) and
``extract_facts``; ``frontend_classify`` classifies middleware and handlers;
``frontend_frameworks`` holds the per-framework steps (net/http, gin, echo,
chi, gorilla/mux, fiber, gRPC), driven by ``data/go_tables.json``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_go as tsgo
from tree_sitter import Language, Node, Parser

from core.bodyscan import extract_request_field_names
from languages.go.files import is_skipped, iter_go_files, iter_go_mods
from languages.go.frontend_classify import PkgFuncs, _classify_handler, _classify_middleware
from languages.go.frontend_common import (_assign_pairs, _bare, _imports, _is_generated, _line,
                                          _parse_gomod, _params, _str, _t, _walk)
from languages.go.frontend_flow import after_early_exit
from languages.go.frontend_frameworks import (_GROUP_KINDS, _SUPPORTED, FrameworkOps,
                                              _router_origin, _type_origin)
from languages.go.frontend_objects import extract_objects
from languages.go.frontend_servers import ServerOps
from languages.go.frontend_taint import Index as _TaintIndex
from languages.go.frontend_taint import load_modules as _load_taint_modules
from languages.go.frontend_taint import _DROPPED
from languages.go.frontend_taint import _limit as _limit_decl
from languages.go.frontend_taint import analyze as _analyze_taint
from languages.go.frontend_watch import package_scope, watch_facts
from languages.go.tables import load_tables

PRODUCER = "frontend_ts"
_GO = Language(tsgo.language())
_COND_TYPES = {"if_statement", "expression_switch_statement", "type_switch_statement",
               "select_statement", "for_statement", "func_literal", "go_statement",
               "defer_statement"}
_HANDLER_LIKE = ("identifier", "selector_expression", "call_expression", "func_literal")
_AMBIGUOUS_WRAPPER = "ambiguous wrapper: more than one handler argument"
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE")
_PATTERN_RE = re.compile(r"^(" + "|".join(_METHODS) + r")\s+(\S.*)$")
_METHOD_EQ_RE = re.compile(r"\.Method\s*==\s*(?:\"(\w+)\"|http\.Method(\w+))")
_METHOD_CASE_RE = re.compile(r"case\s+(?:\"(\w+)\"|http\.Method(\w+))")
_JSON_RE = re.compile(r"\.\w*JSON\(|json\.NewEncoder")
_TEMPLATE_RE = re.compile(r"\.HTML\(|template\.|\.Execute(?:Template)?\(")
_INLINE_HANDLER = "<inline handler>"
_NONLIT = "\0nonliteral"
_INLINE_MW = "<inline middleware>"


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
    lit_env: dict = field(default_factory=dict)      # (func literal id, param) -> router id
    inline_lits: set = field(default_factory=set)    # literals that are inline sub-router bodies
    done: set = field(default_factory=set)           # call node ids already handled by a chain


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
                tbl.siblings.setdefault(f.pkg, PkgFuncs()).setdefault(name, node)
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


# --------------------------------------------------------------------------
# scan

class _Scan(FrameworkOps, ServerOps):
    def __init__(self, root: Path, dirs: list[str] | None):
        self.root = root
        self.dirs = [d.strip("/").replace("\\", "/") for d in dirs] if dirs is not None else None
        self.tables = load_tables()
        self.diagnostics: list[str] = []
        self.notes: list[str] = []
        self.modules: list[dict] = []
        self.routers: list[dict] = []
        self.scope: dict[str, str | None] = {}
        self.seq_owner: dict[str, str | None] = {}   # function whose counter numbers this router's tree
        self.routes: list[dict] = []
        self.uses: list[dict] = []
        self.wrappers: list[dict] = []
        self.call_routers: dict = {}
        self.pkg_routers: dict = {}
        self.field_routers: dict = {}
        self.default_mux: str | None = None
        self.mw_cache: dict = {}
        self.with_mw: dict[str, list] = {}
        self.grpc_cover: dict[str, tuple[set, dict]] = {}
        self.grpc_kinds: dict[str, set] = {}
        self.handler_cache: dict = {}
        self.ambig: set = set()                       # wrapper calls with several handler arguments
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
            "middleware": middleware, "complete": complete, "seq": None, "file": ctx.f.rel,
            "line": _line(node), "resolution": "name",
        })
        self.scope[rid] = scope
        # only a router built by a constructor call (complete) starts a numbering; derived
        # routers share their base's; parameter, field and returned routers are unordered
        self.seq_owner[rid] = self.seq_owner.get(parent) if parent is not None else (scope if complete else None)
        self._router(rid)["seq"] = self._seq(ctx, rid)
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
            shadow = self._shadow(node, name, ctx)
            if shadow is not None:
                return shadow[0]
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
        if t == "selector_expression":
            dop = node.child_by_field_name("operand")
            if _t(node.child_by_field_name("field")) == "DefaultServeMux" and self._is_net_http(dop, ctx):
                return self._default_mux_id(ctx, node)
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
                    if fw == "grpc":
                        self._grpc_options(node, rid, args, ctx)
            elif fld == "Subrouter":
                rid = self._gorilla_subrouter(node, ctx)
            else:
                base = self._resolve_router(op, ctx)
                gspec = (self.tables.frameworks[self._router(base)["framework"]]["group_methods"].get(fld)
                         if base else None)
                if gspec and gspec["kind"] in _GROUP_KINDS:
                    rid = self._derived_router(base, gspec, node, args, ctx)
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
        if node.type == "call_expression":   # mux.MiddlewareFunc(f) is a conversion, not a wrapper
            cf, ca = node.child_by_field_name("function"), self._args(node)
            if cf is not None and cf.type == "selector_expression" and _bare(cf) == "MiddlewareFunc" \
                    and len(ca) == 1 and ca[0].type in ("identifier", "selector_expression", "func_literal"):
                node = ca[0]
        target = node.child_by_field_name("function") if node.type == "call_expression" else node
        ref = {"name": _INLINE_MW if node.type == "func_literal" else _bare(target), "function": None,
               "import_path": None, "symbol": None, "resolution": "name", "behaviour": "unknown",
               "reads_credentials": False, "fail_open": None, "reason": "middleware source not found",
               "file": ctx.f.rel, "line": _line(node)}
        analysed, afile = None, ctx.f.rel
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
                ref["fail_open"] = False if b in ("denies", "benign", "never_denies") else None
                ref["reason"] = cat.get("note") or cat.get("caveat")
            elif ref["function"]:
                analysed, fdef = self.tbl.nodes[ref["function"]]
                afile = fdef.rel
        if analysed is not None:
            key = (ref["function"], fw) if ref["function"] else None
            if key not in self.mw_cache or key is None:
                res = _classify_middleware(analysed, ctx.f.src, fw, self.tbl.siblings.get(ctx.f.pkg), afile)
                if key:
                    self.mw_cache[key] = res
            else:
                res = self.mw_cache[key]
            ref["behaviour"], ref["reads_credentials"], ref["reason"], ref["fail_open"] = res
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
            picked = False
            if is_http:
                ms = self.tables.frameworks["net_http"]["mount_methods"].get(name)
                if ms and ms["kind"] == "wrapper":
                    pick, picked = args[0], True
            if not picked and sum(1 for a in args if a.type in _HANDLER_LIKE) > 1:
                self.ambig.add(self._ambig_key(node, ctx))   # unknown which argument is wrapped
            if pick.type not in ("identifier", "selector_expression", "call_expression", "func_literal", "nil"):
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

    @staticmethod
    def _ambig_key(node: Node, ctx: _Ctx) -> tuple:
        return (ctx.f.rel, node.start_byte, node.end_byte)

    def _wrapper_refs(self, wrappers: list[Node], ctx: _Ctx, fw: str) -> list[dict]:
        refs = []
        for w in wrappers:
            func = w.child_by_field_name("function")
            if func is not None and _bare(func) == "StripPrefix":
                continue
            ref = self._mw_ref(w, ctx, fw)
            if self._ambig_key(w, ctx) in self.ambig:
                ref["behaviour"], ref["reason"] = "unknown", _AMBIGUOUS_WRAPPER
                note = f"ambiguous wrapper {ref['name']} at {ref['file']}:{ref['line']}"
                if note not in self.notes:
                    self.notes.append(note)
            refs.append(ref)
        return refs

    @staticmethod
    def _merge_mw(*lists: list[dict]) -> list[dict]:
        """Concatenate middleware refs, dropping repeats of the same written reference."""
        out, seen = [], set()
        for lst in lists:
            for m in lst:
                k = (m["name"], m["file"], m["line"])
                if k not in seen:
                    seen.add(k)
                    out.append(m)
        return out

    # -- registrations ---------------------------------------------------------
    def _seq(self, ctx: _Ctx, rid: str) -> int | None:
        if ctx.fid is not None and self.seq_owner.get(rid) == ctx.fid:
            ctx.seq += 1
            return ctx.seq - 1
        return None

    def _conditional(self, n: Node, ctx: _Ctx) -> bool:
        p = n.parent
        while p is not None and p.id != ctx.node.id:
            if p.type in _COND_TYPES and p.id not in ctx.inline_lits:
                return True
            p = p.parent
        return after_early_exit(n, ctx.node.id)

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

    def _register(self, n: Node, args: list[Node], rid: str, verb: dict, ctx: _Ctx,
                  path: str | None = None) -> dict | None:
        router = self._router(rid)
        fw = router["framework"]
        spec = self.tables.frameworks[fw]
        if len(args) <= verb["path_arg"]:
            return None
        path_node = args[verb["path_arg"]]
        literal = path if path is not None else _str(path_node)
        if literal is None:
            path = _t(path_node)
            self.notes.append(f"{ctx.f.rel}:{_line(n)}: route path is not a string literal")
        else:
            path = literal
        methods = list(verb["methods"]) if verb["methods"] else None
        if verb["method_arg"] is not None and len(args) > verb["method_arg"]:
            m = self._method_name(args[verb["method_arg"]])
            methods = [m] if m else None
        hargs = args[verb["path_arg"] + 1:]
        if fw == "net_http":
            hargs = hargs[:1]
        if not hargs:
            return None
        if spec["handler_position"] == "first":
            handler_arg, extra_args = hargs[0], hargs[1:]
        else:
            handler_arg, extra_args = hargs[-1], hargs[:-1]
        terminal, wrappers, strip = self._unwrap(handler_arg, ctx)
        child = self._resolve_router(terminal, ctx) if terminal.type in ("identifier", "selector_expression") else None
        if child and child != rid:
            c = self._router(child)
            c["complete"] = c["complete"] and c["parent"] is None and router["complete"]
            c["parent"], c["prefix"] = rid, ("" if strip in (None, _NONLIT) else strip)
            if strip == _NONLIT or literal is None:
                c["complete"] = False
            c["middleware"] = self._merge_mw(self._wrapper_refs(wrappers, ctx, fw),
                                             self.with_mw.get(rid, []), c["middleware"])
            return None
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
        mws = (self.with_mw.get(rid, []) + [self._mw_ref(a, ctx, fw) for a in extra_args]
               + self._wrapper_refs(wrappers, ctx, fw))
        return self._emit(n, rid, methods, path, fid, hname, hnode, mws, ctx)

    def _emit(self, n: Node, rid: str, methods: list[str] | None, path: str, fid: str | None,
              hname: str, hnode: Node | None, mws: list[dict], ctx: _Ctx) -> dict:
        fw = self._router(rid)["framework"]
        body = _t(hnode) if hnode is not None else ""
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
        route = {
            "router": rid, "framework": fw, "methods": methods, "path": path, "handler": fid,
            "handler_name": hname, "middleware": mws, "seq": self._seq(ctx, rid),
            "file": ctx.f.rel, "line": _line(n), "resolution": "name",
            "snippet": " ".join(_t(n).split())[:120], "handler_auth": auth,
            "response_kind": {(True, True): "mixed", (True, False): "json",
                              (False, True): "template"}.get(kinds),
            "extra_params": extra,
        }
        self.routes.append(route)
        return route

    def _register_uses(self, n: Node, name: str, args: list[Node], rid: str, ctx: _Ctx) -> None:
        fw = self._router(rid)["framework"]
        prefix = ""
        cond = self._conditional(n, ctx)
        if args and _str(args[0]) is not None:
            prefix, args = _str(args[0]), args[1:]
        elif fw == "fiber" and args:
            args, cond = self._fiber_use_args(args, cond, ctx)
        for a in args:
            spread = a.type == "variadic_argument"   # Use(mws...): which middleware run is unknown
            self.uses.append({
                "router": rid, "kind": "pre" if name == "Pre" else "use", "prefix": prefix,
                "middleware": self._mw_ref(a, ctx, fw), "seq": self._seq(ctx, rid),
                "conditional": cond or spread, "file": ctx.f.rel, "line": _line(a),
            })

    def _fiber_use_args(self, args: list[Node], cond: bool, ctx: _Ctx) -> tuple[list[Node], bool]:
        """Middleware arguments of a fiber ``Use`` whose first argument is not a string
        literal. A lone ``[]string{...}`` is a prefix-only Use; any other lone argument is
        middleware. With several arguments a composite literal or a value that is not a
        known function is a prefix known only at run time: the Use becomes conditional and
        that argument is not middleware."""
        first = args[0]
        if len(args) == 1:
            return ([] if first.type == "composite_literal" else args), cond
        if first.type == "composite_literal" or self._unknown_prefix(first, ctx):
            return args[1:], True
        return args, cond

    def _unknown_prefix(self, node: Node, ctx: _Ctx) -> bool:
        """Identifier or selector that is not a package function, a package-qualified
        name, a call or a literal: with no type information it may be a prefix."""
        if node.type == "identifier":
            return self._resolve_fn(node, ctx) is None
        if node.type == "selector_expression":
            op = node.child_by_field_name("operand")
            if op is not None and op.type == "identifier" and _t(op) in ctx.f.imports:
                return False
            return self._resolve_fn(node, ctx) is None
        return False

    def _on_call(self, n: Node, ctx: _Ctx) -> None:
        func = n.child_by_field_name("function")
        if func is None or func.type != "selector_expression" or n.id in ctx.done:
            return
        op, name = func.child_by_field_name("operand"), _t(func.child_by_field_name("field"))
        args = self._args(n)
        spec_nh = self.tables.frameworks["net_http"]
        if self._is_net_http(op, ctx):
            if name in spec_nh["serve_functions"]:
                idx = 3 if name == "ListenAndServeTLS" else 1   # ListenAndServeTLS(addr, cert, key, h)
                if len(args) > idx:
                    self._on_serve(n, args[idx], ctx)
            elif name in spec_nh["verbs"] and spec_nh["verbs"][name]["path_arg"] is not None:
                self._register(n, args, self._default_mux_id(ctx, n), spec_nh["verbs"][name], ctx)
            return
        if op is not None and op.type == "identifier" and _t(op) in ctx.f.imports:
            if self._on_package_call(n, op, name, args, ctx):
                return
        elif name in self.tables.frameworks["gorilla_mux"]["route_chain_methods"] \
                and self._gorilla_chain_call(n, ctx):
            return
        if self._on_server_method(n, op, name, ctx):
            return
        rid = self._resolve_router(op, ctx)
        if rid is None:
            self._maybe_route_note(n, name, args, op, ctx)
            return
        spec = self.tables.frameworks[self._router(rid)["framework"]]
        verb = spec["verbs"].get(name)
        group = spec["group_methods"].get(name)
        mount = spec["mount_methods"].get(name)
        if verb is not None and verb["path_arg"] is not None:
            self._register(n, args, rid, verb, ctx)
        elif name in spec["use_methods"]:
            self._register_uses(n, name, args, rid, ctx)
        elif group is not None and group["kind"] in ("inline_group", "subrouter_fn"):
            self._expr_router(n, ctx)
        elif mount is not None and mount["kind"] == "static":
            pa = mount["prefix_arg"]
            lit = _str(args[pa]) if pa is not None and len(args) > pa else None
            self.notes.append(f"static route {lit if lit is not None else '<dynamic>'} at "
                              f"{ctx.f.rel}:{_line(n)}")
        elif mount is not None and mount["kind"] == "mount":
            self._mount(n, args, rid, mount, ctx)
        elif mount is not None and mount["kind"] == "register":
            self._register_service(n, args, rid, ctx)

    def _maybe_route_note(self, n: Node, name: str, args: list[Node], op: Node | None, ctx: _Ctx) -> None:
        """Never silent: a catalog verb call on an unresolved receiver is noted."""
        if op is None or (op.type == "identifier" and _t(op) in ctx.f.imports):
            return
        for fw in _SUPPORTED:
            verb = self.tables.frameworks[fw]["verbs"].get(name)
            if verb is None or verb["path_arg"] is None or len(args) <= verb["path_arg"] + 1:
                continue
            lit = _str(args[verb["path_arg"]])
            if lit is None or (fw not in ("net_http", "gin") and not lit.startswith("/")):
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
        self._mark_escaping(ctx, body)

    def _clear_cross_function_seq(self) -> None:
        """Seq values come from one function's counter. After mounts have linked trees
        together, anything numbered by a different function than its tree's root gets null."""
        def root_owner(rid: str) -> str | None:
            seen: set[str] = set()
            while rid not in seen:
                seen.add(rid)
                parent = self._router(rid)["parent"]
                if parent is None:
                    break
                rid = parent
            return self.seq_owner.get(rid)

        bad = {r["id"] for r in self.routers if self.seq_owner.get(r["id"]) != root_owner(r["id"])}
        for r in self.routers:
            if r["id"] in bad:
                r["seq"] = None
        for item in self.routes + self.uses:
            if item["router"] in bad:
                item["seq"] = None

    def run(self) -> dict:
        self._load_modules()
        files = self._load_files()
        self.tbl = _index_functions(files)
        for fid in list(self.tbl.nodes):
            try:
                self._walk_function(fid)
            except Exception as exc:  # never raise: degrade to a diagnostic
                self.diagnostics.append(f"{self.tbl.nodes[fid][1].rel}: analysis error in {fid} ({type(exc).__name__})")
        self._propagate_incomplete()
        self._clear_cross_function_seq()
        self._finish_grpc()
        flows, structs, responses, limited = self._taint(files)
        watch = self._watch(files)
        return {
            "schema_version": 4, "producer": PRODUCER, "go_version": None,
            "modules": self.modules, "unresolved_modules": [], "diagnostics": self.diagnostics,
            "functions": list(self.tbl.functions.values()), "routers": self.routers,
            "routes": self.routes, "middleware_uses": self.uses,
            "root_wrappers": self.wrappers, "notes": self.notes,
            "flows": flows, "structs": structs, "responses": responses, "limited_functions": limited,
            "calls": watch[0], "composites": watch[1], "compares": watch[2], "assigns": watch[3],
        }

    def _watch(self, files: list) -> tuple[list, list, list, list]:
        """Watched calls, composites, secret comparisons and secret-named literal assignments
        (``frontend_watch``), every one by name. A file that fails is named in a diagnostic, never skipped
        silently."""
        out: tuple[list, list, list, list] = ([], [], [], [])
        by_dir: dict[str, list] = {}
        for f in files:
            by_dir.setdefault(f.pkg, []).append(f)
        fids: dict[str, dict[int, str]] = {}
        for fid, (node, f) in self.tbl.nodes.items():
            fids.setdefault(f.rel, {})[node.start_byte] = fid
        for pkg, group in by_dir.items():
            try:
                scope = package_scope([(f.tree.root_node, f.imports) for f in group], self.tables)
            except Exception as exc:  # never raise: degrade to a diagnostic
                self.diagnostics.append(f"{pkg}: watch analysis failed ({type(exc).__name__})")
                continue
            for f in group:
                try:
                    res = watch_facts(f.tree, f.src, f.rel, f.imports, self.tables, scope=scope, fids=fids.get(f.rel))
                except Exception as exc:
                    self.diagnostics.append(f"{f.rel}: watch analysis failed ({type(exc).__name__})")
                    continue
                for acc, got in zip(out, res):
                    acc.extend(got)
        return out

    def _taint(self, files: list) -> tuple[list, list, list, list]:
        """Single-function flows and object facts (``frontend_taint``, ``frontend_objects``). The two parts
        fail separately: a failure of the flow analysis lists every function as limited; a failure of the
        object extraction keeps the flows and lists every function as limited too. A declaration whose
        objects cannot be read is listed as limited, never silently skipped."""
        def all_limited() -> list:
            return [{"function": f["id"], "file": f["file"], "start_line": f["start_line"],
                     "end_line": f["end_line"], "reason": "analysis failed"}
                    for f in self.tbl.functions.values()]

        try:
            mods, mdiags = _load_taint_modules(self.root)
            index = _TaintIndex(files, modules=mods)
            self.diagnostics.extend(d for d in mdiags if d not in self.diagnostics)
            flows, limited, diags = _analyze_taint(index)
            self.diagnostics.extend(diags)
            limited = [{k: v for k, v in x.items() if k != _DROPPED} for x in limited]   # internal key
        except Exception as exc:  # never raise: degrade to a diagnostic and limited functions
            self.diagnostics.append(f"taint analysis failed ({type(exc).__name__})")
            return [], [], [], all_limited()
        try:
            failed: list = []
            structs, responses = extract_objects(self.root, self.dirs, index=index, failed=failed)
        except Exception as exc:
            self.diagnostics.append(f"object analysis failed ({type(exc).__name__})")
            have = {(x["file"], x["start_line"]) for x in limited}
            limited += [x for x in all_limited() if (x["file"], x["start_line"]) not in have]
            return flows, [], [], limited
        have = {(x["file"], x["start_line"]) for x in limited}
        for d in index.decls:
            key = (d.fi.rel, d.node.start_point[0] + 1)
            if key in failed and key not in have:
                have.add(key)
                _limit_decl(limited, d, "analysis failed")
        return flows, structs, responses, limited

def extract_facts(root: Path, dirs: list[str] | None = None) -> dict:
    """Fact document (schema v2) for the Go sources under ``root``.

    ``dirs`` limits the scan to those directories (module dirs, relative)."""
    return _Scan(Path(root), dirs).run()
