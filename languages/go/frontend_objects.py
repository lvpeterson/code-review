"""Degraded Go front end: struct and response facts (no types).

``extract_objects`` lists the module structs that a request bind, a ``persist`` or ``data_access`` call or a
``serializers`` call uses, plus the structs their fields refer to (3 levels), and one response fact per serialized
struct. Types come from declared variables, parameters, fields, composite literals and the result types of
functions of the same package.

A serialized value whose struct cannot be named (an untyped variable, a call result, a map built elsewhere) is
reported against EVERY persisted struct of the scan, never dropped: a response that may leak a persisted model
must not disappear because the front end could not see its type. Literals and values the syntax shows are
strings or numbers are not reported.
"""
from __future__ import annotations

import re
from pathlib import Path

from tree_sitter import Node

from languages.go.frontend_common import _is_std, _line, _str, _t, _walk
from languages.go.frontend_taint import (Decl, DeclAnalyzer, FileInfo, Index, PkgInfo, TRef, _Budget, _strip)

_MAX_DEPTH = 3
_TAG_RE = re.compile(r'(\w+):"((?:[^"\\]|\\.)*)"')
_PERSIST_TAGS = ("gorm", "db", "bson")


def _tags(fd: Node) -> dict[str, str]:
    tag = fd.child_by_field_name("tag")
    if tag is None:
        return {}
    raw = _str(tag)
    if raw is None:
        raw = _t(tag).strip('`"')
    return {k: v for k, v in _TAG_RE.findall(raw)}


class _Objects:
    def __init__(self, index: Index):
        self.ix = index
        self.persisted_targets: set = set()
        self.used: set = set()                 # (dir, name)
        self._aliases: dict | None = None

    def _alias(self, pkg: PkgInfo, name: str):
        """(type_alias node, FileInfo) of ``type name = ...`` in the package (the index keeps only type specs)."""
        if self._aliases is None:
            self._aliases = {}
            for p in self.ix.pkgs.values():
                for fi in p.files:
                    for top in fi.tree.root_node.named_children:
                        if top.type == "type_declaration":
                            for sp in top.named_children:
                                if sp.type == "type_alias":
                                    self._aliases.setdefault((p.dir, _t(sp.child_by_field_name("name"))), (sp, fi))
        return self._aliases.get((pkg.dir, name))

    # -- struct lookup
    def struct_node(self, dirname: str, name: str):
        pkg = self.ix.pkgs.get(dirname)
        ent = pkg.types.get(name) if pkg else None
        if ent is None:
            return None
        ty = ent[0].child_by_field_name("type")
        return (ent[0], ent[1], pkg) if ty is not None and ty.type == "struct_type" else None

    def refs(self, da: DeclAnalyzer, node: Node | None, depth: int = 0) -> tuple[set, bool]:
        """(structs found, unresolved) for a value."""
        found: set = set()
        if node is None:
            return found, False
        n = _strip(node)
        t = n.type
        if t in ("interpreted_string_literal", "raw_string_literal", "int_literal", "float_literal",
                 "rune_literal", "true", "false", "nil", "binary_expression"):
            return found, False
        if t == "composite_literal":
            tn = n.child_by_field_name("type")
            tr = da.underlying(da.tref(tn)) if tn is not None else None
            if tr is not None and tr.kind == "local" and self.struct_node(tr.a, tr.b):
                return {(tr.a, tr.b)}, False
            if tr is not None and tr.kind in ("slice", "map") and tr.elem is not None:
                f, u = self._peel(da, tr)
                if not u:
                    return f, False                    # typed elements: structs or basic values
            return self._literal_elements(da, n, depth)
        tr = da.type_of(n)
        if tr is None and t == "call_expression":
            c = da.callee(n)
            if c.name in ("Error", "String") and c.kind in ("method", "dyn"):
                return found, False
            if c.kind == "pkgfunc" and c.pkg and _is_std(c.pkg) and not self._import_pkgs(c.pkg):
                return found, False                    # a standard-library function result
        return self._peel(da, tr)

    def _literal_elements(self, da: DeclAnalyzer, n: Node, depth: int) -> tuple[set, bool]:
        found: set = set()
        unres = False
        if depth >= _MAX_DEPTH:
            return found, True
        body = n.child_by_field_name("body")
        if body is None:
            return found, False
        for el in body.named_children:
            val = el
            if el.type == "keyed_element":
                val = el.child_by_field_name("value")
            if val is not None and val.type == "literal_element" and val.named_children:
                val = val.named_children[0]
            if val is None:
                continue
            if val.type == "literal_value":
                f, u = self._literal_elements(da, _Wrap(val), depth + 1)
            else:
                f, u = self.refs(da, val, depth + 1)
            found |= f
            unres = unres or u
        return found, unres

    def _peel(self, da: DeclAnalyzer, tr: TRef | None) -> tuple[set, bool]:
        hops = 0
        while tr is not None and hops < 12:
            hops += 1
            tr = da.underlying(tr)
            if tr.kind in ("slice", "map"):
                tr = tr.elem
                continue
            if tr.kind == "local" and not self.struct_node(tr.a, tr.b):
                # a local type that is not a struct: followed to what it names; an interface, a func, a channel or a
                # name that cannot be read is an unknown value, never "nothing"
                pkg = self.ix.pkgs.get(tr.a)
                ent = pkg.types.get(tr.b) if pkg else None
                ty = ent[0].child_by_field_name("type") if ent else None
                if ty is None:
                    return set(), True
                tr = da.tref(ty, ent[1], pkg)
                continue
            break
        if tr is None or hops >= 12:
            return set(), True
        if tr.kind == "local":
            return {(tr.a, tr.b)}, False
        if tr.kind == "basic":
            return set(), False
        if tr.kind == "ext" and not _is_std(tr.a):
            # a type of another scanned package (``models.User``): named when exactly one scanned package that the
            # import path names (through a scanned module path) declares a struct of that name; any other case stays
            # unresolved
            declared = [p for p in self._import_pkgs(tr.a) if tr.b in p.types]
            if len(declared) == 1 and self.struct_node(declared[0].dir, tr.b):
                return {(declared[0].dir, tr.b)}, False
        return set(), True

    # -- fields that hide a value
    def hidden(self, sid: tuple) -> bool:
        """True when the struct, or a struct its fields lead to (``_MAX_DEPTH`` levels down), has a field of
        interface or type-parameter type (``error`` excepted): a stored struct may travel inside it, so the value
        serialized from this struct cannot be fully named. The rule of the helper's hiddenField, on syntax.
        A failure while judging means hidden."""
        try:
            return self._struct_hidden(sid, 0, set())
        except Exception:                          # RecursionError included: never lose the run, never say "clean"
            return True

    def _struct_hidden(self, sid: tuple, depth: int, seen: set) -> bool:
        if depth > _MAX_DEPTH or sid in seen:
            return False
        sn = self.struct_node(*sid)
        if sn is None:
            return False
        seen.add(sid)
        spec, fi, pkg = sn
        tparams = _type_params(spec)
        return self._fields_hidden(spec.child_by_field_name("type"), fi, pkg, tparams, depth, seen)

    def _fields_hidden(self, st: Node | None, fi: FileInfo, pkg: PkgInfo, tparams: set, depth: int,
                       seen: set) -> bool:
        for fd in (st.named_children[0].named_children if st is not None and st.named_children else []):
            if fd.type == "field_declaration":
                tn = fd.child_by_field_name("type")
                if tn is None or self._type_hidden(tn, fi, pkg, tparams, depth + 1, seen):
                    return True
        return False

    def _named_hidden(self, pkg: PkgInfo, name: str, depth: int, seen: set) -> bool:
        """A named type of a scanned package. Every named type is tracked in ``seen`` (a type that leads back to
        itself adds nothing the first visit did not judge)."""
        ent = pkg.types.get(name) or self._alias(pkg, name)
        if ent is None:
            return True                              # not declared where it should be: cannot be judged
        key = (pkg.dir, name)
        if key in seen:
            return False
        ty = ent[0].child_by_field_name("type")
        if ty is None:
            return True
        if ty.type == "struct_type":
            return self._struct_hidden(key, depth, seen)
        seen.add(key)
        return self._type_hidden(ty, ent[1], pkg, _type_params(ent[0]), depth, seen)

    def _import_pkgs(self, path: str) -> list:
        """The scanned package an import path names (through the path of a scanned module only)."""
        return self.ix.import_pkgs(path)

    def _qualified_hidden(self, tn: Node, fi: FileInfo, tparams: set, depth: int, seen: set,
                          args: Node | None = None) -> bool:
        alias = _t(tn.child_by_field_name("package"))
        name = _t(tn.child_by_field_name("name"))
        path = fi.imports.get(alias) if fi is not None else None
        if path is None:
            return True                              # an import the file does not show: unresolvable
        pkgs = self._import_pkgs(path)
        if pkgs:
            have = [p for p in pkgs if name in p.types or self._alias(p, name)]
            return not have or any(self._named_hidden(p, name, depth, seen) for p in have)
        if _is_std(path):
            if (path, name) in _STD_ANY:
                return True
            if args is not None:                      # a generic type of the standard library: by its arguments
                return any(self._type_hidden(a, fi, self.ix.pkgs.get(fi.pkg), tparams, depth, seen)
                           for a in args.named_children)
            return False
        return (path, name) not in _KNOWN_PLAIN       # another module, or not a package of the scan

    def _type_hidden(self, tn: Node, fi: FileInfo, pkg: PkgInfo, tparams: set, depth: int, seen: set) -> bool:
        t = tn.type
        if t == "interface_type":
            return True
        if t == "type_identifier":
            name = _t(tn)
            if name in tparams:
                return True
            if name in pkg.types or self._alias(pkg, name):
                return self._named_hidden(pkg, name, depth, seen)
            if name == "error":
                return False
            return name not in _BASIC_NAMES            # `any`, `comparable`, a dot-imported or unknown name
        if t == "qualified_type":
            return self._qualified_hidden(tn, fi, tparams, depth, seen)
        if t == "struct_type":
            return depth <= _MAX_DEPTH and self._fields_hidden(tn, fi, pkg, tparams, depth, seen)
        if t == "generic_type":
            base = tn.child_by_field_name("type")
            args = tn.child_by_field_name("type_arguments")
            if args is not None and any(self._type_hidden(a, fi, pkg, tparams, depth, seen)
                                        for a in args.named_children):
                return True
            if base is None:
                return True
            if base.type == "qualified_type":
                return self._qualified_hidden(base, fi, tparams, depth, seen, args)
            return self._type_hidden(base, fi, pkg, tparams, depth, seen)
        if t in ("pointer_type", "slice_type", "array_type", "implicit_length_array_type", "parenthesized_type",
                 "type_elem"):
            inner = tn.child_by_field_name("element") or (tn.named_children[-1] if tn.named_children else None)
            return inner is None or self._type_hidden(inner, fi, pkg, tparams, depth, seen)
        if t in ("map_type", "channel_type"):
            v = tn.child_by_field_name("value")
            return v is None or self._type_hidden(v, fi, pkg, tparams, depth, seen)
        if t == "function_type":
            return False                              # a func cannot be serialized
        return True                                   # a node kind this function does not know


_BASIC_NAMES = frozenset({"bool", "string", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16",
                          "uint32", "uint64", "uintptr", "byte", "rune", "float32", "float64", "complex64",
                          "complex128"})
# standard-library types that can hold or produce any value (interfaces and containers of anything)
_STD_ANY = frozenset({
    ("encoding/json", "RawMessage"), ("encoding/json", "Marshaler"), ("encoding/json", "Unmarshaler"),
    ("encoding", "TextMarshaler"), ("encoding", "BinaryMarshaler"), ("encoding/gob", "GobEncoder"),
    ("sync", "Map"), ("sync", "Pool"), ("sync/atomic", "Value"), ("container/list", "List"),
    ("container/list", "Element"), ("container/ring", "Ring"), ("container/heap", "Interface"),
    ("context", "Context"), ("fmt", "Stringer"), ("fmt", "Formatter"), ("fmt", "State"), ("io", "Reader"),
    ("io", "Writer"), ("io", "ReadWriter"), ("io", "Closer"), ("io", "ReadCloser"), ("io", "WriteCloser"),
    ("io", "ReadWriteCloser"), ("io", "Seeker"), ("io", "ReaderAt"), ("io", "WriterAt"),
    ("reflect", "Value"), ("reflect", "Type"), ("sort", "Interface"), ("expvar", "Var"),
    ("database/sql", "Scanner"), ("database/sql/driver", "Valuer"), ("database/sql/driver", "Value"),
    ("net", "Addr"), ("net", "Conn"), ("net", "Listener"), ("net/http", "ResponseWriter"),
    ("net/http", "Handler"), ("net/http", "RoundTripper"), ("net/http", "File"), ("io/fs", "FS"),
    ("io/fs", "File"), ("io/fs", "FileInfo"), ("os", "FileInfo"), ("html/template", "HTML"),
    ("text/template", "Template"), ("log/slog", "Value"), ("log/slog", "Handler"), ("log/slog", "Attr"),
    ("iter", "Seq"), ("iter", "Seq2"), ("runtime", "Error"), ("go/ast", "Node"), ("go/ast", "Expr"),
})


# third-party types that hold plain data only (an embedded ``gorm.Model`` is on nearly every persisted struct)
_KNOWN_PLAIN = frozenset({
    ("gorm.io/gorm", "Model"), ("gorm.io/gorm", "DeletedAt"), ("github.com/jinzhu/gorm", "Model"),
    ("github.com/google/uuid", "UUID"), ("github.com/gofrs/uuid", "UUID"),
    ("go.mongodb.org/mongo-driver/bson/primitive", "ObjectID"), ("go.mongodb.org/mongo-driver/v2/bson", "ObjectID"),
    ("github.com/shopspring/decimal", "Decimal"),
})


def _type_params(spec: Node) -> set:
    tp = spec.child_by_field_name("type_parameters")
    if tp is None:
        return set()
    return {_t(nm) for d in tp.named_children for nm in d.children_by_field_name("name")}


class _Wrap:
    """A literal_value body standing in for a composite literal (``child_by_field_name("body")``)."""

    def __init__(self, body: Node):
        self.body = body

    def child_by_field_name(self, name: str):
        return self.body if name == "body" else None


def _struct_id(dirname: str, name: str) -> str:
    return f"{dirname}.{name}"


def extract_objects(root: Path, dirs: list[str] | None = None, index: Index | None = None,
                    only: set | None = None, failed: list | None = None, persist_all: bool = False,
                    persisted_extra=()) -> tuple[list[dict], list[dict]]:
    """``(structs, responses)`` (schema v2) of the Go sources under ``root`` without type information.

    ``only`` limits the visited declarations to those that start at ``(file, line)``. A declaration that
    cannot be prepared, or one of whose calls cannot be read, is never silently clean: its ``(file, line)``
    is appended to ``failed`` (when given) and the caller names it.

    ``persist_all`` makes the persisted set cover every declaration of the index, not only those in ``only``
    (a struct is persisted when any code persists it); ``persisted_extra`` adds ``(dir, name)`` pairs known
    to be persisted elsewhere (the helper's facts). A value whose struct cannot be named (or that may hold one
    inside a field of interface type) gives ONE response with ``type: None`` per call, next to the structs that
    were resolved; it is never expanded into every persisted struct of the scan."""
    ix = index or Index.load(Path(root), dirs)
    ob = _Objects(ix)
    ob.persisted_targets |= set(persisted_extra)
    sites: list = []
    for d in ix.decls:
        key = (d.fi.rel, d.node.start_point[0] + 1)
        outside = only is not None and key not in only
        if outside and not persist_all:
            continue
        try:
            da = DeclAnalyzer(ix, d)
            da.prepare()
        except (_Budget, RecursionError, Exception):
            if failed is not None and not outside:
                failed.append(key)
            continue
        for n in da.nodes:
            if n.type not in ("call_expression", "type_conversion_expression"):
                continue
            try:
                _visit_call(ob, da, n, sites, persist_only=outside)
            except Exception:
                if failed is not None and not outside and key not in failed:
                    failed.append(key)
                continue
    responses: list = []
    seen = set()
    for da, n, row, c, found, unres in sites:
        structs: list = sorted(set(found))
        if unres or any(ob.hidden(sid) for sid in found):
            structs.append(None)                   # one type-less response: the rule reports the call as REVIEW
        for sid in structs:
            if sid is not None:
                ob.used.add(sid)
            point = da._point(n, da.api_name(c, row))
            key = (da.fi.rel, point["line"], point["closure_line"], point["api"], sid)
            if key in seen:
                continue
            seen.add(key)
            responses.append({"api": point["api"], "file": point["file"], "line": point["line"],
                              "function": point["function"], "closure_line": point["closure_line"],
                              "type": _struct_id(*sid) if sid is not None else None, "resolution": "name"})
    structs = _build_structs(ob)
    responses.sort(key=lambda r: (r["file"], r["line"], r["api"], r["type"] or ""))
    return structs, responses


def _visit_call(ob: _Objects, da: DeclAnalyzer, n: Node, sites: list, persist_only: bool = False) -> None:
    c = da.callee(n)
    if c.kind not in ("pkgfunc", "method"):
        return
    args = da._arg_nodes(n)
    for row in da.rows(c, "sources") if not persist_only else ():
        y = row["yields"]
        if y.startswith("arg:") and int(y[4:]) < len(args):
            found, _ = ob.refs(da, args[int(y[4:])])
            ob.used |= found
    for sec in ("persist", "data_access"):
        for row in da.rows(c, sec):
            for pos in da._positions(row["args"], len(args), None):
                found, _ = ob.refs(da, args[pos])
                if not persist_only:
                    ob.used |= found
                ob.persisted_targets |= found
    if persist_only:
        return
    for row in da.rows(c, "serializers"):
        found: set = set()
        unres = False
        for pos in da._positions(row["args"], len(args), None):
            f, u = ob.refs(da, args[pos])
            found |= f
            unres = unres or u
        ob.used |= found
        sites.append((da, n, row, c, found, unres))


def _field_ref(ob: _Objects, tn: Node, fi: FileInfo, pkg: PkgInfo, da_cache: dict) -> str | None:
    da = da_cache.get(pkg.dir)
    if da is None:
        first = pkg.files[0]
        da = DeclAnalyzer(ob.ix, Decl(first.tree.root_node, first, pkg, None, "", None))
        da_cache[pkg.dir] = da
    tr = da.tref(tn, fi, pkg)
    found, _ = ob._peel(da, tr)
    return _struct_id(*sorted(found)[0]) if found else None


def _has_persist_marks(spec: Node, fi: FileInfo, pkg: PkgInfo) -> bool:
    ty = spec.child_by_field_name("type")
    for fd in _walk(ty):
        if fd.type != "field_declaration":
            continue
        tags = _tags(fd)
        if any(k in tags for k in _PERSIST_TAGS):
            return True
        if not fd.children_by_field_name("name"):
            tn = fd.child_by_field_name("type")
            if tn is not None and tn.type == "qualified_type" and _t(tn.child_by_field_name("name")) == "Model":
                alias = _t(tn.child_by_field_name("package"))
                if "gorm" in fi.imports.get(alias, alias):
                    return True
    return False


def _persisted(ob: _Objects) -> set:
    """Struct ids of every persisted struct in the scan: marked by tag or ``gorm.Model``, or used as a target."""
    out: set = set()
    for pkg in ob.ix.pkgs.values():
        for name, (spec, fi) in pkg.types.items():
            sn = ob.struct_node(pkg.dir, name)
            if sn is not None and ((pkg.dir, name) in ob.persisted_targets or _has_persist_marks(spec, fi, pkg)):
                out.add((pkg.dir, name))
    return out


def _build_structs(ob: _Objects) -> list[dict]:
    persisted = _persisted(ob)
    cache: dict = {}
    wanted: dict = {}
    frontier = sorted(ob.used)
    for level in range(_MAX_DEPTH + 1):
        nxt: list = []
        for sid in frontier:
            if sid in wanted:
                continue
            sn = ob.struct_node(*sid)
            if sn is None:
                continue
            wanted[sid] = sn
            spec, fi, pkg = sn
            for fd in _walk(spec.child_by_field_name("type")):
                if fd.type == "field_declaration":
                    tn = fd.child_by_field_name("type")
                    ref = _field_ref(ob, tn, fi, pkg, cache) if tn is not None else None
                    if ref is not None:
                        d, _, nm = ref.rpartition(".")
                        nxt.append((d, nm))
        frontier = sorted(set(nxt))
    out: list = []
    for sid in sorted(wanted):
        spec, fi, pkg = wanted[sid]
        fields = []
        for fd in _walk(spec.child_by_field_name("type")):
            if fd.type != "field_declaration":
                continue
            tn = fd.child_by_field_name("type")
            tags = _tags(fd)
            jname = tags.get("json")
            jhidden = jname is not None and jname.split(",")[0] == "-" and "," not in jname
            jval = None if jname is None or jhidden else (jname.split(",")[0] or None)
            bhidden = jhidden or tags.get("binding") == "-"
            names = [_t(x) for x in fd.children_by_field_name("name")]
            embedded = not names
            if embedded:
                names = [re.split(r"[\[\s]", _t(tn).lstrip("*"))[0].rsplit(".", 1)[-1]] if tn is not None else []
            ref = _field_ref(ob, tn, fi, pkg, cache) if tn is not None else None
            for nm in names:
                fields.append({"name": nm, "json": jval, "json_hidden": jhidden, "binding_hidden": bhidden,
                               "type_ref": ref, "embedded": embedded})
        out.append({"id": _struct_id(*sid), "name": sid[1], "file": fi.rel, "line": _line(spec),
                    "persisted": sid in persisted, "resolution": "name", "fields": fields})
    return out
