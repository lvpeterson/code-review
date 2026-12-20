"""Degraded Go front end: single-function taint and object-id facts (no types).

Produces the ``flows`` of fact schema v2 from tree-sitter syntax alone, one declaration at a time (a function or
method with its func literals, or one package-level ``var`` declaration). Every flow has ``resolution: "name"``.

What it never does is call something safe that it cannot prove safe:

* A catalog row is matched by import alias, or by a declared variable, parameter, field or constructor-result type
  in the same package. When the receiver's type is unknown the method NAME still matches if the package imports the
  catalog row's package (in any file of the directory); such a match sets ``via_unknown``.
* Assignments only add taint. A sanitizer applies only to the expression it wraps, and only when the call itself is
  resolved by import alias or declared type; it is never applied to a name-only match.
* A sink condition (``when``) removes a flow only when the syntax proves it: a literal struct or map for
  ``string_only`` and ``map_keys``, a constant header name other than ``Location``, ``os.Stdout``-like writers, a
  constant placeholder count for ``select_columns``. Everything else keeps the flow (``html_response`` keeps it with
  ``detail: content_type_unknown``; ``nosql_filter`` and ``interface_target`` always keep it with ``via_unknown``).
* ``unproven`` flows report a sink argument that depends on a parameter, receiver or struct field, package variable
  or the result of a call outside the catalog, for the classes that do not need a request source (the html/template conversions included).

Cross-function flow is not tracked. An analysis failure in a declaration is reported in ``limited_functions``
(reason ``analysis failed``), never silently skipped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path

import tree_sitter_go as tsgo
from tree_sitter import Language, Node, Parser

from languages.go.files import is_skipped, iter_go_files, iter_go_mods
from languages.go.frontend_alloc import HARD as _ALLOC_HARD, WEAK as _ALLOC_WEAK, AllocProver, limit_refs
from languages.go.frontend_common import (_default_name, _imports, _is_generated, _is_std, _line, _parse_gomod,
                                         _str, _t, _walk)
from languages.go.tables import Tables, load_tables, pkg_candidates

_GO = Language(tsgo.language())

# origins of a persisted value that whoever calls the function (or sets the variable) may fill from a request
_WRITE_ORIGINS = ("parameter ", "receiver ", "result of ", "package variable ")
UNPROVEN_CLASSES = frozenset({"sql", "command", "nosql", "ldap", "template", "path", "redirect", "ssrf", "xss_html",
                              "xss_context"})
_SECTIONS = ("sources", "sinks", "conversions", "sanitizers", "propagators", "identity", "data_access",
             "persist", "serializers")
_MAX_PASSES = 40
_GORM_PKGS = ("gorm.io/gorm", "github.com/jinzhu/gorm")
_ESC1 = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92, '"': 34}
_QID = r"(?:[A-Za-z_][A-Za-z0-9_]*|`[A-Za-z_][A-Za-z0-9_]*`|\"[A-Za-z_][A-Za-z0-9_]*\")"
_CONJ = re.compile(r"(?:" + _QID + r"\.)?" + _QID + r"[ \t\r\n\f\v]*=[ \t\r\n\f\v]*(\?|\$[1-9][0-9]*)", re.A)
_AND = re.compile(r"[ \t\r\n\f\v]+AND[ \t\r\n\f\v]+", re.I | re.A)
_SQL_TAIL = re.compile(r"[ \t\r\n\f\v]*(?:ORDER[ \t\r\n\f\v]+BY|GROUP[ \t\r\n\f\v]+BY|LIMIT|OFFSET|FOR[ \t\r\n\f\v]+UPDATE|RETURNING)\b",
                       re.I | re.A)
_TAIL_BAD = re.compile(r"\b(?:UNION|INTERSECT|EXCEPT|SELECT|WHERE|JOIN|OR|AND|NOT)\b", re.I)
_WS = r"[ \t\r\n\f\v]+"
_TBL = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?"
_HEAD_WORDS = re.compile(r"\b(?:UNION|INTERSECT|EXCEPT|SELECT|WHERE|JOIN|WITH|VALUES|RETURNING)\b", re.I | re.A)
# the whole statement before WHERE: one plain SELECT .. FROM t, UPDATE t SET .., or DELETE FROM t -- nothing else
_HEAD_OK = (
    re.compile(r"[ \t\r\n\f\v]*SELECT" + _WS + r"[^?$();]+?" + _WS + r"FROM" + _WS + _TBL + r"(?:" + _WS + r"(?:AS" + _WS +
               r")?[A-Za-z_][A-Za-z0-9_]*)?[ \t\r\n\f\v]*", re.I | re.A),
    re.compile(r"[ \t\r\n\f\v]*UPDATE" + _WS + _TBL + _WS + r"SET" + _WS + r"[^();]+", re.I | re.A),
    re.compile(r"[ \t\r\n\f\v]*DELETE" + _WS + r"FROM" + _WS + _TBL + r"[ \t\r\n\f\v]*", re.I | re.A),
)
def _go_unquote(body: str) -> str | None:
    """Decode the inside of a Go interpreted string literal; None when it is not valid."""
    out = bytearray()
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch != "\\":
            out += ch.encode("utf-8")
            i += 1
            continue
        i += 1
        if i >= n:
            return None
        e = body[i]
        if e in _ESC1:
            out.append(_ESC1[e])
            i += 1
        elif e == "x" and re.fullmatch(r"[0-9A-Fa-f]{2}", body[i + 1:i + 3]):
            out.append(int(body[i + 1:i + 3], 16))
            i += 3
        elif e in "01234567" and re.fullmatch(r"[0-7]{3}", body[i:i + 3]) and int(body[i:i + 3], 8) < 256:
            out.append(int(body[i:i + 3], 8))
            i += 3
        elif e in "uU":
            w = 4 if e == "u" else 8
            h = body[i + 1:i + 1 + w]
            if not re.fullmatch(r"[0-9A-Fa-f]{%d}" % w, h) or int(h, 16) > 0x10FFFF or 0xD800 <= int(h, 16) < 0xE000:
                return None
            out += chr(int(h, 16)).encode("utf-8")
            i += 1 + w
        else:
            return None
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _and_eq_placeholders(text: str) -> list | None:
    """Placeholders of ``col = ? AND col = ?``; None for anything else (the filter allowlist)."""
    t = text.strip(" \t\r\n\f\v")
    if t.startswith("(") and t.endswith(")"):
        t = t[1:-1].strip(" \t\r\n\f\v")
    ph = []
    for part in _AND.split(t):
        m = _CONJ.fullmatch(part)
        if m is None:
            return None
        ph.append(m.group(1))
    if len({p[0] for p in ph}) != 1:
        return None
    return ph


_RAW_SQL_PKGS = frozenset({"database/sql", "github.com/jmoiron/sqlx", "github.com/jackc/pgx", "github.com/jackc/pgx/pgxpool",
                           "github.com/jackc/pgx/v4", "github.com/jackc/pgx/v4/pgxpool", "github.com/jackc/pgx/v5",
                           "github.com/jackc/pgx/v5/pgxpool", "github.com/jackc/pgxpool"})
_MAX_NODES = 150_000
_MAX_HOPS = 20
_MAX_STEPS = 3_000_000       # merged taint entries per declaration and phase (solve, check): a work cap, not time

_ID_WORDS = {"id", "ids", "uid", "uuid", "guid"}
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

# types whose values cannot carry an injection payload (byte, rune, uint8 and int32 are NOT in the list)
_CLEAN_PARAM_TYPES = frozenset({"int", "int8", "int16", "int64", "uint", "uint16", "uint32", "uint64", "uintptr",
                                "float32", "float64", "bool", "error", "complex64", "complex128"})
_BASIC_TYPES = _CLEAN_PARAM_TYPES | {"string", "byte", "rune", "uint8", "int32"}
_BUILTIN_CLEAN_CALLS = frozenset({"len", "cap", "make", "new", "delete", "close", "clear", "print", "println",
                                  "panic", "recover"})
_BUILTIN_PASS_CALLS = frozenset({"append", "copy", "min", "max", "complex", "real", "imag"})
_CONSTANT_NAMES = frozenset({"true", "false", "nil", "iota", "_"})
_CLEAN_RESULT_PKGS = frozenset({"time", "flag"})
_CLEAN_RESULT_FUNCS = frozenset({("os", "Getenv"), ("os", "LookupEnv")})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish", "cmd", "powershell", "pwsh"})
_SHELL_FLAGS = frozenset({"-c", "/c", "-command", "-lc"})
_HARMLESS_WRITERS = frozenset({("os", "File"), ("bytes", "Buffer"), ("strings", "Builder")})
_WHOLE_REQUEST = frozenset({"PostFormMap", "QueryMap", "GetPostFormMap", "GetQueryMap", "Form", "PostForm",
                            "MultipartForm"})
_LITERAL_TYPES = frozenset({
    "interpreted_string_literal", "raw_string_literal", "int_literal", "float_literal", "imaginary_literal",
    "rune_literal", "true", "false", "nil", "iota", "interpreted_string_literal_content",
    "raw_string_literal_content", "escape_sequence", "comment"})
_TYPE_NODES = frozenset({"array_type", "slice_type", "map_type", "pointer_type", "interface_type", "struct_type",
                         "function_type", "channel_type", "generic_type", "qualified_type", "type_identifier"})


def _is_id_like(name: str) -> bool:
    words = _CAMEL.sub("_", name).replace("-", "_").split("_")
    return any(w.lower() in _ID_WORDS for w in words if w)


# --------------------------------------------------------------------------
# taint sets

@dataclass(frozen=True)
class Origin:
    kind: str                # request | outbound | unproven | identity
    name: str | None
    api: str
    file: str
    line: int
    function: str | None
    closure: int | None
    idlike: bool = False
    src: bool = False        # an unproven framework-parameter origin read through a catalog request source


class Info:
    __slots__ = ("hops", "unk")

    def __init__(self, hops: tuple, unk: bool):
        self.hops = hops
        self.unk = unk


def _tadd(dst: dict, key: tuple, hops: tuple, unk: bool) -> bool:
    cur = dst.get(key)
    if cur is None:
        dst[key] = Info(hops, unk)
        return True
    if unk and not cur.unk:
        cur.unk = True
        return True
    return False


def _tmerge(dst: dict, src: dict, hop: tuple | None = None, unk: bool = False,
            clean: frozenset | None = None) -> bool:
    changed = False
    for (origin, cleaned), info in list(src.items()):
        hops = info.hops
        if hop is not None and len(hops) < _MAX_HOPS and (not hops or hops[-1] != hop):
            hops = hops + (hop,)
        key = (origin, cleaned | clean) if clean else (origin, cleaned)
        if _tadd(dst, key, hops, info.unk or unk):
            changed = True
    return changed


def _union(*sets: dict) -> dict:
    out: dict = {}
    for s in sets:
        _tmerge(out, s)
    return out


# --------------------------------------------------------------------------
# types

@dataclass(frozen=True)
class TRef:
    kind: str                # ext | extname | local | map | slice | basic | other
    a: str | None = None     # ext: import path; extname: unresolved qualifier; local: package dir; basic: name
    b: str | None = None     # type name
    elem: "TRef | None" = None


_UNKNOWN = object()          # a declaration whose type could not be inferred
_AMBIG = object()            # a name declared with different types in one declaration


@dataclass
class FileInfo:
    rel: str
    pkg: str
    src: bytes
    tree: object
    imports: dict


@dataclass
class PkgInfo:
    dir: str
    files: list = field(default_factory=list)
    cand_paths: set = field(default_factory=set)
    funcs: dict = field(default_factory=dict)         # name -> (node, FileInfo)
    methods: dict = field(default_factory=dict)       # (type, name) -> (node, FileInfo)
    method_names: set = field(default_factory=set)
    types: dict = field(default_factory=dict)         # name -> (type_spec node, FileInfo)
    fields: dict = field(default_factory=dict)        # type -> {field: (type node, FileInfo)}
    embedded: dict = field(default_factory=dict)      # type -> [(type node, FileInfo)]
    vars: dict = field(default_factory=dict)          # name -> (type node | None, value node | None, FileInfo)
    consts: dict = field(default_factory=dict)        # name -> value node | None


@dataclass
class Decl:
    node: Node
    fi: FileInfo
    pkg: PkgInfo
    fn_id: str | None
    name: str
    recv_type: str | None


def _recv_type(node: Node) -> str | None:
    recv = node.child_by_field_name("receiver")
    if recv is None:
        return None
    for p in recv.named_children:
        if p.type == "parameter_declaration":
            return re.split(r"[\[\s]", _t(p.child_by_field_name("type")).lstrip("*"))[0]
    return None


def _dot_imports(root: Node) -> tuple:
    out: list = []
    for n in _walk(root):
        if n.type != "import_spec":
            continue
        name = n.child_by_field_name("name")
        path = _str(n.child_by_field_name("path"))
        if name is not None and _t(name) == "." and path and path not in out:
            out.append(path)
    return tuple(out)


def load_modules(root: Path) -> tuple[list[dict], list[str]]:
    """``(modules, diagnostics)``: path and directory of every readable go.mod under ``root`` (vendored and
    skipped directories excepted). An unreadable go.mod is a diagnostic, never a module."""
    mods: list[dict] = []
    diags: list[str] = []
    for p in iter_go_mods(root):
        rel = p.relative_to(root)
        if is_skipped(rel):
            continue
        try:
            mod = _parse_gomod(p.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            diags.append(f"{rel.as_posix()}: unreadable")
            continue
        mods.append({"path": mod["path"], "dir": rel.parent.as_posix() or "."})
    return mods, diags


class Index:
    """Packages (one per directory), declarations and the catalog name indexes of one scan."""

    def __init__(self, files: list, tables: Tables | None = None, modules: list | None = None):
        self.tables = tables or load_tables()
        self.files = list(files)
        # (module path, directory relative to the root) of every readable go.mod; an import path names a scanned
        # package only through one of them. Without any, no import names a scanned package (the answer is unknown).
        self.modules: list[dict] = list(modules or [])
        self.pkgs: dict[str, PkgInfo] = {}
        self.decls: list[Decl] = []
        self.diagnostics: list[str] = []
        self.by_name: dict[str, dict[str, list]] = {}
        self.recv_names: set = set()
        # import paths of ``import . "path"`` per file (members are used without a qualifier)
        self.dots: dict[str, tuple] = {f.rel: _dot_imports(f.tree.root_node) for f in self.files}
        self._build_name_index()
        for f in self.files:
            self.pkgs.setdefault(f.pkg, PkgInfo(f.pkg)).files.append(f)
        for pkg in self.pkgs.values():
            self._index_pkg(pkg)
        self._collect_decls()

    @classmethod
    def load(cls, root: Path, dirs: list[str] | None = None) -> "Index":
        wanted = [d.strip("/").replace("\\", "/") for d in dirs] if dirs is not None else None
        files, diags = [], []
        for p in iter_go_files(root):
            rel = p.relative_to(root)
            if is_skipped(rel) or p.name.endswith("_test.go"):
                continue
            if wanted is not None and "." not in wanted and "" not in wanted:
                r = rel.as_posix()
                if not any(r == d or r.startswith(d + "/") for d in wanted):
                    continue
            try:
                src = p.read_bytes()
                if _is_generated(src):
                    continue
                tree = Parser(_GO).parse(src)
            except Exception:
                diags.append(f"{rel.as_posix()}: unreadable")
                continue
            if tree.root_node.has_error:
                diags.append(f"{rel.as_posix()}: syntax error")
            files.append(FileInfo(rel.as_posix(), rel.parent.as_posix() or ".", src, tree,
                                  _imports(tree.root_node)))
        mods, mdiags = load_modules(root)
        idx = cls(files, modules=mods)
        idx.diagnostics.extend(diags + mdiags)
        return idx

    def import_pkgs(self, path: str) -> list:
        """The scanned package an import path names: the path must lie under the path of a scanned module (the
        longest such module path wins) and its directory in that module must be a scanned package. Never by a
        directory suffix: a third-party path that ends in the same directory names nothing here."""
        best = None
        for m in self.modules:
            mp = m.get("path") or ""
            if mp and (path == mp or path.startswith(mp + "/")) and (best is None or len(mp) > len(best["path"])):
                best = m
        if best is None:
            return []
        rest = path[len(best["path"]):].strip("/")
        d = "/".join(x for x in (best["dir"], rest) if x and x != ".") or "."
        pkg = self.pkgs.get(d)
        return [pkg] if pkg is not None else []

    # -- catalog name index
    def _build_name_index(self) -> None:
        taint = self.tables.taint
        for sec in _SECTIONS:
            rows = taint["data_access"]["matchers"] if sec == "data_access" else taint[sec]
            by: dict[str, list] = {}
            for r in rows:
                if r.get("recv") is not None and r["recv"] != "*" and r["name"] != "*":
                    by.setdefault(r["name"], []).append(r)
                if r.get("recv") not in (None, "*"):
                    self.recv_names.add((_default_name(r["pkg"]), r["recv"]))
            self.by_name[sec] = by

    # -- package indexes
    def _index_pkg(self, pkg: PkgInfo) -> None:
        for fi in pkg.files:
            for imp in (*fi.imports.values(), *self.dots.get(fi.rel, ())):
                pkg.cand_paths.update(pkg_candidates(imp))
            root = fi.tree.root_node
            for node in root.named_children:
                t = node.type
                if t == "function_declaration":
                    pkg.funcs.setdefault(_t(node.child_by_field_name("name")), (node, fi))
                elif t == "method_declaration":
                    rt = _recv_type(node)
                    name = _t(node.child_by_field_name("name"))
                    if rt:
                        pkg.methods.setdefault((rt, name), (node, fi))
                    pkg.method_names.add(name)
                elif t == "type_declaration":
                    for spec in node.named_children:
                        if spec.type == "type_spec":
                            self._index_type(pkg, spec, fi)
                elif t == "var_declaration":
                    for spec in _walk(node):
                        if spec.type == "var_spec":
                            names = [_t(c) for c in spec.children_by_field_name("name")]
                            value = spec.child_by_field_name("value")
                            vals = value.named_children if value is not None else []
                            for i, nm in enumerate(names):
                                v = vals[i] if len(vals) == len(names) else None
                                pkg.vars.setdefault(nm, (spec.child_by_field_name("type"), v, fi))
                elif t == "const_declaration":
                    for spec in _walk(node):
                        if spec.type == "const_spec":
                            names = [_t(c) for c in spec.children_by_field_name("name")]
                            value = spec.child_by_field_name("value")
                            vals = value.named_children if value is not None else []
                            for i, nm in enumerate(names):
                                pkg.consts.setdefault(nm, vals[i] if len(vals) == len(names) else None)

    @staticmethod
    def _index_type(pkg: PkgInfo, spec: Node, fi: FileInfo) -> None:
        name = _t(spec.child_by_field_name("name"))
        pkg.types.setdefault(name, (spec, fi))
        ty = spec.child_by_field_name("type")
        if ty is None or ty.type != "struct_type":
            return
        for fd in _walk(ty):
            if fd.type != "field_declaration":
                continue
            tn = fd.child_by_field_name("type")
            names = fd.children_by_field_name("name")
            if tn is None:
                continue
            if names:
                for nm in names:
                    pkg.fields.setdefault(name, {}).setdefault(_t(nm), (tn, fi))
            else:
                pkg.embedded.setdefault(name, []).append((tn, fi))

    # -- declarations
    def _collect_decls(self) -> None:
        seen: dict[str, int] = {}
        for fi in self.files:
            pkg = self.pkgs[fi.pkg]
            for node in fi.tree.root_node.named_children:
                if node.type in ("function_declaration", "method_declaration"):
                    name = _t(node.child_by_field_name("name"))
                    rt = _recv_type(node)
                    fid = f"{fi.pkg}.({rt}).{name}" if rt else f"{fi.pkg}.{name}"
                    if not node.has_error:
                        n = 1
                        base = fid
                        while fid in seen:
                            n += 1
                            fid = f"{base.split('#')[0]}#{n}"
                        seen[fid] = 1
                    self.decls.append(Decl(node, fi, pkg, fid, name, rt))
                elif node.type in ("var_declaration", "ERROR"):
                    # a syntax error can leave a function's body outside its declaration: it is analysed too
                    self.decls.append(Decl(node, fi, pkg, None, "", None))


# --------------------------------------------------------------------------
# callee resolution

@dataclass
class Callee:
    kind: str                       # pkgfunc | method | local | conv | builtin | clean | dyn | lit
    name: str = ""
    pkg: str | None = None          # import path for pkgfunc
    targets: list = field(default_factory=list)   # [(import path, type name)] for typed receivers
    alias: tuple | None = None      # (unresolved qualifier, type name)
    recv_node: Node | None = None
    lit: Node | None = None
    text: str = ""
    local_decl: tuple | None = None
    _res: dict | None = None
    name_only: bool = False         # rows came from the name fallback


# Key of a limited entry whose declaration produced no flows at all (the node budget, or a work cap whose
# fallback failed). It tells ``model`` that the declaration was not analysed; the fact document drops it.
_DROPPED = "no_flows"


class _Budget(Exception):
    pass


class _WorkCap(_Budget):
    """The per-declaration step budget ran out."""


def _strip(n: Node | None) -> Node | None:
    """Parentheses, ``&`` and ``*`` removed."""
    while n is not None:
        if n.type == "parenthesized_expression" and n.named_child_count == 1:
            n = n.named_children[0]
        elif n.type == "unary_expression" and _t(n.child_by_field_name("operator")) in ("&", "*"):
            n = n.child_by_field_name("operand")
        else:
            break
    return n


def _root_ident(n: Node | None) -> str | None:
    while n is not None:
        if n.type == "identifier":
            return _t(n)
        if n.type in ("selector_expression", "index_expression", "slice_expression",
                      "type_assertion_expression"):
            n = n.child_by_field_name("operand")
        elif n.type == "parenthesized_expression" and n.named_child_count == 1:
            n = n.named_children[0]
        elif n.type == "unary_expression":
            n = n.child_by_field_name("operand")
        elif n.type == "call_expression":
            return None
        else:
            return None
    return None


# A pseudo class in the cleaned set: the data went into a part of an outgoing request that does not decide where it
# is sent (method, body, header, context). Only a variable that holds a whole request keeps the mark (see
# DeclAnalyzer._request_expr); any other use of the data drops it, so a body that is read back counts in full.
_REQ_PART = frozenset({"request_part"})
_REQ_DEST_FIELDS = frozenset({"URL", "Host"})
_REQ_BUILDERS = {"NewRequest": 1, "NewRequestWithContext": 2}       # name -> position of the URL
_REQ_SINKS = frozenset({("net/http", "Client", "Do"), ("net/http", "Transport", "RoundTrip")})


def _unmark(ts: dict) -> dict:
    if not any(_REQ_PART <= cl for (_o, cl) in ts):
        return ts
    out: dict = {}
    for (o, cl), info in ts.items():
        _tadd(out, (o, cl - _REQ_PART), info.hops, info.unk)
    return out


class CallEval:
    __slots__ = ("raw", "cleaned", "clean_idx", "origins")

    def __init__(self, raw: dict):
        self.raw = raw
        self.cleaned: dict | None = None
        self.clean_idx = 0
        self.origins: list = []

    def get(self, i: int) -> dict:
        if self.cleaned is not None and i == self.clean_idx:
            return self.cleaned
        return self.raw


class DeclAnalyzer:
    """Taint of one declaration and its func literals."""

    def __init__(self, index: Index, decl: Decl, with_unproven: bool = False):
        # with_unproven: also emit the unproven candidate at a sink whose argument carries request taint too
        # (the model keeps only the unproven flows of functions the helper analysed; a request flow of the front
        # end would be dropped there, and the callee's own value must not vanish with it)
        self.with_unproven = with_unproven
        self.ix = index
        self.tables = index.tables
        self.decl = decl
        self.fi = decl.fi
        self.pkg = decl.pkg
        self.fn_id = decl.fn_id
        self.node = decl.node
        self.env: dict[str, dict] = {}
        self.built: set = set()             # variables that hold a request this declaration built
        self.shared: dict[str, bool] = {}   # see _shared_request
        self.declared: set[str] = set()
        self.types: dict = {}
        self.bound: dict[str, dict] = {}      # var -> {Origin: True} request binds that reach the whole value
        self.changed = False
        self.nodes: list[Node] = []
        self.flows: list[dict] = []
        self._callees: dict = {}
        self.fnvals: dict[str, list] = {}      # name -> selector values assigned to it (``f := db.Query``)
        self.litvals: dict[str, list] = {}     # name -> func literals assigned to it
        self._lit_active: set = set()
        self._const_depth = 0
        self._alloc: AllocProver | None = None
        self.steps = 0
        self.step_limit: int | None = _MAX_STEPS

    def _tick(self, k: int) -> None:
        self.steps += k
        if self.step_limit is not None and self.steps > self.step_limit:
            raise _WorkCap()

    def _m(self, dst: dict, src: dict, *a, **kw) -> bool:
        self._tick(len(src) + 1)
        return _tmerge(dst, src, *a, **kw)

    def _m_new(self, src: dict, clean: frozenset) -> dict:
        out: dict = {}
        self._m(out, src, clean=clean)
        return out

    def _u(self, *sets: dict) -> dict:
        self._tick(sum(len(x) for x in sets) + 1)
        return _union(*sets)

    # ---------------------------------------------------------------- alloc (GO-RES-004)
    def sub_analyzer(self, ent) -> "DeclAnalyzer | None":
        """A prepared analyzer (no taint pass) for a package function: the constants and names of its body."""
        cache = self.ix.__dict__.setdefault("_alloc_subs", {})
        key = (ent[1].rel, ent[0].start_byte)
        if key not in cache:
            d = next((x for x in self.ix.decls if x.fi.rel == key[0] and x.node.start_byte == key[1]
                      and x.node.type in ("function_declaration", "method_declaration")), None)
            sub = None
            if d is not None:
                try:
                    sub = DeclAnalyzer(self.ix, d)
                    sub.prepare()
                except Exception:
                    sub = None
            cache[key] = sub
        return cache[key]

    def alloc_bound(self, arg: Node, at: Node) -> int:
        """HARD when the value of ``arg`` at ``at`` is proven small, WEAK when a limit check touches it, else 0
        (see languages.go.frontend_alloc)."""
        if self._alloc is None:
            self._alloc = AllocProver(self)
        try:
            return self._alloc.bounded(arg, at)
        except RecursionError:
            return 0

    def alloc_low(self, arg: Node, at: Node) -> bool:
        """True when the value of ``arg`` at ``at`` is proven not negative."""
        if self._alloc is None:
            self._alloc = AllocProver(self)
        try:
            return self._alloc.lower_ok(arg, at)
        except RecursionError:
            return False

    def _emit_alloc(self, n: Node, api: str, pos: int, arg: Node, unk: bool, need_low: bool = False) -> None:
        """Grade the value: CLEAR (a proven upper bound, and a proven lower bound where a negative value is
        dangerous too), SEEN (a bound was seen, not proven: REVIEW, with its own text) or NONE."""
        bound = self.alloc_bound(arg, n)
        detail = None
        if bound == _ALLOC_HARD:
            if not need_low or self.alloc_low(arg, n):
                return
            detail, unk = "alloc_negative_limit", True
        elif bound == _ALLOC_WEAK:
            big = self._alloc.big if self._alloc is not None else 0
            detail, unk = (f"alloc_bound_large:{big}" if big else "alloc_bound_seen"), True
        for (o, cl), info in self.ev(arg).items():
            if o.kind in ("request", "outbound") and "alloc" not in cl:
                self._emit("alloc", o, info, self._point(n, api, pos), unk, detail)

    def _check_make(self, n: Node, args: list) -> None:
        """``make([]T, n)``, ``make([]T, n, m)``, ``make(map[K]V, n)``, ``make(chan T, n)``: the sizes are sinks."""
        if len(args) < 2:
            return
        for i in (1, 2):
            if i < len(args) and not (i == 2 and _t(args[2]) == _t(args[1])):
                self._emit_alloc(n, "make", i - 1, args[i], False)

    def _limit_positions(self, row: dict, args: list):
        """(positions, via_unknown) of the arguments that line up with a LIMIT placeholder of a constant query,
        or None when the call is no sink (a query that is not constant, one without a LIMIT, no placeholders)."""
        q = row.get("query_arg")
        if q is None or q >= len(args):
            return None
        query = self.const_str(args[q], decode=True)
        if query is None:
            return None
        refs = limit_refs(query)
        if not refs:
            return None
        rest = list(range(q + 1, len(args)))
        if not rest:
            return None
        spread = any(args[i].type == "variadic_argument" for i in rest)
        out: list = []
        unk = spread
        for ref in refs:
            if ref is not None and not spread and ref < len(rest):
                out.append(rest[ref])
            else:
                out.extend(rest)
                unk = True
        return sorted(set(out)), unk

    # ---------------------------------------------------------------- setup
    def prepare(self) -> None:
        self.nodes = list(_walk(self.node))
        if len(self.nodes) > _MAX_NODES:
            raise _Budget()
        self._prepass()

    def _origin(self, kind: str, api: str, node: Node, name: str | None = None, idlike: bool = False) -> Origin:
        return Origin(kind, name, api, self.fi.rel, _line(node), self.fn_id, self._closure_line(node), idlike)

    def _closure_line(self, node: Node) -> int | None:
        n = node.parent
        while n is not None and n.id != self.node.id:
            if n.type == "func_literal":
                return _line(n)
            n = n.parent
        return None

    def _unproven(self, api: str, node: Node, unk: bool = False) -> dict:
        out: dict = {}
        _tadd(out, (self._origin("unproven", api, node), frozenset()), (), unk)
        return out

    # ---------------------------------------------------------------- types
    def tref(self, tn: Node | None, fi: FileInfo | None = None, pkg: PkgInfo | None = None) -> TRef | None:
        fi = fi or self.fi
        pkg = pkg or self.ix.pkgs[fi.pkg]
        if tn is None:
            return None
        t = tn.type
        if t == "type_identifier":
            name = _t(tn)
            if name in pkg.types:
                return TRef("local", pkg.dir, name)
            if name in _BASIC_TYPES:
                return TRef("basic", name)
            hits = [p for p in self.ix.dots.get(fi.rel, ()) if (_default_name(p), name) in self.ix.recv_names]
            if len(hits) == 1:
                return TRef("ext", hits[0], name)
            return None
        if t == "qualified_type":
            alias = _t(tn.child_by_field_name("package"))
            name = _t(tn.child_by_field_name("name"))
            if alias in fi.imports:
                return TRef("ext", fi.imports[alias], name)
            return TRef("extname", alias, name)
        if t in ("pointer_type", "parenthesized_type", "type_elem"):
            return self.tref(tn.named_children[0], fi, pkg) if tn.named_children else None
        if t == "generic_type":
            return self.tref(tn.child_by_field_name("type"), fi, pkg)
        if t in ("slice_type", "array_type", "implicit_length_array_type"):
            return TRef("slice", elem=self.tref(tn.child_by_field_name("element"), fi, pkg))
        if t == "map_type":
            return TRef("map", elem=self.tref(tn.child_by_field_name("value"), fi, pkg))
        if t in ("struct_type", "interface_type", "function_type", "channel_type"):
            return TRef("other")
        return None

    def underlying(self, tr: TRef | None, depth: int = 0) -> TRef | None:
        """A local named type that is a map or slice seen as that map or slice."""
        if tr is not None and tr.kind == "local" and depth < 4:
            pkg = self.ix.pkgs.get(tr.a)
            spec = pkg.types.get(tr.b) if pkg else None
            if spec is not None:
                ty = spec[0].child_by_field_name("type")
                if ty is not None and ty.type in ("map_type", "slice_type", "array_type"):
                    return self.tref(ty, spec[1], pkg)
        return tr

    def _decl_result_trefs(self, decl: Node, fi: FileInfo) -> list:
        res = decl.child_by_field_name("result")
        if res is None:
            return []
        if res.type != "parameter_list":
            return [self.tref(res, fi)]
        out = []
        for p in res.named_children:
            if p.type in ("parameter_declaration", "variadic_parameter_declaration"):
                tr = self.tref(p.child_by_field_name("type"), fi)
                out.extend([tr] * max(1, len(p.children_by_field_name("name"))))
        return out

    def result_trefs(self, call: Node) -> list:
        """Declared result types of a call to a function or method of this package; [] when unknown."""
        c = self.callee(call)
        if c.kind == "local" and c.local_decl is not None:
            return self._decl_result_trefs(c.local_decl[0], c.local_decl[1])
        if c.kind == "conv":
            tn = call.child_by_field_name("type")
            if tn is None:
                tn = call.child_by_field_name("function")
            return [self.tref(tn)] if tn is not None else []
        if c.kind == "pkgfunc" and c.pkg == "context" and c.name.startswith("With"):
            ctx = TRef("ext", "context", "Context")             # a context derived from another one
            return [ctx] if c.name in ("WithValue", "WithoutCancel") else [ctx, TRef("other")]
        if c.kind == "builtin" and c.name == "append":
            args = self._arg_nodes(call)                       # append has the type of its first argument
            tr = self.type_of(args[0]) if args else None
            return [tr] if tr is not None else []
        if c.kind == "clean" and c.name in ("new", "make"):
            args = self._arg_nodes(call)
            if args and args[0].type in _TYPE_NODES:
                return [self.tref(args[0])]
        return []

    def type_of(self, n: Node | None) -> TRef | None:
        if n is None:
            return None
        t = n.type
        if t == "identifier":
            name = _t(n)
            if name in self.declared:
                tr = self.types.get(name)
                return tr if isinstance(tr, TRef) else None
            pv = self.pkg.vars.get(name)
            if pv is not None:
                if pv[0] is not None:
                    return self.tref(pv[0], pv[2])
                if pv[1] is not None and pv[1].type in ("composite_literal", "unary_expression", "call_expression"):
                    return self._infer_value(pv[1], pv[2])
            return None
        if t in ("parenthesized_expression",):
            return self.type_of(n.named_children[0]) if n.named_children else None
        if t == "unary_expression":
            return self.type_of(n.child_by_field_name("operand"))
        if t == "composite_literal":
            return self.tref(n.child_by_field_name("type"))
        if t == "type_assertion_expression":
            return self.tref(n.child_by_field_name("type"))
        if t == "type_conversion_expression":
            return self.tref(n.child_by_field_name("type"))
        if t == "selector_expression":
            base = self.underlying(self.type_of(n.child_by_field_name("operand")))
            if base is not None and base.kind == "local":
                return self._field_tref(base, _t(n.child_by_field_name("field")))
            return None
        if t == "index_expression":
            base = self.underlying(self.type_of(n.child_by_field_name("operand")))
            if base is not None and base.kind in ("slice", "map"):
                return base.elem
            return None
        if t == "slice_expression":
            base = self.underlying(self.type_of(n.child_by_field_name("operand")))
            return base if base is not None and base.kind == "slice" else None
        if t == "call_expression":
            res = self.result_trefs(n)
            return res[0] if res else None
        return None

    def _infer_value(self, v: Node, fi: FileInfo) -> TRef | None:
        if v.type == "composite_literal":
            return self.tref(v.child_by_field_name("type"), fi)
        if v.type == "unary_expression":
            o = v.child_by_field_name("operand")
            return self._infer_value(o, fi) if o is not None else None
        return None

    def _field_tref(self, base: TRef, fname: str, depth: int = 0) -> TRef | None:
        pkg = self.ix.pkgs.get(base.a)
        if pkg is None or depth > 3:
            return None
        ent = pkg.fields.get(base.b, {}).get(fname)
        if ent is not None:
            return self.tref(ent[0], ent[1], pkg)
        for tn, fi in pkg.embedded.get(base.b, ()):
            emb = self.tref(tn, fi, pkg)
            if emb is not None and emb.kind == "local":
                r = self._field_tref(emb, fname, depth + 1)
                if r is not None:
                    return r
        return None

    def _set_type(self, name: str, tr) -> None:
        tr = tr if isinstance(tr, TRef) else _UNKNOWN
        cur = self.types.get(name)
        if cur is None:
            self.types[name] = tr
        elif cur is not tr and cur != tr:
            self.types[name] = _AMBIG

    # ---------------------------------------------------------------- prepass: declared names and types
    def _prepass(self) -> None:
        node = self.node
        if node.type in ("function_declaration", "method_declaration"):
            recv = node.child_by_field_name("receiver")
            if recv is not None:
                self._declare_params(recv, receiver=True)
            self._declare_params(node.child_by_field_name("parameters"))
            res = node.child_by_field_name("result")
            if res is not None and res.type == "parameter_list":
                self._declare_params(res, results=True)
        for n in self.nodes:
            t = n.type
            if t == "func_literal":
                self._declare_params(n.child_by_field_name("parameters"))
                res = n.child_by_field_name("result")
                if res is not None and res.type == "parameter_list":
                    self._declare_params(res, results=True)
            elif t == "short_var_declaration":
                self._declare_list(n.child_by_field_name("left"), n.child_by_field_name("right"))
                self._record_values(n.child_by_field_name("left"), n.child_by_field_name("right"))
            elif t == "assignment_statement":
                self._record_values(n.child_by_field_name("left"), n.child_by_field_name("right"))
            elif t == "var_spec":
                names = [_t(c) for c in n.children_by_field_name("name")]
                tn = n.child_by_field_name("type")
                val = n.child_by_field_name("value")
                if tn is not None:
                    for nm in names:
                        self.declared.add(nm)
                        self._set_type(nm, self.tref(tn))
                else:
                    self._declare_values(names, val.named_children if val is not None else [])
                if val is not None and len(val.named_children) == len(names):
                    for nm, v in zip(names, val.named_children):
                        self._record_value(nm, v)
            elif t == "const_spec":
                for c in n.children_by_field_name("name"):
                    self.declared.add(_t(c))
                    self._set_type(_t(c), TRef("basic", "const"))
            elif t == "range_clause":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                if left is not None and left.parent is not None and self._declares_range(n):
                    rt = self.underlying(self.type_of(right))
                    names = left.named_children
                    for i, nm in enumerate(names):
                        if nm.type != "identifier":
                            continue
                        self.declared.add(_t(nm))
                        elem = rt.elem if (rt is not None and rt.kind in ("slice", "map") and i == 1) else None
                        self._set_type(_t(nm), elem)
            elif t == "type_switch_statement":
                alias = n.child_by_field_name("alias")
                if alias is not None:
                    for nm in alias.named_children:
                        self.declared.add(_t(nm))
                        self._set_type(_t(nm), None)
            elif t == "receive_statement":
                left = n.child_by_field_name("left")
                if left is not None and any(c.type == ":=" for c in n.children):
                    for nm in left.named_children:
                        if nm.type == "identifier":
                            self.declared.add(_t(nm))
                            self._set_type(_t(nm), None)

    def _record_values(self, left: Node | None, right: Node | None) -> None:
        if left is None or right is None or left.named_child_count != right.named_child_count:
            return
        for l, r in zip(left.named_children, right.named_children):
            if l.type == "identifier":
                self._record_value(_t(l), r)

    def _record_value(self, name: str, v: Node) -> None:
        v = _strip(v) if v.type == "parenthesized_expression" else v
        if v.type == "selector_expression":
            self.fnvals.setdefault(name, []).append(v)
        elif v.type == "func_literal":
            self.litvals.setdefault(name, []).append(v)
        elif name in self.fnvals or name in self.litvals:
            self.fnvals.setdefault(name, []).append(v)       # another kind of value: the name is ambiguous

    @staticmethod
    def _declares_range(n: Node) -> bool:
        return any(c.type == ":=" for c in n.children)

    def _declare_params(self, plist: Node | None, receiver: bool = False, results: bool = False) -> None:
        if plist is None:
            return
        for p in plist.named_children:
            if p.type not in ("parameter_declaration", "variadic_parameter_declaration"):
                continue
            tn = p.child_by_field_name("type")
            tr = self.tref(tn)
            if p.type == "variadic_parameter_declaration":
                tr = TRef("slice", elem=tr)
            for nm in p.children_by_field_name("name"):
                name = _t(nm)
                self.declared.add(name)
                self._set_type(name, tr)
                if results:
                    continue
                if receiver or not self._clean_param_type(tn):
                    api = ("receiver " if receiver else "parameter ") + name
                    self.env.setdefault(name, {})
                    _tadd(self.env[name], (self._origin("unproven", api, nm), frozenset()), (), False)

    @staticmethod
    def _clean_param_type(tn: Node | None) -> bool:
        if tn is None:
            return False
        if tn.type == "type_identifier":
            return _t(tn) in _CLEAN_PARAM_TYPES
        if tn.type == "qualified_type":
            return _t(tn.child_by_field_name("package")) == "context" and _t(tn.child_by_field_name("name")) == "Context"
        return False

    def _declare_list(self, left: Node | None, right: Node | None) -> None:
        if left is None:
            return
        names = [c for c in left.named_children]
        vals = right.named_children if right is not None else []
        self._declare_values([_t(c) for c in names], vals, [c.type == "identifier" for c in names])

    def _declare_values(self, names: list, vals: list, is_ident: list | None = None) -> None:
        trefs: list = [None] * len(names)
        if len(vals) == len(names):
            trefs = [self.type_of(v) for v in vals]
        elif len(vals) == 1:
            v = _strip(vals[0]) if vals[0].type == "parenthesized_expression" else vals[0]
            if v.type == "call_expression":
                res = self.result_trefs(v)
                for i in range(min(len(names), len(res))):
                    trefs[i] = res[i]
            elif v.type in ("type_assertion_expression", "index_expression", "unary_expression"):
                trefs[0] = self.type_of(v)
        for i, nm in enumerate(names):
            if is_ident is not None and not is_ident[i]:
                continue
            if nm == "_":
                continue
            # ``x := ...`` redeclares only new names, but an assignment to an old name with another
            # type makes the name ambiguous, which is the safe answer (name fallback)
            self.declared.add(nm)
            self._set_type(nm, trefs[i])

    # ---------------------------------------------------------------- constants
    def const_str(self, n: Node | None, depth: int = 0, decode: bool = False) -> str | None:
        """Constant string value of ``n``; ``decode`` applies Go escape rules to interpreted literals."""
        if n is None or depth > 6:
            return None
        s = _str(n)
        if s is not None:
            return _go_unquote(s) if decode and n.type == "interpreted_string_literal" else s
        if n.type == "parenthesized_expression" and n.named_child_count == 1:
            return self.const_str(n.named_children[0], depth + 1, decode)
        if n.type == "identifier":
            name = _t(n)
            if name in self.declared:
                return None
            val = self.pkg.consts.get(name)
            return self.const_str(val, depth + 1, decode) if val is not None else None
        if n.type == "binary_expression" and _t(n.child_by_field_name("operator")) == "+":
            a = self.const_str(n.child_by_field_name("left"), depth + 1, decode)
            b = self.const_str(n.child_by_field_name("right"), depth + 1, decode)
            return a + b if a is not None and b is not None else None
        return None

    # ---------------------------------------------------------------- callee
    def _arg_nodes(self, call: Node) -> list:
        if call.type == "type_conversion_expression":
            op = call.child_by_field_name("operand")
            return [op] if op is not None else []
        args = call.child_by_field_name("arguments")
        return list(args.named_children) if args is not None else []

    def _is_alias(self, name: str) -> bool:
        return name not in self.declared and name in self.fi.imports

    def callee(self, call: Node) -> Callee:
        c = self._callees.get(call.id)
        if c is None:
            c = self._callee(call)
            self._callees[call.id] = c
        return c

    def _callee(self, call: Node) -> Callee:
        text = _t(call)[:80].replace("\n", " ")
        if call.type == "type_conversion_expression":
            tn = call.child_by_field_name("type")
            base = tn
            generic = False
            if base is not None and base.type == "generic_type":
                base = base.child_by_field_name("type")
                generic = True
            if base is not None and base.type == "slice_type":
                base = base.child_by_field_name("element")
            if base is not None and base.type == "qualified_type":
                alias = _t(base.child_by_field_name("package"))
                name = _t(base.child_by_field_name("name"))
                if self._is_alias(alias) and (generic or self.tables.taint_match_all(
                        "conversions", self.fi.imports[alias], None, name)):
                    return Callee("pkgfunc", name, self.fi.imports[alias], text=text)
                return Callee("conv", name, text=text)
            if generic and base is not None and base.type == "type_identifier":
                return self._ident_callee(_t(base), text)
            return Callee("conv", text=text)
        fn = call.child_by_field_name("function")
        while fn is not None and fn.type in ("parenthesized_expression", "index_expression"):
            if fn.type == "parenthesized_expression":
                inner = fn.named_children[0] if fn.named_children else None
                if inner is not None and inner.type in _TYPE_NODES:
                    return Callee("conv", text=text)
                if inner is not None and inner.type == "unary_expression" and \
                        _t(inner.child_by_field_name("operator")) == "*":
                    return Callee("conv", text=text)       # (*T)(x)
                fn = inner
            else:
                fn = fn.child_by_field_name("operand")
        if fn is None:
            return Callee("dyn", text=text)
        if fn.type == "func_literal":
            return Callee("lit", lit=fn, text=text)
        if fn.type in _TYPE_NODES - {"type_identifier", "qualified_type", "generic_type"}:
            return Callee("conv", text=text)
        if fn.type == "identifier":
            return self._ident_callee(_t(fn), text)
        if fn.type == "selector_expression":
            return self._selector_callee(fn, text)
        return Callee("dyn", text=text)

    def _ident_callee(self, name: str, text: str) -> Callee:
        if name in self.declared:
            sels = self.fnvals.get(name)
            if sels and len(sels) == 1 and sels[0].type == "selector_expression" and name not in self.litvals:
                c = self._selector_callee(sels[0], text)     # ``f := db.Query; f(q)``
                if c.kind in ("pkgfunc", "method"):
                    return c
            return Callee("dyn", name, text=text)
        if name in _BUILTIN_CLEAN_CALLS:
            return Callee("clean", name, text=text)
        if name in _BUILTIN_PASS_CALLS:
            return Callee("builtin", name, text=text)
        if name in _BASIC_TYPES or (name in self.pkg.types and name not in self.pkg.funcs):
            return Callee("conv", name, text=text)
        ent = self.pkg.funcs.get(name)
        if ent is not None:
            return Callee("local", name, local_decl=ent, text=text)
        for path in self.ix.dots.get(self.fi.rel, ()):             # ``import . "os/exec"; Command(x)``
            if any(self.tables.taint_match_all(s, path, None, name) for s in _SECTIONS):
                return Callee("pkgfunc", name, path, text=text)
        return Callee("dyn", name, text=text)

    def _selector_callee(self, fn: Node, text: str) -> Callee:
        x = fn.child_by_field_name("operand")
        name = _t(fn.child_by_field_name("field"))
        if x is not None and x.type == "identifier" and self._is_alias(_t(x)):
            return Callee("pkgfunc", name, self.fi.imports[_t(x)], text=text)
        tr = self.underlying(self.type_of(x))
        c = Callee("method", name, recv_node=x, text=text)
        if tr is not None and tr.kind == "ext":
            c.targets = [(tr.a, tr.b)]
        elif tr is not None and tr.kind == "extname":
            c.alias = (tr.a, tr.b)
        elif tr is not None and tr.kind == "local":
            pkg = self.ix.pkgs.get(tr.a)
            ent = pkg.methods.get((tr.b, name)) if pkg else None
            if ent is not None:
                c.kind = "local"
                c.local_decl = ent
            else:
                c.targets = self._embedded_targets(tr, pkg)
        return c

    def _embedded_targets(self, tr: TRef, pkg: PkgInfo | None, depth: int = 0) -> list:
        out: list = []
        if pkg is None or depth > 3:
            return out
        for tn, fi in pkg.embedded.get(tr.b, ()):
            emb = self.tref(tn, fi, pkg)
            if emb is None:
                continue
            if emb.kind == "ext":
                out.append((emb.a, emb.b))
            elif emb.kind == "local":
                out.extend(self._embedded_targets(emb, self.ix.pkgs.get(emb.a), depth + 1))
        return out

    def _resolve(self, c: Callee) -> dict:
        """section -> rows. Resolved lookups (import alias, declared type) first. A method with no resolved row
        in ANY section falls back to the name, limited to the packages this package imports; the callee is then
        ``name_only``. A typed receiver that has some resolved row never takes the name fallback."""
        if c._res is not None:
            return c._res
        tb = self.tables
        res: dict = {s: [] for s in _SECTIONS}
        if c.kind == "pkgfunc":
            for s in _SECTIONS:
                res[s] = tb.taint_match_all(s, c.pkg, None, c.name)
        elif c.kind == "method":
            for s in _SECTIONS:
                rows: list = []
                for pkg, recv in c.targets:
                    rows.extend(tb.taint_match_all(s, pkg, recv, c.name))
                if not rows and c.alias is not None:
                    dn, rn = c.alias
                    rows = [r for r in self.ix.by_name[s].get(c.name, ())
                            if r["recv"] == rn and _default_name(r["pkg"]) == dn]
                res[s] = rows
            if not any(res.values()):
                # a typed receiver whose own package lists no such method (sqlx.DB promotes Exec and Query from
                # database/sql): rows of any package whose type has the same name
                tnames = {recv for _p, recv in c.targets} | ({c.alias[1]} if c.alias else set())
                if tnames:
                    for s in _SECTIONS:
                        res[s] = [r for r in self.ix.by_name[s].get(c.name, ()) if r["recv"] in tnames]
                if not any(res.values()):
                    for s in _SECTIONS:
                        res[s] = [r for r in self.ix.by_name[s].get(c.name, ()) if r["pkg"] in self.pkg.cand_paths]
                c.name_only = any(res.values())
        c._res = res
        return res

    def rows(self, c: Callee, section: str) -> list:
        return self._resolve(c)[section]

    def exact(self, c: Callee, section: str) -> bool:
        """True when this section's rows were found through import alias or declared type, not the name."""
        if c.kind == "pkgfunc":
            return True
        return c.kind == "method" and bool(c.targets or c.alias) and not c.name_only and bool(self.rows(c, section))

    def in_catalog(self, c: Callee) -> bool:
        return any(self.rows(c, s) for s in _SECTIONS)

    def api_name(self, c: Callee, row: dict) -> str:
        dn = _default_name(row["pkg"])
        return f"({dn}.{row['recv']}).{row['name']}" if row.get("recv") else f"{dn}.{row['name']}"

    # ---------------------------------------------------------------- expression taint
    def ev(self, n: Node | None) -> dict:
        if n is None:
            return {}
        t = n.type
        if t in _LITERAL_TYPES or t == "func_literal":
            return {}
        if t == "identifier":
            return self._ev_ident(n)
        if t == "selector_expression":
            return self._ev_selector(n)
        if t in ("call_expression", "type_conversion_expression"):
            return self.eval_call(n).get(0)
        if t == "binary_expression":
            if _t(n.child_by_field_name("operator")) in ("==", "!=", "<", "<=", ">", ">=", "&&", "||"):
                return {}
            return self._u(self.ev(n.child_by_field_name("left")), self.ev(n.child_by_field_name("right")))
        if t == "unary_expression":
            if _t(n.child_by_field_name("operator")) == "!":
                return {}
            return self.ev(n.child_by_field_name("operand"))
        if t in ("parenthesized_expression", "type_assertion_expression", "slice_expression"):
            op = n.child_by_field_name("operand")
            return self.ev(op if op is not None else (n.named_children[0] if n.named_children else None))
        if t == "index_expression":
            return self.ev(n.child_by_field_name("operand"))
        if t == "composite_literal":
            return self._ev_composite(n)
        if t == "literal_value":
            return self._ev_literal_body(n, None)
        if t in _TYPE_NODES:
            return {}
        return self._u(*[self.ev(c) for c in n.named_children])

    def _ev_ident(self, n: Node) -> dict:
        name = _t(n)
        if name in _CONSTANT_NAMES:
            return {}
        if name in self.declared:
            return self.env.get(name, {})
        if name in self.fi.imports or name in self.pkg.consts or name in self.pkg.funcs \
                or name in self.pkg.types or name in _BASIC_TYPES or name in _BUILTIN_CLEAN_CALLS \
                or name in _BUILTIN_PASS_CALLS:
            return {}
        if name in self.pkg.vars:
            return self._unproven(f"package variable {name}", n)
        for path in self.ix.dots.get(self.fi.rel, ()):             # a dot-imported source variable
            rows = self.tables.taint_match_all("sources", path, None, name)
            if rows:
                out: dict = {}
                for r in rows:
                    _tadd(out, (self._origin(r["kind"], f"{_default_name(path)}.{name}", n, None,
                                             bool(r.get("object_id"))), frozenset()), (), False)
                return out
        return self._unproven(f"unresolved name {name}", n, unk=True)

    def _ev_composite(self, n: Node) -> dict:
        tn = n.child_by_field_name("type")
        body = n.child_by_field_name("body")
        tr = self.underlying(self.tref(tn)) if tn is not None else None
        is_map = (tn is not None and tn.type == "map_type") or (tr is not None and tr.kind == "map")
        return self._ev_literal_body(body, None if is_map else (tr or TRef("other")))

    def _ev_literal_body(self, body: Node | None, struct_like) -> dict:
        out: dict = {}
        if body is None:
            return out
        for el in body.named_children:
            if el.type == "keyed_element":
                key = el.child_by_field_name("key")
                val = el.child_by_field_name("value")
                k = key.named_children[0] if key is not None and key.named_children else key
                if k is not None:
                    if struct_like is not None and k.type == "identifier" and \
                            _t(k) not in self.declared and _t(k) not in self.pkg.vars \
                            and _t(k) not in self.pkg.consts:
                        pass                       # a field name
                    else:
                        self._m(out, self._ev_element(k))
                if val is not None:
                    self._m(out, self._ev_element(val))
            else:
                self._m(out, self._ev_element(el))
        return out

    def _ev_element(self, el: Node) -> dict:
        inner = el.named_children[0] if el.type == "literal_element" and el.named_children else el
        if inner.type == "literal_value":
            return self._ev_literal_body(inner, None)
        return self.ev(inner)

    def _ev_selector(self, n: Node) -> dict:
        x = n.child_by_field_name("operand")
        fname = _t(n.child_by_field_name("field"))
        if x is not None and x.type == "identifier" and self._is_alias(_t(x)):
            path = self.fi.imports[_t(x)]
            out: dict = {}
            rows = self.tables.taint_match_all("sources", path, None, fname)
            for r in rows:
                _tadd(out, (self._origin(r["kind"], f"{_default_name(path)}.{fname}", n, None,
                                         bool(r.get("object_id"))), frozenset()), (), False)
            if rows or (_is_std(path) and not self.ix.import_pkgs(path)):
                return out
            self._m(out, self._unproven(f"package variable {_t(x)}.{fname}", n))
            return out
        base = self.ev(x)
        tr = self.underlying(self.type_of(x))
        out = self._u(base)
        c = Callee("method", fname, recv_node=x, text=_t(n)[:80])
        local_field = False
        if tr is not None and tr.kind == "ext":
            c.targets = [(tr.a, tr.b)]
        elif tr is not None and tr.kind == "extname":
            c.alias = (tr.a, tr.b)
        elif tr is not None and tr.kind == "local":
            local_field = self._field_tref(tr, fname) is not None or \
                fname in self.ix.pkgs[tr.a].fields.get(tr.b, {})
            if not local_field:
                c.targets = self._embedded_targets(tr, self.ix.pkgs.get(tr.a))
        found = False
        if not local_field:
            for r in self.rows(c, "sources"):
                if r["yields"] != "field":
                    continue
                found = True
                _tadd(out, (self._origin(r["kind"], self.api_name(c, r), n, None, bool(r.get("object_id"))),
                            frozenset()), (), c.name_only)
                if r["kind"] == "request" and not c.name_only:
                    self._mark_src(out, x)
            for r in self.rows(c, "identity"):
                if r["yields"] != "field" or c.name_only:
                    continue
                found = True
                _tadd(out, (self._origin("identity", self.api_name(c, r), n), frozenset()), (),
                      bool(r.get("verified_by")))
        rid = _root_ident(x)
        if rid is not None and rid in self.bound and _is_id_like(fname):
            _tadd(out, (self._origin("request", f"bound field {fname}", n, fname, True), frozenset()), (), False)
        if not found and (local_field or tr is None or tr.kind == "local" or tr.kind in ("map", "slice", "other")):
            self._m(out, self._unproven(f"struct field {fname}", n, unk=tr is None))
        return out

    # ---------------------------------------------------------------- calls
    def _lit_returned(self, lit: Node) -> dict:
        """Taint of the values a func literal returns (not cached: the variables it reads keep growing)."""
        if lit.id in self._lit_active:
            return {}                            # a recursive literal
        self._lit_active.add(lit.id)
        try:
            out: dict = {}
            body = lit.child_by_field_name("body")
            for r in _walk(body if body is not None else lit, skip_literals=True):
                if r.type == "return_statement":
                    for e in r.named_children:
                        for x in (e.named_children if e.type == "expression_list" else [e]):
                            self._m(out, self.ev(x))
            return out
        finally:
            self._lit_active.discard(lit.id)

    def eval_call(self, n: Node) -> CallEval:
        c = self.callee(n)
        args = self._arg_nodes(n)
        raw: dict = {}
        if self._builds_request(c):
            for i, a in enumerate(args):
                self._m(raw, _unmark(self.ev(a)), clean=None if i == _REQ_BUILDERS[c.name] else _REQ_PART)
            return CallEval(raw)
        if self._request_expr(n):           # a copy of such a request with another context
            self._m(raw, self.ev(c.recv_node))
            for a in args:
                self._m(raw, _unmark(self.ev(a)), clean=_REQ_PART)
            return CallEval(raw)
        for a in args:
            self._m(raw, _unmark(self.ev(a)))
        if c.recv_node is not None:
            self._m(raw, _unmark(self.ev(c.recv_node)))
        ce = CallEval(raw)
        if c.kind in ("conv", "builtin"):
            return ce
        if c.kind == "clean":
            ce.raw = {}
            return ce
        if c.kind == "lit":
            self._m(raw, self._lit_returned(c.lit))
            return ce
        if c.kind in ("local", "dyn"):
            for lit in self.litvals.get(c.name, ()) if c.kind == "dyn" else ():
                self._m(raw, self._lit_returned(lit))
            self._noncatalog(ce, c, n)
            return ce
        if c.name == "Value" and c.recv_node is not None and len(args) == 1 and not raw:
            tr = self.underlying(self.type_of(c.recv_node))
            if tr is not None and tr.kind == "ext" and (tr.a, tr.b) == ("context", "Context"):
                self._m(raw, self._unproven(f"context value {_t(n)[:40]}", n))   # a context carries values set elsewhere
        # pkgfunc and method
        srcs = self.rows(c, "sources")
        ids = self.rows(c, "identity")
        base = dict(raw)
        # a name-only source on a receiver that already carries request data adds nothing but noise
        redundant = c.name_only and any(o.kind in ("request", "outbound") for (o, _cl) in (
            self.ev(c.recv_node) if c.recv_node is not None else {}))
        for r in srcs:
            if r["yields"] not in ("result",) or redundant:
                continue
            kname = None
            ka = r.get("key_arg")
            if ka is not None and ka < len(args):
                kname = self.const_str(args[ka])
            idlike = bool(r.get("object_id")) or (r["kind"] == "request" and kname is not None and _is_id_like(kname))
            o = self._origin(r["kind"], self.api_name(c, r), n, kname, idlike)
            if _tadd(raw, (o, frozenset()), (), c.name_only):
                pass
            ce.origins.append(o)
        if not c.name_only and c.recv_node is not None and \
                any(r["yields"] == "result" and r["kind"] == "request" for r in srcs):
            self._mark_src(raw, c.recv_node)
        for r in ids:
            if r["yields"] != "result" or c.name_only:
                continue                    # an identity value is proven by import alias or declared type only
            ka = r.get("key_arg")
            kname = self.const_str(args[ka]) if ka is not None and ka < len(args) else None
            _tadd(raw, (self._origin("identity", self.api_name(c, r), n, kname), frozenset()), (),
                  bool(r.get("verified_by")))
        if c.name_only:
            self._m(raw, base, unk=True)
        self._id_key_reads(raw, c, args, n)
        san = self.rows(c, "sanitizers") if self.exact(c, "sanitizers") else []
        if san:
            cl = frozenset(san[0]["cleans"])
            ce.cleaned = {}
            self._m(ce.cleaned, base, clean=cl)
            ce.clean_idx = san[0]["result"]
        if not self.in_catalog(c):
            self._noncatalog(ce, c, n)
        return ce

    @staticmethod
    def _builds_request(c: Callee) -> bool:
        return c.kind == "pkgfunc" and c.pkg == "net/http" and c.name in _REQ_BUILDERS

    def _request_expr(self, n: Node | None, depth: int = 0) -> bool:
        """n is a whole outgoing request this declaration built: http.NewRequest, a variable that was given one,
        or ``WithContext``/``Clone`` of one."""
        n = _strip(n)
        if n is None or depth > 8:
            return False
        if n.type == "identifier":
            return _t(n) in self.built
        if n.type != "call_expression":
            return False
        c = self.callee(n)
        return self._builds_request(c) or (c.name in ("WithContext", "Clone") and c.recv_node is not None
                                           and self._request_expr(c.recv_node, depth + 1))

    def _new_request_value(self, lhs: Node, rhs: Node) -> bool:
        """rhs builds or copies a request whose URL no other variable shares (``r2 := req`` and
        ``r2 := req.WithContext(ctx)`` do share it)."""
        n = _strip(rhs)
        if n is None or n.type != "call_expression" or not self._request_expr(n):
            return False
        while n.type == "call_expression" and not self._builds_request(self.callee(n)):
            c = self.callee(n)
            if c.name == "Clone":
                return True
            n = _strip(c.recv_node)
        return n.type != "identifier" or _t(n) == _t(lhs)

    def _shared_request(self, n: Node) -> bool:
        """The variable behind a request, or its URL, is also kept somewhere else (another variable, a field, a
        literal), so a write to the URL may not show on the variable."""
        n = _strip(n)
        while n is not None and n.type == "call_expression":
            n = _strip(self.callee(n).recv_node)
        if n is None or n.type != "identifier":
            return False
        name = _t(n)
        if name not in self.shared:
            self.shared[name] = any(x.type == "identifier" and _t(x) == name
                                    and (self._keeps_value(x) or self._passed_back(x))
                                    for x in _walk(self.node))
        return self.shared[name]

    def _passed_back(self, x: Node) -> bool:
        """x is an argument of a call whose result has a URL or Host of its own (``r2 := withAuth(req)``): the
        function may have given the same request back."""
        p = x.parent
        if p.type != "argument_list" or p.parent.type != "call_expression":
            return False
        n, p = p.parent, p.parent.parent
        while p.type in ("expression_list", "parenthesized_expression"):
            n, p = p, p.parent
        if p.type in ("short_var_declaration", "assignment_statement"):
            names = {_t(c) for c in p.child_by_field_name("left").named_children}
        elif p.type == "var_spec":
            names = {_t(c) for c in p.children_by_field_name("name")}
        else:
            return False
        names -= {_t(x), "_"}
        return bool(names) and any(
            s.type == "selector_expression" and _t(s.child_by_field_name("field")) in _REQ_DEST_FIELDS
            and _t(s.child_by_field_name("operand")) in names for s in _walk(self.node))

    @staticmethod
    def _keeps_value(x: Node) -> bool:
        name, p = _t(x), x.parent
        if p.type == "selector_expression":
            part = _t(p.child_by_field_name("field"))
            x, p = p, p.parent
            if part == "WithContext" and p.type == "call_expression":
                x, p = p, p.parent                     # the copy has the same URL pointer
            elif part == "Host":
                while p.type == "parenthesized_expression":
                    p = p.parent
                return p.type == "unary_expression" and _t(p).startswith("&")
            elif part != "URL":
                return False
            elif p.type == "selector_expression":       # a part of the URL, or a method of it
                while p.type == "selector_expression":
                    p = p.parent
                return p.type == "unary_expression" and _t(p).startswith("&")
        while p.type in ("parenthesized_expression", "unary_expression", "expression_list"):
            x, p = p, p.parent
        if p.type in ("short_var_declaration", "assignment_statement"):
            left, right = p.child_by_field_name("left"), p.child_by_field_name("right")
            return right is not None and right.id == x.id and _t(left) != name     # req = req.WithContext(ctx)
        if p.type == "var_spec":
            value = p.child_by_field_name("value")
            return value is not None and value.id == x.id
        if p.type == "argument_list":
            return x.type == "selector_expression"      # f(req.URL); f(req) itself is read in _call_effects
        return p.type not in ("selector_expression", "binary_expression", "return_statement")

    def _clean_value(self, n: Node | None, depth: int = 0) -> bool:
        """A time or flag result, os.Getenv, or a method or field of one (``time.Now().String()``)."""
        n = _strip(n)
        if n is None or depth > 8:
            return False
        if n.type == "call_expression":
            c = self.callee(n)
            if c.kind == "pkgfunc":
                return _default_name(c.pkg) in _CLEAN_RESULT_PKGS or \
                    (_default_name(c.pkg), c.name) in _CLEAN_RESULT_FUNCS
            return c.kind == "method" and not self.in_catalog(c) and self._clean_value(c.recv_node, depth + 1)
        if n.type == "selector_expression":
            return self._clean_value(n.child_by_field_name("operand"), depth + 1)
        return False

    def _id_key_reads(self, raw: dict, c: Callee, args: list, n: Node) -> None:
        """``values.Get("user_id")`` on request data: the key names an object id, so the read is an id source."""
        if c.recv_node is None:
            return
        key = next((k for k in (self.const_str(a) for a in args) if k is not None and _is_id_like(k)), None)
        if key is None:
            return
        reqs = [(o, info) for (o, _cl), info in self.ev(c.recv_node).items() if o.kind in ("request", "outbound")][:4]
        for o, info in reqs:
            if o.kind == "request":
                _tadd(raw, (replace(o, name=key, idlike=True, line=_line(n), closure=self._closure_line(n),
                                    function=self.fn_id, file=self.fi.rel), frozenset()), (), info.unk or c.name_only)

    def _noncatalog(self, ce: CallEval, c: Callee, n: Node) -> None:
        if self._clean_value(n):
            return
        ce.raw = self._u(ce.raw)
        for k, info in ce.raw.items():
            info.unk = True
        self._m(ce.raw, self._unproven(f"result of {c.text}", n, unk=True))

    # ---------------------------------------------------------------- taint pass
    def solve(self) -> None:
        for _ in range(_MAX_PASSES):
            self.changed = False
            for n in self.nodes:
                self._transfer(n)
            if not self.changed:
                return
        raise _WorkCap()         # the pass limit is a budget like the step cap: keep what is found, never drop

    def _hop(self, n: Node, name: str) -> tuple:
        return (self.fi.rel, _line(n), f"assigned to {name}")

    def _absorb(self, target: Node | None, ts: dict, n: Node, whole_from: Node | None = None) -> None:
        """Add taint to the variable at the root of an assignment target."""
        if target is None:
            return
        name = _root_ident(target)
        if name is None or name == "_":
            return
        cur = self.env.setdefault(name, {})
        extra = ts
        if target.type == "index_expression":
            k = self.ev(target.child_by_field_name("index"))
            extra = self._u(ts, k)
        if self._m(cur, extra, hop=self._hop(n, name)):
            self.changed = True

    def _transfer(self, n: Node) -> None:
        t = n.type
        if t in ("short_var_declaration", "assignment_statement"):
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if left is None or right is None:
                return
            ls = left.named_children
            rs = right.named_children
            if len(ls) == len(rs):
                for l, r in zip(ls, rs):
                    self._assign(l, r, self.ev(r), n)
            elif len(rs) == 1:
                r = rs[0]
                if r.type in ("call_expression", "type_conversion_expression"):
                    ce = self.eval_call(r)
                    for i, l in enumerate(ls):
                        self._assign(l, r, ce.get(i), n)
                else:
                    ts = self.ev(r)
                    for l in ls:
                        self._assign(l, r, ts, n)
            else:
                ts = self._u(*[self.ev(r) for r in rs])
                for l in ls:
                    self._assign(l, right, ts, n)
        elif t == "var_spec":
            names = n.children_by_field_name("name")
            val = n.child_by_field_name("value")
            if val is None:
                return
            vs = val.named_children
            if len(vs) == len(names):
                for nm, v in zip(names, vs):
                    self._assign(nm, v, self.ev(v), n)
            elif len(vs) == 1:
                r = vs[0]
                if r.type in ("call_expression", "type_conversion_expression"):
                    ce = self.eval_call(r)
                    for i, nm in enumerate(names):
                        self._assign(nm, r, ce.get(i), n)
                else:
                    ts = self.ev(r)
                    for nm in names:
                        self._assign(nm, r, ts, n)
        elif t == "range_clause":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if left is not None and right is not None:
                ts = self.ev(right)
                for l in left.named_children:
                    self._assign(l, right, ts, n)
        elif t == "type_switch_statement":
            alias = n.child_by_field_name("alias")
            value = n.child_by_field_name("value")
            if alias is not None and value is not None:
                ts = self.ev(value)
                for l in alias.named_children:
                    self._assign(l, value, ts, n)
        elif t == "receive_statement":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if left is not None and right is not None:
                ts = self.ev(right)
                for l in left.named_children:
                    self._assign(l, right, ts, n)
        elif t == "send_statement":
            self._absorb(n.child_by_field_name("channel"), _unmark(self.ev(n.child_by_field_name("value"))), n)
        elif t in ("call_expression", "type_conversion_expression"):
            self._call_effects(n)

    def _assign(self, lhs: Node, rhs: Node, ts: dict, stmt: Node) -> None:
        if lhs.type == "identifier" and self._new_request_value(lhs, rhs):
            if _t(lhs) not in self.built:
                self.built.add(_t(lhs))
                self.changed = True
        else:
            ts = _unmark(ts)
            if lhs.type == "selector_expression" and self._request_expr(lhs.child_by_field_name("operand")) \
                    and _t(lhs.child_by_field_name("field")) not in _REQ_DEST_FIELDS:
                ts = self._m_new(ts, _REQ_PART)     # req.Body = x
        self._absorb(lhs, ts, stmt)
        if lhs.type != "identifier" or _t(lhs) == "_":
            return
        name = _t(lhs)
        # whole-value binds: a copy of a bound variable, or a whole request map read
        r = _strip(rhs)
        if r is not None and r.type == "identifier" and _t(r) in self.bound:
            self._bind(name, self.bound[_t(r)])
        elif r is not None and r.type in ("call_expression", "selector_expression"):
            fnode = r.child_by_field_name("field" if r.type == "selector_expression" else "function")
            last = _t(fnode if fnode is not None else r)
            last = last.rsplit(".", 1)[-1]
            if last in _WHOLE_REQUEST:
                reqs = {o: True for (o, _c) in ts if o.kind == "request"}
                if reqs:
                    self._bind(name, reqs)

    def _bind(self, name: str, origins: dict) -> None:
        cur = self.bound.setdefault(name, {})
        for o in origins:
            if o not in cur:
                cur[o] = True
                self.changed = True

    def _call_effects(self, n: Node) -> None:
        """Pointee sources, bound targets, receiver and ``&x`` argument absorption."""
        c = self.callee(n)
        if c.kind in ("conv", "clean", "lit"):
            return
        args = self._arg_nodes(n)
        if self._request_expr(n):
            return                          # http.NewRequest, WithContext and Clone write to none of their arguments
        argsets = [_unmark(self.ev(a)) for a in args]
        recv = _unmark(self.ev(c.recv_node)) if c.recv_node is not None else {}
        if c.kind in ("local", "dyn") or not self.in_catalog(c):
            # setHost(req, v) may put the other data anywhere in the request, and a function outside the project may
            # do anything with it: nothing in the request is known to sit outside the URL any more
            for i, a in enumerate(args):
                r = _strip(a)
                if r is not None and r.type == "identifier" and _t(r) in self.built \
                        and (c.kind != "local" or recv or any(s for j, s in enumerate(argsets) if j != i)):
                    cur = self.env.setdefault(_t(r), {})
                    if self._m(cur, _unmark(cur)):
                        self.changed = True
        if c.kind in ("pkgfunc", "method"):
            for r in self.rows(c, "sources"):
                y = r["yields"]
                if not y.startswith("arg:"):
                    continue
                i = int(y[4:])
                if i >= len(args):
                    continue
                o = self._origin(r["kind"], self.api_name(c, r), n, None, bool(r.get("object_id")))
                tgt = _strip(args[i])
                name = _root_ident(args[i])
                if name is None:
                    continue
                cur = self.env.setdefault(name, {})
                if _tadd(cur, (o, frozenset()), (self._hop(n, name),), c.name_only):
                    self.changed = True
                if tgt is not None and tgt.type == "identifier":
                    self._bind(name, {o: True})
            for r in self.rows(c, "identity"):
                y = r["yields"]
                if y.startswith("arg:") and int(y[4:]) < len(args) and not c.name_only:
                    name = _root_ident(args[int(y[4:])])
                    if name:
                        cur = self.env.setdefault(name, {})
                        if _tadd(cur, (self._origin("identity", self.api_name(c, r), n), frozenset()), (),
                                 bool(r.get("verified_by"))):
                            self.changed = True
        if c.kind == "builtin" and c.name == "copy" and len(args) == 2:
            self._absorb(args[0], argsets[1], n)
            return
        # Handles (a gin context, a database) are not changed by their arguments; builders, buffers, the
        # encoding/strings/bytes helpers and calls outside the catalog (or matched only by name) are.
        absorbs = c.kind in ("local", "dyn") or not self.in_catalog(c) or bool(self.rows(c, "propagators")) \
            or (c.name_only and not self.rows(c, "data_access") and not self.rows(c, "persist"))
        if not absorbs:
            return
        # &x arguments receive what the other arguments and the receiver carry
        for i, a in enumerate(args):
            if a.type == "unary_expression" and _t(a.child_by_field_name("operator")) == "&":
                name = _root_ident(a)
                if name is None:
                    continue
                others = self._u(recv, *[s for j, s in enumerate(argsets) if j != i])
                if not others:
                    continue
                cur = self.env.setdefault(name, {})
                if self._m(cur, others, hop=self._hop(n, name)):
                    self.changed = True
                reqs = {o: True for (o, _c) in others if o.kind == "request"}
                if reqs and _strip(a).type == "identifier":
                    self._bind(name, reqs)
        # a method call on a variable absorbs its arguments (builders, buffers, header maps)
        if c.kind in ("method", "local") and c.recv_node is not None and c.recv_node.type == "identifier":
            name = _t(c.recv_node)
            if name in self.declared:
                ts = self._u(*argsets)
                if ts and self._m(self.env.setdefault(name, {}), ts, hop=self._hop(n, name)):
                    self.changed = True

    # ---------------------------------------------------------------- flows
    def _positions(self, spec: list, nargs: int, writer: int | None) -> list:
        explicit = [a for a in spec if a >= 0]
        out: list = []
        for a in spec:
            if a >= 0:
                out.append(a)
            else:
                out.extend(i for i in range(max(explicit) + 1 if explicit else 0, nargs) if i != writer)
        seen, res = set(), []
        for i in out:
            if i < nargs and i not in seen:
                seen.add(i)
                res.append(i)
        return res

    def _point(self, node: Node, api: str, arg: int | None = None) -> dict:
        args = node.child_by_field_name("arguments")
        line = _line(args) if args is not None else _line(node)
        return {"arg": arg, "api": api, "file": self.fi.rel, "line": line, "function": self.fn_id,
                "closure_line": self._closure_line(node)}

    def _emit(self, cls: str, origin: Origin, info: Info, sink: dict, unk: bool, detail: str | None,
              identity: str | None = None, type_: str | None = None) -> None:
        src_loc = (origin.file, origin.line)
        snk_loc = (sink["file"], sink["line"])
        hops: list = []
        for (f, ln, note) in info.hops:
            if (f, ln) in (src_loc, snk_loc):
                continue
            h = {"file": f, "line": ln, "note": note}
            if not hops or hops[-1] != h:
                hops.append(h)
        self.flows.append({
            "class": cls,
            "source": {"kind": origin.kind, "name": origin.name, "api": origin.api, "file": origin.file,
                       "line": origin.line, "function": origin.function, "closure_line": origin.closure},
            "sink": sink, "hops": hops[:_MAX_HOPS], "resolution": "name",
            "via_unknown": bool(unk or info.unk or origin.kind == "unproven"),
            "detail": detail, "identity": identity, "type": type_})

    def check(self) -> None:
        self.steps = 0
        for n in self.nodes:
            if n.type in ("call_expression", "type_conversion_expression"):
                self._check_call(n)

    def cap_fallback(self) -> None:
        """After the work cap: every catalog sink call of an unproven class becomes an unproven flow."""
        self.step_limit = None
        for n in self.nodes:
            if n.type not in ("call_expression", "type_conversion_expression"):
                continue
            c = self.callee(n)
            if c.kind not in ("pkgfunc", "method"):
                continue
            args = self._arg_nodes(n)
            rows = list(self.rows(c, "sinks"))
            if c.kind == "pkgfunc":
                rows += [{"class": r["class"], "args": [0], "writer_arg": None, "pkg": r["pkg"], "recv": r["recv"],
                          "name": r["name"]} for r in self.rows(c, "conversions")]
            for row in rows:
                cls = row["class"]
                if cls not in UNPROVEN_CLASSES:
                    continue
                pos = self._positions(row["args"], len(args), row.get("writer_arg"))
                o = self._origin("unproven", "work cap reached", n)
                self._emit(cls, o, Info((), True), self._point(n, self.api_name(c, row), pos[0] if pos else None),
                           True, None)

    def _check_call(self, n: Node) -> None:
        c = self.callee(n)
        if c.kind == "clean" and c.name == "make":
            self._check_make(n, self._arg_nodes(n))
            return
        if c.kind in ("conv", "clean", "builtin", "lit"):
            return
        args = self._arg_nodes(n)
        srows = []
        if c.kind in ("pkgfunc", "method"):
            srows = list(self.rows(c, "sinks"))
            if c.kind == "pkgfunc":
                srows += [{"class": r["class"], "args": [0], "when": "always", "pkg": r["pkg"], "recv": r["recv"],
                           "name": r["name"]} for r in self.rows(c, "conversions")]
        self._check_sinks(n, c, args, srows)
        self._check_objects(n, c, args)

    def _check_sinks(self, n: Node, c: Callee, args: list, srows: list) -> None:
        for row in srows:
            if row["class"] == "alloc":
                self._check_alloc_row(row, c, args, n)
                continue
            dec = self._decide(row, c, args, n)
            if dec is None:
                continue
            detail, cunk = dec
            writer = row.get("writer_arg")
            positions: list = self._positions(row["args"], len(args), writer)
            cands: list = []       # (pos, origin, cleaned, info)
            for pos in positions:
                whole = (row["pkg"], row["recv"], row["name"]) in _REQ_SINKS and self._request_expr(args[pos]) \
                    and not self._shared_request(args[pos])
                for (o, cl), info in self.ev(args[pos]).items():
                    if whole and _REQ_PART <= cl:
                        continue            # in the body, method or a header of the request, not in its URL or Host
                    cands.append((pos, o, cl, info))
            if row.get("recv_tainted") and c.recv_node is not None:
                for (o, cl), info in self.ev(c.recv_node).items():
                    cands.append((None, o, cl, info))
            cls = row["class"]
            api = self.api_name(c, row) if c.kind in ("pkgfunc", "method") else c.text
            unk_name = c.name_only
            reqs = [x for x in cands if x[1].kind in ("request", "outbound") and cls not in x[2]]
            for pos, o, _cl, info in reqs:
                self._emit(cls, o, info, self._point(n, api, pos), unk_name or cunk, detail)
            if (self.with_unproven or not reqs) and cls in UNPROVEN_CLASSES:
                for pos, o, _cl, info in cands:
                    if o.kind == "unproven" and cls not in _cl:
                        if reqs and self._framework_param(o):
                            continue            # only the request object itself: its taint is the request flow
                        self._emit(cls, o, info, self._point(n, api, pos), True, detail)
                        break

    def _check_alloc_row(self, row: dict, c: Callee, args: list, n: Node) -> None:
        """A number argument (gorm Limit, mongo SetLimit) or the argument at a LIMIT placeholder."""
        if row["when"] == "limit_arg":
            lp = self._limit_positions(row, args)
            if lp is None:
                return
            positions, unk = lp
        elif row["when"] == "always":
            positions, unk = self._positions(row["args"], len(args), None), False
        else:
            positions, unk = self._positions(row["args"], len(args), None), True
        api = self.api_name(c, row) if c.kind in ("pkgfunc", "method") else c.text
        for pos in positions:
            self._emit_alloc(n, api, pos, args[pos], unk or c.name_only, True)

    def _mark_src(self, d: dict, recv: Node) -> None:
        """A catalog request source was read from ``recv``: the unproven origin of a framework parameter in ``d``
        is now only the request object read itself (the helper reports that flow), so it is marked. A value read
        any other way from the same object (a context store, ``Context()``) keeps the plain origin."""
        mine = {o for (o, _cl) in self.ev(recv)}
        for (o, cl) in list(d):
            if o in mine and o.kind == "unproven" and not o.src and o.api.startswith(("parameter ", "receiver ")):
                d[(replace(o, src=True), cl)] = d.pop((o, cl))

    def _framework_param(self, o: Origin) -> bool:
        """The origin is a parameter or receiver of a type the catalog knows (``*http.Request``, ``*gin.Context``):
        the values read from it are the request sources, not an unknown caller's value."""
        if not o.src or not o.api.startswith(("parameter ", "receiver ")):
            return False
        tr = self.types.get(o.api.split(" ", 1)[1])
        tr = self.underlying(tr) if isinstance(tr, TRef) else None
        return tr is not None and tr.kind == "ext" and (_default_name(tr.a), tr.b) in self.ix.recv_names

    def _decide(self, row: dict, c: Callee, args: list, n: Node):
        """(detail, via_unknown) for a sink row, or None when the syntax proves the row does not apply."""
        when = row["when"]
        spec = row["args"]
        pos = self._positions(spec, len(args), row.get("writer_arg"))
        cls = row["class"]
        if when == "always":
            return (None, False)
        if when == "string_only":
            first = _strip(args[pos[0]]) if pos else None
            if first is not None and (first.type == "composite_literal" or first.type in ("int_literal",
                                                                                        "float_literal")):
                return None
            if first is not None and first.type in ("binary_expression", "interpreted_string_literal",
                                                    "raw_string_literal"):
                return (None, False)
            return (None, True)
        if when == "html_response":
            return ("content_type_unknown", False)
        if when == "response_writer":
            w = row.get("writer_arg")
            wn = args[w] if w is not None and w < len(args) else c.recv_node
            if self._harmless_writer(wn):
                return None
            return ("content_type_unknown" if cls == "xss_write" else None, False)
        if when == "shell_aware":
            p = spec[0] if spec and spec[0] >= 0 else 0
            prog = self.const_str(args[p]) if p < len(args) else None
            flag = self.const_str(args[p + 1]) if p + 1 < len(args) else None
            if prog is not None and flag is not None:
                base = prog.replace("\\", "/").rsplit("/", 1)[-1].lower()
                if base.endswith(".exe"):
                    base = base[:-4]
                if base in _SHELLS and flag.lower() in _SHELL_FLAGS:
                    return ("shell", False)
            return (None, prog is None)
        if when in ("interface_target", "nosql_filter"):
            return (None, True)
        if when == "location_header":
            ka = row.get("key_arg")
            key = self.const_str(args[ka]) if ka is not None and ka < len(args) else None
            if key is None:
                return (None, True)
            return (None, False) if key.lower() == "location" else None
        if when == "map_keys":
            a = _strip(args[pos[0]]) if pos else None
            if a is not None and a.type == "composite_literal" and a.child_by_field_name("type") is not None \
                    and a.child_by_field_name("type").type == "map_type" and self._const_keys(a):
                return None
            return (None, True)
        if when == "select_columns":
            first = self.const_str(args[0]) if args else None
            if first is not None:
                variadic = len(args) - 1
                if first.count("?") >= 1 and first.count("?") == variadic:
                    return None
                if re.search(r"@\w+", first):
                    return None
            return (None, True)
        return (None, True)            # an unknown condition keeps the flow

    def _const_keys(self, lit: Node) -> bool:
        body = lit.child_by_field_name("body")
        if body is None:
            return True
        for el in body.named_children:
            if el.type != "keyed_element":
                return False
            key = el.child_by_field_name("key")
            k = key.named_children[0] if key is not None and key.named_children else key
            if self.const_str(k) is None:
                return False
        return True

    def _harmless_writer(self, w: Node | None) -> bool:
        w = _strip(w)
        if w is None:
            return False
        if w.type == "selector_expression":
            x = w.child_by_field_name("operand")
            f = _t(w.child_by_field_name("field"))
            if x is not None and x.type == "identifier" and self._is_alias(_t(x)):
                path = self.fi.imports[_t(x)]
                return (path == "os" and f in ("Stdout", "Stderr")) or (path == "io" and f == "Discard")
        tr = self.underlying(self.type_of(w))
        if tr is not None and tr.kind == "ext":
            return (_default_name(tr.a), tr.b) in _HARMLESS_WRITERS and tr.a in ("os", "bytes", "strings")
        return False

    # ---------------------------------------------------------------- object facts
    def _check_objects(self, n: Node, c: Callee, args: list) -> None:
        if c.kind in ("pkgfunc", "method"):
            da = self.rows(c, "data_access")
            if da:
                self._object_flows(n, c, args, da, True)
            elif not self.in_catalog(c):
                self._object_flows(n, c, args, [{"args": [-1], "pkg": "", "recv": None, "name": c.name}], False)
            for row in self.rows(c, "persist"):
                self._model_write(n, c, args, row)
        elif c.kind in ("local", "dyn"):
            self._object_flows(n, c, args, [{"args": [-1], "pkg": "", "recv": None, "name": c.name}], False)

    def _filter_positions(self, n: Node, c: Callee, args: list, row: dict, known: bool) -> set:
        """Argument positions of this data-access call that are provably a filter (a WHERE condition).

        Anything else -- a value being written, a context, a call outside the catalog, a name-only match -- is
        not provable, so an identity there never makes ``identity: "query"``."""
        if not known or c.name_only or not row.get("pkg"):
            return set()
        pkg, name = row["pkg"], row["name"]
        if pkg in _GORM_PKGS:
            return set()                    # a gorm query never proves an owner filter: the result is unknown
        if pkg in _RAW_SQL_PKGS:
            return self._sql_where_positions(args)
        return set()

    def _sql_where_positions(self, args: list) -> set:
        qi = next((i for i, a in enumerate(args) if self.const_str(a) is not None), None)
        if qi is None or qi > 2 or any(_t(a).endswith("...") for a in args[qi + 1:]):
            return set()
        q = self.const_str(args[qi], decode=True)
        if q is None or re.search(r"['\x00#]|--|/\*", q):
            return set()
        wh = [m for m in re.finditer(r"\bWHERE\b", q, re.I | re.A)]
        if len(wh) != 1:
            return set()
        head, tail = q[:wh[0].start()], q[wh[0].end():]
        if re.search(r"[\"`|&]|:[A-Za-z_]|@[A-Za-z_]", head):
            return set()
        if not any(r.fullmatch(head) for r in _HEAD_OK):
            return set()                    # the whole statement is allowlisted, not just the WHERE condition
        body = re.sub(r"^[ \t\r\n\f\v]*(?:SELECT|UPDATE|DELETE)", "", head, flags=re.I | re.A)
        if _HEAD_WORDS.search(body):
            return set()
        end = _SQL_TAIL.search(tail)
        if end:
            rest = tail[end.start():]
            tail = tail[:end.start()]
            if re.search(r"[^\sA-Za-z0-9_.,*]", rest) or _TAIL_BAD.search(rest):
                return set()
        ph = _and_eq_placeholders(tail)
        if ph is None:
            return set()
        if ph[0] == "?":
            if "$" in head:
                return set()
            first = head.count("?")
            if len(args) - (qi + 1) != first + len(ph):
                return set()
            return {qi + 1 + first + k for k in range(len(ph))}
        if "?" in head:
            return set()
        nums = [int(p[1:]) for p in ph]
        return {qi + k for k in nums} if qi + max(nums) < len(args) else set()

    def _object_flows(self, n: Node, c: Callee, args: list, rows: list, known: bool) -> None:
        argsets = [self.ev(a) for a in args]
        seen = set()
        for row in rows:
            ident_unk: bool | None = None
            for i in self._filter_positions(n, c, args, row, known):
                if i >= len(argsets):
                    continue
                for (o, _cl), info in argsets[i].items():
                    if o.kind == "identity":
                        ident_unk = info.unk if ident_unk is None else (ident_unk or info.unk)
            for pos in self._positions(row["args"], len(args), None):
                for (o, _cl), info in argsets[pos].items():
                    if o.kind != "request" or not o.idlike or (pos, o) in seen:
                        continue
                    seen.add((pos, o))
                    api = self.api_name(c, row) if known and row.get("pkg") else c.text.split("(")[0]
                    identity = "query" if ident_unk is not None else "unknown"
                    self._emit("object_id", o, info, self._point(n, api, pos),
                               (not known) or c.name_only or bool(ident_unk), None, identity=identity)

    def _model_write(self, n: Node, c: Callee, args: list, row: dict) -> None:
        chain = _t(n)
        selects = bool(re.search(r"\.(Select|Omit)\(", chain))
        for pos in self._positions(row["args"], len(args), None):
            a = _strip(args[pos])
            if a is None:
                continue
            ty: str | None = None
            tr = self.underlying(self.type_of(a))
            if tr is not None and tr.kind == "map":
                ty = "map"
            elif tr is not None and tr.kind == "local":
                ty = f"{tr.a}.{tr.b}"
            bound = self.bound.get(_t(a), ()) if a.type == "identifier" and _t(a) in self.bound else ()
            for o in bound:
                info = Info((), False)
                self._emit("model_write", o, info, self._point(n, self.api_name(c, row), pos),
                           selects or ty is None or c.name_only, None, type_=ty)
            if bound and not self.with_unproven:
                continue
            # The value written comes from a parameter (also a callback's) or a call result this function
            # cannot trace: whoever calls it may pass a request body (an unproven flow). A field copied
            # out of another value is not reported here.
            for (o, _cl), info in self.ev(args[pos]).items():
                if o.kind == "unproven" and o.api.startswith(_WRITE_ORIGINS):
                    self._emit("model_write", o, info, self._point(n, self.api_name(c, row), pos),
                               True, None, type_=ty)
                    break


# --------------------------------------------------------------------------
# entry points

def _dedupe(flows: list) -> list:
    out: dict = {}
    for f in flows:
        s, k = f["source"], f["sink"]
        key = (f["class"], s["kind"], s["api"], s["file"], s["line"], s["closure_line"], k["file"],
               k["line"], k["closure_line"], k["arg"], f["identity"], f["type"])
        cur = out.get(key)
        if cur is None:
            out[key] = f
        else:
            cur["via_unknown"] = cur["via_unknown"] or f["via_unknown"]
            if cur["source"]["name"] is None:
                cur["source"]["name"] = s["name"]
            if cur["detail"] is None:
                cur["detail"] = f["detail"]
    res = list(out.values())
    res.sort(key=lambda f: (f["sink"]["file"], f["sink"]["line"], f["class"], f["source"]["file"],
                            f["source"]["line"], f["source"]["api"], f["sink"]["arg"] if f["sink"]["arg"] is not None
                            else -1, f["sink"]["api"], f["identity"] or "", f["type"] or ""))
    return res


def analyze(index: Index, only: set | None = None, with_unproven: bool = False) -> tuple[list, list, list]:
    """(flows, limited_functions, diagnostics) for the declarations of an index."""
    flows: list = []
    limited: list = []
    diags: list = []
    for d in index.decls:
        start = _line(d.node)
        if only is not None and (d.fi.rel, start) not in only:
            continue
        try:
            da = DeclAnalyzer(index, d, with_unproven)
            try:
                da.prepare()
                try:
                    da.solve()
                except _WorkCap:
                    da.check()       # a partial solution still holds real taint (it only grows); own step budget
                    raise
                da.check()
            except _WorkCap:
                # keep the request flows found so far and report every unproven-class sink, never drop the declaration
                try:
                    da.cap_fallback()
                except Exception:
                    raise _Budget()
                _limit(limited, d, "taint budget reached")
            flows.extend(da.flows)
        except (_Budget, RecursionError) as exc:
            reason = "taint budget reached" if isinstance(exc, _Budget) else "analysis failed"
            _limit(limited, d, reason)
            limited[-1][_DROPPED] = True    # no flows were kept (the fact document never emits this key)
        except Exception as exc:  # never raise: report the declaration as limited
            diags.append(f"{d.fi.rel}: taint analysis error in {d.fn_id or d.name} ({type(exc).__name__})")
            _limit(limited, d, "analysis failed")
    return _dedupe(flows), limited, diags


def _limit(limited: list, d: Decl, reason: str) -> None:
    what = "syntax error" if d.node.type == "ERROR" else "package var"
    limited.append({"function": d.fn_id or f"{d.fi.pkg}.<{what} at line {_line(d.node)}>",
                    "file": d.fi.rel, "start_line": _line(d.node), "end_line": d.node.end_point[0] + 1,
                    "reason": reason})


def analyze_scan(root: Path, dirs: list[str] | None = None, only: set | None = None,
                 index: Index | None = None, with_unproven: bool = False) -> tuple[list, list, list]:
    ix = index or Index.load(Path(root), dirs)
    flows, limited, diags = analyze(ix, only, with_unproven)
    return flows, limited, (ix.diagnostics if index is None else []) + diags


def extract_flows(root: Path, dirs: list[str] | None = None,
                  only: set[tuple[str, int]] | None = None) -> list[dict]:
    """Flows (schema v2) of the Go sources under ``root`` without type information.

    ``only`` limits the scan to declarations that start at ``(file, line)``; a package-level ``var``
    declaration counts as a declaration. Every flow has ``resolution: "name"``."""
    return analyze_scan(Path(root), dirs, only)[0]
