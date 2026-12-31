"""Tree-sitter frontend: lowers JS/TS to IR v1 without Node (degraded mode).

Mirrors tools/ts-ir/src/lower.mjs. Differences from the TypeScript helper, all
inherent to having no checker: `type` is always null, every file is `approx`,
and symbols come from lexical scopes plus first-party export lookup rather
than the compiler. Anything not lowered becomes `unknown`; nothing is dropped.
"""
from __future__ import annotations

import bisect
import posixpath
import re
import sys
from pathlib import Path

import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser

from collections import Counter

from checks.jsengine.ir import FileIR, load_file
from checks.jsengine.project import SOURCE_EXTS, ProjectModel, _decode

_LANGS: dict[str, Language] = {}
_LINE_BREAK = re.compile("\r\n|[\n\r\u2028\u2029]")

FN_TYPES = frozenset({
    "function_declaration", "generator_function_declaration", "function_expression", "function",
    "generator_function", "arrow_function", "method_definition", "class_static_block",
})
CLASS_TYPES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
FN_DECLS = frozenset({"function_declaration", "generator_function_declaration"})
CLASS_DECLS = frozenset({"class_declaration", "abstract_class_declaration"})
KNOWN_EMPTY = frozenset({
    "break_statement", "continue_statement", "empty_statement", "debugger_statement",
    "interface_declaration", "type_alias_declaration", "ambient_declaration", "function_signature",
    "import_statement", "import_alias", "hash_bang_line",
})
CLASS_SIGNATURES = frozenset({"abstract_method_signature", "method_signature", "index_signature",
                                "function_signature", ";"})
ANON_DEFAULTS = frozenset({"function_expression", "function", "generator_function", "class"})
_CLAUSE_WORD = re.compile(r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|,|[^\s,{}'"/]+""", re.S)
_ABSTRACT_DEFAULT = re.compile(rb"\b(export\s+default\s+)abstract(\s+class\b\s*(?:\{|extends\b|implements\b))")
_NAME_TYPES = frozenset({
    "identifier", "property_identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern",
    "private_property_identifier", "statement_identifier", "type_identifier"})
_NAME_ESC = re.compile(r"\\u(?:\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{4}))")
# stands for `export * from <source that was not read>`: any name may be among the exports
_UNREADABLE_EXPORTS = {"spec": "#unreadable-name", "resolved": None, "line": 1,
                       "names": [{"imported": "*", "local": None, "exported": "*"}]}
WRAPPERS = frozenset({"parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression"})


# The grammar reads `await a.f<T>(1)` as a call of `await a.f`: the prefix operator, or the left side of
# a binary operator, belongs around the whole chain of calls and members that the call is part of.
_CHAIN = frozenset({"call_expression", "member_expression", "subscript_expression", "non_null_expression"})
_TURNING = frozenset({"await_expression", "unary_expression", "update_expression", "binary_expression"})


def _chain_down(n: Node) -> Node | None:
    """The next node of the left spine of a chain."""
    if n.type == "non_null_expression":
        return _first(n)
    return n.child_by_field_name("function" if n.type == "call_expression" else "object")


def _peel(call: Node):
    """(what is really called, [operator nodes, outermost first]) of a call with type arguments whose
    function the grammar turned round; None for any other call."""
    if call.child_by_field_name("type_arguments") is None:
        return None
    fn = call.child_by_field_name("function")
    ops: list[Node] = []
    while fn is not None and fn.type in _TURNING:
        if fn.type == "await_expression":
            inner = _first(fn)
        else:
            inner = fn.child_by_field_name("right" if fn.type == "binary_expression" else "argument")
            if fn.type == "update_expression" and inner is not None and inner.start_byte == fn.start_byte:
                inner = None  # postfix
        if inner is None:
            break
        ops.append(fn)
        fn = inner
    return (fn, ops) if ops else None


_JS_EXTS = frozenset({".js", ".jsx", ".mjs", ".cjs"})


def _language(ext: str) -> tuple[str, Language]:
    kind = "tsx" if ext == ".tsx" else "ts" if ext in (".ts", ".mts", ".cts") else "js"
    if kind not in _LANGS:
        _LANGS[kind] = Language(
            tsjs.language() if kind == "js" else tsts.language_tsx() if kind == "tsx" else tsts.language_typescript())
    return kind, _LANGS[kind]


def _kids(n: Node) -> list[Node]:
    return [c for c in n.named_children if c.type != "comment"]


def _first(n: Node) -> Node | None:
    k = _kids(n)
    return k[0] if k else None


_SIMPLE_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}


def _unescape(raw: str) -> str:
    if "\\" not in raw:
        return raw
    out: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        i += 1
        if c != "\\":
            out.append(c)
            continue
        if i >= n:
            break
        c = raw[i]
        i += 1
        if c in _SIMPLE_ESC:
            out.append(_SIMPLE_ESC[c])
        elif c == "0" and not (i < n and raw[i].isdigit()):
            out.append("\0")
        elif c == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", raw[i:i + 2]):
            out.append(chr(int(raw[i:i + 2], 16)))
            i += 2
        elif c == "u":
            m = re.match(r"\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{4})", raw[i:])
            if m:
                code = int(m.group(1) or m.group(2), 16)
                out.append(chr(code) if code <= 0x10FFFF else "\ufffd")
                i += m.end()
            else:
                out.append("u")
        elif c == "\r":
            if i < n and raw[i] == "\n":
                i += 1
        elif c in "\n\u2028\u2029":
            pass
        else:
            out.append(c)
    s = "".join(out)
    try:
        return s.encode("utf-16", "surrogatepass").decode("utf-16")
    except UnicodeError:
        return s


def _number(raw: str):
    t = raw.replace("_", "")
    if t.endswith("n"):
        t = t[:-1]
    try:
        if t[:2].lower() in ("0x", "0o", "0b"):
            v = float(int(t, 0))
        else:
            v = float(t)
    except ValueError:
        return None
    if v != v or v in (float("inf"), float("-inf")):
        return None
    return int(v) if v.is_integer() and abs(v) < 2 ** 53 else v


class _Scope:
    __slots__ = ("parent", "names")

    def __init__(self, parent: "_Scope | None"):
        self.parent = parent
        self.names: dict[str, object] = {}

    def declare(self, name: str, entry) -> None:
        self.names.setdefault(name, entry)

    def lookup(self, name: str):
        s: _Scope | None = self
        while s is not None:
            e = s.names.get(name)
            if e is not None:
                return e
            s = s.parent
        return None


class _Session:
    def __init__(self, model: ProjectModel):
        self.root = Path(model.root)
        self.files = set(model.files)
        self.ws = sorted(model.workspace_entries.items(), key=lambda kv: -len(kv[0]))
        self.cache: dict[str, _File | None] = {}

    def file(self, rel: str) -> "_File | None":
        if rel not in self.cache:
            try:
                self.cache[rel] = _File(self, rel)
            except OSError:
                self.cache[rel] = None
        return self.cache[rel]

    def _relative(self, spec: str, from_rel: str) -> str | None:
        base = posixpath.normpath(posixpath.join(posixpath.dirname(from_rel), spec))
        if base.startswith("..") or base.startswith("/"):
            return None
        cands = [base]
        stem, ext = posixpath.splitext(base)
        swap = {".js": (".ts", ".tsx"), ".jsx": (".tsx",), ".mjs": (".mts",), ".cjs": (".cts",)}
        cands += [base + e for e in SOURCE_EXTS]
        cands += [stem + e for e in swap.get(ext, ())]
        cands += [f"{base}/index{e}" for e in SOURCE_EXTS]
        for c in cands:
            if c in self.files:
                return c
        return None

    def resolve(self, spec: str, from_rel: str) -> tuple[str, str | None, bool]:
        """(kind first|ws|npm|none, resolved rel or None, exact workspace match)."""
        if spec.startswith("/"):
            return "none", None, False
        if not (spec.startswith(("./", "../")) or spec in (".", "..")):
            for name, entry in self.ws:
                if spec == name:
                    return "ws", entry, True
                if spec.startswith(name + "/"):
                    return "ws", entry, False
            return "npm", None, False
        target = self._relative(spec, from_rel)
        return ("first", target, False) if target else ("none", None, False)

    def export_sym(self, rel: str, imported: str, seen: set | None = None) -> str | None:
        """A name that comes only through `export * from` has a sym when exactly one first-party
        target gives one."""
        seen = set() if seen is None else seen
        if imported == "*" or rel not in self.files or rel in seen:
            return None
        seen.add(rel)
        f = self.file(rel)
        if f is None:
            return None
        targets = f.export_targets()
        if imported in targets or imported == "default":
            return targets.get(imported)
        found = set()
        for imp in f.imports:
            if any(n.get("exported") == "*" for n in imp["names"]):
                kind, target, exact = self.resolve(imp["spec"], rel)
                if kind == "first" or (kind == "ws" and exact):
                    found.add(self.export_sym(target, imported, seen))
        found.discard(None)
        return found.pop() if len(found) == 1 else None

    def import_sym(self, from_rel: str, spec: str, imported: str) -> str | None:
        kind, target, exact = self.resolve(spec, from_rel)
        if kind == "npm":
            return f"npm:{spec}#{imported}"
        if kind == "first" or (kind == "ws" and exact):
            return self.export_sym(target, imported)
        return None


class _File:
    """One parsed file: line index, imports, scopes and exports."""

    def __init__(self, session: _Session, rel: str):
        self.session = session
        self.rel = rel
        text = _decode((session.root / rel).read_bytes())
        self.src = text.encode("utf-8")
        starts, off = [0], 0
        pos = 0
        for m in _LINE_BREAK.finditer(text):
            off += len(text[pos:m.start()].encode("utf-8")) + len(m.group().encode("utf-8"))
            pos = m.end()
            starts.append(off)
        self.starts = starts
        self.ext = posixpath.splitext(rel)[1].lower()
        _, lang = _language(self.ext)
        # the grammar cannot read an anonymous `export default abstract class`; blanking keeps the offsets
        self.src = _ABSTRACT_DEFAULT.sub(lambda m: m[1] + b" " * 8 + m[2], self.src)
        self.root = Parser(lang).parse(self.src).root_node
        self.imports: list[dict] = []
        self.bindings: dict[int, tuple[str, str]] = {}
        self.turned: dict = {}  # chain node id -> what `_peel` found on its left spine
        self.inside_turned: set[int] = set()  # those that a longer such chain goes on from
        self._merged: set[str] | None = None
        self.unreadable_name = False  # an identifier escape that cannot be decoded
        self.too_deep = False  # something here overflowed the recursion limit and was lowered as unknown
        self.fids: dict[int, str] = {}
        self.fn_ranges: dict[str, tuple[int, int]] = {}
        self._import_syms: dict[tuple[str, str], str | None] = {}
        self._targets: dict[str, str | None] | None = None
        self._exports: list[dict] | None = None
        self._busy = False
        self._prepass()
        self.top_scope = _Scope(None)
        self.declare_hoisted(self.root, self.top_scope)
        self.declare_lexical(_kids(self.root), self.top_scope)

    # -- positions and text ----------------------------------------------------------
    def text(self, n: Node) -> str:
        s = self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")
        return self.name_of(s) if "\\" in s and n.type in _NAME_TYPES else s

    def name_of(self, raw: str) -> str:
        """An identifier as the language reads it: `\\u0061uth` is `auth`. One that cannot be decoded
        stays as written and marks the file."""
        if "\\" not in raw:
            return raw

        def char(m):
            code = int(m.group(1) or m.group(2), 16)
            return m.group(0) if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF else chr(code)

        name = _NAME_ESC.sub(char, raw)
        if "\\" in name:
            self.unreadable_name = True
        return name

    def line_at(self, b: int) -> int:
        return bisect.bisect_right(self.starts, b)

    def line(self, n: Node) -> int:
        return self.line_at(n.start_byte)

    def dline(self, n: Node) -> int:
        """Line of a declaration including `export` and decorators, as TypeScript counts it."""
        s = n.start_byte
        p = n.parent
        if p is not None and p.type == "export_statement":
            s = min(s, p.start_byte)
        q = n.prev_sibling
        while q is not None and q.type in ("decorator", "comment"):
            if q.type == "decorator":
                s = min(s, q.start_byte)
            q = q.prev_sibling
        return self.line_at(s)

    def str_value(self, n: Node | None) -> str | None:
        if n is None:
            return None
        if n.type == "string":
            return _unescape(self.text(n)[1:-1])
        if n.type == "template_string" and not any(c.type == "template_substitution" for c in n.children):
            return self.template_text(n)
        return None

    def template_text(self, t: Node) -> str:
        buf = []
        for c in t.children:
            if c.type == "string_fragment":
                buf.append(self.text(c).replace("\r\n", "\n"))
            elif c.type == "escape_sequence":
                buf.append(_unescape(self.text(c)))
        return "".join(buf)

    # -- pre-pass: fids, imports, import bindings ------------------------------------
    def _prepass(self) -> None:
        count = 0
        turned_at: list[int] = []  # where the calls the grammar turned round start
        stack = [self.root]
        while stack:
            n = stack.pop()
            t = n.type
            if t in FN_TYPES and n.is_named:
                count += 1
                self.fids[n.id] = f"{self.rel}#f{count}"
                self.fn_ranges[self.fids[n.id]] = (n.start_byte, n.end_byte)
            if t == "import_statement":
                self._import_statement(n)
            elif t == "export_statement":
                src = n.child_by_field_name("source")
                spec = self.str_value(src)
                if spec is not None:
                    self.add_import(n, spec, self._reexport_names(n))
                self._export_require(n)
            elif t == "call_expression":
                if self._call_import(n):
                    turned_at.append(n.start_byte)
            stack.extend(reversed(n.children))
        if turned_at:
            self._mark_turned(sorted(turned_at))

    def _mark_turned(self, at: list[int]) -> None:
        """Note what `_peel` found on every chain node from a turned call upwards, and which of them
        are inside a longer chain. Only what holds a turned call (they start at `at`) is walked, each node
        once, and never upwards: `parent` is slow."""
        walked: set[int] = set()
        stack = [self.root]
        while stack:
            n = stack.pop()
            for c in reversed(n.children):  # a chain is met at its top first
                i = bisect.bisect_left(at, c.start_byte)
                if i < len(at) and at[i] < c.end_byte:
                    stack.append(c)
            if n.type not in _CHAIN or n.id in walked:
                continue
            path: list[int] = []
            found = None
            x: Node | None = n
            while x is not None and x.type in _CHAIN:
                walked.add(x.id)
                path.append(x.id)
                if x.type == "call_expression":
                    found = _peel(x)
                    if found is not None:
                        break
                x = _chain_down(x)
            if found is not None:
                for i in path:
                    self.turned[i] = found
                self.inside_turned.update(path[1:])

    def starts_at(self, n: Node) -> Node:
        """The node whose start is the start of `n` once the operators are put around its chain."""
        found = self.turned.get(n.id) if self.turned else None
        return found[0] if found is not None else n

    def merged_names(self) -> set[str]:
        """Names that several enums or namespaces of this file declare: one object at run time."""
        if self._merged is None:
            seen: Counter = Counter()
            stack = [self.root]
            while stack:
                n = stack.pop()
                if n.type == "ambient_declaration":
                    continue
                if n.type in ("enum_declaration", "internal_module", "module"):
                    nm = n.child_by_field_name("name")
                    if nm is not None:
                        seen.update(self.text(nm).replace(" ", "").split("."))
                stack.extend(n.named_children)
            self._merged = {name for name, count in seen.items() if count > 1}
        return self._merged

    def add_import(self, node: Node, spec: str, names: list[dict]) -> None:
        _, resolved, _ = self.session.resolve(spec, self.rel)
        self.imports.append({"spec": spec, "resolved": resolved, "line": self.line(node), "names": names})

    def _export_name(self, n: Node) -> str:
        return (self.str_value(n) if n.type == "string" else None) or self.text(n)

    def _export_specs(self, clause: Node) -> list[tuple[str, str, Node]]:
        """(local, exported, node) of the value names of an `export {..}` clause."""
        out = []
        if clause.has_error:  # the grammar cannot read a name called `type`, so read the words
            words = [w for w in _CLAUSE_WORD.findall(self.text(clause)) if not w.startswith(("//", "/*"))]
            item: list[str] = []
            for w in words + [","]:
                if w != ",":
                    item.append(w[1:-1] if w[0] in "'\"" else self.name_of(w))
                    continue
                type_only = len(item) > 1 and item[0] == "type" and not (len(item) == 3 and item[1] == "as")
                if item and not type_only:
                    out.append((item[0], item[-1], clause))
                item = []
            return out
        for spec in _kids(clause):
            nm = spec.child_by_field_name("name") if spec.type == "export_specifier" else None
            if nm is None or self._type_only(spec):
                continue
            al = spec.child_by_field_name("alias")
            out.append((self._export_name(nm), self._export_name(al or nm), spec))
        return out

    def _type_only(self, n: Node) -> bool:
        return any(c.type == "type" or (c.type == "ERROR" and self.text(c) == "type") for c in n.children)

    def _reexport_names(self, n: Node) -> list[dict]:
        """The names of `export .. from`; a type-only one carries no runtime value."""
        def record(imported: str, exported: str) -> dict:
            return {"imported": imported, "local": None, "exported": exported}

        if self._type_only(n):
            return []
        clause = next((c for c in _kids(n) if c.type == "export_clause"), None)
        if clause is not None:
            return [record(local, exported) for local, exported, _ in self._export_specs(clause)]
        ns = next((c for c in _kids(n) if c.type == "namespace_export"), None)
        if ns is not None:
            ident = _first(ns)
            return [record("*", self._export_name(ident))] if ident is not None else []
        return [record("*", "*")] if any(c.type == "*" for c in n.children) else []

    def _export_require(self, n: Node) -> None:
        """`export import a = require('x')`: the grammar reads an alias of `require` and then `('x')`."""
        decl = n.child_by_field_name("declaration")
        rest = n.next_named_sibling
        if decl is None or decl.type != "import_alias" or rest is None or rest.type != "expression_statement":
            return
        parts, paren = _kids(decl), _first(rest)
        if len(parts) != 2 or self.text(parts[1]) != "require" or paren is None \
                or paren.type != "parenthesized_expression":
            return
        spec = self.str_value(_first(paren))
        if spec is not None:
            names: list[dict] = []
            self._bind(parts[0], spec, "default", names)
            self.add_import(n, spec, names)

    def _import_statement(self, n: Node) -> None:
        names: list[dict] = []
        spec = self.str_value(n.child_by_field_name("source"))
        for c in _kids(n):
            if c.type == "import_clause":
                for part in _kids(c):
                    if part.type == "identifier":
                        self._bind(part, spec, "default", names)
                    elif part.type == "namespace_import":
                        ident = _first(part)
                        if ident is not None:
                            self._bind(ident, spec, "*", names)
                    elif part.type == "named_imports":
                        for el in _kids(part):
                            if el.type != "import_specifier":
                                continue
                            nm = el.child_by_field_name("name")
                            al = el.child_by_field_name("alias")
                            if nm is None:
                                continue
                            imported = self.str_value(nm) if nm.type == "string" else self.text(nm)
                            self._bind(al or nm, spec, imported, names)
            elif c.type == "import_require_clause":
                spec = self.str_value(c.child_by_field_name("source"))
                ident = _first(c)
                if ident is not None and ident.type == "identifier":
                    self._bind(ident, spec, "default", names)
        if spec is not None:
            self.add_import(n, spec, names)

    def _bind(self, ident: Node, spec, imported, names: list[dict]) -> None:
        if spec is None or imported is None:
            return
        self.bindings[ident.id] = (spec, imported)
        names.append({"imported": imported, "local": self.text(ident)})

    def _bind_decl(self, name: Node | None, spec: str, imported: str) -> list[dict]:
        names: list[dict] = []
        if name is None:
            return names
        if name.type == "identifier":
            self._bind(name, spec, imported, names)
        elif name.type == "object_pattern" and imported in ("default", "*"):
            for el in _kids(name):
                key = local = None
                if el.type == "shorthand_property_identifier_pattern":
                    key, local = self.text(el), el
                elif el.type == "object_assignment_pattern":
                    left = el.child_by_field_name("left")
                    if left is not None:
                        key, local = self.text(left), left
                elif el.type == "pair_pattern":
                    k = el.child_by_field_name("key")
                    v = el.child_by_field_name("value")
                    if v is not None and v.type == "assignment_pattern":
                        v = v.child_by_field_name("left")
                    if k is not None and k.type in ("property_identifier", "identifier", "string", "number") \
                            and v is not None and v.type == "identifier":
                        key = self.str_value(k) if k.type == "string" else self.text(k)
                        local = v
                if key is not None and local is not None:
                    self._bind(local, spec, key, names)
        return names

    def _call_import(self, n: Node) -> bool:
        """Note the import a `require()` or `import()` call is; True when the grammar turned it round."""
        fn = n.child_by_field_name("function")
        peeled = _peel(n) if fn is not None and fn.type in _TURNING else None
        args = n.child_by_field_name("arguments")
        if fn is None or args is None or args.type != "arguments":
            return peeled is not None
        a0 = _first(args)
        spec = self.str_value(a0)
        if spec is None:
            return peeled is not None
        if peeled is not None:
            fn = peeled[0]
        is_require = fn.type == "identifier" and self.text(fn) == "require"
        is_dyn = fn.type == "import"
        if not (is_require or is_dyn):
            return peeled is not None
        if peeled is not None:  # `await require<T>('x')`: what the operator gives is not the module
            self.add_import(fn, spec, [])
            return True
        names: list[dict] = []
        p = n.parent

        def init_of(d: Node | None, node: Node) -> bool:
            if d is None or d.type != "variable_declarator":
                return False
            v = d.child_by_field_name("value")
            return v is not None and v.id == node.id

        if p is not None:
            if is_require and init_of(p, n):
                names = self._bind_decl(p.child_by_field_name("name"), spec, "default")
            elif is_require and p.type == "member_expression" and p.child_by_field_name("object") is not None \
                    and p.child_by_field_name("object").id == n.id and init_of(p.parent, p):
                nm = p.parent.child_by_field_name("name")
                prop = p.child_by_field_name("property")
                if nm is not None and nm.type == "identifier" and prop is not None:
                    names = self._bind_decl(nm, spec, self.text(prop))
            elif is_dyn and p.type == "await_expression" and init_of(p.parent, p):
                names = self._bind_decl(p.parent.child_by_field_name("name"), spec, "*")
        self.add_import(n, spec, names)
        return peeled is not None

    # -- scopes ---------------------------------------------------------------------
    def decl_entry(self, ident: Node):
        b = self.bindings.get(ident.id)
        return b if b else f"{self.rel}#{self.text(ident)}@{self.line(ident)}"

    def decl_sym(self, ident: Node) -> str:
        return f"{self.rel}#{self.text(ident)}@{self.line(ident)}"

    def pattern_idents(self, p: Node | None):
        if p is None:
            return
        t = p.type
        if t in ("identifier", "shorthand_property_identifier_pattern"):
            yield p
        elif t == "object_assignment_pattern":
            yield from self.pattern_idents(p.child_by_field_name("left"))
        elif t == "assignment_pattern":
            yield from self.pattern_idents(p.child_by_field_name("left"))
        elif t == "pair_pattern":
            yield from self.pattern_idents(p.child_by_field_name("value"))
        elif t in ("object_pattern", "array_pattern", "rest_pattern"):
            for c in _kids(p):
                yield from self.pattern_idents(c)

    def declare_pattern(self, scope: _Scope, p: Node | None) -> None:
        for ident in self.pattern_idents(p):
            scope.declare(self.text(ident), self.decl_entry(ident))

    def declare_hoisted(self, root: Node, scope: _Scope) -> None:
        """`var` declarations anywhere in the function (not entering nested functions)."""
        stack = list(reversed(root.children))
        while stack:
            n = stack.pop()
            t = n.type
            if n.is_named and (t in FN_TYPES or t in CLASS_TYPES):
                continue
            if t == "variable_declaration":
                for d in _kids(n):
                    if d.type == "variable_declarator":
                        self.declare_pattern(scope, d.child_by_field_name("name"))
                continue
            if t == "for_in_statement":
                kind = n.child_by_field_name("kind")
                if kind is not None and self.text(kind) == "var":
                    self.declare_pattern(scope, n.child_by_field_name("left"))
            stack.extend(reversed(n.children))

    def declare_lexical(self, stmts: list[Node], scope: _Scope) -> None:
        for s in stmts:
            if s.type == "export_statement":
                s = s.child_by_field_name("declaration") or s
            t = s.type
            if t == "lexical_declaration":
                for d in _kids(s):
                    if d.type == "variable_declarator":
                        self.declare_pattern(scope, d.child_by_field_name("name"))
            elif t in FN_DECLS or t in CLASS_DECLS or t in ("enum_declaration", "internal_module", "module"):
                nm = s.child_by_field_name("name")
                if nm is not None and nm.type in ("identifier", "type_identifier"):
                    scope.declare(self.text(nm), self.decl_entry(nm))
            elif t == "import_statement":
                stack = list(s.children)
                while stack:
                    c = stack.pop()
                    if c.type == "identifier" and c.id in self.bindings:
                        scope.declare(self.text(c), self.bindings[c.id])
                    elif c.type in ("import_clause", "namespace_import", "named_imports", "import_specifier",
                                    "import_require_clause"):
                        stack.extend(c.children)

    def sym_of_entry(self, entry) -> str | None:
        if entry is None:
            return None
        if isinstance(entry, tuple):
            if entry not in self._import_syms:
                self._import_syms[entry] = self.session.import_sym(self.rel, entry[0], entry[1])
            return self._import_syms[entry]
        return entry

    def sym_of_name(self, scope: _Scope, name: str) -> str | None:
        return self.sym_of_entry(scope.lookup(name))

    # -- exports --------------------------------------------------------------------
    def exports(self) -> list[dict]:
        self._compute_exports()
        return self._exports or []

    def export_targets(self) -> dict[str, str | None]:
        self._compute_exports()
        return self._targets or {}

    def _value_sym(self, e: Node | None) -> str | None:
        while e is not None and e.type in WRAPPERS:
            e = _first(e)
        if e is not None and e.type == "identifier":
            return self.sym_of_name(self.top_scope, self.text(e))
        return None

    def _compute_exports(self) -> None:
        if self._exports is not None or self._busy:
            return
        self._busy = True
        out: list[dict] = []
        targets: dict[str, str | None] = {}

        def add(name: str, sym, node: Node, target=None, value: Node | None = None, local=None) -> None:
            # `value` is the node of a default export that is not a plain identifier; _Lower lowers it
            out.append({"name": name, "sym": sym, "line": self.line(node), "value": value, "local": local})
            if targets.get(name) is None:
                targets[name] = sym or target

        try:
            for n in _kids(self.root):
                if n.type == "export_statement":
                    self._export_statement(n, add)
                elif n.type == "expression_statement":
                    e = _first(n)
                    if e is None or e.type != "assignment_expression":
                        continue
                    name = self._cjs_target(e.child_by_field_name("left"))
                    if name is None:
                        continue
                    right = e.child_by_field_name("right")
                    left = e.child_by_field_name("left")
                    prop = left.child_by_field_name("property")
                    fallback = f"{self.rel}#{name}@{self.line(prop if name != 'default' else n)}"
                    add(name, self._value_sym(right), n, fallback)
                    if name == "default" and right is not None and right.type == "object":
                        for p in _kids(right):
                            if p.type == "shorthand_property_identifier":
                                add(self.text(p), self.sym_of_name(self.top_scope, self.text(p)), p)
                            elif p.type == "pair":
                                k = p.child_by_field_name("key")
                                if k is not None and k.type in ("property_identifier", "identifier", "string", "number"):
                                    key = self.str_value(k) if k.type == "string" else self.text(k)
                                    add(key, self._value_sym(p.child_by_field_name("value")), p)
        finally:
            self._busy = False
        self._exports, self._targets = out, targets

    def _cjs_target(self, left: Node | None) -> str | None:
        if left is None or left.type != "member_expression":
            return None
        o = left.child_by_field_name("object")
        prop = left.child_by_field_name("property")
        if o is None or prop is None:
            return None
        pn = self.text(prop)
        if o.type == "identifier" and self.text(o) == "module" and pn == "exports":
            return "default"
        if o.type == "identifier" and self.text(o) == "exports":
            return pn
        if o.type == "member_expression":
            oo, op = o.child_by_field_name("object"), o.child_by_field_name("property")
            if oo is not None and op is not None and oo.type == "identifier" and self.text(oo) == "module" \
                    and self.text(op) == "exports":
                return pn
        return None

    def _export_statement(self, n: Node, add) -> None:
        src = self.str_value(n.child_by_field_name("source"))
        decl = n.child_by_field_name("declaration")
        value = n.child_by_field_name("value")
        clause = next((c for c in _kids(n) if c.type == "export_clause"), None)
        ns = next((c for c in _kids(n) if c.type == "namespace_export"), None)
        if clause is not None:
            for local, exported, spec in [] if self._type_only(n) else self._export_specs(clause):  # no value
                sym = self.session.import_sym(self.rel, src, local) if src is not None \
                    else self.sym_of_name(self.top_scope, local)
                add(exported, sym, spec, local=local if src is None else None)
        elif ns is not None:
            ident = _first(ns)
            if ident is not None:
                add(self._export_name(ident), None, n)
        elif decl is not None:
            t = decl.type
            if t == "import_alias":  # `export import a = ..`: named here, never followed
                ident = _first(decl)
                if ident is not None and not self._type_only(decl):
                    add(self.text(ident), None, n, local=self.text(ident))
            elif t in ("lexical_declaration", "variable_declaration"):
                for d in _kids(decl):
                    if d.type == "variable_declarator":
                        for ident in self.pattern_idents(d.child_by_field_name("name")):
                            add(self.text(ident), self.decl_sym(ident), d)
            elif t in FN_DECLS or t in CLASS_DECLS or t == "enum_declaration":
                nm = decl.child_by_field_name("name")
                is_default = any(c.type == "default" for c in n.children)
                name = "default" if is_default or nm is None else self.text(nm)
                add(name, self.decl_sym(nm) if nm is not None else None, n,
                    f"{self.rel}#default@{self.line(n)}" if nm is None else None,
                    decl if nm is None and is_default else None)
        elif value is not None:
            if value.type in ANON_DEFAULTS and not value.child_by_field_name("name"):
                add("default", None, n, f"{self.rel}#default@{self.line(n)}", value)
            else:
                inner = value
                while inner is not None and inner.type in WRAPPERS:
                    inner = _first(inner)
                plain = inner is None or inner.type in ("identifier", "undefined")
                add("default", self._value_sym(value), n, value=None if plain else value)
        elif src is None:
            ident = next((c for c in _kids(n) if c.type == "identifier"), None)
            if ident is not None:
                add("default", self._value_sym(ident), n)
            else:  # `export = <expression>`
                e = next((c for c in _kids(n) if c.type != "decorator"), None)
                if e is not None and any(c.type == "=" for c in n.children):
                    add("default", self._value_sym(e), n, value=e)


# what may stand before a class member's name, and the words that do so
_MEMBER_HEAD = frozenset({"decorator", "comment", "static", "static get", "async", "*", "get", "set", "accessor",
                          "accessibility_modifier", "override_modifier", "readonly", "declare", "abstract"})
_MEMBER_WORDS = frozenset({"static", "get", "set", "async", "accessor", "public", "private", "protected",
                           "readonly", "override", "declare", "abstract"})


class _Lower:
    def __init__(self, f: _File):
        self.f = f
        self.rel = f.rel
        self.scope = f.top_scope
        self.functions: list[dict] = []
        self.classes: list[dict] = []
        self.class_keys: dict[int, str] = {}
        self.done: set[str] = set()
        self._next_fid = len(f.fids)
        if f.turned:  # only such a file pays for putting the operators back
            self.line, self.ex = self._line_turned, self._ex_turned

    # -- helpers --------------------------------------------------------------------
    def line(self, n: Node) -> int:
        return self.f.line(n)

    def _line_turned(self, n: Node) -> int:
        return self.f.line(self.f.starts_at(n))

    def unk(self, n: Node) -> dict:
        return {"k": "unknown", "line": self.line(n), "text": self.f.text(n)[:200]}

    def column(self, n: Node) -> int:
        """1-based, in UTF-16 units, as TypeScript counts."""
        n = self.f.starts_at(n)
        before = self.f.src[self.f.starts[self.line(n) - 1]:n.start_byte].decode("utf-8", "replace")
        return len(before.lstrip("\ufeff").encode("utf-16-le")) // 2 + 1

    def x_meta_property(self, n):
        first = n.children[0].type if n.children else ""
        return {"k": "meta", "line": self.line(n), "name": "new.target" if first == "new" else "import.meta"}

    def name_expr(self, n: Node) -> dict:
        t = self.f.text(n)
        return {"k": "name", "line": self.line(n), "id": t, "sym": self.f.sym_of_name(self.scope, t), "type": None}

    def prop_key(self, k: Node | None) -> tuple[str | None, dict | None]:
        if k is None:
            return None, None
        if k.type == "computed_property_name":
            inner = _first(k)
            return None, (self.ex(inner) if inner is not None else None)
        if k.type == "string":
            return self.f.str_value(k), None
        return self.f.text(k), None

    def push_scope(self) -> _Scope:
        prev = self.scope
        self.scope = _Scope(prev)
        return prev

    def decorators(self, nodes: list[Node]) -> list[dict]:
        out = []
        for d in nodes:
            e = _first(d)
            if e is None:
                continue
            head = e.child_by_field_name("function") if e.type == "call_expression" else e
            if head is not None and head.type == "identifier" and self.f.text(head) in _KEYWORD_CALLEES:
                continue  # error recovery read `if (q)` as a decorator call
            if e.type == "call_expression" and e.child_by_field_name("arguments") is not None \
                    and e.child_by_field_name("arguments").type == "arguments":
                out.append({"callee": self.ex(e.child_by_field_name("function")),
                            "args": [self.ex(a) for a in _kids(e.child_by_field_name("arguments"))],
                            "line": self.line(d)})
            else:
                out.append({"callee": self.ex(e), "args": [], "line": self.line(d)})
        return out

    def preceding_decorators(self, n: Node) -> list[Node]:
        out = []
        q = n.prev_sibling
        while q is not None and q.type in ("decorator", "comment"):
            if q.type == "decorator":
                out.append(q)
            q = q.prev_sibling
        return list(reversed(out))

    # -- expressions ----------------------------------------------------------------
    def ex(self, n: Node) -> dict:
        fn = getattr(self, "x_" + n.type, None)
        return fn(n) if fn else self.unk(n)

    def _ex_turned(self, n: Node) -> dict:
        turned = self.f.turned.get(n.id)
        fn = getattr(self, "x_" + n.type, None)
        if turned is None or n.id in self.f.inside_turned:
            return fn(n) if fn else self.unk(n)
        ops = turned[1]
        lefts = [self.ex(o.child_by_field_name("left")) if o.type == "binary_expression" else None for o in ops]
        e = fn(n)
        for op, left in zip(reversed(ops), reversed(lefts)):
            if op.type == "await_expression":
                e = {"k": "await", "line": self.line(op), "e": e}
            elif op.type == "binary_expression":
                e = {"k": "bin", "line": self.line(op), "op": self.f.text(op.child_by_field_name("operator")),
                     "l": left, "r": e}
            else:
                e = {"k": "unary", "line": self.line(op), "op": self.f.text(op.child_by_field_name("operator")), "e": e}
        return e

    def _inner(self, n: Node) -> dict:
        e = _first(n)
        return self.ex(e) if e is not None else self.unk(n)

    x_parenthesized_expression = _inner
    x_as_expression = _inner
    x_satisfies_expression = _inner
    x_non_null_expression = _inner
    x_instantiation_expression = _inner

    def x_type_assertion(self, n):
        k = _kids(n)
        return self.ex(k[-1]) if k else self.unk(n)

    def x_identifier(self, n):
        return self.name_expr(n)

    def x_this(self, n):
        return {"k": "name", "line": self.line(n), "id": "this", "sym": None, "type": None}

    def x_super(self, n):
        return {"k": "name", "line": self.line(n), "id": "super", "sym": None, "type": None}

    def x_undefined(self, n):
        return self.name_expr(n)

    def x_member_expression(self, n):
        prop = n.child_by_field_name("property")
        return {"k": "member", "line": self.line(n), "obj": self.ex(n.child_by_field_name("object")),
                "prop": self.f.text(prop) if prop is not None else None, "computed": None, "type": None,
                "optional": any(c.type == "optional_chain" for c in n.children)}

    def x_subscript_expression(self, n):
        idx = n.child_by_field_name("index")
        lit = self.f.str_value(idx)
        return {"k": "member", "line": self.line(n), "obj": self.ex(n.child_by_field_name("object")),
                "prop": lit, "computed": None if lit is not None or idx is None else self.ex(idx), "type": None,
                "optional": any(c.type == "optional_chain" for c in n.children)}

    def callee_sym(self, e: Node | None) -> str | None:
        while e is not None and e.type in ("parenthesized_expression", "non_null_expression"):
            e = _first(e)
        if e is not None and e.type == "identifier":
            return self.f.sym_of_name(self.scope, self.f.text(e))
        return None

    def args(self, a: Node | None) -> list[dict]:
        return [self.ex(x) for x in _kids(a)] if a is not None else []

    def x_call_expression(self, n):
        fn = n.child_by_field_name("function")
        a = n.child_by_field_name("arguments")
        turned = self.f.turned.get(n.id)
        if turned is not None and turned[1][0].id == fn.id:
            fn = turned[0]
        if a is not None and a.type == "template_string":
            return {"k": "tpl", "line": self.line(n), "parts": self.tpl_parts(a), "tag": self.ex(fn)}
        operand = _awaited_operand(self.f, fn)
        if operand is not None:  # the grammar reads `await (f)()` as a call of `await(f)`
            return {"k": "await", "line": self.line(n), "e": {
                "k": "call", "line": self.line(operand), "col": self.column(operand), "callee": self.ex(operand),
                "args": self.args(a), "sym": None, "type": None}}
        callee = ({"k": "name", "line": self.line(fn), "id": "import", "sym": None, "type": None}
                  if fn.type == "import" else self.ex(fn))
        out = {"k": "call", "line": self.line(n), "col": self.column(n), "callee": callee, "args": self.args(a),
               "sym": self.callee_sym(fn), "type": None}
        if any(c.type in ("optional_chain", "?.") for c in n.children):  # `f?.()`
            out["optional"] = True
        return out

    def x_new_expression(self, n):
        c = n.child_by_field_name("constructor")
        return {"k": "new", "line": self.line(n), "col": self.column(n), "callee": self.ex(c), "args": self.args(n.child_by_field_name("arguments")),
                "sym": self.callee_sym(c)}

    def x_string(self, n):
        return {"k": "str", "line": self.line(n), "v": self.f.str_value(n)}

    def tpl_parts(self, t: Node) -> list:
        parts: list = []
        buf: list[str] = []

        def flush():
            if buf and "".join(buf):
                parts.append("".join(buf))
            buf.clear()

        for c in t.children:
            if c.type == "string_fragment":
                buf.append(self.f.text(c).replace("\r\n", "\n"))
            elif c.type == "escape_sequence":
                buf.append(_unescape(self.f.text(c)))
            elif c.type == "template_substitution":
                flush()
                kids = _kids(c)
                parts.extend(self.ex(k) for k in kids) if kids else parts.append(self.unk(c))
        flush()
        return parts

    def x_template_string(self, n):
        if not any(c.type == "template_substitution" for c in n.children):
            return {"k": "str", "line": self.line(n), "v": self.f.template_text(n)}
        return {"k": "tpl", "line": self.line(n), "parts": self.tpl_parts(n), "tag": None}

    def x_number(self, n):
        return {"k": "num", "line": self.line(n), "v": _number(self.f.text(n))}

    def x_true(self, n):
        return {"k": "bool", "line": self.line(n), "v": True}

    def x_false(self, n):
        return {"k": "bool", "line": self.line(n), "v": False}

    def x_null(self, n):
        return {"k": "null", "line": self.line(n), "v": None}

    def x_regex(self, n):
        return {"k": "regex", "line": self.line(n), "v": self.f.text(n)}

    def x_object(self, n):
        props = []
        for p in _kids(n):
            t = p.type
            if t == "pair":
                key, comp = self.prop_key(p.child_by_field_name("key"))
                props.append({"key": key, "computed": comp, "value": self.ex(p.child_by_field_name("value")), "spread": False})
            elif t == "shorthand_property_identifier":
                props.append({"key": self.f.text(p), "computed": None, "value": self.name_expr(p), "spread": False})
            elif t == "spread_element":
                props.append({"key": None, "computed": None, "value": self._inner(p), "spread": True})
            elif t == "method_definition":
                key, comp = self.prop_key(p.child_by_field_name("name"))
                props.append({"key": key, "computed": comp,
                              "value": {"k": "func", "line": self.line(p), "ref": self.lower_function(p, None)},
                              "spread": False})
            else:
                props.append({"key": None, "computed": None, "value": self.unk(p), "spread": False})
        return {"k": "obj", "line": self.line(n), "col": self.column(n), "props": props}

    def items(self, n: Node, conv) -> list[dict]:
        items, have = [], False
        for c in n.children:
            if c.type == ",":
                if not have:
                    items.append({"k": "unknown", "line": self.line(c), "text": ""})
                have = False
            elif c.is_named and c.type != "comment":
                items.append(conv(c))
                have = True
        return items

    def x_array(self, n):
        return {"k": "arr", "line": self.line(n), "items": self.items(n, self.ex)}

    def x_spread_element(self, n):
        return {"k": "spread", "line": self.line(n), "e": self._inner(n)}

    def _func(self, n):
        return {"k": "func", "line": self.line(n), "ref": self.lower_function(n, None)}

    x_arrow_function = x_function_expression = x_function = x_generator_function = _func

    def x_class(self, n):
        return {"k": "class", "line": self.line(n), "ref": self.lower_class(n)}

    def _op(self, n: Node) -> str | None:
        return self.f.text(n.child_by_field_name("operator")) if n.type == "binary_expression" else None

    def _angle_close(self, n: Node) -> bool:
        """``U>`x` ``: what the TypeScript grammars make of the end of a tag's type arguments."""
        right = n.child_by_field_name("right")
        return self.f.ext not in _JS_EXTS and self._op(n) == ">" \
            and right is not None and right.type == "template_string"

    def x_binary_expression(self, n):
        left = n.child_by_field_name("left")
        op = self.f.text(n.child_by_field_name("operator"))
        if op == ">" and self._angle_close(n) and self._op(left) == "<":
            # ``tag<T>`x` `` read as two comparisons: keep what runs, and say that the value is not read
            return {"k": "seq", "line": self.line(n), "items": [
                self.ex(left.child_by_field_name("left")), self.ex(n.child_by_field_name("right")), self.unk(n)]}
        return {"k": "bin", "line": self.line(n), "op": op,
                "l": self.ex(left), "r": self.ex(n.child_by_field_name("right"))}

    def x_unary_expression(self, n):
        return {"k": "unary", "line": self.line(n), "op": self.f.text(n.child_by_field_name("operator")),
                "e": self.ex(n.child_by_field_name("argument"))}

    x_update_expression = x_unary_expression

    def x_await_expression(self, n):
        return {"k": "await", "line": self.line(n), "e": self._inner(n)}

    def x_yield_expression(self, n):
        star = any(c.type == "*" for c in n.children)
        e = _first(n)
        return {"k": "unary", "line": self.line(n), "op": "yield*" if star else "yield",
                "e": self.ex(e) if e is not None else {"k": "null", "line": self.line(n), "v": None}}

    def x_ternary_expression(self, n):
        g = n.child_by_field_name
        return {"k": "cond", "line": self.line(n), "test": self.ex(g("condition")),
                "then": self.ex(g("consequence")), "else": self.ex(g("alternative"))}

    def _target(self, n: Node) -> dict:
        return self.pat(n) if n.type in ("object_pattern", "array_pattern") else self.ex(n)

    def x_assignment_expression(self, n):
        return {"k": "assignx", "line": self.line(n), "target": self._target(n.child_by_field_name("left")),
                "value": self.ex(n.child_by_field_name("right"))}

    x_augmented_assignment_expression = x_assignment_expression

    def x_sequence_expression(self, n):
        items: list[dict] = []

        def flat(e: Node):
            if e.type == "sequence_expression":
                for c in _kids(e):
                    flat(c)
            else:
                items.append(self.ex(e))
        def walk(e: Node):
            if e.type == "sequence_expression":
                for c in _kids(e):
                    yield from walk(c)
            else:
                yield e

        parts = list(walk(n))
        low = next((i for i, e in enumerate(parts) if self._op(e) == "<"), None)
        high = next((i for i, e in enumerate(parts) if low is not None and i > low and self._angle_close(e)), None)
        if high is None:
            flat(n)
        else:  # ``tag<T, U>`x` ``
            items = [self.ex(e) for e in parts[:low]]
            items += [self.ex(parts[low].child_by_field_name("left")),
                      self.ex(parts[high].child_by_field_name("right")), self.unk(n)]
            items += [self.ex(e) for e in parts[high + 1:]]
        return {"k": "seq", "line": self.line(n), "items": items}

    # -- JSX ------------------------------------------------------------------------
    # {"k":"jsx","items":[tag, attrs, ...children]}; text and empty containers are skipped
    def _jsx_tag(self, opening: Node):
        name = opening.child_by_field_name("name")
        if name is None:
            return {"k": "str", "line": self.line(opening), "v": ""}  # a fragment
        text = self.f.text(name)
        # the JavaScript grammar reads `<this.x>` as an error followed by `x`
        if any(c.type == "ERROR" and self.f.text(c).startswith("this") for c in opening.children):
            at = self.line(name)
            return {"k": "member", "line": at, "obj": {"k": "name", "line": at, "id": "this", "sym": None,
                    "type": None}, "prop": text, "computed": None, "type": None, "optional": False}
        if name.type == "jsx_namespace_name" or (name.type == "identifier" and (text[:1].islower() or "-" in text)):
            return {"k": "str", "line": self.line(name), "v": text}
        return self._jsx_name(name)

    def _jsx_name(self, n: Node) -> dict:
        if n.type in ("identifier", "property_identifier"):
            return self.name_expr(n)
        if n.type == "this":
            return self.x_this(n)
        if n.type in ("member_expression", "nested_identifier"):
            k = _kids(n)
            if len(k) >= 2:
                return {"k": "member", "line": self.line(n), "obj": self._jsx_name(k[0]), "prop": self.f.text(k[-1]),
                        "computed": None, "type": None, "optional": False}
        return self.unk(n)

    def _jsx_expr(self, n: Node) -> dict | None:
        """The expression of a `{..}` container; None when it is empty."""
        inner = _first(n)
        return self.ex(inner) if inner is not None else None

    def _jsx_prop(self, a: Node) -> dict:
        if a.type == "jsx_expression":  # `{...x}`
            inner = _first(a)
            if inner is not None and inner.type == "spread_element":
                return {"key": None, "computed": None, "value": self._inner(inner), "spread": True}
            return {"key": None, "computed": None, "value": self.unk(a), "spread": False}
        k = _kids(a)
        if a.type != "jsx_attribute" or not k:
            return {"key": None, "computed": None, "value": self.unk(a), "spread": False}
        v = k[1] if len(k) > 1 else None
        if v is None:
            value = {"k": "bool", "line": self.line(a), "v": True}
        elif v.type == "string":  # an attribute string has no escapes: the text between the quotes
            value = {"k": "str", "line": self.line(v), "v": self.f.text(v)[1:-1]}
        elif v.type == "jsx_expression":
            value = self._jsx_expr(v) or self.unk(v)
        else:
            value = self.ex(v)
        return {"key": self.f.text(k[0]), "computed": None, "value": value, "spread": False}

    def x_jsx_element(self, n):
        opening = n if n.type == "jsx_self_closing_element" else n.child_by_field_name("open_tag")
        at = self.line(n)
        if opening is None:
            return self.unk(n)
        name = opening.child_by_field_name("name")
        attrs = [] if name is None else [c for c in _kids(opening) if c.type in ("jsx_attribute", "jsx_expression")]
        tag = self._jsx_tag(opening)
        items = [tag, {"k": "obj", "line": at, "props": [self._jsx_prop(a) for a in attrs]}]
        for c in ([] if opening is n else _kids(n)):
            if c.type in ("jsx_opening_element", "jsx_closing_element", "jsx_text", "html_character_reference"):
                continue
            if c.type != "jsx_expression":
                items.append(self.ex(c))
                continue
            inner = _first(c)
            if inner is None:
                continue
            if inner.type == "spread_element":
                items.append({"k": "spread", "line": self.line(c), "e": self._inner(inner)})
            else:
                items.append(self.ex(inner))
        return {"k": "jsx", "line": at, "items": items}

    x_jsx_self_closing_element = x_jsx_element

    # -- patterns -------------------------------------------------------------------
    def pat(self, n: Node) -> dict:
        t = n.type
        if t == "identifier":
            return self.name_expr(n)
        if t in ("shorthand_property_identifier_pattern", "shorthand_property_identifier"):
            return self.name_expr(n)
        if t == "assignment_pattern":
            return {"k": "assignx", "line": self.line(n), "target": self.pat(n.child_by_field_name("left")),
                    "value": self.ex(n.child_by_field_name("right"))}
        if t == "rest_pattern":
            return {"k": "spread", "line": self.line(n), "e": self.pat(_first(n))}
        if t == "array_pattern":
            return {"k": "arr", "line": self.line(n), "items": self.items(n, self.pat)}
        if t == "object_pattern":
            props = []
            for el in _kids(n):
                et = el.type
                if et == "shorthand_property_identifier_pattern":
                    props.append({"key": self.f.text(el), "computed": None, "value": self.name_expr(el), "spread": False})
                elif et == "object_assignment_pattern":
                    left = el.child_by_field_name("left")
                    props.append({"key": self.f.text(left), "computed": None, "spread": False,
                                  "value": {"k": "assignx", "line": self.line(el), "target": self.name_expr(left),
                                            "value": self.ex(el.child_by_field_name("right"))}})
                elif et == "pair_pattern":
                    key, comp = self.prop_key(el.child_by_field_name("key"))
                    props.append({"key": key, "computed": comp, "value": self.pat(el.child_by_field_name("value")),
                                  "spread": False})
                elif et == "rest_pattern":
                    props.append({"key": None, "computed": None, "value": self.pat(_first(el)), "spread": True})
                else:
                    props.append({"key": None, "computed": None, "value": self.unk(el), "spread": False})
            return {"k": "obj", "line": self.line(n), "props": props}
        return self.ex(n)

    x_object_pattern = x_array_pattern = pat

    # -- functions and classes ------------------------------------------------------
    def fn_name(self, n: Node) -> str | None:
        if n.type == "class_static_block":
            return "<static>"
        if n.type == "method_definition":
            nm = n.child_by_field_name("name")
            if nm is None or self.member_name(nm) == "constructor" and nm.type in ("property_identifier", "string"):
                return None
            return self.member_name(nm)
        nm = n.child_by_field_name("name")
        if nm is not None:
            return self.f.text(nm)
        return self._assigned_name(n)

    def member_name(self, nm: Node) -> str | None:
        """The name of a class member as the language reads it: unquoted, escapes decoded."""
        if nm.type == "string":
            return self.f.str_value(nm)
        if nm.type == "computed_property_name":
            return self.f.text(nm)
        return self.f.name_of(self.f.text(nm))

    def member_facts(self, m: Node) -> dict:
        """What a class member's head says. Nothing when it has a part that is not known here: the
        engine then refuses the class."""
        if m.type == "class_static_block":
            return {"static": True, "accessor": False, "computed": False}
        name = m.child_by_field_name("name") or m.child_by_field_name("property")
        words: set[str] = set()
        for c in m.children:
            if name is None or c.start_byte >= name.start_byte:
                break
            if c.type not in _MEMBER_HEAD:
                return {}
            words.update(self.f.text(c).split() if not c.is_named else [c.type])
        # `static` or `get` alone, with the member on the next line, is read as two members
        if (m.type in ("public_field_definition", "field_definition") and name is not None and not words
                and m.child_by_field_name("value") is None and self.f.text(name) in _MEMBER_WORDS
                and (m.next_sibling is None or m.next_sibling.type != ";")):
            return {}
        return {"static": "static" in words, "accessor": bool(words & {"get", "set", "accessor"}),
                "computed": name is not None and name.type == "computed_property_name"}

    def _assigned_name(self, n: Node) -> str | None:
        """The name a function is stored under: a variable, an assignment target, a property or a
        class field. For display and lookup only."""
        v, p = n, n.parent
        while p is not None and p.type in WRAPPERS:
            v, p = p, p.parent
        if p is None:
            return None

        def holds(field: str) -> bool:
            c = p.child_by_field_name(field)
            return c is not None and c.id == v.id

        def static(k: Node | None) -> str | None:
            if k is None or k.type == "computed_property_name":
                return None
            return self.f.str_value(k) if k.type == "string" else self.f.text(k)

        if p.type == "variable_declarator":
            vn = p.child_by_field_name("name")
            return self.f.text(vn) if holds("value") and vn is not None and vn.type == "identifier" else None
        if p.type == "pair":
            return static(p.child_by_field_name("key")) if holds("value") else None
        if p.type in ("public_field_definition", "field_definition"):
            return static(p.child_by_field_name("name") or p.child_by_field_name("property")) \
                if holds("value") else None
        if p.type not in ("assignment_expression", "augmented_assignment_expression") or not holds("right"):
            return None
        t = p.child_by_field_name("left")
        if t is None:
            return None
        if t.type == "identifier":
            name = self.f.text(t)
            return None if name == "exports" else name
        if t.type == "member_expression":
            obj, prop = t.child_by_field_name("object"), t.child_by_field_name("property")
            if obj is None or prop is None:
                return None
            name = self.f.text(prop)
            return None if name == "exports" and self.f.text(obj) == "module" else name
        if t.type == "subscript_expression":
            return self.f.str_value(t.child_by_field_name("index"))
        return None

    def param_parts(self, p: Node):
        if p.type in ("required_parameter", "optional_parameter"):
            return p.child_by_field_name("pattern"), p.child_by_field_name("value"), p.children_by_field_name("decorator")
        if p.type == "assignment_pattern":
            return p.child_by_field_name("left"), p.child_by_field_name("right"), []
        return p, None, []

    def lower_function(self, n: Node, class_name: str | None) -> str:
        f = self.f
        fid = f.fids.get(n.id)
        if fid is None:
            self._next_fid += 1
            fid = f.fids[n.id] = f"{self.rel}#f{self._next_fid}"
        if fid in self.done:
            return fid
        self.done.add(fid)
        decos = self.preceding_decorators(n) if n.parent is not None and n.parent.type == "class_body" else []
        decos = decos + list(n.children_by_field_name("decorator"))
        fn = {"id": fid, "name": self.fn_name(n), "line": f.dline(n), "end_line": f.line_at(n.end_byte),
              "async": any(c.type == "async" for c in n.children), "params": [],
              "decorators": self.decorators(decos), "body": [], "class": class_name,
              "generator": "generator" in n.type or any(c.type == "*" for c in n.children),
              "arrow": n.type == "arrow_function"}
        if n.parent is not None and n.parent.type == "class_body":
            fn.update(self.member_facts(n))
        self.functions.append(fn)
        prev = self.push_scope()
        try:
            own = n.child_by_field_name("name")
            if own is not None and n.type in ("function_expression", "function", "generator_function"):
                self.scope.declare(f.text(own), f.decl_entry(own))
            plist: list[Node] = []
            params = n.child_by_field_name("parameters")
            if params is not None:
                plist = _kids(params)
            elif n.child_by_field_name("parameter") is not None:
                plist = [n.child_by_field_name("parameter")]
            for p in plist:
                pn, _, _ = self.param_parts(p)
                f.declare_pattern(self.scope, _first(pn) if pn is not None and pn.type == "rest_pattern" else pn)
            for p in plist:
                pn, default, pdecos = self.param_parts(p)
                if pn is None or pn.type == "this":
                    continue
                inner = _first(pn) if pn.type == "rest_pattern" else pn
                is_id = inner is not None and inner.type == "identifier"
                if inner is None:
                    continue
                tgt = self.pat(inner)
                if default is not None:
                    pattern = {"k": "assignx", "line": self.line(p), "target": tgt, "value": self.ex(default)}
                else:
                    pattern = None if is_id else tgt
                fn["params"].append({"name": f.text(inner) if is_id else None, "pattern": pattern, "type": None,
                                     "decorators": self.decorators(pdecos),
                                     **({"rest": True} if pn.type == "rest_pattern" else {})})
            body = n.child_by_field_name("body")
            if body is None:
                pass
            elif body.type == "statement_block":
                f.declare_hoisted(body, self.scope)
                kids = _kids(body)
                f.declare_lexical(kids, self.scope)
                fn["body"] = self.stmts(kids)
            else:
                fn["body"] = [{"k": "return", "line": self.line(body), "e": self.ex(body)}]
        finally:
            self.scope = prev
        return fid

    def lower_class(self, n: Node) -> str:
        f = self.f
        if n.id in self.class_keys:
            return self.class_keys[n.id]
        nm = n.child_by_field_name("name")
        name = f.text(nm) if nm is not None else None
        key = name if name is not None else f"<anon>@{f.dline(n)}"
        self.class_keys[n.id] = key
        decos = list(n.children_by_field_name("decorator"))
        if n.parent is not None and n.parent.type == "export_statement":
            decos = list(n.parent.children_by_field_name("decorator")) + decos
        c = {"name": name, "sym": f.decl_sym(nm) if nm is not None else None, "line": f.dline(n),
             "end_line": f.line_at(n.end_byte), "extends": None, "decorators": self.decorators(decos),
             "methods": [], "fields": [], "static_block": False}
        self.classes.append(c)
        her = next((x for x in _kids(n) if x.type == "class_heritage"), None)
        if her is not None:
            ext = next((x for x in _kids(her) if x.type == "extends_clause"), None)
            if ext is not None:
                v = ext.child_by_field_name("value") or _first(ext)
                c["extends"] = self.ex(v) if v is not None else None
            elif not any(x.type == "implements_clause" for x in _kids(her)):
                v = _first(her)
                c["extends"] = self.ex(v) if v is not None else None
        body = n.child_by_field_name("body")
        pending: list[Node] = []
        for m in (_kids(body) if body is not None else []):
            t = m.type
            if t == "decorator":
                pending.append(m)
                continue
            if t in ("method_definition", "class_static_block", "public_field_definition", "field_definition"):
                nmn = m.child_by_field_name("name") or m.child_by_field_name("property")
                if nmn is not None and nmn.type == "computed_property_name" and _first(nmn) is not None:
                    # the key expression runs at class definition time; keep its calls visible
                    c["fields"].append({"name": "<computed>", "init": self.ex(_first(nmn)), "decorators": [],
                                        **self.member_facts(m)})
            if t == "class_static_block":
                c["static_block"] = True
            if t in ("method_definition", "class_static_block"):
                c["methods"].append(self.lower_function(m, key))
            elif t in ("public_field_definition", "field_definition"):
                val = m.child_by_field_name("value")
                c["fields"].append({"name": self.member_name(nmn) if nmn is not None else "", **self.member_facts(m),
                                    "init": self.ex(val) if val is not None else None,
                                    "decorators": self.decorators(pending + list(m.children_by_field_name("decorator")))})
            elif t not in CLASS_SIGNATURES or n.has_error:
                # syntax error or unrecognised member: never skipped
                c["fields"].append({"name": "<error>", "init": self.unk(m), "decorators": []})
                if t == "ERROR":
                    for ch in _kids(m):
                        c["fields"].append({"name": "<error>", "init": self.ex(ch), "decorators": []})
            if m.has_error and t in ("public_field_definition", "field_definition"):
                for ch in m.children:
                    if ch.type == "ERROR":
                        c["fields"].append({"name": "<error>", "init": self.unk(ch), "decorators": []})
                        c["fields"].extend({"name": "<error>", "init": self.ex(k), "decorators": []} for k in _kids(ch))
            pending = []
        return key

    # -- statements -----------------------------------------------------------------
    def stmts(self, nodes: list[Node]) -> list[dict]:
        out: list[dict] = []
        for s in nodes:
            if s.type == "comment":
                continue
            try:
                out.extend(self.st(s))
            except RecursionError:  # too deeply nested: keep the rest of the file
                self.f.too_deep = True
                out.append({"k": "expr", "line": self.line(s), "e": self.unk(s)})
        return out

    def block_stmts(self, block: Node) -> list[dict]:
        prev = self.push_scope()
        try:
            kids = _kids(block)
            self.f.declare_lexical(kids, self.scope)
            return self.stmts(kids)
        finally:
            self.scope = prev

    def body(self, n: Node | None) -> list[dict]:
        if n is None:
            return []
        return self.block_stmts(n) if n.type == "statement_block" else self.st(n)

    def var_stmts(self, decl: Node) -> list[dict]:
        out = []
        for d in _kids(decl):
            if d.type != "variable_declarator":
                continue
            nm = d.child_by_field_name("name")
            val = d.child_by_field_name("value")
            is_id = nm is not None and nm.type == "identifier"
            out.append({"k": "var", "line": self.line(d), "name": self.f.text(nm) if is_id else None,
                        "pattern": None if is_id or nm is None else self.pat(nm),
                        "init": self.ex(val) if val is not None else None,
                        "sym": self.f.decl_sym(nm) if is_id else None})
        return out

    def st(self, n: Node) -> list[dict]:
        t = n.type
        if t in ("break_statement", "continue_statement") and n.child_by_field_name("label") is not None:
            # a labelled jump can leave a block early: keep it visible (flow.py proves nothing in such a function)
            return [{"k": "jump", "line": self.line(n), "label": self.f.text(n.child_by_field_name("label"))}]
        if t in KNOWN_EMPTY:
            return []
        fn = getattr(self, "s_" + t, None)
        if fn:
            out = fn(n)
            if n.has_error:
                out = out + self.nested_errors(n)
            return out
        if t == "ERROR":
            return self.error_stmts(n)
        return [{"k": "expr", "line": self.line(n), "e": self.unk(n)}]

    def nested_errors(self, n: Node) -> list[dict]:
        """ERROR nodes that sit directly under a statement or its declarators/clauses; the
        regular lowering never visits them, so surface each as unknown."""
        out = []
        stack = list(n.children)
        while stack:
            c = stack.pop(0)
            if c.type == "ERROR":
                out.append({"k": "expr", "line": self.line(c), "e": self.unk(c)})
            elif c.type == "variable_declarator":
                stack.extend(c.children)
        return out

    def error_stmts(self, n: Node) -> list[dict]:
        out = [{"k": "expr", "line": self.line(n), "e": self.unk(n)}]
        for c in _kids(n):
            out.append({"k": "expr", "line": self.line(c), "e": self.ex(c)})
        return out

    def s_lexical_declaration(self, n):
        return self.var_stmts(n)

    s_variable_declaration = s_lexical_declaration

    def _decl_var(self, n, init_kind, ref):
        nm = n.child_by_field_name("name")
        ln = self.f.dline(n)
        return [{"k": "var", "line": ln, "name": self.f.text(nm) if nm is not None else None, "pattern": None,
                 "init": {"k": init_kind, "line": ln, "ref": ref},
                 "sym": self.f.decl_sym(nm) if nm is not None else None}]

    def s_function_declaration(self, n):
        return self._decl_var(n, "func", self.lower_function(n, None))

    s_generator_function_declaration = s_function_declaration

    def s_class_declaration(self, n):
        return self._decl_var(n, "class", self.lower_class(n))

    s_abstract_class_declaration = s_class_declaration

    def s_expression_statement(self, n):
        e = _first(n)
        if e is None:
            return []
        if e.type == "internal_module":  # how the grammar reads a `namespace` that is not exported
            return self.s_internal_module(e)
        if e.type in ("assignment_expression", "augmented_assignment_expression"):
            op = "=" if e.type == "assignment_expression" else self.f.text(e.child_by_field_name("operator"))
            return [{"k": "assign", "line": self.line(n), "target": self._target(e.child_by_field_name("left")),
                     "value": self.ex(e.child_by_field_name("right")), "op": op}]
        return [{"k": "expr", "line": self.line(n), "e": self.ex(e)}]

    def s_export_statement(self, n):
        decl = n.child_by_field_name("declaration")
        value = n.child_by_field_name("value")
        if decl is not None:
            return self.st(decl)
        if value is not None:
            if value.type in ANON_DEFAULTS and value.child_by_field_name("name") is None:
                ln = self.f.dline(n)
                if value.type == "class":
                    return [{"k": "var", "line": ln, "name": None, "pattern": None,
                             "init": {"k": "class", "line": ln, "ref": self.lower_class(value)}, "sym": None}]
                return [{"k": "var", "line": ln, "name": None, "pattern": None,
                         "init": {"k": "func", "line": ln, "ref": self.lower_function(value, None)}, "sym": None}]
            return [{"k": "expr", "line": self.line(n), "e": self.ex(value)}]
        if n.child_by_field_name("source") is None and not any(c.type in ("export_clause", "namespace_export")
                                                              for c in _kids(n)):
            e = next((c for c in _kids(n) if c.type != "decorator"), None)
            if e is not None:
                return [{"k": "expr", "line": self.line(n), "e": self.ex(e)}]
        return []

    def s_return_statement(self, n):
        e = _first(n)
        return [{"k": "return", "line": self.line(n), "e": self.ex(e) if e is not None else None}]

    def s_throw_statement(self, n):
        e = _first(n)
        return [{"k": "throw", "line": self.line(n), "e": self.ex(e) if e is not None else self.unk(n)}]

    def s_if_statement(self, n):
        alt = n.child_by_field_name("alternative")
        els = []
        if alt is not None:
            inner = _first(alt)
            els = self.body(inner)
        return [{"k": "if", "line": self.line(n), "cond": self.ex(n.child_by_field_name("condition")),
                 "then": self.body(n.child_by_field_name("consequence")), "else": els}]

    def s_while_statement(self, n):
        return [{"k": "loop", "line": self.line(n), "head": [self.ex(n.child_by_field_name("condition"))],
                 "body": self.body(n.child_by_field_name("body"))}]

    s_do_statement = s_while_statement

    def s_for_statement(self, n):
        prev = self.push_scope()
        try:
            init = n.child_by_field_name("initializer")
            pre: list[dict] = []
            if init is not None and init.type == "lexical_declaration":
                for d in _kids(init):
                    if d.type == "variable_declarator":
                        self.f.declare_pattern(self.scope, d.child_by_field_name("name"))
            if init is None or init.type == "empty_statement":
                pass
            elif init.type in ("lexical_declaration", "variable_declaration"):
                pre = self.var_stmts(init)
            else:
                e = _first(init) if init.type == "expression_statement" else init
                if e is not None:
                    pre = [{"k": "expr", "line": self.line(e), "e": self.ex(e)}]
            head = []
            cond = n.child_by_field_name("condition")
            if cond is not None and cond.type != "empty_statement":
                c = _first(cond) if cond.type == "expression_statement" else cond
                if c is not None:
                    head.append(self.ex(c))
            inc = n.child_by_field_name("increment")
            if inc is not None:
                head.append(self.ex(inc))
            return pre + [{"k": "loop", "line": self.line(n), "head": head,
                           "body": self.body(n.child_by_field_name("body"))}]
        finally:
            self.scope = prev

    def s_for_in_statement(self, n):
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        kind = n.child_by_field_name("kind")
        it = self.ex(right)
        prev = self.push_scope()
        try:
            if kind is not None:
                if self.f.text(kind) in ("let", "const"):
                    self.f.declare_pattern(self.scope, left)
                is_id = left.type == "identifier"
                bound = [{"k": "var", "line": self.line(left), "name": self.f.text(left) if is_id else None,
                          "pattern": None if is_id else self.pat(left), "init": it,
                          "sym": self.f.decl_sym(left) if is_id else None}]
            else:
                bound = [{"k": "assign", "line": self.line(left), "target": self._target(left), "value": it, "op": "="}]
            # `for await` lets the caller go on, like any `await`
            awaited = any(c.type == "await" for c in n.children)
            head = {"k": "await", "line": self.line(n), "e": it} if awaited else it
            each = {"of": 1} if self.f.text(n.child_by_field_name("operator")) == "of" else {}
            return [{"k": "loop", "line": self.line(n), **each, "head": [head],
                     "body": bound + self.body(n.child_by_field_name("body"))}]
        finally:
            self.scope = prev

    def s_switch_statement(self, n):
        e = self.ex(n.child_by_field_name("value"))
        prev = self.push_scope()
        try:
            body = n.child_by_field_name("body")
            clauses = _kids(body) if body is not None else []
            for c in clauses:
                self.f.declare_lexical(c.children_by_field_name("body"), self.scope)
            cases = []
            for c in clauses:
                if c.type not in ("switch_case", "switch_default"):
                    cases.append({"test": self.unk(c), "body": self.st(c)})  # error region between clauses
                    continue
                v = c.child_by_field_name("value")
                cases.append({"test": self.ex(v) if v is not None else None,
                              "body": self.stmts(list(c.children_by_field_name("body"))) + self.nested_errors(c)})
            return [{"k": "switch", "line": self.line(n), "e": e, "cases": cases}]
        finally:
            self.scope = prev

    def s_try_statement(self, n):
        handler = n.child_by_field_name("handler")
        fin = n.child_by_field_name("finalizer")
        body = n.child_by_field_name("body")
        out = {"k": "try", "line": self.line(n), "body": self.block_stmts(body) if body is not None else [],
               "param": None, "catch": None, "finally": None}
        if handler is not None:
            prev = self.push_scope()
            try:
                param = handler.child_by_field_name("parameter")
                self.f.declare_pattern(self.scope, param)
                out["param"] = self.f.text(param) if param is not None and param.type == "identifier" else None
                hb = handler.child_by_field_name("body")
                kids = _kids(hb) if hb is not None else []
                self.f.declare_lexical(kids, self.scope)
                out["catch"] = self.stmts(kids)
                if param is not None and param.type != "identifier":
                    # `catch ({a = f()})` declares like a `var`, so that the default is not lost
                    out["catch"].insert(0, {"k": "var", "line": self.line(param), "name": None,
                                            "pattern": self.pat(param), "init": None, "sym": None})
            finally:
                self.scope = prev
        if fin is not None:
            fb = fin.child_by_field_name("body") or _first(fin)
            out["finally"] = self.block_stmts(fb) if fb is not None else []
        return [out]

    def s_statement_block(self, n):
        return [{"k": "block", "line": self.line(n), "body": self.block_stmts(n)}]

    def s_labeled_statement(self, n):
        b = n.child_by_field_name("body")
        return self.st(b) if b is not None else []

    def s_internal_module(self, n):
        nm = n.child_by_field_name("name")
        b = n.child_by_field_name("body")
        inner = self.block_stmts(b) if b is not None else []
        out = [{"k": "block", "line": self.line(n), "body": inner}]
        depth = 1 + (len(_kids(nm)) - 1 if nm is not None and nm.type == "nested_identifier" else 0)
        for _ in range(depth - 1):
            out = [{"k": "block", "line": self.line(n), "body": out}]
        return out

    s_module = s_internal_module

    def s_enum_declaration(self, n):
        """An enum is an object with one property per member. What may not be read right ends with a
        spread of an unknown, so that no member is read from it."""
        nm = n.child_by_field_name("name")
        body = n.child_by_field_name("body")
        if nm is None:
            return [{"k": "expr", "line": self.line(n), "e": self.unk(n)}]
        members = []  # (member, name node or None for a part that is not a member, value node)
        for m in (_kids(body) if body is not None else []):
            if m.type == "enum_assignment":
                members.append((m, m.child_by_field_name("name"), m.child_by_field_name("value")))
            elif m.type in ("property_identifier", "string", "number", "computed_property_name"):
                members.append((m, m, None))
            else:
                members.append((m, None, None))
        named = {}
        for _, key, _ in members:
            if key is not None and key.type != "computed_property_name":
                named[self.f.str_value(key) if key.type == "string" else self.f.text(key)] = key

        def lost(x: Node, value: dict) -> dict:
            return {"key": None, "computed": None, "value": value, "spread": True}

        props: list[dict] = []
        seen: set = set()
        doubt = n.has_error or self.f.text(nm) in self.f.merged_names()
        previous = -1  # the number of the member before, when it can be counted
        prev = self.push_scope()
        try:
            for name, key in named.items():  # a bare name in an initialiser is the member
                self.scope.declare(name, f"{self.rel}#{name}@{self.f.line(key)}")
            for m, key_node, value_node in members:
                if key_node is None:
                    doubt = True
                    props.append(lost(m, self.unk(m)))
                    props.extend(lost(k, self.ex(k)) for k in _kids(m))
                    continue
                key, computed = self.prop_key(key_node)
                effective = key if computed is None else computed.get("v") if computed["k"] == "str" else None
                doubt = doubt or (effective is not None and effective in seen)
                seen.add(effective)
                if value_node is None:
                    value = self.unk(m) if previous is None else {"k": "num", "line": self.line(m), "v": previous + 1}
                else:
                    value = self.ex(value_node)
                    if value["k"] == "name" and value["id"] in named:
                        value = self.unk(m)
                    elif _names_any(value, named):
                        value = {"k": "seq", "line": self.line(m), "items": [value, self.unk(m)]}
                previous = _counted(value)
                props.append({"key": key, "computed": computed, "value": value, "spread": False})
        finally:
            self.scope = prev
        if doubt:
            props.append(lost(nm, self.unk(nm)))
        line = self.f.dline(n)
        return [{"k": "var", "line": line, "name": self.f.text(nm), "pattern": None, "sym": self.f.decl_sym(nm),
                 "init": {"k": "obj", "line": line, "col": self.column(nm), "props": props}}]

    def s_with_statement(self, n):
        obj = n.child_by_field_name("object")
        inner = _first(obj) if obj is not None and obj.type == "parenthesized_expression" else obj
        head = {"k": "expr", "line": self.line(inner), "e": self.ex(inner)} if inner is not None else None
        return [{"k": "block", "line": self.line(n),
                 "body": ([head] if head else []) + self.body(n.child_by_field_name("body"))}]


def _names_any(value: dict, names) -> bool:
    """Is one of `names` used as a name anywhere in the expression?"""
    stack = [value]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            if x.get("k") == "name" and x.get("id") in names:
                return True
            stack.extend(v for v in x.values() if isinstance(v, (dict, list)))
        elif isinstance(x, list):
            stack.extend(x)
    return False


def _counted(value: dict):
    """The number a literal enum value is (`1`, `-2`), else None."""
    sign = 1
    if value["k"] == "unary" and value["op"] == "-":
        sign, value = -1, value["e"]
    return sign * value["v"] if value["k"] == "num" and value["v"] is not None else None


def _exports(f: _File, lower) -> list[dict]:
    """The export records, default-export value nodes lowered by `lower`."""
    return [{**e, "value": lower(e["value"]) if e["value"] is not None else None} for e in f.exports()]


def _fallback(f: _File) -> dict:
    """Used when lowering a file overflows the recursion limit: keep imports/exports and
    surface the whole body as one unknown rather than losing it."""
    text = f.src.decode("utf-8", "replace")
    top = f"{f.rel}#f0"
    unread = lambda n: {"k": "unknown", "line": f.line(n), "text": f.text(n)[:200]}
    return {"path": f.rel, "lang": "", "approx": True, "imports": f.imports, "exports": _exports(f, unread),
            "functions": [{"id": top, "name": None, "line": 1, "end_line": f.line_at(len(f.src)), "async": False,
                           "params": [], "decorators": [], "generator": False, "arrow": False,
                           "body": [{"k": "expr", "line": 1, "e": {"k": "unknown", "line": 1, "text": text[:200]}}],
                           "class": None}],
            "classes": [], "top": top}


def _awaited_operand(f: _File, fn: Node) -> Node | None:
    """`(g)` when `fn`, the function of a call, is `await (g)` read as a call in an async function."""
    if fn.type != "call_expression":
        return None
    word, operand = fn.child_by_field_name("function"), fn.child_by_field_name("arguments")
    if word is None or word.type != "identifier" or f.text(word) != "await" or operand is None \
            or operand.type != "arguments" or len(_kids(operand)) != 1:
        return None
    up = fn.parent
    outer = up.parent if up is not None else None
    if outer is not None and (outer.type in ("member_expression", "subscript_expression")
                              or outer.type == "call_expression" and outer.child_by_field_name("function") == up):
        return None  # `await (g)(x).y`: the rest of the chain belongs to the operand too
    while up is not None and up.type not in ("arrow_function", "function_expression", "function_declaration",
                                             "method_definition", "generator_function"):
        up = up.parent
    if up is None or not any(c.type == "async" for c in up.children):
        return None
    return _kids(operand)[0]


def _tree_call_key(f: _File, n: Node):
    fn = n.child_by_field_name("function" if n.type == "call_expression" else "constructor")
    start = n
    turned = f.turned.get(n.id) if f.turned and n.type == "call_expression" else None
    if turned is not None:
        start = turned[0]
        if turned[1][0].id == fn.id:
            fn = turned[0]
    operand = _awaited_operand(f, fn) if n.type == "call_expression" and fn is not None else None
    if operand is not None:
        start = fn = operand
    while fn is not None and fn.type in ("parenthesized_expression", "non_null_expression", "as_expression"):
        fn = _first(fn)
    name = ""
    if fn is not None:
        if fn.type == "identifier" or fn.type in ("import", "super"):
            name = f.text(fn)
        elif fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            name = f.text(prop) if prop is not None else ""
        elif fn.type == "subscript_expression":
            name = f.str_value(fn.child_by_field_name("index")) or ""
    return (f.line(start), name)


def _ir_call_key(e: dict):
    c = e["callee"]
    name = ""
    if c.get("k") == "name" and c["id"] != "this":
        name = c["id"]
    elif c.get("k") == "member":
        name = c.get("prop") or ""
    return (e["line"], name)


def _count_calls(node, counts: Counter) -> None:
    stack = [node]  # iterative: lowered chains can be deeper than the recursion limit
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            if isinstance(x.get("callee"), dict) and (x.get("k") in ("call", "new") or (
                    "k" not in x and "args" in x and "line" in x)):  # calls, and decorator entries
                counts[_ir_call_key(x)] += 1
            stack.extend(v for v in x.values() if isinstance(v, (dict, list)))
        elif isinstance(x, list):
            stack.extend(v for v in x if isinstance(v, (dict, list)))


def _call_by_parts(lw: _Lower, n: Node) -> dict:
    """A call too deep to lower as a whole: its callee and each argument on their own, so that the
    call (a route registration, say) is kept and only what is too deep is unknown."""
    def part(x: Node) -> dict:
        try:
            return lw.ex(x)
        except RecursionError:
            return lw.unk(x)

    fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
    if n.type != "call_expression" or fn is None or args is None or args.type != "arguments" \
            or n.id in lw.f.turned:
        return lw.unk(n)
    return {"k": "call", "line": lw.line(n), "callee": part(fn), "args": [part(a) for a in _kids(args)],
            "sym": None, "type": None}


def _safety_net(f: _File, lw: _Lower, funcs: list[dict]) -> None:
    """Every call/new in the source must appear in the IR. Any the structural lowering
    missed (parse-error shapes, odd grammar nesting) is lowered on its own and appended to
    the innermost lowered enclosing function (module body if none)."""
    have: Counter = Counter()
    _count_calls(funcs, have)
    _count_calls(lw.classes, have)
    by_id = {fn["id"]: fn for fn in funcs}
    top = by_id[f"{f.rel}#f0"]
    nodes = []
    stack = [f.root]
    while stack:
        n = stack.pop()
        if n.type in ("call_expression", "new_expression") and _tree_call_key(f, n)[1] not in _KEYWORD_CALLEES and not (
                n.type == "call_expression" and n.child_by_field_name("arguments") is not None
                and n.child_by_field_name("arguments").type == "template_string") and not (
                n.parent is not None and n.parent.type == "call_expression"
                and n.parent.child_by_field_name("function") == n and _awaited_operand(f, n) is not None):
            nodes.append(n)
        stack.extend(reversed(n.named_children))
    want: Counter = Counter(_tree_call_key(f, n) for n in nodes)
    lw.scope = f.top_scope
    covered: set[int] = set()
    for n in nodes:
        key = _tree_call_key(f, n)
        if n.id in covered or have[key] >= want[key]:
            continue
        sub = [n]
        while sub:  # calls nested in this one are part of this lowering (or its unknown)
            x = sub.pop()
            covered.add(x.id)
            sub.extend(x.named_children)
        try:
            e = lw.ex(n)
        except RecursionError:
            f.too_deep = True
            e = _call_by_parts(lw, n)
        except Exception:
            e = lw.unk(n)
        target = top
        p = n.parent
        while p is not None:
            fid = f.fids.get(p.id) if p.is_named and p.type in FN_TYPES else None
            if fid in by_id:
                target = by_id[fid]
                break
            p = p.parent
        stmt = {"k": "expr", "line": lw.line(n), "e": e}
        target["body"].append(stmt)
        counts: Counter = Counter()
        _count_calls(e, counts)
        have.update(counts)
        for fn in lw.functions:  # function literals first lowered by the net
            if fn["id"] not in by_id:
                by_id[fn["id"]] = fn
                funcs.append(fn)
    _textual_net(f, lw, funcs, by_id, top, have)


_KEYWORD_CALLEES = frozenset({"if", "for", "while", "switch", "catch", "function", "return", "with"})
_CALL_TEXT = re.compile(r"([A-Za-z_$][\w$]*(?:\s*\??\.\s*[#A-Za-z_$][\w$]*)*)\s*\(")
_NOT_CALLS = frozenset({"if", "for", "while", "switch", "catch", "function", "return", "typeof", "with", "await",
                        "delete", "void", "yield", "new", "class", "super", "import", "do", "else", "case", "throw",
                        "constructor"})


_DONE_STMTS = frozenset({"export_statement", "import_statement"})
_DECL_HEAD = re.compile(r"(?:function\s*\*?|class|(?:get|set|async|static))\s+$")


def _textual_net(f: _File, lw: _Lower, funcs: list[dict], by_id: dict, top: dict, have: Counter) -> None:
    """Parse errors can split `name(...)` across nodes so that no call_expression exists
    (e.g. a method_signature, or a name and its parens in different ERROR nodes). In
    statements that contain an error, any `name(` with no matching call in the IR becomes a
    call whose single argument is an unknown holding the rest of the text."""
    kids = [c for c in f.root.children if c.type != "comment"]
    bad = [c.type == "ERROR" or c.has_error for c in kids]
    # an erroneous statement plus its neighbours: error recovery can leave the head of a
    # statement (`outer(a, () => {...}`) as a clean sibling just before the ERROR node
    if f.root.type == "ERROR":  # recovery gave up on the whole file: the root's children are flat tokens
        bad = [True] * len(kids)
    near = [bad[i] or (i > 0 and bad[i - 1]) or (i + 1 < len(kids) and bad[i + 1]) for i in range(len(kids))]
    runs: list[list[Node]] = []
    for i, n in enumerate(kids):
        if near[i]:
            if i > 0 and near[i - 1]:
                runs[-1].append(n)
            else:
                runs.append([n])
    # byte ranges the structural lowering already handled: error-free complete declarations
    # (a clean expression or token next to an error can be the head of an unfinished call)
    clean = [(c.start_byte, c.end_byte) for c in kids
             if c.type != "ERROR" and not c.has_error and (c.type.endswith("_declaration") or c.type in _DONE_STMTS)]
    for run in runs:
        start, end = run[0].start_byte, run[-1].end_byte
        text = f.src[start:end].decode("utf-8", "replace")
        breaks = [m.end() for m in _LINE_BREAK.finditer(text)]
        base = f.line_at(start)
        last_char, acc = 0, start  # char index -> byte offset, computed incrementally
        for m in _CALL_TEXT.finditer(text):
            parts = [x.strip() for x in re.split(r"\??\.", m.group(1))]
            if parts[-1] in _NOT_CALLS and len(parts) == 1:
                continue
            line = base + bisect.bisect_right(breaks, m.start())
            acc += len(text[last_char:m.start()].encode("utf-8"))
            last_char = m.start()
            if any(a <= acc < b for a, b in clean):
                continue  # inside an error-free node: already lowered, not a call we missed
            if _DECL_HEAD.search(text[max(0, m.start() - 24):m.start()]):
                continue  # `function g(`, `class K(`, `get m(`: a declaration head, not a call
            if have[(line, parts[-1])] > 0:
                continue
            callee: dict = {"k": "name", "line": line, "id": parts[0], "sym": f.sym_of_name(f.top_scope, parts[0]),
                            "type": None}
            for prop in parts[1:]:
                callee = {"k": "member", "line": line, "obj": callee, "prop": prop, "computed": None, "type": None,
                          "optional": False}
            rest = {"k": "unknown", "line": line, "text": text[m.end() - 1:m.end() + 199]}
            e = {"k": "call", "line": line, "callee": callee, "args": [rest], "sym": None, "type": None}
            have[(line, parts[-1])] += 1
            inner = [(r[1] - r[0], fid) for fid, r in f.fn_ranges.items()
                     if fid in by_id and r[0] <= acc < r[1]]
            target = by_id[min(inner)[1]] if inner else top
            target["body"].append({"k": "expr", "line": line, "e": e})


def _lower_one(f: _File, safety_net: bool = True) -> FileIR:
    lw = _Lower(f)
    try:
        top_body = lw.stmts(_kids(f.root))
        d = {"path": f.rel, "imports": f.imports, "classes": lw.classes, "top": f"{f.rel}#f0"}
        top = {"id": d["top"], "name": None, "line": 1, "end_line": f.line_at(len(f.src)), "async": False,
               "params": [], "decorators": [], "body": top_body, "class": None,
               "generator": False, "arrow": False}
        funcs = lw.functions + [top]
        if safety_net:
            _safety_net(f, lw, funcs)
        lw.scope = f.top_scope
        d["exports"] = _exports(f, lw.ex)  # after the body: functions in a value are already lowered
        listed = {fn["id"] for fn in funcs}
        funcs += [fn for fn in lw.functions if fn["id"] not in listed]
        funcs.sort(key=lambda x: int(x["id"][x["id"].rindex("#f") + 2:]))
        d["functions"] = funcs
    except RecursionError:
        f.too_deep = True
        d = _fallback(f)
    if f.unreadable_name:
        d["imports"] = d["imports"] + [_UNREADABLE_EXPORTS]
    ext = f.ext
    d["lang"] = "tsx" if ext == ".tsx" else "jsx" if ext == ".jsx" else "ts" if ext in (".ts", ".mts", ".cts") else "js"
    d["approx"] = True
    d["too_deep"] = f.too_deep
    d["broken"] = _first_error(f.root)
    return load_file(d)


def _first_error(root) -> int:
    """The line of the first code the grammar could not read, or 0."""
    n = root
    while n.has_error and n.type != "ERROR" and not n.is_missing:
        n = next((c for c in n.children if c.has_error or c.is_missing), None)
        if n is None:
            return root.start_point[0] + 1
    return n.start_point[0] + 1 if n.type == "ERROR" or n.is_missing else 0


def lower_files(model: ProjectModel, rels: list[str]) -> dict[str, FileIR]:
    """Lower `rels` with tree-sitter; every returned FileIR has approx=True. Unreadable files are omitted."""
    session = _Session(model)
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, 8000))
    out: dict[str, FileIR] = {}
    try:
        for rel in rels:
            f = session.file(rel)
            if f is not None:
                out[rel] = _lower_one(f)
                if f.too_deep:
                    model.notes.append(f"{rel}: code nested too deeply to read in full; that part is unknown")
    finally:
        sys.setrecursionlimit(old)
    return out
