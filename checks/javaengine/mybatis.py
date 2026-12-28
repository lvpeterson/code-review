"""SQL written outside the Java code of an interface method: MyBatis `${...}` (annotations and mapper
XML) and Spring Data `@Query` SpEL concatenation.

Such a method has no body to walk, so it is a sink on the parameters its text splices in, at the
call site. A method whose SQL was read returns a clean value (database results are clean); one whose
SQL could not be read is left to the solver's default for an unresolved call."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from xml.parsers import expat

from checks.javaengine.ir import iter_types
from checks.javaengine.project import _BUILD_OUT, _is_test_path
from checks.javaengine.webxml import _without_doctype

_MAX_XML = 5_000_000
_SQL_ANNOTATIONS = ("Select", "Insert", "Update", "Delete")
_PROVIDERS = tuple(x + "Provider" for x in _SQL_ANNOTATIONS)
_STATEMENTS = ("select", "insert", "update", "delete")
_DOLLAR = re.compile(r"\$\{([^}]*)\}")
_HEAD = re.compile(r"\s*([A-Za-z_$0-9][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?")
_POSITION = re.compile(r"(?:arg|param)?(\d+)\Z")
_SPEL = re.compile(r"[?:]#\{")
_QUOTED = re.compile(r"'(?:[^']|'')*'|\"[^\"]*\"")
_SPEL_NAME = re.compile(r"#([A-Za-z_$][\w$]*)|\[(\d+)\]")


@dataclass(frozen=True)
class Splice:
    """Text spliced from some parameters of a method. `args` None means every argument."""
    args: tuple[int, ...] | None
    title: str
    where: str
    review: str = ""


@dataclass
class Statement:
    params: int | None            # the method's parameter count; None when no method is written
    varargs: bool = False
    read: bool = False            # its SQL was read: the result is a database value, so clean
    splices: list[Splice] = field(default_factory=list)


@dataclass
class Statements:
    methods: dict[tuple[str, str], list[Statement]]
    notes: list[str]

    def find(self, types: list[str], name: str, n: int) -> Statement | None:
        """The statement behind a call of `name` with `n` arguments on the first of `types` that has one."""
        for type_q in types:
            for s in self.methods.get((type_q, name), ()):
                if s.params is None or s.params == n or (s.varargs and n >= s.params - 1):
                    return s
        return None

    def by_name(self, name: str, n: int) -> Statement | None:
        """For a receiver of unknown type: every statement of that method name, all needing review."""
        review = f"the receiver type of {name}(...) could not be told, so it may not be this mapper"
        splices = []
        for key in sorted(self.methods):
            if key[1] == name:
                found = self.find([key[0]], name, n)
                if found is not None:
                    splices += [replace(x, review=x.review or review) for x in found.splices]
        return Statement(n, splices=splices) if splices else None


def _simple(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _annotation(node, *names):
    return next((a for a in node.annotations if _simple(a.name) in names), None)


def _imports(f, prefix: str) -> bool:
    return any(x.startswith(prefix) for x in (*f.imports, *f.static_imports))


def _literals(e) -> str:
    """Every string literal inside an expression that could not be evaluated."""
    found, stack = [], [e]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(reversed(node))
        elif isinstance(node, dict):
            if node.get("k") == "lit" and node.get("t") == "str":
                found.append(node["v"])
            else:
                stack.extend(reversed([v for v in node.values() if isinstance(v, (dict, list))]))
    return " ".join(found)


class _Loader:
    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self.out = Statements({}, [])
        self.types = {}
        for f in model.files:
            for t in iter_types(f):
                self.types.setdefault(t.qualified, (f, t))

    # -- parameters ----------------------------------------------------

    def param_name(self, p) -> str | None:
        a = _annotation(p, "Param")
        value = a.args.get("value") if a is not None else None
        return value.get("v") if isinstance(value, dict) and value.get("k") == "lit" else None

    def bind(self, head: str, member: str | None, owner, m) -> tuple[tuple[int, ...] | None, str]:
        """The parameters `${head.member}` can come from, and why that needs review when unsure."""
        names = [self.param_name(p) for p in m.params]
        if head in names:
            return (names.index(head),), ""
        position = _POSITION.match(head)
        if position is not None:
            i = int(position[1]) - (1 if head.startswith("param") else 0)
            if 0 <= i < len(m.params):
                return (i,), ""
        plain = [p.name for p in m.params]
        if head in plain:
            return (plain.index(head),), ""
        if len(m.params) == 1 and (names[0] is None or head in ("_parameter", "value")):
            return (0,), ""
        for i, p in enumerate(m.params):
            base = p.type.partition("<")[0].strip()
            decl = self.index.resolve_type(base, self.index.file_of(owner))
            if decl is not None and self.index._find_field(decl, head) is not None:
                return (i,), ""
        return None, f"the scan cannot tell which parameter ${{{head}}} comes from"

    # -- mapper interfaces ---------------------------------------------

    def scanned(self) -> list[str]:
        """The packages named by `@MapperScan`."""
        out = []
        for f, t in self.types.values():
            a = _annotation(t, "MapperScan")
            if a is None:
                continue
            named = False
            for key in ("value", "basePackages"):
                if key in a.args:
                    named = True
                    out += self.index.string_values(a.args[key], f, t) or []
            classes = a.args.get("basePackageClasses")
            if classes is not None:
                named = True
                for item in classes.get("items", [classes]) if isinstance(classes, dict) else []:
                    decl = self.index.resolve_type(item.get("type") or "", f)
                    if decl is not None:
                        out.append(decl.package)
            if not named:
                out.append(t.package)
        return out

    def add(self, type_q: str, name: str, m, read: bool, splices: list[Splice]) -> None:
        params = None if m is None else len(m.params)
        found = self.out.methods.setdefault((type_q, name), [])
        entry = next((s for s in found if s.params == params), None)
        if entry is None:
            entry = Statement(params, bool(m is not None and m.params and m.params[-1].varargs))
            found.append(entry)
        entry.read = entry.read or read
        entry.splices += [s for s in splices if s not in entry.splices]

    def splice(self, expression: str, owner, m, title: str, where: str, aliases: dict) -> list[Splice]:
        found = _HEAD.match(expression)
        head, member = (found[1], found[2]) if found else (expression.strip(), None)
        heads, seen = [], set()
        stack = [head]
        while stack:             # `foreach` items and `bind` names stand for what they were made from
            name = stack.pop(0)
            if name in aliases and name not in seen:
                seen.add(name)
                stack += aliases[name]
            elif name not in heads:
                heads.append(name)
        out = []
        for name in heads or [head]:
            if m is None:
                args, review = None, "no method is written for the statement"
            elif name in ("list", "array", "collection") and len(m.params) == 1:
                args, review = (0,), ""
            else:
                args, review = self.bind(name, member, owner, m)
            out.append(Splice(args, title, f"{where} (${{{expression.strip()}}})", review))
        return out

    # -- annotations ---------------------------------------------------

    def annotations(self, namespaces: set[str]) -> None:
        packages = self.scanned()
        for type_q in sorted(self.types):
            f, t = self.types[type_q]
            if t.kind != "interface":
                continue
            mapper = (_annotation(t, "Mapper") is not None or type_q in namespaces
                      or any(t.package == p or t.package.startswith(p + ".") for p in packages)
                      or _imports(f, "org.apache.ibatis."))
            spring = _imports(f, "org.springframework.data.") or any(
                _simple(x.partition("<")[0]).endswith("Repository") for x in t.extends)
            for m in t.methods:
                if m.body is not None:
                    continue
                if mapper:
                    self.sql_annotation(f, t, m)
                if spring:
                    self.query_annotation(f, t, m)

    def texts(self, a, f, t) -> tuple[str, bool]:
        """An annotation's SQL text, and whether all of it was read."""
        value = a.args.get("value")
        values = None if value is None else self.index.string_values(value, f, t)
        if values is not None:
            return " ".join(values), True
        return _literals(value), False

    def sql_annotation(self, f, t, m) -> None:
        title = f"MyBatis ${{}} in {t.name}.{m.name}"
        for a in m.annotations:
            short = _simple(a.name)
            if short in _SQL_ANNOTATIONS:
                text, whole = self.texts(a, f, t)
                splices = [s for x in _DOLLAR.findall(text)
                           for s in self.splice(x, t, m, title, f"The statement is at {f.path}:{a.line}", {})]
                if not whole:
                    self.out.notes.append(f"{f.path}:{a.line}: the SQL of {t.name}.{m.name} could not be read; "
                                          "calls to it are REVIEW")
                    splices.append(Splice(None, title, f"The statement is at {f.path}:{a.line}",
                                          "the SQL text could not be read"))
                self.add(t.qualified, m.name, m, whole, splices)
            elif short in _PROVIDERS:
                review = f"@{short} builds the SQL in code, so what it splices in is not known"
                splice = Splice(None, f"MyBatis @{short} in {t.name}.{m.name}",
                                f"The SQL comes from the @{short} at {f.path}:{a.line}", review)
                self.add(t.qualified, m.name, m, True, [splice])

    def query_annotation(self, f, t, m) -> None:
        a = _annotation(m, "Query")
        if a is None:
            return
        text, whole = self.texts(a, f, t)
        native = a.args.get("nativeQuery")
        kind = "native" if isinstance(native, dict) and native.get("v") is True else "JPQL"
        title = f"{kind} @Query SpEL in {t.name}.{m.name}"
        where = f"The query is at {f.path}:{a.line}"
        names = [self.param_name(p) or p.name for p in m.params]
        if not whole:
            self.out.notes.append(f"{f.path}:{a.line}: the query of {t.name}.{m.name} could not be read in full")
        splices = []
        for start in _SPEL.finditer(text):
            end, depth = start.end(), 1
            while end < len(text) and depth:
                depth += {"{": 1, "}": -1}.get(text[end], 0)
                end += 1
            body = _QUOTED.sub("''", text[start.end():end - 1])
            if "+" not in body and "concat(" not in body:
                continue
            args, unknown = [], False
            for name, position in _SPEL_NAME.findall(body):
                i = names.index(name) if name in names else int(position) if position else None
                if i is None or i >= len(m.params):
                    unknown = True
                elif i not in args:
                    args.append(i)
            spliced = f"{where} ({text[start.start():end]})"
            if args:
                splices.append(Splice(tuple(args), title, spliced))
            if unknown:
                splices.append(Splice(None, title, spliced,
                                      "the scan cannot tell which parameter the expression reads"))
        self.add(t.qualified, m.name, m, whole, splices)

    # -- mapper XML ----------------------------------------------------

    def mappers(self) -> list[tuple[str, str, dict]]:
        """Every readable mapper XML as (path, namespace, root element), in path order."""
        out = []
        for rel in sorted(self.model.all_files):
            if not rel.endswith(".xml"):
                continue
            module = self.model.module_of(rel).dir
            inside = rel[len(module) + 1:] if module else rel
            if _is_test_path(inside) or ("/" in inside and inside.split("/", 1)[0] in _BUILD_OUT):
                continue
            try:
                path = self.model.root / rel
                if path.stat().st_size > _MAX_XML:
                    with path.open("rb") as handle:
                        if b"<mapper" in handle.read(_MAX_XML):
                            self.out.notes.append(f"{rel}: too large; MyBatis statements not read")
                    continue
                data = path.read_bytes()
                if b"<mapper" not in data and "<mapper".encode("utf-16-le") not in data:
                    continue
                top = _tree(data)
            except (OSError, expat.ExpatError, ValueError, LookupError) as exc:
                self.out.notes.append(f"{rel}: could not be parsed ({exc}); MyBatis statements not read")
                continue
            if top["name"] == "mapper" and top["attrs"].get("namespace"):
                out.append((rel, top["attrs"]["namespace"].strip(), top))
        return out

    def expand(self, el: dict, rel: str, namespace: str, fragments: dict, properties: dict,
               aliases: dict, seen: tuple) -> list[tuple[str, str, int]]:
        """Every `${...}` of a statement as (expression, file, line), includes followed."""
        found = []
        for part in el["parts"]:
            if not isinstance(part, dict):
                text, line = part
                for match in _DOLLAR.finditer(text):
                    at = line + text.count("\n", 0, match.start())
                    name = match[1].strip()
                    if name in properties:       # an `include` property: its value is written in the XML
                        found += [(x, rel, at) for x in _DOLLAR.findall(properties[name])]
                    else:
                        found.append((name, rel, at))
                continue
            attrs = part["attrs"]
            if part["name"] == "foreach" and attrs.get("item") and attrs.get("collection"):
                aliases.setdefault(attrs["item"], []).append(attrs["collection"].partition(".")[0])
            elif part["name"] == "bind" and attrs.get("name"):
                read = re.findall(r"(?<![\w.])[A-Za-z_$][\w$]*", _QUOTED.sub("''", attrs.get("value", "")))
                aliases.setdefault(attrs["name"], []).extend(read)
            if part["name"] == "include":
                ref = attrs.get("refid", "").strip()
                key = ref if ref in fragments else f"{namespace}.{ref}"
                if key not in fragments:
                    self.out.notes.append(f"{rel}: <include refid=\"{ref}\"> has no <sql> fragment; "
                                          "its text was not read")
                    found.append((None, rel, part["line"]))
                elif key not in seen:
                    home, fragment = fragments[key]
                    inner = dict(properties)
                    inner.update({p["attrs"].get("name", ""): p["attrs"].get("value", "")
                                  for p in part["parts"] if isinstance(p, dict) and p["name"] == "property"})
                    found += self.expand(fragment, home, key.rpartition(".")[0], fragments, inner,
                                         aliases, (*seen, key))
                continue
            found += self.expand(part, rel, namespace, fragments, properties, aliases, seen)
        return found

    def declared(self, type_q: str, name: str) -> list:
        """The (declaring type, method) pairs a statement id names, inherited interface methods too."""
        if type_q not in self.types:
            return []
        t = self.types[type_q][1]
        for decl in (t, *self.index.supertypes(t)):
            found = [(decl, m) for m in decl.methods if m.name == name]
            if found:
                return found
        return []

    def statements(self, mappers: list) -> None:
        fragments = {f"{ns}.{el['attrs'].get('id')}": (rel, el) for rel, ns, top in mappers
                     for el in top["parts"] if isinstance(el, dict) and el["name"] == "sql"}
        for rel, namespace, top in mappers:
            type_q = namespace.replace("$", ".")
            for el in top["parts"]:
                if not isinstance(el, dict) or el["name"] not in _STATEMENTS:
                    continue
                name = el["attrs"].get("id", "")
                aliases: dict = {}
                found = self.expand(el, rel, namespace, fragments, {}, aliases, ())
                methods = self.declared(type_q, name)
                unread = [(home, line) for x, home, line in found if x is None]
                found = [x for x in found if x[0] is not None]
                title = f"MyBatis ${{}} in {_simple(type_q)}.{name}"
                if not methods:
                    if found:
                        self.out.notes.append(
                            f"{rel}:{el['line']}: MyBatis ${{...}} in statement {namespace}.{name}, which has no "
                            "mapper method in the scan; callers that name it as a string are not followed")
                    if type_q not in self.types:
                        continue
                    methods = [(None, None)]
                for owner, m in methods:
                    splices = [s for x, home, line in found
                               for s in self.splice(x, owner, m, title, f"The statement is at {home}:{line}",
                                                    aliases)]
                    splices += [Splice(None, title, f"The statement is at {home}:{line}",
                                       "an <include> fragment of the statement was not found")
                                for home, line in unread]
                    self.add(type_q, name, m, True, splices)


def _tree(data: bytes) -> dict:
    """The XML as {name, attrs, line, parts}; a part is a child element or a (text, line) run."""
    parser = expat.ParserCreate()
    root = {"name": "", "attrs": {}, "line": 0, "parts": []}
    stack = [root]
    run: list = []          # [text pieces, first line] of the run being collected

    def flush() -> None:
        if run:
            stack[-1]["parts"].append(("".join(run[0]), run[1]))
            run.clear()

    def refuse(*_args) -> None:
        raise ValueError("has a DTD or entity declaration, which is not expanded")

    def start(name, attrs) -> None:
        flush()
        el = {"name": name, "attrs": attrs, "line": parser.CurrentLineNumber, "parts": []}
        stack[-1]["parts"].append(el)
        stack.append(el)

    def end(_name) -> None:
        flush()
        stack.pop()

    def chars(text) -> None:
        if not run:
            run.extend([[], parser.CurrentLineNumber])
        run[0].append(text)

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.Parse(_without_doctype(data), True)
    return root["parts"][0]


def load(model) -> Statements:
    """The statements of every mapper and repository interface; cached."""
    cached = model.cache.get("mybatis")
    if cached is None:
        loader = _Loader(model)
        mappers = loader.mappers()
        loader.annotations({ns for _, ns, _ in mappers})
        loader.statements(mappers)
        cached = model.cache["mybatis"] = loader.out
    return cached
