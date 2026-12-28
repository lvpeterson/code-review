"""SQL written outside the Java code of an interface method: MyBatis `${...}` (annotations and mapper
XML).

Such a method has no body to walk, so it is a sink on the parameters its text splices in, at the
call site. So is a `SqlSession` call that names the statement as a string. A method whose SQL was
read returns a clean value (database results are clean); one whose SQL could not be read is left to
the solver's default for an unresolved call. Spring Data `@Query` is treated as bound: Spring binds
`?#{...}` and `:#{...}` results as parameters."""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field, replace
from xml.parsers import expat

from checks.javaengine.ir import iter_types
from checks.javaengine.project import _BUILD_OUT, _is_test_path
from checks.javaengine.webxml import _without_doctype

_MAX_XML = 5_000_000
_MAX_DEPTH = 64             # element nesting, includes followed
_MAX_ELEMENTS = 20_000      # elements expanded for one statement
_SQL_ANNOTATIONS = ("Select", "Insert", "Update", "Delete")
_PROVIDERS = tuple(x + "Provider" for x in _SQL_ANNOTATIONS)
_STATEMENTS = ("select", "insert", "update", "delete")
_DOLLAR = re.compile(r"\$\{([^}]*)\}")
_HEAD = re.compile(r"\s*([A-Za-z_$0-9][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?")
_POSITION = re.compile(r"(?:arg|param)?(\d+)\Z")
_QUOTED = re.compile(r"'(?:[^']|'')*'|\"[^\"]*\"")
_OGNL_NAME = re.compile(r"(?<![\w.])[A-Za-z_$][\w$]*")
_OGNL_WORDS = frozenset("null true false new and or not eq neq gt lt gte lte in instanceof".split())
_SESSION_TYPES = ("SqlSession", "SqlSessionTemplate", "SqlSessionManager")
_SESSION_METHODS = frozenset("selectOne selectList selectMap selectCursor select insert update delete".split())


@dataclass(frozen=True)
class Splice:
    """Text spliced from some parameters of a method. `args` None means every argument."""
    args: tuple[int, ...] | None
    title: str
    where: str
    review: str = ""
    owner: str = ""              # the type the finding names; from the title when empty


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
    ids: dict[str, list[Splice]] = field(default_factory=dict)    # "namespace.id" -> what it splices
    index: object = None

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def add_id(self, statement_id: str, splices: list[Splice]) -> None:
        """A statement as a `SqlSession` call names it: its parameter object is argument 1."""
        if splices:
            entry = self.ids.setdefault(statement_id.replace("$", "."), [])
            entry[:] = dict.fromkeys([*entry, *(replace(x, args=(1,), owner="") for x in splices)])

    def _on(self, type_q: str, name: str, n: int) -> Statement | None:
        for s in self.methods.get((type_q, name), ()):
            if s.params is None or s.params == n or (s.varargs and n >= s.params - 1):
                return s
        return None

    def _merged(self, types: list[str], name: str, n: int, review: str) -> Statement | None:
        """The splices of the statements of `name` on any of `types`, all needing review."""
        splices = []
        for type_q in types:
            found = self._on(type_q, name, n)
            if found is None:
                continue
            for x in found.splices:
                args = x.args
                if found.varargs and args is not None and found.params - 1 in args:
                    args = tuple(dict.fromkeys([*args, *range(found.params - 1, n)]))
                splices.append(replace(x, args=args, review=x.review or review))
        return Statement(n, splices=list(dict.fromkeys(splices))) if splices else None

    def find(self, types: list[str], name: str, n: int) -> Statement | None:
        """The statement behind a call of `name` with `n` arguments on the first of `types` that has
        one, else what the subtypes of those types splice (a base mapper runs the child statement)."""
        for type_q in types:
            found = self._on(type_q, name, n)
            if found is not None:
                return found
        subtypes = []
        for type_q in types:
            decl = self.index._qualified.get(type_q)
            if decl is not None:
                subtypes += [s.qualified for s in self.index.implementations(decl)]
        return self._merged(list(dict.fromkeys(subtypes)), name, n,
                            f"{name}(...) is called on a base type, so a subtype's statement may not be the one run")

    def by_name(self, name: str, n: int) -> Statement | None:
        """For a receiver of unknown type: every statement of that method name."""
        return self._merged(sorted(k[0] for k in self.methods if k[1] == name), name, n,
                            f"the receiver type of {name}(...) could not be told, so it may not be this mapper")

    # -- statement ids named as strings --------------------------------

    def session_receiver(self, f, t, env, call: dict, hits: list) -> str:
        """Whether a call's receiver is a MyBatis session: "yes", "other" or "unknown"."""
        def session(decl) -> bool:
            return any(_simple(x.partition("<")[0].strip()) in _SESSION_TYPES
                       for d in (decl, *self.index.supertypes(decl)) for x in (*d.extends, *d.implements))

        obj = call.get("obj")
        if obj is None or obj.get("k") in ("this", "super"):
            if session(t):
                return "yes"
            outside = any(self.index.resolve_type(x, self.index.file_of(d)) is None
                          for d in (t, *self.index.supertypes(t)) for x in d.extends)
            return "unknown" if outside and not hits else "other"
        if obj.get("k") == "call" and obj.get("name") == "getSqlSession":
            return "yes"
        type_q = env.type_of(obj)
        if type_q is None:
            return "unknown"
        decl = self.index._qualified.get(type_q)
        if decl is not None:
            return "yes" if session(decl) else "other"
        return "yes" if _simple(type_q) in _SESSION_TYPES else "other"

    def by_id(self, f, t, m, env, call: dict, hits: list) -> Statement | None:
        """The statements a `SqlSession` style call may name with its first argument."""
        name, args = call.get("name") or "", call.get("args") or []
        if (not self.ids or name not in _SESSION_METHODS or len(args) < 2
                or (name == "selectMap" and len(args) == 2)):        # (statement, mapKey)
            return None
        receiver = self.session_receiver(f, t, env, call, hits)
        unsure = "" if receiver == "yes" else \
            f"the receiver type of {name}(...) could not be told to be a SqlSession"
        values = self.index.string_values(args[0], f, t, m)
        found = []
        if values is None:
            if receiver != "other" and args[0].get("k") != "lit":
                review = "the statement id is not a constant, so it may name a statement that splices ${}"
                found = [Splice((1,), f"MyBatis statement id in SqlSession.{name}", "", review, "SqlSession")]
            return Statement(None, splices=found) if found else None
        for value in values:
            value = value.replace("$", ".")
            if value in self.ids:
                found += [replace(x, review=x.review or unsure) for x in self.ids[value]]
            elif "." not in value and receiver != "other":
                review = f"the statement id '{value}' is not qualified by its namespace"
                found += [replace(x, review=x.review or unsure or review)
                          for key in sorted(self.ids) if key.rpartition(".")[2] == value for x in self.ids[key]]
        return Statement(None, splices=list(dict.fromkeys(found))) if found else None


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
        self.out = Statements({}, [], index=model.index)
        self._found: dict[int, list] = {}     # text run -> its `${...}` matches
        self._reads: dict[int, list] = {}     # `bind` element -> the names its value reads
        self.types = {}
        for f in model.files:
            for t in iter_types(f):
                self.types.setdefault(t.qualified, (f, t))

    # -- parameters ----------------------------------------------------

    def param_name(self, p) -> str | None:
        a = _annotation(p, "Param")
        value = a.args.get("value") if a is not None else None
        return value.get("v") if isinstance(value, dict) and value.get("k") == "lit" else None

    def bind(self, head: str, owner, m) -> tuple[tuple[int, ...] | None, str]:
        """The parameters `${head}` can come from, and why that needs review when unsure. An empty
        tuple: it names none, so it is a configuration variable and not call input."""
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
        if len(m.params) == 1 and head in ("_parameter", "value"):
            return (0,), ""
        for i, p in enumerate(m.params):
            base = p.type.partition("<")[0].strip()
            decl = self.index.resolve_type(base, self.index.file_of(owner))
            if decl is not None and self.index._find_field(decl, head) is not None:
                return (i,), ""
        if len(m.params) == 1:
            return None, f"the scan cannot tell that ${{{head}}} is read from the parameter"
        return (), ""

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
        entry.splices = list(dict.fromkeys([*entry.splices, *splices]))

    def splice(self, expression: str, owner, m, title: str, where: str, aliases: dict) -> list[Splice]:
        if expression == "_databaseId":     # built-in
            return []
        if expression.startswith("@"):     # OGNL static member: a call on a parameter may pass it through
            inner = expression[expression.find("(") + 1:] if "(" in expression else ""
            names = [x for x in _OGNL_NAME.findall(inner) if x not in _OGNL_WORDS]
            out = []
            for name in dict.fromkeys(names):
                for sp in self.splice(name, owner, m, title, where, aliases):
                    out.append(replace(sp, where=f"{where} (${{{expression.strip()}}})",
                                       review=sp.review or "the value passes through a static OGNL call the scan cannot read"))
            return out
        found = _HEAD.match(expression)
        head = found[1] if found else expression.strip()
        params = set() if m is None else {x for p in m.params for x in (p.name, self.param_name(p))}
        heads, seen = {}, set()
        stack = deque([head])
        while stack:             # `foreach` items and `bind` names stand for what they were made from
            name = stack.popleft()
            if name in aliases and name not in seen:
                seen.add(name)
                stack.extend(aliases[name])
                if name in params:       # the alias has a parameter's name: it may be either
                    heads[name] = None
            else:
                heads[name] = None
        out = []
        for name in heads:
            if m is None:
                args, review = None, "no method is written for the statement"
            elif name in ("list", "array", "collection") and len(m.params) == 1:
                args, review = (0,), ""
            else:
                args, review = self.bind(name, owner, m)
            if args != ():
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
                try:
                    if mapper:
                        self.sql_annotation(f, t, m)
                    if spring:
                        self.query_annotation(f, t, m)
                except Exception as exc:      # one method must not drop the others
                    self.failed(t.qualified, m.name, m, f.path, m.line, exc)

    def failed(self, type_q: str, name: str, m, path: str, line: int, exc: Exception) -> None:
        self.out.note(f"{path}:{line}: the statement {type_q}.{name} could not be processed "
                      f"({type(exc).__name__}); calls to it are REVIEW")
        splice = Splice(None, f"MyBatis ${{}} in {_simple(type_q)}.{name}", f"The statement is at {path}:{line}",
                        "the statement could not be processed")
        self.add(type_q, name, m, False, [splice])
        self.out.add_id(f"{type_q}.{name}", [splice])

    def texts(self, a, f, t, key: str = "value") -> tuple[str, bool]:
        """An annotation's SQL text, and whether all of it was read."""
        value = a.args.get(key)
        values = None if value is None else self.index.string_values(value, f, t)
        if values is not None:
            return " ".join(values), True
        return _literals(value), False

    def sql_annotation(self, f, t, m) -> None:
        title = f"MyBatis ${{}} in {t.name}.{m.name}"
        for a in m.annotations:
            short = _simple(a.name)
            if short in _SQL_ANNOTATIONS or short == "SelectKey":
                text, whole = self.texts(a, f, t, "statement" if short == "SelectKey" else "value")
                where = f"The statement is at {f.path}:{a.line}"
                found = _DOLLAR.findall(text)
                splices = [s for x in found for s in self.splice(x, t, m, title, where, {})]
                by_id = [Splice((1,), title, f"{where} (${{{x.strip()}}})") for x in found
                         if not x.strip().startswith("@") and x.strip() != "_databaseId"]
                if not whole:
                    self.out.note(f"{f.path}:{a.line}: the SQL of {t.name}.{m.name} could not be read; "
                                  "calls to it are REVIEW")
                    unread = Splice(None, title, where, "the SQL text could not be read")
                    splices.append(unread)
                    by_id.append(unread)
                self.add(t.qualified, m.name, m, whole, splices)
                self.out.add_id(f"{t.qualified}.{m.name}", by_id)
            elif short in _PROVIDERS:
                review = f"@{short} builds the SQL in code, so what it splices in is not known"
                splice = Splice(None, f"MyBatis @{short} in {t.name}.{m.name}",
                                f"The SQL comes from the @{short} at {f.path}:{a.line}", review)
                self.add(t.qualified, m.name, m, True, [splice])
                self.out.add_id(f"{t.qualified}.{m.name}", [splice])

    def query_annotation(self, f, t, m) -> None:
        """A Spring Data `@Query` binds its parameters; the method only returns database results."""
        a = _annotation(m, "Query")
        if a is not None:
            self.add(t.qualified, m.name, m, self.texts(a, f, t)[1], [])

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
            except Exception as exc:      # one file must not drop the others
                self.out.note(f"{rel}: could not be parsed ({exc}); MyBatis statements not read")
                continue
            if top["name"] == "mapper" and top["attrs"].get("namespace"):
                out.append((rel, top["attrs"]["namespace"].strip(), top))
        return out

    def expand(self, el: dict, rel: str, namespace: str, fragments: dict,
               aliases: dict) -> tuple[list, bool]:
        """Every `${...}` of a statement as (expression, file, line), includes followed, and whether
        the depth or size cap cut it short. Iterative: nesting is not limited by the call stack."""
        found: dict[tuple, None] = {}
        capped, expanded = False, 0

        def matches(run: tuple) -> list:
            cached = self._found.get(id(run))
            if cached is None:
                text, line = run
                cached = self._found[id(run)] = [(x[1].strip(), line + text.count("\n", 0, x.start()))
                                                 for x in _DOLLAR.finditer(text)]
            return cached

        stack: list = []

        def push(node: dict, home: str, space: str, properties: dict, seen: tuple, depth: int) -> None:
            stack.extend((part, home, space, properties, seen, depth) for part in reversed(node["parts"]))

        push(el, rel, namespace, {}, (), 1)
        while stack:
            part, home, space, properties, seen, depth = stack.pop()
            if not isinstance(part, dict):
                for name, line in matches(part):
                    if name in properties:       # an `include` property: its value is written in the XML
                        found.update(dict.fromkeys((x, home, line) for x in _DOLLAR.findall(properties[name])))
                    else:
                        found[(name, home, line)] = None
                continue
            expanded += 1
            if expanded > _MAX_ELEMENTS:
                return list(found), True
            if depth > _MAX_DEPTH:
                capped = True
                continue
            attrs = part["attrs"]
            if part["name"] == "foreach" and attrs.get("item") and attrs.get("collection"):
                aliases.setdefault(attrs["item"], {})[attrs["collection"].partition(".")[0]] = None
            elif part["name"] == "bind" and attrs.get("name"):
                read = self._reads.get(id(part))
                if read is None:
                    text = _QUOTED.sub("''", attrs.get("value", ""))
                    read = self._reads[id(part)] = list(dict.fromkeys(
                        x for x in _OGNL_NAME.findall(text) if x not in _OGNL_WORDS))
                aliases.setdefault(attrs["name"], {}).update(dict.fromkeys(read))
            if part["name"] != "include":
                push(part, home, space, properties, seen, depth + 1)
                continue
            ref = attrs.get("refid", "").strip()
            key = ref if ref in fragments else f"{space}.{ref}"
            if key not in fragments:
                self.out.note(f"{home}: <include refid=\"{ref}\"> has no <sql> fragment; its text was not read")
                found[(None, home, part["line"])] = None
            elif key not in seen:
                inner = dict(properties)
                inner.update({p["attrs"].get("name", ""): p["attrs"].get("value", "")
                              for p in part["parts"] if isinstance(p, dict) and p["name"] == "property"})
                expanded += len(part["parts"])
                other, fragment = fragments[key]
                push(fragment, other, key.rpartition(".")[0], inner, (*seen, key), depth + 1)
        return list(found), capped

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
            for el in top["parts"]:
                if not isinstance(el, dict) or el["name"] not in _STATEMENTS:
                    continue
                type_q, name = namespace.replace("$", "."), el["attrs"].get("id", "")
                try:
                    self.statement(rel, namespace, type_q, name, el, fragments)
                except Exception as exc:      # one statement must not drop the others
                    methods = self.declared(type_q, name) or [(None, None)]
                    for _, m in methods:
                        self.failed(type_q, name, m, rel, el["line"], exc)

    def statement(self, rel: str, namespace: str, type_q: str, name: str, el: dict, fragments: dict) -> None:
        aliases: dict = {}
        found, capped = self.expand(el, rel, namespace, fragments, aliases)
        methods = self.declared(type_q, name)
        unread = [(home, line) for x, home, line in found if x is None]
        found = [x for x in found if x[0] is not None]
        title = f"MyBatis ${{}} in {_simple(type_q)}.{name}"
        extra = [Splice(None, title, f"The statement is at {home}:{line}",
                        "an <include> fragment of the statement was not found") for home, line in unread]
        if capped:
            self.out.note(f"{rel}:{el['line']}: the statement {namespace}.{name} is too deeply nested or too "
                          "large to expand in full; calls to it are REVIEW")
            extra.append(Splice(None, title, f"The statement is at {rel}:{el['line']}",
                                "the statement is too deeply nested or too large to expand in full"))
        self.out.add_id(f"{namespace}.{name}", [
            Splice((1,), title, f"The statement is at {home}:{line} (${{{x}}})")
            for x, home, line in found if not x.startswith("@") and x != "_databaseId"] + extra)
        if not methods:
            if found:
                self.out.note(
                    f"{rel}:{el['line']}: MyBatis ${{...}} in statement {namespace}.{name}, which has no "
                    "mapper method in the scan; only calls that name it as a string are followed")
            if type_q not in self.types:
                return
            methods = [(None, None)]
        for owner, m in methods:
            splices = [s for x, home, line in found
                       for s in self.splice(x, owner, m, title, f"The statement is at {home}:{line}", aliases)]
            self.add(type_q, name, m, True, splices + extra)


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
