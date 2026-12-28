"""Spring MVC / annotated WebFlux route discovery and Spring Data REST exports."""
from __future__ import annotations

import re
from dataclasses import dataclass

from core.fsutil import read_text_safe
from core.models import Route
from core.paths import join_path_segments

from checks.javaengine.ir import Annotation, FileIR, Method, Param, TypeDecl, iter_types, overlaps

_VERBS = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT",
          "DeleteMapping": "DELETE", "PatchMapping": "PATCH"}
_MAPPINGS = set(_VERBS) | {"RequestMapping"}
_HTTP = ["GET", "POST", "PUT", "DELETE", "PATCH"]  # what a bare @RequestMapping is modelled as
_KNOWN_VERBS = set(_HTTP) | {"HEAD", "OPTIONS", "TRACE"}
_AUTH = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed"}
_ACCESS = ("PermitAll", "DenyAll")
_CONSTRAINTS = {
    "NotNull", "NotBlank", "NotEmpty", "Min", "Max", "DecimalMin", "DecimalMax",
    "Digits", "Size", "Pattern", "Email", "Positive", "PositiveOrZero",
    "Negative", "NegativeOrZero", "Future", "FutureOrPresent", "Past",
    "PastOrPresent", "AssertTrue", "AssertFalse",
}
_REPOS = {"Repository", "CrudRepository", "PagingAndSortingRepository", "JpaRepository",
          "ListCrudRepository", "MongoRepository"}
_API_RETURNS = ("ResponseEntity", "HttpEntity", "Mono", "Flux")
_UNRESOLVED = "<unresolved>"
_CONTROLLERS = {"RestController", "Controller"}
# what component scanning registers when the class carries it itself (or is meta-annotated with it)
_STEREOTYPES = _CONTROLLERS | {"Component", "Service", "Repository", "Configuration", "ControllerAdvice",
                               "RestControllerAdvice", "SpringBootConfiguration", "SpringBootApplication",
                               "Named", "ManagedBean"}
_NO_SUBCLASS = "abstract controller; served under subclasses outside the scan"
_UNREGISTERED = "controller registration not found"
_SPRING5_ONLY = "a handler only before Spring 6 (type-level @RequestMapping without @Controller)"
# parameter types that are never a type variable
_FIXED_TYPES = {"boolean", "byte", "short", "char", "int", "long", "float", "double", "Boolean", "Byte",
                "Short", "Character", "Integer", "Long", "Float", "Double", "String", "Object",
                "Number", "CharSequence"}
_XML = re.compile(r"xml", re.IGNORECASE)


def discover(model) -> list[Route]:
    cached = model.cache.get("routes_spring")
    if cached is None:
        cached = model.cache["routes_spring"] = _Discovery(model).run()
    return cached


def discover_functional(model) -> list[Route]:
    """WebFlux functional routes: `RouterFunction` beans built with `route`/`andRoute`/builder."""
    cached = model.cache.get("routes_functional")
    if cached is None:
        cached = model.cache["routes_functional"] = _Functional(model).run()
    return cached


# -- small helpers -----------------------------------------------------------

def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _base_type(text: str | None) -> str:
    """`java.util.List<A>[]` -> `List`."""
    if not text:
        return ""
    return _short(text.split("<", 1)[0].replace("[]", "").replace("...", "").strip())


def _generic_args(text: str) -> list[str]:
    if "<" not in text or ">" not in text:
        return []
    return _split_top(text[text.index("<") + 1:text.rindex(">")])


def _split_top(text: str) -> list[str]:
    """Split on commas that are not inside `<...>`."""
    out, depth, cur = [], 0, []
    for ch in text:
        depth += (ch == "<") - (ch == ">")
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def _dotted(e) -> str | None:
    if not isinstance(e, dict):
        return None
    if e.get("k") == "name":
        return e["id"]
    if e.get("k") == "field":
        base = _dotted(e.get("obj"))
        return f"{base}.{e['name']}" if base else None
    return None


def _items(e: dict) -> list[dict]:
    return list(e.get("items", [])) if e.get("k") == "array" else [e]


def _is_false(e) -> bool:
    return isinstance(e, dict) and e.get("k") == "lit" and e.get("t") == "bool" and e.get("v") is False


@dataclass
class _Decl:
    """One declaration of a method in a controller's hierarchy."""
    owner: TypeDecl
    method: Method
    index: int                # position in `owner.methods`
    sig: tuple                # per parameter: (simple name, array dimensions, qualified name | None)


@dataclass
class _Group:
    """The declarations of one signature, nearest first."""
    exact: list
    maybe: list               # matched by name and arity only: a type variable is involved


@dataclass
class _Handler:
    decls: list               # _Decl of the signature; the first is the one that runs
    maybes: list              # _Decl that may or may not be the same signature
    mapping: Annotation
    map_owner: TypeDecl       # type declaring the mapping annotation
    map_method: Method        # method carrying the mapping annotation
    kind: str = "RequestMapping"  # effective mapping annotation (meta-annotations resolved)
    composed: bool = False    # mapping comes from a composed annotation
    uncertain: bool = False   # it cannot be told that this mapping reaches this method

    @property
    def owner(self) -> TypeDecl:
        return self.decls[0].owner

    @property
    def method(self) -> Method:
        return self.decls[0].method


def _compare(a: tuple, b: tuple) -> str:
    """"same", "maybe" (a type variable may make them the same) or "different" signatures."""
    if len(a) != len(b):
        return "different"

    def variable(x, y) -> bool:  # `T` can stand for any reference type, arrays included
        return x[2] is None and x[0] not in _FIXED_TYPES and x[1] <= y[1]

    out = "same"
    for x, y in zip(a, b):
        if x[:2] == y[:2] and not (x[2] and y[2] and x[2] != y[2]):
            continue
        if not (variable(x, y) or variable(y, x)):
            return "different"
        out = "maybe"
    return out


class _Discovery:
    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self._arts: dict[str, set[str]] = {}

    # -- annotation names ----------------------------------------------

    def _names(self, pairs: list[tuple[Annotation, FileIR]]) -> set[str]:
        out: set[str] = set()
        for a, f in pairs:
            out |= {_short(n) for n in self.index.annotation_names(a, f)}
        return out

    def _type_pairs(self, t: TypeDecl) -> list[tuple[Annotation, FileIR]]:
        f = self.index.file_of(t)
        return [(a, f) for a in t.annotations]

    # -- module facts ----------------------------------------------------

    def _artifacts(self, rel: str) -> set[str]:
        module = self.model.module_of(rel)
        if module.build_file is None:  # no build file: any module's dependencies count
            key = "*"
            if key not in self._arts:
                self._arts[key] = {d[1] for m in self.model.modules for d in m.effective_dependencies}
            return self._arts[key]
        if module.dir not in self._arts:
            self._arts[module.dir] = {d[1] for d in module.effective_dependencies}
        return self._arts[module.dir]

    def _kind(self, rel: str) -> str:
        arts = self._artifacts(rel)
        flux = {"spring-webflux", "spring-boot-starter-webflux"} & arts
        mvc = {"spring-webmvc", "spring-boot-starter-web"} & arts
        return "webflux" if flux and not mvc else "spring"

    def _prefix_parts(self, rel: str, kind: str) -> tuple[list[str], list[str]]:
        """(context path / WebFlux base path, rest). Spring Security matches on the rest only."""
        config = self.model.config_for(rel)
        key = "spring.webflux.base-path" if kind == "webflux" else "server.servlet.context-path"
        ctx, rest = [], []
        cv = config.get(key)
        if cv is not None:
            ctx.append(cv.value)
        if kind != "webflux":  # the servlet path only exists under MVC
            cv = config.get("spring.mvc.servlet.path")
            if cv is not None:
                rest.append(cv.value)
        return ctx, rest

    def _prefix(self, rel: str, kind: str) -> list[str]:
        ctx, rest = self._prefix_parts(rel, kind)
        return ctx + rest

    @staticmethod
    def _has_placeholder(values) -> bool:
        return any("${" in v for v in values)

    # -- header / partial ---------------------------------------------------

    def _header_partial(self, t: TypeDecl) -> bool:
        """A syntax error in the type's annotation/header lines (first annotation to first member)."""
        f = self.index.file_of(t)
        if not f.error_regions:
            return False
        start = min([t.line] + [a.line for a in t.annotations])
        member_lines = ([m.start_line for m in t.methods if m.synthetic in (None, "element")]
                        + [fl.line for fl in t.fields] + [i.line for i in t.inner])
        end = (min(member_lines) - 1) if member_lines else t.end_line
        return overlaps(f.error_regions, start, max(start, end))

    # -- run -------------------------------------------------------------

    def run(self) -> list[Route]:
        routes: list[Route] = []
        beans = self._bean_types()
        outside: set[tuple] = set()  # abstract chains: the same route once
        unlinked = self._unlinked_superclasses()
        for f in self.model.files:
            for t in iter_types(f):
                if t.kind != "class":
                    continue
                registered = bool(_STEREOTYPES & self._names(self._type_pairs(t))) or id(t) in beans
                why = ""
                if not _CONTROLLERS & self._hierarchy_names(t):
                    # Spring 5 also takes a bean with a type-level @RequestMapping as a handler
                    if "abstract" in t.modifiers or not registered or self._class_mapping(t)[0] is None:
                        continue
                    why = _SPRING5_ONLY
                elif "abstract" in t.modifiers:  # never a bean: its concrete subclasses serve its routes
                    if t.name not in unlinked and any(s.kind == "class" and "abstract" not in s.modifiers
                                                      for s in self.index.implementations(t)):
                        continue
                    why = _NO_SUBCLASS
                elif not registered:
                    why = _UNREGISTERED
                found = self._controller(f, t)
                if why:
                    for r in found:
                        r.meta["auth_unresolved"] = why
                if why == _NO_SUBCLASS:
                    for r in found:
                        r.meta["path_unresolved"] = True
                    keys = [(r.path, tuple(r.methods), r.file, r.line) for r in found]
                    found = [r for r, k in zip(found, keys) if k not in outside]
                    outside.update(keys)
                routes.extend(found)
        if self.model.has_artifact("spring-boot-starter-data-rest") or \
                self.model.has_artifact("spring-data-rest-webmvc"):
            for f in self.model.files:
                for t in iter_types(f):
                    if t.kind == "interface":
                        routes.extend(self._repository(f, t))
        return routes

    # -- controllers -----------------------------------------------------

    def _hierarchy_names(self, t: TypeDecl) -> set[str]:
        """Annotation names of the type and everything above it."""
        return set().union(*(self._names(self._type_pairs(x)) for x in [t, *self.index.supertypes(t)]))

    def _unlinked_superclasses(self) -> set[str]:
        """Simple names of the superclasses that resolve to nothing: such a class may be a subclass of a
        repository type of that name."""
        return {_short(t.extends[0]) for f in self.model.files for t in iter_types(f)
                if t.kind == "class" and t.extends and self.index.resolve_type(t.extends[0], f) is None}

    def _bean_types(self) -> set[int]:
        """The types a `@Bean` method is declared to return."""
        out: set[int] = set()
        for f in self.model.files:
            for t in iter_types(f):
                for m in t.methods:
                    if m.return_type and "Bean" in self._names([(a, f) for a in m.annotations]):
                        hit = self.index.resolve_type(m.return_type, f)
                        if hit is not None:
                            out.add(id(hit))
        return out

    def _mapping_disputed(self, t: TypeDecl, class_ann: Annotation | None, class_owner: TypeDecl | None,
                          class_paths: list[str] | None) -> bool:
        """An inherited class mapping competes with another branch of the hierarchy that says
        something else: which one Spring picks is not modelled."""
        if class_owner is None or class_owner is t:
            return False
        below = [class_owner, *self.index.supertypes(class_owner)]  # overridden by the chosen one
        for x in self.index.supertypes(t):
            if x in below:
                continue
            xf = self.index.file_of(x)
            for a in x.annotations:
                if self._mapping_kind(a, xf) == "RequestMapping" and (
                        self._paths(a, x, None) != class_paths
                        or self._verb_condition(a, x) != self._verb_condition(class_ann, class_owner)):
                    return True
        return False

    @staticmethod
    def _real(m: Method) -> bool:
        return not m.synthetic and not m.is_constructor and not m.name.startswith("lambda$")

    def _mapping_kind(self, a: Annotation, f: FileIR) -> str | None:
        """Effective mapping annotation of `a`: itself, or the one it is composed from."""
        short = _short(a.name)
        if short in _MAPPINGS:
            return short
        found = {_short(n) for n in self.index.annotation_names(a, f)} & _MAPPINGS
        if not found:
            return None
        return next((k for k in sorted(found) if k in _VERBS), "RequestMapping")

    def _own_mapping(self, m: Method, owner: TypeDecl):
        """(annotation, kind, composed) of the method's mapping annotation, or None."""
        f = self.index.file_of(owner)
        for a in m.annotations:
            kind = self._mapping_kind(a, f)
            if kind is not None:
                return a, kind, _short(a.name) not in _MAPPINGS
        return None

    def _param_sig(self, p: Param, f: FileIR) -> tuple:
        base = p.type.split("<", 1)[0].replace("[]", "").replace("...", "").strip()
        base = base.split()[-1] if base else ""
        full = base if "." in base else None
        if base and full is None:
            decl = self.index.resolve_type(base, f)
            full = decl.qualified if decl is not None else \
                next((i for i in f.imports if i.rsplit(".", 1)[-1] == base), None)
        return _short(base), p.type.count("[]") + bool(p.varargs), full

    def _hierarchy(self, t: TypeDecl) -> tuple[list[TypeDecl], list[TypeDecl], bool]:
        """(the class and its superclasses, their interfaces with sub-interfaces before parents,
        whether a superclass is outside the repository)."""
        classes, open_top, cur = [t], False, t
        while cur.extends:
            up = self.index.resolve_type(cur.extends[0], self.index.file_of(cur))
            if up is None:
                open_top = True
                break
            if up in classes:
                break
            classes.append(up)
            cur = up
        post: list[TypeDecl] = []
        seen: set[int] = set()

        def visit(owner: TypeDecl, names: list[str]) -> None:
            for name in reversed(names):
                i = self.index.resolve_type(name, self.index.file_of(owner))
                if i is not None and i.kind == "interface" and id(i) not in seen:
                    seen.add(id(i))
                    visit(i, i.extends)
                    post.append(i)

        for c in reversed(classes):
            visit(c, c.implements)
        return classes, post[::-1], open_top

    @staticmethod
    def _hidden(d: _Decl, group: _Group) -> bool:
        """A package-private method is not overridden from another package."""
        return (d.owner.kind == "class" and not {"public", "protected"} & d.method.modifiers
                and d.owner.package != group.exact[0].owner.package)

    def _groups(self, classes, interfaces, open_top: bool) -> tuple[list[_Group], list[_Decl]]:
        """(the overridable methods by signature, the private and static class methods)."""
        groups: list[_Group] = []
        alone: list[_Decl] = []
        for owner in classes + interfaces:
            f = self.index.file_of(owner)
            pending = []
            for i, m in enumerate(owner.methods):
                if not self._real(m):
                    continue
                d = _Decl(owner, m, i, tuple(self._param_sig(p, f) for p in m.params))
                if not {"private", "static"} & m.modifiers:
                    pending.append(d)
                elif owner.kind != "interface":  # never inherited from an interface
                    alone.append(d)
            joined: set[int] = set()  # one declaring type cannot declare a signature twice

            def candidates(d: _Decl, pool, wanted: set[str]):
                return (g for g in groups
                        if id(g) not in joined and g.exact[0].method.name == d.method.name
                        and not self._hidden(d, g)
                        and any(_compare(d.sig, x.sig) in wanted for x in pool(g)))

            rest, new = [], []
            for d in pending:
                g = next(candidates(d, lambda g: g.exact, {"same"}), None)
                if g is None:
                    rest.append(d)
                else:
                    g.exact.append(d)
                    joined.add(id(g))
            for d in rest:
                hits = list(candidates(d, lambda g: g.exact + g.maybe, {"same", "maybe"}))
                for g in hits:
                    g.maybe.append(d)
                if not hits and d.method.body is None:
                    # its own type declares the same signature already: one method may implement both
                    hits = [g for g in groups if id(g) in joined and g.exact[0].method.body is not None
                            and g.exact[0].method.name == d.method.name
                            and _compare(d.sig, g.exact[0].sig) == "maybe"]
                    for g in hits:
                        g.maybe.append(d)
                if not hits:
                    new.append(_Group([d], []))
            groups.extend(new)
        self._settle(classes + interfaces, groups, open_top)
        return groups, alone

    def _settle(self, owners: list[TypeDecl], groups: list[_Group], open_top: bool) -> None:
        """Make a type-variable match exact where only one method of that name and arity can be meant.

        Either every such declaration is abstract (the one method has to implement it), or the method
        says `@Override` and there is no type outside the repository it could override."""
        closed = not open_top and all(
            self.index.resolve_type(n, self.index.file_of(o)) is not None
            for o in owners for n in [*o.implements, *(o.extends if o.kind == "interface" else [])])
        arity = [(g.exact[0].method.name, len(g.exact[0].sig)) for g in groups]
        for g, key in zip(groups, arity):
            impl = g.exact[0]
            if not g.maybe or open_top or impl.method.body is None or arity.count(key) != 1:
                continue
            if not any(self._own_mapping(d.method, d.owner) for d in g.maybe):
                continue  # the override carries the mapping: its generic declarations stay candidates
            if len({tuple(x[:2] for x in d.sig) for d in g.maybe}) != 1 \
                    or {id(d.owner) for d in g.maybe} & {id(d.owner) for d in g.exact}:
                continue
            abstract = all(d.method.body is None for d in g.maybe)
            override = closed and len(g.exact) == 1 and \
                any(_short(a.name) == "Override" for a in impl.method.annotations)
            if abstract or override:  # nearest first again
                g.exact = sorted(g.exact + g.maybe,
                                 key=lambda d: next(i for i, o in enumerate(owners) if o is d.owner))
                g.maybe = []

    def _mapping_key(self, d: _Decl, own: tuple):
        """What a mapping says, to tell whether two declarations agree; None when unreadable."""
        ann, kind, composed = own
        paths = self._paths(ann, d.owner, d.method)
        verbs = self._verbs(_Handler([d], [], ann, d.owner, d.method, kind, composed), None, None)
        return None if paths is None or verbs[1] else (tuple(paths), tuple(verbs[0]))

    def _handlers(self, t: TypeDecl) -> list[_Handler]:
        classes, interfaces, open_top = self._hierarchy(t)
        groups, alone = self._groups(classes, interfaces, open_top)
        out: list[_Handler] = []
        emitted: set[tuple[int, int]] = set()

        def emit(decls, maybes, src: _Decl, own: tuple, uncertain: bool) -> None:
            key = (id(decls[0].method), id(own[0]))
            if key not in emitted:
                emitted.add(key)
                out.append(_Handler(decls, maybes, own[0], src.owner, src.method, own[1], own[2], uncertain))

        for d in alone:
            own = self._own_mapping(d.method, d.owner)
            if own is not None:
                emit([d], [], d, own, False)
        for g in groups:
            exact = [(d, own) for d in g.exact if (own := self._own_mapping(d.method, d.owner))]
            maybe = [(d, own) for d in g.maybe if (own := self._own_mapping(d.method, d.owner))]
            if not exact and not maybe:
                continue
            impl = g.exact[0] if g.exact[0].owner.kind == "class" else \
                next((d for d in g.exact + g.maybe if d.method.body is not None), None)
            unseen = impl is None
            if unseen:  # only an unresolved superclass can implement it; else it is not served here
                if not open_top or "abstract" in t.modifiers:
                    continue
                impl = g.exact[0]
            decls = [impl] + [d for d in g.exact if d is not impl]
            chosen = exact[0] if exact else None
            differing = []
            if chosen is None:
                first = maybe[0][0]
                key = self._mapping_key(*maybe[0])
                # certain: one candidate mapping, one candidate method, and nothing else it could be
                certain = (all(self._mapping_key(*m) == key for m in maybe[1:]) and key is not None
                           and sum(any(x is first for x in o.maybe) for o in groups) == 1
                           and (first.method.body is None
                                or (len(g.exact) == 1 and any(_short(a.name) == "Override"
                                                              for a in impl.method.annotations))))
                if certain:
                    chosen = maybe[0]
                else:
                    differing = maybe
            elif maybe:
                key = self._mapping_key(*chosen)
                differing = [m for m in maybe if key is None or self._mapping_key(*m) != key]
            uncertain = unseen or bool(differing)
            if chosen is not None:
                emit(decls, g.maybe, chosen[0], chosen[1], uncertain)
            for d, own in differing:  # both candidates, rather than pick one
                body = d.method.body is not None
                if body:  # it runs unless one of these methods overrides it
                    over = [o.exact[0] for o in groups if any(x is d for x in o.maybe)
                            and o.exact[0].method.body is not None]
                    emit([d], over, d, own, True)
                if not body or self._own_mapping(impl.method, impl.owner) is None:
                    emit(decls, g.maybe, d, own, True)
        return out

    def _class_mapping(self, t: TypeDecl):
        for cand in [t, *self.index.supertypes(t)]:
            cf = self.index.file_of(cand)
            for a in cand.annotations:
                if self._mapping_kind(a, cf) == "RequestMapping":
                    return a, cand
        return None, None

    def _meta_mapping(self, ann: Annotation, f: FileIR, depth: int = 0):
        """(mapping annotation, its type, that type's file) a composed annotation is built from."""
        decl = self.index.resolve_type(ann.name, f)
        if decl is None or decl.kind != "annotation" or depth > 3:
            return None
        df = self.index.file_of(decl)
        for a in decl.annotations:
            if _short(a.name) in _MAPPINGS:
                return a, decl, df
        for a in decl.annotations:
            hit = self._meta_mapping(a, df, depth + 1)
            if hit is not None:
                return hit
        return None

    def _paths(self, ann: Annotation, owner: TypeDecl, m: Method | None) -> list[str] | None:
        f = self.index.file_of(owner)
        sources = self._path_sources(ann.name, {k: (e, f, owner, m) for k, e in ann.args.items()}, f)
        if sources is None:
            return None
        vals: list[str] = []
        for e, ef, et, em in sources:
            got = self.index.string_values(e, ef, et, em)
            if got is None:
                return None
            vals.extend(got)
        return list(dict.fromkeys(vals)) or [""]

    def _path_sources(self, name: str, args: dict, f: FileIR, depth: int = 0) -> list | None:
        """The (expression, file, type, method) sources of the path of a mapping annotation used with
        `args`, or None when they cannot be told.

        Of a composed annotation, only an element with `@AliasFor` for the mapping's `value`/`path`
        overrides the meta-annotation's path. A `path` element without it is a convention override,
        which depends on the Spring version."""
        if _short(name) in _MAPPINGS:
            return [args[k] for k in ("value", "path") if k in args]
        decl = self.index.resolve_type(name, f)
        if decl is None or decl.kind != "annotation" or depth > 3:
            return None
        df = self.index.file_of(decl)
        start = min([decl.line] + [a.line for a in decl.annotations])
        if overlaps(df.error_regions, start, decl.end_line):
            return None
        meta = next((a for a in decl.annotations if _short(a.name) in _MAPPINGS), None) or \
            next((a for a in decl.annotations if self._meta_mapping(a, df) is not None), None)
        if meta is None:
            return None
        elements = {m.name: m for m in decl.methods if m.synthetic == "element"}
        margs = {k: (e, df, decl, None) for k, e in meta.args.items()}
        overrides: dict[str, list] = {}
        for key, source in args.items():
            element = elements.get(key)
            if element is None:
                return None
            target = self._alias_target(element, elements, df, decl)
            if target is None:
                return None
            if target:
                overrides.setdefault(target, []).append(source)
            elif key == "path":
                return None
        defaults: dict[str, list] = {}
        for key, element in elements.items():
            if key in args:
                continue
            target = self._alias_target(element, elements, df, decl)
            if target is None:
                return None
            if target and element.default is not None:
                defaults.setdefault(target, []).append((element.default, df, decl, None))
            elif not target and key == "path" and element.default is not None and \
                    (self._non_empty(element.default) or {"value", "path"} & set(meta.args)):
                return None  # a convention override by the element's default
        for attr in ("value", "path"):
            if attr not in overrides and attr in defaults:
                # mirrored attributes: a default does not add to what the use site set on the other one
                if {"value", "path"} & set(overrides):
                    continue
                found = [s for s in defaults[attr] if self._non_empty(s[0])] or defaults[attr]
                overrides[attr] = found
        for attr in [a for a in defaults if a not in ("value", "path") and a not in overrides]:
            overrides[attr] = defaults[attr]
        if {"value", "path"} & set(overrides):
            margs.pop("value", None)
            margs.pop("path", None)
        for attr, sources in overrides.items():
            margs[attr] = sources[0]
        extra = [s for attr in ("value", "path") for s in overrides.get(attr, [])[1:]]
        got = self._path_sources(meta.name, margs, df, depth + 1)
        if got is None:
            return None
        return got + extra

    def _alias_target(self, element: Method, elements: dict, f: FileIR, decl: TypeDecl,
                      seen: tuple = ()) -> str | None:
        """The meta-annotation attribute the element is an `@AliasFor` of, "" when it aliases none
        (no `@AliasFor`, or only a mirror), None when that cannot be told."""
        if element.partial:
            return None
        ann = next((a for a in element.annotations if _short(a.name) == "AliasFor"), None)
        if ann is None:
            return ""
        attr = element.name
        given = ann.args.get("attribute") or ann.args.get("value")
        if given is not None:
            got = self.index.string_values(given, f, decl)
            if not got or len(got) != 1:
                return None
            attr = got[0]
        target = ann.args.get("annotation")
        if target is not None:
            if target.get("k") != "class_lit":
                return None
            short = _short(target["type"])
            if short in _MAPPINGS:
                return attr
            other = self.index.resolve_type(target["type"], f)  # a composed annotation: pass it down
            if other is None:
                return ""  # an annotation outside the repository that is no mapping
            return attr if any(self._mapping_kind(a, self.index.file_of(other)) for a in other.annotations) else ""
        partner = elements.get(attr)
        if partner is None or partner.name in seen or partner is element:
            return "" if partner is not None else None
        got = self._alias_target(partner, elements, f, decl, (*seen, element.name))
        # mirrors a convention override
        return None if got == "" and partner.name in ("path", "method") else got

    @staticmethod
    def _non_empty(e: dict) -> bool:
        return any(not (x.get("k") == "lit" and x.get("v") == "") for x in _items(e))

    def _method_sources(self, name: str, args: dict, f: FileIR, depth: int = 0) -> list | None:
        """The expressions that give the `method` of a mapping annotation used with `args` ([] when
        none does), or None when that cannot be told. Like paths: the use-site value through
        `@AliasFor`, else the element's default, else the meta-annotation's own `method`."""
        if _short(name) in _MAPPINGS:
            return [args["method"]] if "method" in args else []
        decl = self.index.resolve_type(name, f)
        if decl is None or decl.kind != "annotation" or depth > 3:
            return None
        df = self.index.file_of(decl)
        start = min([decl.line] + [a.line for a in decl.annotations])
        if overlaps(df.error_regions, start, decl.end_line):
            return None
        meta = next((a for a in decl.annotations if _short(a.name) in _MAPPINGS), None) or \
            next((a for a in decl.annotations if self._meta_mapping(a, df) is not None), None)
        if meta is None:
            return None
        elements = {m.name: m for m in decl.methods if m.synthetic == "element"}
        used: dict[str, dict] = {}  # meta attribute -> the expression that overrides it
        defaulted: dict[str, dict] = {}
        for key in list(args) + [k for k in elements if k not in args]:
            element = elements.get(key)
            if element is None:
                if key == "method":
                    return None
                continue  # a path attribute aliased past this level
            target = self._alias_target(element, elements, df, decl)
            if target is None:
                return None
            if key in args:
                if target:
                    used.setdefault(target, args[key])
                elif key == "method":
                    return None  # a convention override, which depends on the Spring version
            elif element.default is not None:
                if target and (target not in defaulted or not _items(defaulted[target])):
                    defaulted[target] = element.default
                elif not target and key == "method" and _items(element.default):
                    return None
        # a mirrored default does not add to what the use site set
        margs = {**meta.args, **defaulted, **used}
        return self._method_sources(meta.name, margs, df, depth + 1)

    def _verb_condition(self, ann: Annotation, owner: TypeDecl) -> list[str] | None:
        """The verbs the `method` of one mapping names ([] when it names none), None when unresolved."""
        sources = self._method_sources(ann.name, ann.args, self.index.file_of(owner))
        if sources is None:
            return None
        items = _items(sources[0]) if sources else []
        found = [_short(d).upper() for d in (_dotted(e) for e in items)
                 if d and _short(d).upper() in _KNOWN_VERBS]
        return None if len(found) < len(items) else found

    def _verbs(self, h: "_Handler", class_ann: Annotation | None,
               class_owner: TypeDecl | None) -> tuple[list[str], bool]:
        """(verbs, a `method` not fully resolvable). Spring unites the class's and the method's."""
        own = [_VERBS[h.kind]] if h.kind != "RequestMapping" else self._verb_condition(h.mapping, h.map_owner)
        cls = [] if class_ann is None else self._verb_condition(class_ann, class_owner)
        if own is None or cls is None:
            return list(_HTTP), True
        return list(dict.fromkeys(own + cls)) or list(_HTTP), False

    def _media(self, ann: Annotation, key: str, owner: TypeDecl, m: Method) -> list[str]:
        if key not in ann.args:
            return []
        f = self.index.file_of(owner)
        out: list[str] = []
        for e in _items(ann.args[key]):
            vals = self.index.string_values(e, f, owner, m)
            out.extend(vals if vals is not None else [_dotted(e) or ""])
        return [v for v in out if v]

    def _controller(self, f: FileIR, t: TypeDecl) -> list[Route]:
        out: list[Route] = []
        class_ann, class_owner = self._class_mapping(t)
        class_paths = self._paths(class_ann, class_owner, None) if class_ann is not None else [""]
        controller_names = self._names(self._type_pairs(t))
        hierarchy_names = self._hierarchy_names(t)
        disputed = self._mapping_disputed(t, class_ann, class_owner, class_paths)
        for h in self._handlers(t):
            hf = self.index.file_of(h.owner)
            m = h.method
            mpaths = self._paths(h.mapping, h.map_owner, h.map_method)
            unresolved = class_paths is None or mpaths is None
            sec_paths: dict[str, str] = {}
            servlet_path = False
            if unresolved:
                paths = [_UNRESOLVED]
            else:
                ctx, rest = self._prefix_parts(f.path, self._kind(f.path))
                servlet_path = any(v.strip("/") for v in rest)
                unresolved = self._has_placeholder(ctx + rest + class_paths + mpaths)
                paths = list(dict.fromkeys(
                    join_path_segments(*ctx, *rest, cp, mp) for cp in class_paths for mp in mpaths))
                sec_paths = {join_path_segments(*ctx, *rest, cp, mp): join_path_segments(*rest, cp, mp)
                             for cp in class_paths for mp in mpaths}
            verbs, verbs_unresolved = self._verbs(h, class_ann, class_owner)
            mpairs = [(a, self.index.file_of(d.owner)) for d in h.decls for a in d.method.annotations]
            mnames = self._names(mpairs)
            params = self._params(m, h, hf)
            produces = self._media(h.mapping, "produces", h.map_owner, h.map_method)
            consumes = self._media(h.mapping, "consumes", h.map_owner, h.map_method)
            class_names = controller_names if h.owner is t \
                else controller_names | self._names(self._type_pairs(h.owner))
            access = next((a for a in _ACCESS if a in mnames), None) or \
                next((a for a in _ACCESS if a in class_names), None)
            auth = list(dict.fromkeys(sorted(class_names & _AUTH) + sorted(mnames & _AUTH)))
            rtype = _base_type(m.return_type)
            api = ("RestController" in hierarchy_names or "ResponseBody" in hierarchy_names
                   or "ResponseBody" in mnames or rtype.startswith(_API_RETURNS))
            partial = (m.partial or self._header_partial(t) or self._header_partial(h.owner)
                       or self._header_partial(h.map_owner)
                       or (class_owner is not None and self._header_partial(class_owner))
                       or any(d.method.partial or self._header_partial(d.owner) for d in h.decls))
            for p in paths:
                route = Route(
                    path=p, methods=list(verbs), handler_name=m.name,
                    file=hf.path, line=m.line, auth_decorators=list(auth),
                    raw_snippet=f"@{_short(h.mapping.name)}(...) {m.name}(...)",
                    explicit_access=access,
                    extra_param_names=[x["name"] for x in params
                                       if x["names"] & {"RequestParam", "RequestBody"}],
                    path_variable_binding_names=[x["name"] for x in params
                                                 if "PathVariable" in x["names"]],
                    source_start_line=min([m.start_line, m.line] + [a.line for a in m.annotations]),
                    source_end_line=m.end_line,
                    param_validations=self._validations(params),
                    class_validated="Validated" in class_names,
                    request_body_validations={x["name"]: bool({"Valid", "Validated"} & x["names"])
                                              for x in params if "RequestBody" in x["names"]},
                    request_body_param_types={x["name"]: _base_type(x["type"]) for x in params
                                              if "RequestBody" in x["names"] and _base_type(x["type"])},
                    accepts_pageable_or_sort=any(_base_type(x["type"]) in ("Pageable", "Sort")
                                                 for x in params),
                    xml_media_types=[v for v in produces + consumes if _XML.search(v)],
                    meta={"kind": self._kind(f.path), "api_surface": bool(api),
                          "handler": (h.owner.qualified, m.name, len(m.params)),
                          "partial": bool(partial), "produces": list(produces),
                          "consumes": list(consumes)},
                )
                if p in sec_paths:
                    route.meta["security_path"] = sec_paths[p]
                if servlet_path:
                    route.meta["servlet_path"] = True
                route.meta["controller"] = t.qualified
                route.meta["controller_file"] = f.path
                route.meta["declarations"] = [self._ref(d) for d in h.decls]
                if h.maybes:
                    route.meta["maybe_declarations"] = [self._ref(d) for d in h.maybes]
                if unresolved or h.uncertain or disputed:
                    route.meta["path_unresolved"] = True
                if verbs_unresolved:
                    route.meta["methods_unresolved"] = True
                out.append(route)
        return out

    def _ref(self, d: _Decl) -> tuple[str, str, int]:
        return self.index.file_of(d.owner).path, d.owner.qualified, d.index

    def _params(self, m: Method, h: _Handler, hf: FileIR) -> list[dict]:
        out = []
        for i, p in enumerate(m.params):
            pairs = [(a, hf) for a in p.annotations]
            others = [(d.method, d.owner) for d in h.decls[1:]] + [(h.map_method, h.map_owner)]
            for om, owner in others:
                if om is not m and i < len(om.params):
                    sf = self.index.file_of(owner)
                    pairs += [(a, sf) for a in om.params[i].annotations]
            out.append({"name": p.name, "type": p.type, "names": self._names(pairs)})
        return out

    @staticmethod
    def _validations(params: list[dict]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for x in params:
            constraints = sorted(x["names"] & _CONSTRAINTS)
            if {"PathVariable", "RequestParam"} & x["names"] or ("RequestBody" in x["names"] and constraints):
                out[x["name"]] = constraints
        return out

    # -- Spring Data REST ------------------------------------------------

    def _header(self, f: FileIR, t: TypeDecl) -> tuple[list[str] | None, list[str]]:
        """(type-parameter names or None when unknown, `extends` entries with type arguments).

        The IR drops generics, so they are recovered from source."""
        fallback = (None, list(t.extends))
        try:
            text = read_text_safe(self.model.root / f.path)
            m = re.search(r"\binterface\s+" + re.escape(t.name) + r"\b", text)
            if not m:
                return fallback
            pos, params = m.end(), []
            while text[pos:pos + 1].isspace():
                pos += 1
            if text[pos:pos + 1] == "<":
                depth, start = 0, pos
                while pos < len(text):
                    depth += (text[pos] == "<") - (text[pos] == ">")
                    pos += 1
                    if depth == 0:
                        break
                params = [p.split()[0] for p in _split_top(text[start + 1:pos - 1]) if p.split()]
            rest = text[pos:text.index("{", pos)]
            e = re.search(r"\bextends\s+(.*)", rest, re.DOTALL)
            texts = _split_top(e.group(1)) if e else []
            if [_base_type(x) for x in texts] != [_base_type(x) for x in t.extends]:
                return fallback
            return params, texts
        except Exception:
            return fallback

    def _repo_entity(self, t: TypeDecl, seen: set[int] | None = None) -> tuple[bool, str | None]:
        """(extends a Spring Data repository interface, entity simple name or None).

        The entity may be one of `t`'s own type variables; the caller maps it through its arguments."""
        seen = seen if seen is not None else set()
        if id(t) in seen:
            return False, None
        seen.add(id(t))
        f = self.index.file_of(t)
        _params, texts = self._header(f, t)
        is_repo, entity = False, None
        for n in texts:
            args = _generic_args(n)
            if _base_type(n) in _REPOS:
                is_repo = True
                entity = entity or (_base_type(args[0]) if args else None)
                continue
            parent = self.index.resolve_type(n, f)
            if parent is None:
                continue
            sub, ent = self._repo_entity(parent, seen)
            if not sub:
                continue
            is_repo = True
            if entity is None and ent is not None:
                pparams, _ = self._header(self.index.file_of(parent), parent)
                if pparams is None:  # the parent's header was not readable: unknown
                    entity = None
                elif ent in pparams:  # a type variable of the parent: map it through our arguments
                    i = pparams.index(ent)
                    entity = _base_type(args[i]) if i < len(args) else None
                else:
                    entity = ent
        return is_repo, entity or None

    def _repository(self, f: FileIR, t: TypeDecl) -> list[Route]:
        is_repo, entity = self._repo_entity(t)
        if not is_repo:
            return []
        own_params, _ = self._header(f, t)
        if entity is not None and (own_params is None or entity in own_params):
            entity = None  # an unbound type variable (or an unreadable header) names no entity
        names = self._names(self._type_pairs(t))
        if "NoRepositoryBean" in names:
            return []
        rest = None
        for a in t.annotations:
            if _short(a.name) in ("RepositoryRestResource", "RestResource"):
                if _is_false(a.args.get("exported")):
                    return []
                if _short(a.name) == "RepositoryRestResource":
                    rest = a
        if rest is not None and "path" in rest.args:
            vals = self.index.string_values(rest.args["path"], f, t)
            seg = vals[0].strip("/") if vals else None  # "" (path "/") is a real, resolved path
        elif entity:
            seg = entity[0].lower() + entity[1:] + "s"
        else:
            seg = None
        ctx, rest = self._prefix_parts(f.path, "spring")
        servlet_path = any(v.strip("/") for v in rest)
        prefix = ctx + rest
        base = self.model.config_for(f.path).get("spring.data.rest.base-path")
        if base is not None:
            prefix.append(base.value)
            rest = rest + [base.value]
        access = next((a for a in _ACCESS if a in names), None)
        auth = sorted(names & _AUTH)
        unresolved = seg is None or self._has_placeholder(prefix)
        out = []
        for suffix, verbs in (("", ["GET", "POST"]), ("/{id}", ["GET", "PUT", "PATCH", "DELETE"])):
            path = _UNRESOLVED if seg is None else join_path_segments(*prefix, seg + suffix)
            route = Route(
                path=path, methods=list(verbs), handler_name=t.name, file=f.path, line=t.line,
                auth_decorators=list(auth), raw_snippet=f"{t.name} (Spring Data REST)",
                explicit_access=access, source_start_line=t.line, source_end_line=t.end_line,
                meta={"kind": "springdata", "api_surface": True,
                      "handler": (t.qualified, t.name, 0),
                      "partial": self._header_partial(t), "produces": [], "consumes": []})
            if seg is not None:
                route.meta["security_path"] = join_path_segments(*rest, seg + suffix)
            if servlet_path:
                route.meta["servlet_path"] = True
            if unresolved:
                route.meta["path_unresolved"] = True
            out.append(route)
        return out


# -- WebFlux functional routes -------------------------------------------------

_FN_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
_FN_IGNORED = {"accept", "contentType", "headers", "queryParam", "param", "pathExtension", "all"}
_FN_JOIN = {"and", "andOther", "add"}


def _qualified_predicates(obj) -> bool:
    """True for a `RequestPredicates` receiver (a type, not a predicate expression)."""
    return (_dotted(obj) or "").endswith("RequestPredicates")


class _Functional:
    """Walks the body of every method returning `RouterFunction<...>` once, tracking the
    accumulated `path`/`nest` prefix, and emits one route per registered handler.

    A helper `RouterFunction` method used as the argument of `nest`/`path`/`and`/`add` is walked
    under the caller's prefix; it is only emitted standalone when nothing inlines it."""

    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self.helper = _Discovery(model)
        self.edges: dict[int, set[int]] = {}

    def run(self) -> list[Route]:
        roots = []
        for f in self.model.files:
            for t in iter_types(f):
                for m in t.methods:
                    if self._is_router(m):
                        roots.append((f, t, m))
        results = {id(m): self._root(f, t, m) for f, t, m in roots}
        inlined = {c for cs in self.edges.values() for c in cs}
        beans = {id(m) for f, _t, m in roots if self._is_bean(m, f)}  # served on their own too
        reach = {id(m) for _f, _t, m in roots if id(m) not in inlined or id(m) in beans}
        todo = list(reach)
        while todo:
            for c in self.edges.get(todo.pop(), ()):
                if c not in reach:
                    reach.add(c)
                    todo.append(c)
        out: list[Route] = []
        for _f, _t, m in roots:  # a method only inlined from a cycle is still emitted once
            if id(m) in beans or id(m) not in inlined or id(m) not in reach:
                out.extend(results[id(m)])
        return out

    def _is_bean(self, m: Method, f: FileIR) -> bool:
        return "Bean" in self.helper._names([(a, f) for a in m.annotations])

    @staticmethod
    def _is_router(m: Method) -> bool:
        return (not m.synthetic and not m.is_constructor and m.body is not None
                and _base_type(m.return_type) == "RouterFunction")

    def _root(self, f: FileIR, t: TypeDecl, m: Method) -> list[Route]:
        self.f, self.t, self.m = f, t, m
        # The base path comes from the root (bean) method's module; an inlined helper in
        # another module is still served under the root's configuration.
        self.cfg_prefix = self.helper._prefix(f.path, "webflux")
        self.cur: list[Route] = []
        self.stack = [id(m)]
        self.partial = bool(m.partial or self.helper._header_partial(t))
        self._returns(m.body)
        self._visit(m.body, [()])
        return self.cur

    # -- walking -----------------------------------------------------------

    def _visit(self, node, alts: list[tuple]) -> None:
        if isinstance(node, list):
            for x in node:
                self._visit(x, alts)
        elif isinstance(node, dict):
            k = node.get("k")
            if k == "call":
                self._call(node, alts)
            elif k == "lambda":
                self._visit(node.get("body"), alts)
            else:
                for v in node.values():
                    if isinstance(v, (dict, list)):
                        self._visit(v, alts)

    def _call(self, c: dict, alts: list[tuple]) -> None:
        name, obj, args = c.get("name"), c.get("obj"), c.get("args") or []
        builder = obj is not None and not _qualified_predicates(obj)
        if name in _FN_VERBS and builder and args:
            self._visit(obj, alts)
            pred = args[0] if len(args) > 1 else None
            self._register(alts, pred, args[-1], name)
        elif name in ("route", "andRoute") and len(args) == 2:
            self._visit(obj, alts)
            self._register(alts, args[0], args[1], None)
        elif name in ("nest", "andNest", "path") and len(args) == 2 and (name != "path" or builder):
            self._visit(obj, alts)
            inner = [a + (p,) for a in alts for _v, p in self._pred(args[0])]
            self._router_arg(args[1], inner, c)
        elif name in _FN_JOIN and builder and len(args) == 1 \
                and not self._predicate_chain(obj):
            self._visit(obj, alts)
            self._router_arg(args[0], alts, c)
        else:
            hits = self._hits(c)
            if hits:
                self._use_helpers(hits, alts, c)
            else:
                self._visit(obj, alts)
                self._visit(args, alts)

    # -- helper RouterFunction methods -----------------------------------------

    def _hits(self, e) -> list[tuple[TypeDecl, Method]]:
        if not isinstance(e, dict) or e.get("k") != "call":
            return []
        return [(o, m) for o, m in self.index.resolve_call(self.f, self.t, self.m, e)
                if self._is_router(m)]

    def _use_helpers(self, hits, alts: list[tuple], c: dict) -> None:
        for owner, hm in hits:
            if id(hm) in self.stack:  # recursion: the prefix cannot be applied
                self._placeholder(c, hm.name)
            else:
                self._inline(owner, hm, alts)

    def _inline(self, owner: TypeDecl, hm: Method, alts: list[tuple]) -> None:
        saved = (self.f, self.t, self.m, self.partial)
        self.edges.setdefault(self.stack[-1], set()).add(id(hm))
        self.stack.append(id(hm))
        self.f, self.t, self.m = self.index.file_of(owner), owner, hm
        self.partial = bool(saved[3] or hm.partial or self.helper._header_partial(owner))
        try:
            self._returns(hm.body)
            self._visit(hm.body, alts)
        finally:
            self.f, self.t, self.m, self.partial = saved
            self.stack.pop()

    def _router_arg(self, e, alts: list[tuple], at: dict) -> None:
        """A router function (or builder consumer) passed to nest/path/add."""
        if isinstance(e, dict) and e.get("k") == "lambda":
            self._visit(e.get("body"), alts)
            return
        hits = self._hits(e)
        if hits:
            self._use_helpers(hits, alts, at)
        elif isinstance(e, dict) and e.get("k") == "call" and self._structural(e):
            self._visit(e, alts)
        else:
            ref = e.get("name") if isinstance(e, dict) and e.get("k") in ("mref", "call") else None
            self._placeholder(e if isinstance(e, dict) and "line" in e else at, ref or _UNRESOLVED)

    @staticmethod
    def _chain_root(e: dict) -> dict:
        while isinstance(e.get("obj"), dict) and e["obj"].get("k") == "call":
            e = e["obj"]
        return e

    @classmethod
    def _structural(cls, e: dict) -> bool:
        """The call chain starts at the router DSL itself: an unqualified or static-imported
        `route`/`nest`/verb call, or one qualified by `RouterFunctions`/`RequestPredicates`.
        A builder obtained from anywhere else is unknown."""
        root = cls._chain_root(e)
        if root.get("name") not in ("route", "nest") and root.get("name") not in _FN_VERBS:
            return False
        obj = root.get("obj")
        return obj is None or (_dotted(obj) or "").endswith(("RouterFunctions", "RequestPredicates"))

    @classmethod
    def _predicate_chain(cls, e) -> bool:
        """`GET("/a").and(...)`-style receiver: a request predicate, not a router function."""
        if not isinstance(e, dict) or e.get("k") != "call":
            return False
        root = cls._chain_root(e)
        obj = root.get("obj")
        return ((root.get("name") in _FN_VERBS or root.get("name") in _FN_IGNORED
                 or root.get("name") in ("path", "method"))
                and (obj is None or _qualified_predicates(obj)))

    def _returns(self, body) -> None:
        """A returned (or locally bound) router expression that is neither a known helper nor
        the router DSL is unknown."""
        locs: dict[str, dict] = {}
        rets: list[dict] = []
        todo = [body]
        while todo:
            node = todo.pop()
            if isinstance(node, list):
                todo.extend(reversed(node))  # popped back in source order
            elif isinstance(node, dict) and node.get("k") != "lambda":
                k = node.get("k")
                if k == "return" and isinstance(node.get("e"), dict):
                    rets.append(node["e"])
                elif k == "local":
                    locs[node["name"]] = node
                else:
                    todo.extend(reversed([v for v in node.values()
                                          if isinstance(v, (dict, list))]))
        routers = {n: None for n, loc in locs.items()  # a dict: insertion order
                   if _base_type(loc.get("type")) in ("RouterFunction", "var")}
        for n in routers:
            init = locs[n].get("init")
            if isinstance(init, dict) and not (init.get("k") == "name" and init.get("id") == n):
                self._check_returned(init, locs, routers)
        for e in rets:
            self._check_returned(e, locs, routers)

    def _check_returned(self, e: dict, locs: dict, routers: dict) -> None:
        k = e.get("k")
        if k == "lit" and e.get("t") == "null":
            return  # registers nothing
        if k == "call":
            if not self._hits(e) and not self._structural(e):
                self._placeholder(e, e.get("name") or _UNRESOLVED)
        elif k == "cond":
            for branch in (e.get("a"), e.get("b")):
                if isinstance(branch, dict):
                    self._check_returned(branch, locs, routers)
        elif k == "name" and e.get("id") in routers:
            return  # a router-typed local: its initializer is checked on its own
        else:
            ref = e.get("id") if k == "name" else e.get("name") if k == "field" else None
            self._placeholder(e, ref or _UNRESOLVED)

    def _placeholder(self, at: dict, ref: str) -> None:
        line = at.get("line", self.m.line)
        route = Route(
            path=_UNRESOLVED, methods=list(_HTTP), handler_name=ref, file=self.f.path,
            line=line, raw_snippet=f"nest(...) {ref}", source_start_line=line,
            source_end_line=line,
            meta={"kind": "webflux", "api_surface": True, "handler": (None, ref, None),
                  "partial": self.partial, "produces": [], "consumes": [],
                  "path_unresolved": True, "methods_unresolved": True})
        self.cur.append(route)

    # -- predicates --------------------------------------------------------

    def _paths(self, e) -> list[str | None]:
        got = self.index.string_values(e, self.f, self.t, self.m) if isinstance(e, dict) else None
        return list(dict.fromkeys(got)) if got else [None]

    def _pred(self, e) -> list[tuple[str | None, str | None]]:
        """Alternatives (verb or None, path or None when unresolved; "" = no path constraint)."""
        if not isinstance(e, dict) or e.get("k") != "call":
            return [(None, p) for p in self._paths(e)]
        name, obj, args = e.get("name"), e.get("obj"), e.get("args") or []
        if name in _FN_VERBS:
            return [(name, p) for p in (self._paths(args[0]) if args else [""])]
        if name == "path":
            return [(None, p) for p in (self._paths(args[0]) if args else [None])]
        if name == "method":
            verbs = [_short(d).upper() for d in (_dotted(a) for a in args) if d]
            return [(v if v in _KNOWN_VERBS else None, "") for v in verbs] or [(None, "")]
        if name in ("and", "or") and obj is not None and len(args) == 1:
            left, right = self._pred(obj), self._pred(args[0])
            if name == "or":
                return left + right
            return [(a[0] or b[0],
                     None if a[1] is None or b[1] is None else (b[1] if a[1] == "" else a[1]))
                    for a in left for b in right]
        if name in _FN_IGNORED:
            if obj is None or _qualified_predicates(obj):
                return [(None, "")]
            return self._pred(obj)
        return [(None, None)]  # negate() and unknown predicates constrain the path unknowably

    # -- registration --------------------------------------------------------

    def _handler(self, e):
        """(owner, method) the handler expression names, or None."""
        if not isinstance(e, dict):
            return None
        if e.get("k") == "lambda":
            m = next((x for x in self.t.methods if x.name == e.get("method")), None)
            return (self.t, m) if m is not None else None
        if e.get("k") != "mref":
            return None
        obj = e.get("obj") or ({"k": "name", "id": e["type"]} if e.get("type") else None)
        if obj is None:
            return None
        for n in (1, 0, 2):
            call = {"k": "call", "obj": obj, "name": e["name"], "args": [{"k": "unknown"}] * n}
            hit = self.index.resolve_call(self.f, self.t, self.m, call)
            if hit:
                return hit[0]
        return None

    def _register(self, alts: list[tuple], pred, handler, verb: str | None) -> None:
        got = self._handler(handler)
        hline = handler.get("line", self.m.line) if isinstance(handler, dict) else self.m.line
        if got is not None:
            owner, hm = got
            file, line = self.index.file_of(owner).path, hm.line
            start, end = min(hm.start_line, hm.line), hm.end_line
            name = hm.name
            meta_handler = (owner.qualified, hm.name, len(hm.params))
            partial = self.partial or hm.partial
        else:
            file, line, start, end = self.f.path, hline, hline, hline
            name = handler["name"] if isinstance(handler, dict) and handler.get("k") in ("mref", "call") \
                else self.m.name
            meta_handler = (None, name, None)
            partial = self.partial
        preds = self._pred(pred) if pred is not None else [(None, "")]
        for a in alts:
            for pverb, p in preds:
                v = verb or pverb
                sec_path = None
                if p is None or None in a:
                    path, unresolved = _UNRESOLVED, True
                else:
                    segs = [*self.cfg_prefix, *a, p]
                    unresolved = self.helper._has_placeholder(segs)
                    path = join_path_segments(*segs)
                    sec_path = join_path_segments(*segs[len(self.cfg_prefix):])
                route = Route(
                    path=path, methods=[v] if v else list(_HTTP), handler_name=name,
                    file=file, line=line, raw_snippet=f"{v or 'route'}(...) {name}",
                    source_start_line=start, source_end_line=end,
                    meta={"kind": "webflux", "api_surface": True, "handler": meta_handler,
                          "partial": bool(partial), "produces": [], "consumes": []})
                if sec_path is not None:
                    route.meta["security_path"] = sec_path
                if unresolved:
                    route.meta["path_unresolved"] = True
                self.cur.append(route)
