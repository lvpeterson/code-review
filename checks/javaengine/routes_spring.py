"""Spring MVC / annotated WebFlux route discovery and Spring Data REST exports."""
from __future__ import annotations

import re
from dataclasses import dataclass

from core.fsutil import read_text_safe
from core.models import Route
from core.paths import join_path_segments

from checks.javaengine.ir import Annotation, FileIR, Method, TypeDecl, iter_types, overlaps

_VERBS = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT",
          "DeleteMapping": "DELETE", "PatchMapping": "PATCH"}
_MAPPINGS = set(_VERBS) | {"RequestMapping"}
_HTTP = ["GET", "POST", "PUT", "DELETE", "PATCH"]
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
_XML = re.compile(r"xml", re.IGNORECASE)


def discover(model) -> list[Route]:
    cached = model.cache.get("routes_spring")
    if cached is None:
        cached = model.cache["routes_spring"] = _Discovery(model).run()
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
class _Handler:
    owner: TypeDecl           # type declaring the handler method
    method: Method
    mapping: Annotation
    map_owner: TypeDecl       # type declaring the mapping annotation
    map_method: Method        # method carrying the mapping annotation
    inherited: Method | None  # supertype method the mapping was inherited from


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
                self._arts[key] = {d[1] for m in self.model.modules for d in m.dependencies}
            return self._arts[key]
        if module.dir not in self._arts:
            self._arts[module.dir] = {d[1] for d in module.dependencies}
        return self._arts[module.dir]

    def _kind(self, rel: str) -> str:
        arts = self._artifacts(rel)
        flux = {"spring-webflux", "spring-boot-starter-webflux"} & arts
        mvc = {"spring-webmvc", "spring-boot-starter-web"} & arts
        return "webflux" if flux and not mvc else "spring"

    def _prefix(self, rel: str, kind: str) -> list[str]:
        config = self.model.config_for(rel)
        key = "spring.webflux.base-path" if kind == "webflux" else "server.servlet.context-path"
        out = []
        cv = config.get(key)
        if cv is not None:
            out.append(cv.value)
        if kind != "webflux":  # the servlet path only exists under MVC
            cv = config.get("spring.mvc.servlet.path")
            if cv is not None:
                out.append(cv.value)
        return out

    # -- header / partial ---------------------------------------------------

    def _header_partial(self, t: TypeDecl) -> bool:
        """A syntax error in the type's annotation/header lines (first annotation to first member)."""
        f = self.index.file_of(t)
        if not f.error_regions:
            return False
        start = min([t.line] + [a.line for a in t.annotations])
        member_lines = ([m.start_line for m in t.methods if not m.synthetic]
                        + [fl.line for fl in t.fields] + [i.line for i in t.inner])
        end = (min(member_lines) - 1) if member_lines else t.end_line
        return overlaps(f.error_regions, start, max(start, end))

    # -- run -------------------------------------------------------------

    def run(self) -> list[Route]:
        routes: list[Route] = []
        for f in self.model.files:
            for t in iter_types(f):
                if t.kind == "class" and {"RestController", "Controller"} & self._names(self._type_pairs(t)):
                    routes.extend(self._controller(f, t))
        if self.model.has_artifact("spring-boot-starter-data-rest") or \
                self.model.has_artifact("spring-data-rest-webmvc"):
            for f in self.model.files:
                for t in iter_types(f):
                    if t.kind == "interface":
                        routes.extend(self._repository(f, t))
        return routes

    # -- controllers -----------------------------------------------------

    @staticmethod
    def _real(m: Method) -> bool:
        return not m.synthetic and not m.is_constructor and not m.name.startswith("lambda$")

    @staticmethod
    def _own_mapping(m: Method) -> Annotation | None:
        return next((a for a in m.annotations if _short(a.name) in _MAPPINGS), None)

    def _handlers(self, t: TypeDecl) -> list[_Handler]:
        out: list[_Handler] = []
        supers = self.index.supertypes(t)
        for m in t.methods:
            if not self._real(m):
                continue
            own = self._own_mapping(m)
            if own is not None:
                out.append(_Handler(t, m, own, t, m, None))
                continue
            for s in supers:  # nearest supertype method with the same name and arity
                hit = next((sm for sm in s.methods if self._real(sm) and sm.name == m.name
                            and len(sm.params) == len(m.params) and self._own_mapping(sm)), None)
                if hit is not None:
                    out.append(_Handler(t, m, self._own_mapping(hit), s, hit, hit))
                    break
        declared = {(m.name, len(m.params)) for m in t.methods if self._real(m)}
        for s in supers:  # concrete handlers inherited from a superclass and not overridden here
            if s.kind != "class":
                continue
            for sm in s.methods:
                key = (sm.name, len(sm.params))
                if self._real(sm) and sm.body is not None and key not in declared:
                    own = self._own_mapping(sm)
                    if own is not None:
                        declared.add(key)
                        out.append(_Handler(s, sm, own, s, sm, None))
        return out

    def _class_mapping(self, t: TypeDecl):
        for cand in [t, *self.index.supertypes(t)]:
            for a in cand.annotations:
                if _short(a.name) == "RequestMapping":
                    return a, cand
        return None, None

    def _paths(self, ann: Annotation, owner: TypeDecl, m: Method | None) -> list[str] | None:
        f = self.index.file_of(owner)
        vals: list[str] = []
        for k in ("value", "path"):
            if k in ann.args:
                got = self.index.string_values(ann.args[k], f, owner, m)
                if got is None:
                    return None
                vals.extend(got)
        return list(dict.fromkeys(vals)) or [""]

    @staticmethod
    def _verbs(ann: Annotation, class_ann: Annotation | None) -> list[str]:
        name = _short(ann.name)
        if name != "RequestMapping":
            return [_VERBS[name]]
        for a in (ann, class_ann):
            if a is None or "method" not in a.args:
                continue
            found = [_short(d).upper() for d in (_dotted(e) for e in _items(a.args["method"]))
                     if d and _short(d).upper() in _HTTP]
            if found:
                return list(dict.fromkeys(found))
        return list(_HTTP)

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
        class_names = self._names(self._type_pairs(t))
        for h in self._handlers(t):
            hf = self.index.file_of(h.owner)
            m = h.method
            mpaths = self._paths(h.mapping, h.map_owner, h.map_method)
            unresolved = class_paths is None or mpaths is None
            if unresolved:
                paths = [_UNRESOLVED]
            else:
                prefix = self._prefix(f.path, self._kind(f.path))
                paths = list(dict.fromkeys(
                    join_path_segments(*prefix, cp, mp) for cp in class_paths for mp in mpaths))
            mpairs = [(a, hf) for a in m.annotations]
            if h.inherited is not None:
                mpairs += [(a, self.index.file_of(h.map_owner)) for a in h.inherited.annotations]
            mnames = self._names(mpairs)
            params = self._params(m, h, hf)
            produces = self._media(h.mapping, "produces", h.map_owner, h.map_method)
            consumes = self._media(h.mapping, "consumes", h.map_owner, h.map_method)
            access = next((a for a in _ACCESS if a in mnames), None) or \
                next((a for a in _ACCESS if a in class_names), None)
            auth = list(dict.fromkeys(sorted(class_names & _AUTH) + sorted(mnames & _AUTH)))
            rtype = _base_type(m.return_type)
            api = ("RestController" in class_names or "ResponseBody" in class_names
                   or "ResponseBody" in mnames or rtype.startswith(_API_RETURNS))
            partial = m.partial or self._header_partial(t) or self._header_partial(h.owner)
            for p in paths:
                route = Route(
                    path=p, methods=self._verbs(h.mapping, class_ann), handler_name=m.name,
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
                if unresolved:
                    route.meta["path_unresolved"] = True
                out.append(route)
        return out

    def _params(self, m: Method, h: _Handler, hf: FileIR) -> list[dict]:
        out = []
        for i, p in enumerate(m.params):
            pairs = [(a, hf) for a in p.annotations]
            if h.inherited is not None and i < len(h.inherited.params):
                sf = self.index.file_of(h.map_owner)
                pairs += [(a, sf) for a in h.inherited.params[i].annotations]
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

    def _extends_texts(self, f: FileIR, t: TypeDecl) -> list[str]:
        """The interface's `extends` entries with their type arguments (the IR drops generics)."""
        try:
            text = read_text_safe(self.model.root / f.path)
            m = re.search(r"\binterface\s+" + re.escape(t.name) + r"\b[^{]*?\bextends\s+([^{]*)\{", text)
            if m:
                return _split_top(m.group(1))
        except Exception:
            pass
        return list(t.extends)

    def _repo_entity(self, t: TypeDecl, seen: set[int] | None = None) -> tuple[bool, str | None]:
        """(extends a Spring Data repository interface, entity simple name or None)."""
        seen = seen if seen is not None else set()
        if id(t) in seen:
            return False, None
        seen.add(id(t))
        f = self.index.file_of(t)
        is_repo, entity = False, None
        for n in self._extends_texts(f, t):
            args = _generic_args(n)
            if _base_type(n) in _REPOS:
                is_repo = True
                entity = entity or (_base_type(args[0]) if args else None)
                continue
            parent = self.index.resolve_type(n, f)
            if parent is not None:
                sub, ent = self._repo_entity(parent, seen)
                if sub:
                    is_repo = True
                    entity = entity or (_base_type(args[0]) if args else ent)
        return is_repo, entity or None

    def _repository(self, f: FileIR, t: TypeDecl) -> list[Route]:
        is_repo, entity = self._repo_entity(t)
        if not is_repo:
            return []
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
            seg = vals[0].strip("/") if vals else None
        elif entity:
            seg = entity[0].lower() + entity[1:] + "s"
        else:
            seg = None
        prefix = self._prefix(f.path, "spring")
        base = self.model.config_for(f.path).get("spring.data.rest.base-path")
        if base is not None:
            prefix.append(base.value)
        access = next((a for a in _ACCESS if a in names), None)
        auth = sorted(names & _AUTH)
        out = []
        for suffix, verbs in (("", ["GET", "POST"]), ("/{id}", ["GET", "PUT", "PATCH", "DELETE"])):
            path = join_path_segments(*prefix, seg + suffix) if seg else _UNRESOLVED
            route = Route(
                path=path, methods=list(verbs), handler_name=t.name, file=f.path, line=t.line,
                auth_decorators=list(auth), raw_snippet=f"{t.name} (Spring Data REST)",
                explicit_access=access, source_start_line=t.line, source_end_line=t.end_line,
                meta={"kind": "springdata", "api_surface": True,
                      "handler": (t.qualified, t.name, 0),
                      "partial": self._header_partial(t), "produces": [], "consumes": []})
            if not seg:
                route.meta["path_unresolved"] = True
            out.append(route)
        return out
