"""Deployment descriptors: `WEB-INF/web.xml` and source `META-INF/web-fragment.xml`.

Read with expat, namespace-agnostic, keeping the source line of each element. A DOCTYPE with no
internal subset is removed before parsing and nothing is fetched; a document with an internal subset
or an entity declaration is not read at all."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.parsers import expat

from checks.javaengine.project import _BUILD_OUT, _is_test_path

FRAGMENT = "web-fragment.xml"
_PROLOG = re.compile(rb"\xef\xbb\xbf|\s+|<!--.*?-->|<\?.*?\?>", re.S)
_DOCTYPE = re.compile(rb"""<!DOCTYPE(?:"[^"]*"|'[^']*'|[^\[\]<>"'])*>""")   # no internal subset


@dataclass
class ServletDef:
    name: str
    cls: str | None
    jsp_file: str | None
    patterns: list[str]
    line: int


@dataclass
class FilterDef:
    name: str
    cls: str | None
    patterns: list[str]
    servlet_names: list[str]
    line: int
    request_patterns: list[str] = field(default_factory=list)   # url-patterns that see direct requests
    plain: bool = True                                          # no init-param


@dataclass
class Constraint:
    patterns: list[str]
    methods: list[str] | None
    omissions: list[str] | None
    roles: list[str] | None   # None: no auth-constraint; []: an empty one
    line: int


@dataclass
class WebXml:
    path: str
    module: str
    servlets: list[ServletDef] = field(default_factory=list)
    filters: list[FilterDef] = field(default_factory=list)
    constraints: list[Constraint] = field(default_factory=list)
    context_params: dict[str, str] = field(default_factory=dict)
    init_params: list[str] = field(default_factory=list)   # names set on any servlet or filter
    metadata_complete: bool = False   # also True when the value is not "true" or "false"
    deny_uncovered: bool = False
    absolute_ordering: bool = False
    has_login_config: bool = False
    parsed: bool = True
    reason: str = ""

    @property
    def fragment(self) -> bool:
        return self.path.rsplit("/", 1)[-1] == FRAGMENT


class _Refused(Exception):
    pass


@dataclass
class _El:
    name: str
    attrs: dict
    line: int
    kids: list = field(default_factory=list)
    text: str = ""

    def all(self, name: str) -> list["_El"]:
        return [k for k in self.kids if k.name == name]

    def texts(self, name: str) -> list[str]:
        return [k.text.strip() for k in self.all(name)]

    def one(self, name: str) -> str | None:
        found = self.texts(name)
        return found[0] if found else None


def _without_doctype(data: bytes) -> bytes:
    """`data` without a DOCTYPE that declares nothing itself, lines kept. With the declaration gone,
    an entity only the external DTD defines is an error instead of being dropped from a value."""
    at = 0
    while m := _PROLOG.match(data, at):
        at = m.end()
    m = _DOCTYPE.match(data, at)
    if m is None:
        return data
    return data[:at] + b"\n" * m[0].count(b"\n") + data[m.end():]


def _tree(data: bytes) -> _El:
    parser = expat.ParserCreate(namespace_separator="}")
    root = _El("", {}, 0)
    stack = [root]

    def refuse(*_args) -> None:
        raise _Refused("has a DTD or entity declaration, which is not expanded")

    def start(name, attrs) -> None:
        el = _El(name.rpartition("}")[2], attrs, parser.CurrentLineNumber)
        stack[-1].kids.append(el)
        stack.append(el)

    def chars(text) -> None:
        stack[-1].text += text

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda _: stack.pop()
    parser.CharacterDataHandler = chars
    parser.Parse(_without_doctype(data), True)
    return root.kids[0]


def _fill(w: WebXml, top: _El) -> None:
    complete = top.attrs.get("metadata-complete")
    w.metadata_complete = complete is not None and complete.strip() != "false"
    by_name: dict[str, ServletDef] = {}
    filters: dict[str, FilterDef] = {}
    for el in top.all("servlet"):
        name = el.one("servlet-name") or ""
        s = by_name[name] = ServletDef(name, el.one("servlet-class"), el.one("jsp-file"), [], el.line)
        w.servlets.append(s)
    for el in top.all("servlet-mapping"):
        name = el.one("servlet-name") or ""
        if name not in by_name:  # declared by an annotation, a fragment or the container
            by_name[name] = ServletDef(name, None, None, [], el.line)
            w.servlets.append(by_name[name])
        by_name[name].patterns += el.texts("url-pattern")
    for el in top.all("filter"):
        name = el.one("filter-name") or ""
        filters[name] = FilterDef(name, el.one("filter-class"), [], [], el.line,
                                  plain=not el.all("init-param"))
        w.filters.append(filters[name])
    for el in top.all("filter-mapping"):
        name = el.one("filter-name") or ""
        if name not in filters:
            filters[name] = FilterDef(name, None, [], [], el.line)
            w.filters.append(filters[name])
        filters[name].patterns += el.texts("url-pattern")
        filters[name].servlet_names += el.texts("servlet-name")
        if not el.all("dispatcher") or "REQUEST" in el.texts("dispatcher"):
            filters[name].request_patterns += el.texts("url-pattern")
    for el in top.all("security-constraint"):
        auth = el.all("auth-constraint")
        roles = [r for a in auth for r in a.texts("role-name")] if auth else None
        for res in el.all("web-resource-collection"):
            w.constraints.append(Constraint(res.texts("url-pattern"), res.texts("http-method") or None,
                                            res.texts("http-method-omission") or None,
                                            None if roles is None else list(roles), el.line))
    for el in top.all("servlet") + top.all("filter"):
        w.init_params += [p.one("param-name") or "" for p in el.all("init-param")]
    for el in top.all("context-param"):
        w.context_params[el.one("param-name") or ""] = el.one("param-value") or ""
    w.absolute_ordering = bool(top.all("absolute-ordering"))
    w.deny_uncovered = bool(top.all("deny-uncovered-http-methods"))
    w.has_login_config = bool(top.all("login-config"))


def _descriptor(rel: str) -> bool:
    parts = rel.split("/")
    return len(parts) >= 2 and (parts[-2:] == ["WEB-INF", "web.xml"] or parts[-2:] == ["META-INF", FRAGMENT])


def load(model) -> list[WebXml]:
    """Every descriptor outside build output and test roots, in path order; cached."""
    cached = model.cache.get("webxml")
    if cached is not None:
        return cached
    out: list[WebXml] = []
    for rel in sorted(model.all_files):
        if not _descriptor(rel):
            continue
        module = model.module_of(rel).dir
        inside = rel[len(module) + 1:] if module else rel
        if _is_test_path(inside) or ("/" in inside and inside.split("/", 1)[0] in _BUILD_OUT):
            continue
        w = WebXml(rel, module)
        try:
            _fill(w, _tree((model.root / rel).read_bytes()))
        except (_Refused, expat.ExpatError, OSError, ValueError, LookupError) as exc:
            w = WebXml(rel, module, parsed=False,
                       reason=str(exc) if isinstance(exc, _Refused) else f"could not be parsed: {exc}")
            model.notes.append(f"{rel}: {w.reason}; descriptor not read")
        out.append(w)
    model.cache["webxml"] = out
    return out
