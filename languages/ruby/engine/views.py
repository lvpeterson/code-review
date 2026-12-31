"""View templates: ERB to Ruby with the same line numbers, the template files of a project, and each parsed once.

`<%= e %>` becomes `__rb_out("<ctx>",(e))` and `<%== e %>` becomes `__rb_raw(..)`, where `<ctx>` says where in the
page the value lands (`view_html.py`). A tag that opens a block is left as it is written. A template that lands
inside a script or a tag (a partial, a `yield`, a `content_for` block) is read again from that place."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from core.fsutil import _SKIP_DIRS
from languages.ruby.engine.deps import read_text
from languages.ruby.engine.frontend import parse_source, without_comment
from languages.ruby.engine.project import RUBY_SKIP_DIRS
from languages.ruby.engine.taint_expr import mentioned
from languages.ruby.engine.view_html import Html

ENGINES = ("erb", "haml", "slim")
NOT_MODELLED = "template language not modelled"
# what an `.erb` file generates when it is a configuration or a generator's source, not a view
_NOT_PAGES = frozenset("rb yml yaml conf cnf cfg sh env ini service toml sql".split())
UNREADABLE = "view template could not be read"
BROKEN = "view template could not be parsed: what it does is partly unknown"

_TAG = re.compile(r"<%(?:(%)|(==|=|#|-)?(.*?)(-?)%>)", re.S)
_OPENS_BLOCK = re.compile(r"(?:\bdo|\{)\s*(?:\|[^|]*\|)?\s*$")
_OPENS = re.compile(r"^\s*(?:if|unless|case|while|until|for|begin)\b")
_CLOSES = re.compile(r"^\s*(?:end\b|\})")
_SCRIPT_BLOCK = re.compile(r"""\s*(?:javascript_tag\b|content_tag\s*\(?\s*[:"']script\b|tag\.script\b)""")
_CONTENT_BLOCK = re.compile(r"""\s*(?:content_for|provide)\s*\(?\s*[:"'](\w+)""")


def erb_to_ruby(text: str, fmt: str = "html", start: str = "",
                slots: dict | None = None) -> tuple[str, list[tuple[int, str]]]:
    """(Ruby with as many lines as `text`, [(line, what could not be read)]). `start`: the context the template lands
    in; `slots`: {name: context} of the places a `content_for` block is yielded to."""
    html = Html("js" if fmt == "js" else start)
    out: list[str] = []
    gaps: list[tuple[int, str]] = []
    blocks: list = []                   # the open blocks; for one with a context of its own, the reader around it
    at, line = 0, 1

    def literal(chunk: str) -> None:
        if fmt in ("html", "js"):
            html.feed(chunk)
        out.append("\n" * chunk.count("\n"))

    def opened(code: str) -> None:
        nonlocal html
        named = _CONTENT_BLOCK.match(code)
        if _SCRIPT_BLOCK.match(code):
            blocks.append(html)
            html = Html("jsbare")
        elif named:
            blocks.append(html)
            html = Html((slots or {}).get(named.group(1), ""))
        else:
            blocks.append(None)

    for m in _TAG.finditer(text):
        literal(text[at:m.start()])
        at = m.end()
        if m.group(1):                      # `<%%` is the text `<%`
            literal("<%")
            continue
        mark, body = m.group(2) or "", m.group(3)
        if mark == "#":
            out.append("\n" * m.group(0).count("\n"))
            continue
        lead = "\n" * text.count("\n", m.start(), m.start(3))
        code = without_comment(body)
        lost = "\n" * (body.count("\n") - code.count("\n"))
        out.append(lead)
        if mark in ("=", "==") and code.strip():
            if _OPENS_BLOCK.search(code):
                out.append(code + ";")
                opened(code)
            else:
                context = html.context() if fmt in ("html", "js") else "html"
                name = "__rb_raw" if mark == "==" else "__rb_out"
                out.append(f'{name}("{context}",({code}));')
                html.output()
        elif code.strip():
            out.append(code + ";")
            if html.state in ("dq", "sq", "unq", "before_value"):
                html.control = True
            if _CLOSES.match(code):
                saved = blocks.pop() if blocks else None
                html = saved or html
            elif _OPENS.match(code) or _OPENS_BLOCK.search(code):
                opened(code)
        out.append(lost)
    rest = text[at:]
    unclosed = re.search(r"<%(?!%)", rest)
    if unclosed:
        line = text.count("\n", 0, at + unclosed.start()) + 1
        gaps.append((line, "view template has an unclosed tag: what follows it is not read"))
    literal(rest)
    return "".join(out), gaps


# -- the files -----------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class File:
    rel: str
    folder: str         # the folder, "/"-separated
    stem: str           # the name up to its first dot
    fmt: str            # "html", "js", "json", "text" ...
    engine: str


@dataclass
class Template:
    file: str
    stmts: list
    engine: str
    fmt: str
    gaps: list = field(default_factory=list)     # [(line, reason)]
    broken: bool = False
    text: str = ""


def describe(rel: str) -> File:
    folder, _, name = rel.rpartition("/")
    stem, *rest = name.split(".")
    engine = rest[-1] if rest else ""
    fmt = rest[-2].split("+")[0] if len(rest) > 1 else "html"
    return File(rel, folder, stem, fmt, engine)


def templates(project) -> dict:
    """{folder: [File, ...]} of every view template under the root, listed once."""
    if "rb_template_index" not in project.cache:
        found: dict = {}
        root = str(project.root)
        for folder, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and d not in RUBY_SKIP_DIRS)
            rel = folder[len(root):].strip("\\/").replace("\\", "/")
            for n in sorted(names):
                if n.endswith((".erb", ".haml", ".slim")):
                    f = describe(f"{rel}/{n}" if rel else n)
                    if f.fmt in _NOT_PAGES or "generators" in f.folder.split("/"):
                        continue
                    found.setdefault(f.folder, []).append(f)
        project.cache["rb_template_index"] = found
    return project.cache["rb_template_index"]


def from_text(rel: str, text: str, engine: str = "erb", fmt: str = "html", start: str = "",
              slots: dict | None = None) -> Template:
    if engine != "erb":
        return Template(rel, [], engine, fmt, [(1, NOT_MODELLED)], text=text)
    code, gaps = erb_to_ruby(text, fmt, start, slots)
    ir = parse_source(code, rel)
    if ir.errors:
        gaps.append((ir.errors[0], BROKEN))
    return Template(rel, ir.top, engine, fmt, gaps, bool(gaps), text)


def load_template(project, rel: str, start: str = "") -> Template:
    """The template as it is read where it lands; `start` is "" for a page of its own or plain text."""
    base = _read(project, rel)
    slots = yield_places(project) if "content_for" in base.text or "provide" in base.text else {}
    if base.engine != "erb" or not (start or slots):
        return base
    cache = project.cache.setdefault("rb_templates_at", {})
    if (rel, start) not in cache:
        try:
            placed = from_text(rel, base.text, base.engine, base.fmt, start, slots)
            cache[rel, start] = base if placed.broken and not base.broken else placed
        except Exception:  # noqa: BLE001 -- the reading of the file alone stands, its gaps are recorded
            cache[rel, start] = base
    return cache[rel, start]


def _read(project, rel: str) -> Template:
    cache = project.cache.setdefault("rb_templates", {})
    if rel not in cache:
        f = describe(rel)
        text = read_text(project.root, rel)
        if text is None:
            cache[rel] = Template(rel, [], f.engine, f.fmt, [(1, UNREADABLE)], True)
        else:
            try:
                cache[rel] = from_text(rel, text, f.engine, f.fmt)
            except Exception as e:  # noqa: BLE001 -- one template lost is a gap, never silence
                cache[rel] = Template(rel, [], f.engine, f.fmt, [(1, f"{BROKEN} ({type(e).__name__})")], True, text)
        for line, reason in cache[rel].gaps:
            project.gap(rel, line, f"ruby taint: {reason}")
    return cache[rel]


# -- where a yield lands ---------------------------------------------------------------------------------------------------

_STRENGTH = ("jsbare", "script", "datapage", "srcdoc", "url_unquoted", "url", "urlmaybe", "unquoted", "attr")


def stronger(a: str, b: str) -> str:
    """Of two places something may land in, the one where more is dangerous."""
    return next((x for x in _STRENGTH if x in (a, b)), "")


def placed(stmts: list) -> list:
    """[(context, call)] of every call written inside an output that is not plain text."""
    out = []
    for x in mentioned(stmts):
        if x.kind == "call" and x.name in ("__rb_out", "__rb_raw") and x.receiver is None and len(x.args) == 2 \
                and x.args[0].value != "html":
            out += [(str(x.args[0].value), y) for y in mentioned([x.args[1]])]
    return out


def yields_of(stmts: list) -> dict:
    """{name, "" for a plain `yield`: the context it is written in}."""
    out: dict = {}
    for where, x in placed(stmts):
        if x.kind == "other" and x.value == "yield":
            args = [a for group in x.args for a in (group.args if group.kind == "other" else [group])]
        elif x.kind == "call" and x.name == "content_for" and x.receiver is None and len(x.args) == 1:
            args = x.args
        else:
            continue
        name = str(args[0].value).lstrip(":") if args and args[0].kind in ("sym", "str") else ""
        out[name] = stronger(where, out.get(name, ""))
    return out


def read_at(project, t: Template, where: str) -> Template:
    """`t` read again from where it lands; `t` itself for plain text."""
    if not where or t.engine != "erb" or not t.text:
        return t
    cache = project.cache.setdefault("rb_templates_read_at", {})
    if (t.file, t.text, where) not in cache:
        try:
            cache[t.file, t.text, where] = from_text(t.file, t.text, t.engine, t.fmt, where)
        except Exception:  # noqa: BLE001 -- the reading of the file alone stands, its gaps are recorded
            cache[t.file, t.text, where] = t
    return cache[t.file, t.text, where]


def deep_yields(project, t: Template, seen: frozenset = frozenset()) -> dict:
    """`yields_of` a template and of the partials it renders by a written name."""
    out = yields_of(t.stmts)
    places = {id(x): where for where, x in placed(t.stmts)}
    for x in mentioned(t.stmts):
        if x.kind != "call" or x.name != "render" or x.receiver is not None:
            continue
        named = x.args[0] if x.args else x.kwargs.get("partial")
        if named is None or named.kind != "str":
            continue
        folder, _, stem = str(named.value).rpartition("/")
        own = t.file.rpartition("/")[0]
        for at, files in templates(project).items():
            if at != own if not folder else not (at == folder or at.endswith("/" + folder)):
                continue
            for f in files:
                if f.stem == f"_{stem}" and f.rel not in seen and len(seen) < 4:
                    part = read_at(project, _read(project, f.rel), places.get(id(x), ""))
                    for name, where in deep_yields(project, part, seen | {f.rel}).items():
                        out[name] = stronger(where, out.get(name, ""))
    return out


def yield_places(project) -> dict:
    """{name: context} of the named yields of every template."""
    if "rb_yield_places" not in project.cache:
        found: dict = {}
        for folder in sorted(templates(project)):
            for f in templates(project)[folder]:
                for name, where in deep_yields(project, _read(project, f.rel)).items():
                    if name:
                        found[name] = stronger(where, found.get(name, ""))
        project.cache["rb_yield_places"] = found
    return project.cache["rb_yield_places"]
