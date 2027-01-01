"""RB-XSS-003: `html_safe`, `raw` and `<%==` on something that is no literal, where no request data was followed to it.

Read from the text of the code and of every page template, reached or not: what is safe by its own form (literals,
translations of a written key, Rails' HTML builders, escaped JSON, an asset read from a literal path) is skipped."""
from __future__ import annotations

import re

from core.models import Finding
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.guards import _constant
from languages.ruby.engine.ir import Expr, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.sinks import json_unescaped
from languages.ruby.engine.taint import Frame
from languages.ruby.engine.view_lookup import is_page
from languages.ruby.engine.views import NOT_MODELLED, load_template, templates

MANY = 50
MAX_DEPTH = 12
_HELPERS = frozenset(
    "content_tag tag link_to link_to_if link_to_unless mail_to button_to safe_join sanitize simple_format button_tag "
    "image_tag render capture content_for content_for? stylesheet_link_tag javascript_include_tag csrf_meta_tags "
    "csp_meta_tag submit_tag hidden_field_tag check_box_tag label_tag options_for_select "
    "options_from_collection_for_select h html_escape escape_once escapeHTML".split())
_SAFE_RECEIVERS = frozenset({"helpers", "view_context", "ApplicationController.helpers",
                             "ActionController::Base.helpers", "ERB::Util", "CGI"})
_KEEPS = frozenset("freeze strip lstrip rstrip squish squeeze chomp html_safe to_s to_str upcase downcase capitalize "
                   "titleize humanize join strip_heredoc indent + << * concat % format sprintf first last".split())
_NUMBERS = frozenset("to_i to_f count size length".split())
_ARITHMETIC = frozenset({"+", "-", "/"})
_LOOKUPS = frozenset({"[]", "fetch", "dig", "sample"})
_ASSET = re.compile(r"\.(svg|css|js|txt|html)$", re.I)
_ATTRIBUTE = frozenset({"attr", "unquoted", "url", "urlmaybe", "url_unquoted", "srcdoc"})
_MAPS = frozenset({"map", "collect", "flat_map"})
_CONSTANT = Expr("str", 0, value="")        # what a block parameter holds when a literal constant is mapped


def _text(e: Expr | None) -> str:
    if e is None:
        return ""
    if e.kind == "const":
        return str(e.value).lstrip(":")
    if e.kind == "call":
        head = _text(e.receiver)
        return f"{head}.{e.name}" if head else e.name
    return ""


def _from_constant(values: list | None) -> bool:
    return bool(values) and len(values) == 1 and values[0] is _CONSTANT


def _literals(e: Expr, depth: int = 0) -> bool:
    if depth > 4:
        return False
    if e.kind == "call" and e.name == "freeze" and e.receiver is not None:
        return _literals(e.receiver, depth)
    if e.kind in ("str", "sym", "int", "float", "nil", "true", "false"):
        return True
    inside = e.args if e.kind == "array" or e.kind == "other" and e.value == "range" else \
        [*kw_exprs(e)] if e.kind == "hash" else None
    return inside is not None and all(_literals(x, depth + 1) for x in inside)


class _Check:
    def __init__(self, project):
        self.project = project
        self.found: dict = {}               # (file, line) -> what was written
        self.escapes = not json_unescaped(project)

    # -- is it safe by its form --------------------------------------------------------------------------------------------
    def quiet(self, e: Expr | None, local: dict, where: str, depth: int = 0) -> bool:
        if e is None:
            return True
        if depth > MAX_DEPTH:
            return False
        k = e.kind

        def every(items) -> bool:
            return all(self.quiet(x, local, where, depth + 1) for x in items)

        if k in ("str", "sym", "int", "float", "nil", "true", "false"):
            return True
        if k in ("interp", "array"):
            return every(e.parts or e.args)
        if k == "hash":
            return every(kw_exprs(e))
        if k == "lvar":
            return self.assigned(str(e.value), local, where, depth)
        if k == "const":
            value = _constant(Frame(self.project, None, False, "", ""), str(e.value))
            return value is not None and self.quiet(value, {}, where, depth + 1)
        if k == "other":
            if e.value in ("conditional", "if", "unless"):
                return every(e.args[1:])
            if e.value == "if_modifier":
                return every(e.args[:1])
            return e.value == "yield"
        return k == "call" and self.call(e, local, where, depth, every)

    def assigned(self, name: str, local: dict, where: str, depth: int) -> bool:
        values = local.get(name)
        return bool(values) and all(v is not None and self.quiet(v, local, where, depth + 1) for v in values)

    def call(self, e: Expr, local: dict, where: str, depth: int, every) -> bool:
        name, r = e.name, e.receiver
        if name in _MAPS and r is not None and r.kind == "const" and e.block is not None and not e.args:
            return self.mapped(e, local, where, depth)
        if name in _LOOKUPS and r is not None and r.kind == "lvar" and _from_constant(local.get(str(r.value))):
            return True
        if r is None and not e.args and name in local:
            return self.assigned(name, local, where, depth)
        if name in ("&&", "||", "and", "or") and r is not None:
            return every([r, *e.args])
        if name in ("t", "translate") and (r is None or _text(r) == "I18n"):
            return bool(e.args) and e.args[0].kind in ("str", "sym") and every([*e.args[1:], *kw_exprs(e)])
        if name in ("to_json", "json_escape"):
            return self.escapes and where not in _ATTRIBUTE
        if name in _NUMBERS or name.endswith(("_path", "_url")):
            return True
        if name in _ARITHMETIC and r is not None and len(e.args) == 1 \
                and any(x.kind in ("int", "float") for x in (r, *e.args)):
            return True             # with a number on one side the result is a number, or the call raises
        if name == "strftime" and r is not None and len(e.args) == 1 and e.args[0].kind == "str":
            return True
        if name in _LOOKUPS and r is not None and r.kind == "const" and e.block is None and e.block_pass is None:
            return every([r, *(e.args[1:] if name == "fetch" else [])])     # what comes out is written in the code
        if name in _HELPERS and (r is None or _text(r) in _SAFE_RECEIVERS):
            flag = e.kwargs.get("escape") or e.kwargs.get("sanitize") or e.kwargs.get("escape_attributes")
            unescaped = flag is not None and flag.kind == "false" \
                or name == "content_tag" and len(e.args) > 3 and e.args[3].kind == "false" \
                or name == "simple_format" and any(a.kind == "hash" and a.kwargs.get("sanitize") is not None
                                                  for a in e.args)
            return not unescaped
        if r is not None and _text(r) == "tag":
            return "escape" not in e.kwargs
        if self.asset(e, local, where, depth):
            return True
        if name in _KEEPS:
            return every([x for x in (r,) if x is not None] + list(e.args))
        return False

    def mapped(self, e: Expr, local: dict, where: str, depth: int) -> bool:
        """`CONST.map { |k, v| "<b>#{k}</b>" }` over a constant that holds literals only."""
        value = _constant(Frame(self.project, None, False, "", ""), str(e.receiver.value))
        body = e.block.body
        if value is None or not _literals(value) or len(body) != 1 or body[0].kind != "expr":
            return False
        inner = {**local, **{p.lstrip("*&").rstrip(":"): [_CONSTANT] for p in e.block.params}}
        return self.quiet(body[0].expr, inner, where, depth + 1)

    def asset(self, e: Expr, local: dict, where: str, depth: int) -> bool:
        """A file of the project read from a written path."""
        while e.kind == "call" and e.name in ("to_s", "source", "html_safe", "strip") and e.receiver is not None:
            e = e.receiver
        if e.kind != "call" or e.receiver is None:
            return False
        source = _text(e.receiver)
        if not (source in ("File", "IO") and e.name in ("read", "binread")
                or e.name in ("[]", "find_asset") and source.startswith("Rails.application.assets")):
            return False

        def parts(x: Expr) -> list | None:
            if x.kind == "str":
                return [str(x.value)]
            if x.kind == "call" and x.name == "join" and _text(x.receiver) == "Rails.root":
                out = [parts(a) for a in x.args]
                return None if any(p is None for p in out) else [s for p in out for s in p]
            return None

        path = parts(e.args[0]) if len(e.args) == 1 else None
        return bool(path) and bool(_ASSET.search(path[-1]))

    # -- where it is written ------------------------------------------------------------------------------------------------
    def walk(self, stmts: list, file: str, local: dict | None = None) -> None:
        """Every unescaped output under `stmts`; `local` holds what each local variable is assigned."""
        local = dict(local or {})
        todo, calls = list(stmts), []
        while todo:
            x = todo.pop()
            if isinstance(x, Stmt):
                t = x.target
                if t is not None and x.kind in ("assign", "opassign"):
                    for one in (t.args if t.kind == "array" else [t]):
                        if one.kind == "lvar":
                            local.setdefault(str(one.value), []).append(x.expr if t.kind != "array" else None)
                todo += [y for y in (x.target, x.expr, x.cond) if y is not None]
                todo += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
                continue
            kids = [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *kw_exprs(x)) if y is not None]
            if x.kind == "call":
                if x.name in ("__rb_out", "__rb_raw") and x.receiver is None and len(x.args) == 2:
                    calls.append((x, str(x.args[0].value)))
                else:
                    calls.append((x, None))
            if x.block is not None:
                for p in x.block.params:
                    local.setdefault(p.lstrip("*&").rstrip(":"), []).append(None)
                todo += x.block.body
            todo += kids
        places: dict = {}           # id(call) -> the context of the output it is written in
        for x, where in calls:
            if where is None:
                continue
            todo = [x.args[1]]
            while todo:
                y = todo.pop()
                places[id(y)] = where
                todo += [z for z in (y.receiver, *y.args, *y.parts, *kw_exprs(y)) if z is not None]
        for x, where in calls:
            where = where or places.get(id(x), "")
            if x.name == "html_safe" and x.receiver is not None and not x.args:
                value = x.receiver
            elif x.name in ("try", "try!") and x.receiver is not None and len(x.args) == 1 \
                    and x.args[0].kind in ("sym", "str") and str(x.args[0].value).lstrip(":") == "html_safe":
                value = x.receiver
            elif x.name == "raw" and x.receiver is None and len(x.args) == 1:
                value = x.args[0]
            elif x.name == "__rb_raw" and x.receiver is None:
                value = x.args[1]
                if value.kind == "call" and value.name in ("raw", "html_safe"):
                    continue
            else:
                continue
            if not self.quiet(value, local, where):
                raw = "<%=" if "erb" in x.kwargs else "<%=="
                self.found.setdefault((file, x.line), raw if x.name == "__rb_raw" else x.name)

    def method(self, m) -> None:
        local = {p.lstrip("*&").rstrip(":"): [None] for p in m.params}
        self.walk(default_stmts(m) + m.body, m.file, local)

    def ruby(self) -> None:
        for rel in sorted(self.project.files):
            fir = self.project.files[rel]
            self.walk(fir.top, rel)
            for m in fir.top_methods:
                self.method(m)
            for c in fir.classes:
                self.walk(c.body + c.concern_included, rel)
                for m in c.methods + c.concern_class_methods:
                    self.method(m)

    def pattern(self, t) -> None:
        """Haml and Slim: the outputs that do not escape, read line by line."""
        for i, line in enumerate(t.text.split("\n"), 1):
            if line.lstrip().startswith(("-#", "/")):
                continue
            raw = re.match(r"^\s*(?:[%.#][\w:-]*)*(?:\{.*?\}|\(.*?\)|\[.*?\])?\s*(!==?|==)(.*)$", line)
            if raw:
                ir = parse_source(raw.group(2).strip(), t.file)
                if ir.errors or not all(s.expr is not None and self.quiet(s.expr, {}, "html") for s in ir.top):
                    self.found.setdefault((t.file, i), raw.group(1))
                continue
            if not re.search(r"\.html_safe\b|\braw[\s(]|[\w-]+!=(?![=\s])", line):
                continue
            code = re.sub(r"^[^=]*?(?:!=|=|-)\s*", "", line.strip(), count=1)
            ir = parse_source(code, t.file)
            if ir.errors or not ir.top:
                self.found.setdefault((t.file, i), "unescaped output")
                continue
            before = len(self.found)
            seen = _Check(self.project)
            seen.walk(ir.top, t.file)
            if seen.found or "!=" in line and len(self.found) == before \
                    and not all(s.expr is not None and self.quiet(s.expr, {}, "html") for s in ir.top):
                self.found.setdefault((t.file, i), "unescaped output")


def unproven_output(project, taken: set) -> list[Finding]:
    """`taken`: the (file, line) pairs that already have an XSS finding."""
    check = _Check(project)
    check.ruby()
    for folder in sorted(templates(project)):
        for f in templates(project)[folder]:
            t = load_template(project, f.rel)
            if t.engine == "erb" and is_page(t.fmt):
                check.walk(t.stmts, t.file)
            elif t.engine != "erb" and any(reason == NOT_MODELLED for _, reason in t.gaps):
                check.pattern(t)
    for t in list(project.cache.get("rb_sinatra_pages", {}).values()):
        check.walk(t.stmts, t.file)
    out = [rb_finding("RB-XSS-003", "medium", "Output is marked safe without being escaped",
                      f"`{what}` writes a value that is not a literal as HTML, and no request data was followed to it. "
                      "Check where the value comes from.", file, line, confidence="REVIEW")
           for (file, line), what in sorted(check.found.items()) if (file, line) not in taken]
    if len(out) > MANY:
        project.cache.setdefault("rb_notes", []).append(
            f"ruby: RB-XSS-003 (unescaped output of a value nothing was followed to) is reported {len(out)} times")
    return out
