"""What renders that is not followed: each kind the project uses is named in a note, with where it is first written."""
from __future__ import annotations

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint_expr import mentioned, text
from languages.ruby.engine.views import load_template, placed, templates

# outputs where HTML escaping is all that is needed
_ESCAPED_IS_ENOUGH = ("html", "attr")
_HELPER_OBJECTS = ("helpers", "view_context")


# the forms that stay silent, said once
SILENT = (". Also silent: the block form of `javascript_tag`, `helpers.javascript_tag`, `send(:helper)`, a helper calling "
          "`controller.back`, `x = render` printed in a script, a layout partial's yield in a script, `flash` through a "
          "variable or `link_to`, `on*` through simple_form or `**opts`, `src:` of script tags, a subclass overriding an "
          "association with text")


def _bodies(project):
    for rel in sorted(project.files):
        f = project.files[rel]
        yield rel, f.top
        for m in f.top_methods:
            yield rel, m.body
        for c in f.classes:
            yield rel, c.body + c.concern_included
            for m in c.methods + c.concern_class_methods:
                yield rel, m.body


def _renderer(x: Expr, in_template: bool) -> str:
    """The kind of a `render` with a receiver, "" when it is none that renders a view."""
    r = x.receiver
    if x.kind != "call" or x.name != "render" or r is None:
        return ""
    to = text(r)
    if r.kind == "const" and to.lstrip(":").endswith("Controller") or to.endswith("Controller.renderer"):
        return "ApplicationController.render"
    if to.split(".")[-1] in _HELPER_OBJECTS:
        return "helpers.render"
    return "a `.render` call in a template" if in_template else ""


def _flash_reads(stmts: list):
    """The outputs that write a flash value where escaping is not enough, or unescaped."""
    def flash(e) -> bool:
        return any(y.kind == "call" and y.name == "flash" and y.receiver is None for y in mentioned([e]))

    for where, x in placed(stmts):
        if where not in _ESCAPED_IS_ENOUGH and flash(x):
            yield x
    for x in mentioned(stmts):
        if x.kind == "call" and (x.name == "__rb_raw" or x.name == "raw" and x.receiver is None) and flash(x):
            yield x
        elif x.kind == "call" and x.name == "html_safe" and x.receiver is not None and flash(x.receiver):
            yield x


def not_followed(project) -> None:
    found: dict = {}                    # kind -> [(file, line)]

    def add(kind: str, file: str, line: int) -> None:
        found.setdefault(kind, []).append((file, line))

    for name in sorted(project.classes):
        if any(str(a).startswith("Phlex") for a in project.ancestors(name)) and project.classes[name].defs:
            add("Phlex views", project.classes[name].defs[0].file, 1)
    for rel, body in _bodies(project):
        for x in mentioned(body):
            if x.kind == "call" and x.name == "erb_template" and x.receiver is None:
                add("ViewComponent erb_template", rel, x.line)
            elif x.kind == "call" and x.name in ("content_for", "provide") and x.receiver is None and len(x.args) > 1:
                add("content_for written in Ruby code", rel, x.line)
            elif kind := _renderer(x, False):
                add(kind, rel, x.line)
    for folder in sorted(templates(project)):
        for f in templates(project)[folder]:
            t = load_template(project, f.rel)
            for x in mentioned(t.stmts):
                if kind := _renderer(x, True):
                    add(kind, t.file, x.line)
            for x in _flash_reads(t.stmts):
                add("flash values in a link, a script, an unquoted or an unescaped output", t.file, x.line)
    also = SILENT
    for kind, places in sorted(found.items()):
        file, line = min(places)
        project.cache.setdefault("rb_notes", []).append(
            f"ruby: {kind} is not followed into views ({len(places)} place(s), first at {file}:{line}){also}")
        also = ""
