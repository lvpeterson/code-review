"""The sinks of markup: outputs of a template, the Rails helpers that write raw or take an address, `on*` options;
and the forms that are no sink (a form's `select`, a record as a link, the current page as a target)."""
from __future__ import annotations

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.records import class_of, holds_structure, is_record, is_relation, scalar_reader
from languages.ruby.engine.sink_reading import _is_call, _root
from languages.ruby.engine.taint_expr import mentioned
from languages.ruby.engine.taint_values import CLEAN, Value, rows_of
from languages.ruby.engine.view_html import _DATA_SCRIPT, Js

_EVENTS = frozenset(
    "onabort onafterprint onanimationend onanimationiteration onanimationstart onauxclick onbeforeinput "
    "onbeforeunload onblur oncancel oncanplay onchange onclick onclose oncontextmenu oncopy oncut ondblclick ondrag "
    "ondragend ondragenter ondragleave ondragover ondragstart ondrop onended onerror onfocus onfocusin onfocusout "
    "onhashchange oninput oninvalid onkeydown onkeypress onkeyup onload onmousedown onmouseenter onmouseleave "
    "onmousemove onmouseout onmouseover onmouseup onpaste onpause onplay onpointerdown onpointerenter onpointerleave "
    "onpointermove onpointerup onreset onresize onscroll onsearch onselect onsubmit ontoggle ontouchcancel ontouchend "
    "ontouchmove ontouchstart ontransitionend onunload onwheel".split())
_TAG_HELPERS = frozenset("link_to link_to_if link_to_unless button_to mail_to content_tag tag submit button label "
                         "check_box radio_button select collection_select text_area".split())
_TAG_SUFFIXES = ("_field", "_field_tag", "_tag", "_button", "_box", "_select", "_area")
_NESTED = ("html", "form", "html_options")
_REQUEST_ROOTS = frozenset("params request cookies session".split())
_OPTION_BUILDERS = frozenset("options_for_select options_from_collection_for_select grouped_options_for_select "
                             "option_groups_from_collection_for_select time_zone_options_for_select".split())


def _stored_only(v: Value) -> bool:
    return all(o.kind == "stored" for o in v.flows)


def _reader(e: Expr) -> bool:
    """`x.name`: a call with a receiver and nothing else, not read from the request."""
    if e.kind != "call" or e.receiver is None or e.args or e.kwargs or e.block is not None or e.block_pass is not None:
        return False
    root = _root(e)
    return not (root.kind == "call" and root.name in _REQUEST_ROOTS)


def _script_body(e: Expr, bare: bool) -> int | None:
    """Which argument of a call is the content of a script element, None when it is none."""
    if bare and e.name == "javascript_tag":
        return 0
    if bare and e.name == "content_tag" and e.args and e.args[0].kind in ("sym", "str") \
            and str(e.args[0].value).lstrip(":") == "script":
        return 1
    r = e.receiver
    return 0 if e.name == "script" and r is not None and r.kind == "call" and r.name == "tag" \
        and r.receiver is None else None


def script_place(e: Expr) -> str:
    """"jsbare" when what a script element is given holds a partial, or a `j` not proven inside a quoted string."""
    at = _script_body(e, e.receiver is None)
    if at is None or at >= len(e.args):
        return ""
    body, before = e.args[at], ""
    if body.kind == "call" and body.name == "render":
        return "jsbare"

    def escapes(x: Expr) -> int:
        return sum(y.kind == "call" and y.name in ("j", "escape_javascript") for y in mentioned([x]))

    todo, quoted = [body], 0
    while todo:
        part = todo.pop(0)
        if part.kind == "interp":
            todo[:0] = part.parts
        elif part.kind == "call" and part.name == "+" and part.receiver is not None:
            todo[:0] = [part.receiver, *part.args]
        elif part.kind == "str":
            before += str(part.value)
        elif escapes(part) and Js.of(before) == "script":
            quoted += escapes(part)
    return "jsbare" if escapes(body) > quoted else ""


class ViewSinks:
    """Mixed into the matcher of `sinks.py`."""

    def redefined_here(self, name: str) -> bool:
        from languages.ruby.engine.solver_resolve import get_resolver
        return bool(get_resolver(self.ctx.project).by_name(name))

    def known_class(self, e: Expr) -> str | None:
        """The class of `x` in `x.name`, when it is known."""
        return class_of(self.ctx.project, self.ctx.peek(e.receiver))

    def not_a_hash(self, e: Expr, v: Value) -> bool:
        """A positional argument of a route helper that cannot carry `host:`."""
        if e.kind in ("str", "interp", "int", "float", "sym", "nil", "true", "false"):
            return True
        if e.kind == "call" and e.name in ("to_s", "to_i") and e.receiver is not None and not e.args \
                and e.block is None:
            return True
        if not _reader(e):
            return False
        cls = self.known_class(e)
        if cls is None and not _stored_only(v):
            return False        # what an object made of the request answers is not known
        return self.a_record(e, v) or scalar_reader(self.ctx.project, cls, e.name)

    def records_of(self, e: Expr, v: Value) -> bool:
        """`@user.keys`: rows, or the `has_many` of a known class."""
        return rows_of(v) is not None or _reader(e) and is_relation(self.ctx.project, self.known_class(e), e.name)

    def a_record(self, e: Expr, v: Value) -> bool:
        """`ban.banned_by`: a `belongs_to` or `has_one`, so a link to it is a page of the app."""
        return _reader(e) and is_record(self.ctx.project, self.known_class(e), e.name, _stored_only(v))

    def own_address(self, e: Expr) -> bool:
        """`c ? a_path(x) : b_url(y)`: whichever it is, a route of the app."""
        if e.kind == "other" and e.value == "conditional" and len(e.args) == 3:
            return all(a.kind == "nil" or self.own_address(a) for a in e.args[1:])
        return e.kind == "call" and (e.name.endswith(("_path", "_url")) or e.name == "url_for") \
            and self.route_helper(e) and self.route_url_is_safe(e) and not self.loose_options(e)

    def only_json(self, e: Expr) -> bool:
        """Every inserted part is `to_json`, which escapes what would end the script."""
        from languages.ruby.engine.sinks import json_unescaped
        parts = [e] if e.kind != "interp" else [p for p in e.parts if p.kind != "str"]
        return bool(parts) and all(_is_call(p, "to_json") or _is_call(p, "html_safe") and _is_call(p.receiver, "to_json")
                                   for p in parts) and not json_unescaped(self.ctx.project)

    def structured_column(self, e: Expr) -> bool:
        """`x.meta` of a column that holds a Hash or a list."""
        return _reader(e) and holds_structure(self.ctx.project, self.known_class(e), e.name)

    def script_text(self) -> None:
        """Text handed to a script element as its content: HTML escaping, if any, does not protect there."""
        e = self.call
        at = _script_body(e, self.bare)
        if at is None:
            return
        body, v = self.arg(at)
        kind = self.option("type")[0]
        if body is not None and body.kind != "hash" and not self.only_json(body) \
                and not (kind is not None and kind.kind == "str" and _DATA_SCRIPT.search(str(kind.value))):
            self.add("script", v, self.name, True, "text written into a script element")

    def current_page(self, e: Expr) -> bool:
        """`{controller: .., action: ..}.merge(..)`: no address of its own, unless a host may be merged in."""
        if not (e.kind == "call" and e.name == "merge" and e.receiver is not None and e.receiver.kind == "hash"):
            return False

        def hostless(x: Expr) -> bool:
            return x.kind == "hash" and not x.dyn_keys and not set(x.kwargs) & set(self._HOST_KEYS)

        def quiet(x: Expr) -> bool:
            if x.kind == "hash":
                return hostless(x)
            v = self.ctx.peek(x)
            return v is not None and _stored_only(v)

        return hostless(e.receiver) and bool({"controller", "action"} & set(e.receiver.kwargs)) \
            and all(quiet(a) for a in e.args) and not e.kwargs.keys() & set(self._HOST_KEYS) and not e.dyn_keys

    def form_select(self) -> bool:
        """`f.select :role, choices`: a field of a form, where the receiver is no model or relation."""
        call = self.call
        r = call.receiver
        if len(call.args) < 2 or call.args[0].kind not in ("sym", "str") or r is None \
                or self.recv.tag in ("record", "relation") or rows_of(self.recv) is not None or self.model_receiver():
            return False
        choices = call.args[1]
        if choices.kind == "call" and choices.receiver is None and choices.name in _OPTION_BUILDERS:
            return True
        if self.ctx.framework != "view":
            return False
        if choices.kind == "array":
            return True
        written = str(r.value) if r.kind == "lvar" else r.name if r.kind == "call" and r.receiver is None else ""
        return written in ("f", "form") or written.endswith(("_form", "_fields")) or written in self.ctx.form_fields

    # -- outputs of a template ---------------------------------------------------------------------------------------
    def view(self) -> None:
        """An output of a template: what HTML escaping (`<%=`) or nothing at all (`<%==`) leaves dangerous there."""
        from languages.ruby.engine.sinks import json_unescaped
        if self.name not in ("__rb_out", "__rb_raw") or not self.bare or len(self.call.args) != 2:
            return
        where = str(self.call.args[0].value)
        e, v = self.arg(1)
        if self.name == "__rb_raw":
            erb = self.call.kwargs.get("erb")       # Sinatra's `<%=`; its value: why that it is raw is not certain
            why = str(erb.value) if erb is not None else ""
            as_json = _is_call(e, "to_json") and not json_unescaped(self.ctx.project)
            self.add("html", v, "<%==" if erb is None else "<%=", as_json or bool(why),
                     "to_json escapes HTML characters by default" if as_json else why)
            return
        if where in ("script", "jsbare"):
            self.add("script", v, "output in a script", True, "HTML escaping does not make a value safe in a script")
        if where in ("url", "urlmaybe", "url_unquoted") and v.tag not in ("record", "relation", "hash", "array"):
            self.address(e, v, "a link attribute",
                         "it may not be what the address begins with" if where == "urlmaybe" else "")
        if where in ("unquoted", "url_unquoted", "srcdoc", "datapage"):
            label, why = {"srcdoc": ("srcdoc", "the value is read as a page again"),
                          "datapage": ("a data: page", "the value is read as a page again")}.get(
                where, ("an unquoted attribute or tag", "HTML escaping leaves spaces and `=`"))
            self.add("unquoted", v, label, True, why)

    # -- helpers that take an address --------------------------------------------------------------------------------
    def page_url(self) -> None:
        name, call = self.name, self.call
        tag_a = self.text(call.receiver) == "tag"
        if tag_a or self.bare and name == "content_tag":
            for key in ("href", "action", "formaction", *(("src",) if self.tag_name() == "iframe" else ())):
                self.target(*self.option(key), f"{key}: of a tag")
        if not self.bare:
            return
        if name in ("link_to", "button_to"):
            self.target(*self.arg(0 if call.block is not None else 1), name)
        elif name in ("link_to_if", "link_to_unless"):
            self.target(*self.arg(2), name)
        elif name in ("image_tag", "iframe", "iframe_tag"):
            if name != "image_tag" or self.redefined_here(name):    # a browser runs no script as an image
                self.target(*self.arg(0), name)
        elif name in ("form_with", "form_for"):
            self.target(*self.option("url"), f"{name} url:", "a form action")
        elif name == "form_tag":
            self.target(*self.arg(0), name, "a form action")

    def target(self, e: Expr | None, v: Value, label: str, doubt: str = "") -> None:
        if e is None or e.kind in ("hash", "sym", "array") or v.tag in ("record", "relation", "hash", "array"):
            return
        self.address(e, v, label, doubt)

    def tag_name(self) -> str:
        if self.name != "content_tag":
            return self.name
        e, _ = self.arg(0)
        return str(e.value).lstrip(":") if e is not None and e.kind in ("sym", "str") else ""

    def option(self, key: str) -> tuple[Expr | None, Value]:
        """An option of a helper call, written bare or inside a hash argument."""
        if key in self.call.kwargs:
            return self.kw(key)
        for e, v in zip(self.call.args, self.args):
            if e.kind == "hash" and key in e.kwargs:
                return e.kwargs[key], v.fields.get(key, CLEAN)
        return None, CLEAN

    # -- helpers that write raw, and `on*` options -------------------------------------------------------------------
    def writers(self) -> None:
        name, call = self.name, self.call
        if name in ("try", "try!") and call.receiver is not None and len(call.args) == 1 \
                and call.args[0].kind in ("sym", "str") and str(call.args[0].value).lstrip(":") == "html_safe":
            self.add("html", self.recv, "try(:html_safe)")
        elif self.bare and name in ("truncate", "simple_format"):
            key = "escape" if name == "truncate" else "sanitize"
            flag = self.option(key)[0]
            if flag is not None and flag.kind == "false":
                self.add("html", self.arg(0)[1], f"{name} {key}: false")
        self.handlers()

    def handlers(self) -> None:
        name, r = self.name, self.call.receiver
        if not (name in _TAG_HELPERS or name.endswith(_TAG_SUFFIXES) or self.text(r) == "tag"):
            return
        options = [(k, self.kwargs.get(k, CLEAN), x) for k, x in self.call.kwargs.items()]
        for e, v in zip(self.call.args, self.args):
            if e.kind == "hash":
                options += [(k, v.fields.get(k, CLEAN), x) for k, x in e.kwargs.items()]
        for key, v, x in list(options):
            if key in _NESTED and x.kind == "hash":
                options += [(k, v.fields.get(k, CLEAN), y) for k, y in x.kwargs.items()]
        for key, v, _ in options:
            if key.lower() in _EVENTS:
                self.add("script", v, f"{key}:", True, "an event handler runs the text as script")
