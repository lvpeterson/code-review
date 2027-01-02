"""Which argument of a call is dangerous, and how sure we are. A sink is reported only for a value that carries taint.

`review=False` (a firm finding) needs every step to be certain: the receiver is what the row is about, the value is a
string in the dangerous position, and no framework version or setting can make the call harmless."""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Callable

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.sinks_sql import SqlSinks, _is_model  # noqa: F401 -- re-exported
from languages.ruby.engine.sink_reading import (
    _bare, _const, _elements, _is_array, _is_call, _is_hash, _is_splat, _lit_str, _pieces, _prefix, _root,
    _suffixed,
)
from languages.ruby.engine.taint import live, mentioned
from languages.ruby.engine.taint_blocks import literal_keys
from languages.ruby.engine.taint_tables import HTTP_CALLS, HTTP_VERBS
from languages.ruby.engine.taint_values import CLEAN, SERVER_PREFIX, Value, join
from languages.ruby.engine.versions import version_at_least
from languages.ruby.engine.view_sinks import ViewSinks


@dataclass(frozen=True)
class SinkArg:
    kind: str
    value: Value
    label: str
    review: bool
    why: str = ""


@dataclass(frozen=True)
class SinkCtx:
    project: object
    cls: str | None
    framework: str
    text: Callable[[Expr | None], str]
    resolved: bool
    peek: Callable[[Expr], Value | None] = lambda e: None      # the value of an argument of a url helper
    form_fields: frozenset = frozenset()                        # the block parameters of form helpers


# the constants whose rows name a whole path: they match even a call that resolved to a project method
_LIBRARY = frozenset({"File", "IO", "Dir", "FileUtils", "Marshal", "YAML", "Psych", "Oj", "JSON", "ERB",
                      "Liquid::Template", "Haml::Engine", "Slim::Template", "Net::LDAP::Filter", "Open3", "Arel",
                      "Sequel", *HTTP_CALLS})


def json_unescaped(project) -> bool:
    """The app switches ActiveSupport's escaping of `<`, `>` and `&` in `to_json` off, for every environment."""
    if "rb_json_unescaped" not in project.cache:
        def off(stmts: list) -> bool:
            for s in stmts:
                t = s.target
                if s.kind == "assign" and t is not None and t.kind == "call" and t.name == "escape_html_entities_in_json" \
                        and s.expr is not None and s.expr.kind == "false":
                    return True
                if s.expr is not None and s.expr.kind == "call" and s.expr.name == "configure" \
                        and s.expr.block is not None and off(s.expr.block.body):
                    return True
            return False

        found = False
        for rel, fir in project.files.items():
            if rel.endswith("config/application.rb"):
                found = found or any(off(c.body) for c in fir.classes)
            if "config/initializers/" in rel or rel.endswith("config/application.rb"):
                found = found or off(fir.top)
        project.cache["rb_json_unescaped"] = found
    return project.cache["rb_json_unescaped"]


def _only_path(e: Expr) -> bool:
    """`only_path: true` among the call's own options."""
    options = dict(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            options.update(a.kwargs)
    flag = options.get("only_path")
    return flag is not None and flag.kind == "true"


def _new_object(e: Expr, v: Value) -> bool:
    """Provably an object made here: `Const.new(..)`, a local that holds exactly that, or `link_to`."""
    if e.kind == "call" and e.name == "link_to" and e.receiver is None:
        return True
    return v.tag == "new"


def _fixed_text(ctx: SinkCtx, e: Expr, v: Value) -> bool:
    """`t(".title_html")`, also through a project's own `t`: the translation of a written key, unless the request
    reaches what it gives."""
    from languages.ruby.engine.route_helpers import wraps_translation
    from languages.ruby.engine.solver_resolve import get_resolver
    r = e.receiver
    return e.kind == "call" and e.name in ("t", "translate") and (r is None or _const(r) == "I18n") \
        and bool(e.args) and all(a.kind in ("str", "sym") for a in e.args) and not e.kwargs and e.block is None \
        and not any(o.kind in ("source", "param") for o in v.flows) \
        and (r is not None or wraps_translation(get_resolver(ctx.project), e.name, ctx.cls))


class _Match(ViewSinks, SqlSinks):
    def __init__(self, call: Expr, recv: Value, args: list[Value], kwargs: dict[str, Value], ctx: SinkCtx,
                 keys: Value, block: Value):
        self.call, self.recv, self.args, self.kwargs, self.ctx = call, recv, args, kwargs, ctx
        self.keys, self.block = keys, block
        self.name, self.const, self.bare = call.name, _const(call.receiver), _bare(call)
        self.out: list[SinkArg] = []

    def add(self, kind: str, value: Value, label: str, review: bool = False, why: str = "") -> None:
        if not value.flows:
            return
        if self.const in _LIBRARY and self.ctx.project.resolve_const(self.const, []) is not None:
            review, why = True, why or f"{self.const} is also defined by the project"
        self.out.append(SinkArg(kind, value, label, review, why if review else ""))

    def arg(self, i: int) -> tuple[Expr | None, Value]:
        if i < len(self.args) and i < len(self.call.args):
            return self.call.args[i], self.args[i]
        return None, CLEAN

    def kw(self, name: str) -> tuple[Expr | None, Value]:
        return self.call.kwargs.get(name), self.kwargs.get(name, CLEAN)

    def text(self, e: Expr | None) -> str:
        return self.ctx.text(e) if e is not None else ""

    # -- commands ------------------------------------------------------------
    _SHELLS = frozenset("sh bash zsh dash ksh cmd cmd.exe powershell pwsh".split())
    _POSIX = frozenset("sh bash zsh dash ksh".split())
    _FLAGS = ("-c", "/c", "/C", "-Command")

    def cmd(self) -> None:
        name = self.name
        if self.const == "PTY" and name in ("spawn", "getpty"):
            self.add("cmd", self.arg(0)[1], f"PTY.{name}", True, "run on a pseudo terminal")
            return
        if not (name in ("system", "exec", "spawn") and (self.bare or self.const == "Process")
                or name == "`" or name == "popen" and self.const == "IO" or self.const == "Open3"):
            return
        items = list(zip(self.call.args, self.args))
        label = f"{self.const}.{name}" if self.const else ("backticks" if name == "`" else name)
        if self.const == "Open3" and name.startswith("pipeline"):
            for item in items:
                self.command([item], label)
            return
        if len(items) > 1 and _is_hash(*items[0]):
            items = items[1:]                       # environment variables
        if name == "popen" and len(items) > 1:
            items = items[:1]                       # the rest is the IO mode
        self.command(items, label)

    def command(self, items: list, label: str) -> None:
        if len(items) > 1 and _is_hash(*items[-1]):
            items = items[:-1]                      # options
        if len(items) == 1:
            e, v = items[0]
            if _is_splat(e):
                parts = _elements(None, v) if _is_array(None, v) else None
                if parts:
                    self.command(parts, label)
                else:
                    self.add("cmd", v, label, True, "splat argument")
                return
            if not _is_array(e, v):
                self.add("cmd", v, label)
                return
            items = _elements(e, v)
            if items is None:
                self.add("cmd", v, label, True, "the array's contents are not known")
                return
            if len(items) > 1 and _is_hash(*items[0]):
                items = items[1:]
        if not items:
            return
        e, program = items[0]
        if _is_splat(e) or _is_array(e, program):
            self.add("cmd", join(*(v for _, v in items)), label, True, "the program's arguments are not known")
            return
        self.add("cmd", program, label)
        written = _lit_str(e) or program.literal
        shell = re.split(r"[/\\]", written)[-1].lower() if written else None
        flag = next((i for i, (x, _) in enumerate(items[1:], 1) if _lit_str(x) in self._FLAGS), None)
        if flag is None:
            if shell in self._SHELLS:
                for x, v in items[1:]:
                    if _is_splat(x):
                        self.add("cmd", v, label, True, "splat argument to a shell")
            return
        if shell is not None and shell not in self._SHELLS:
            return
        script = items[flag + 1][1] if flag + 1 < len(items) else CLEAN
        for i, (x, v) in enumerate(items[flag + 1:]):
            if shell is None:
                self.add("cmd", v, label, True, "the program is not known and may be a shell")
            elif _is_splat(x):
                self.add("cmd", v, label, True, "splat argument to a shell")
            elif i and shell in self._POSIX and not script.flows:
                self.add("cmd", v, label, True, "a positional parameter of the script, run only if the script does")
            else:
                self.add("cmd", v, label)

    # -- code and templates --------------------------------------------------
    _SENDS = frozenset("send public_send __send__".split())
    _NAMED = frozenset("method const_get define_method".split())

    def code(self) -> None:
        name, call = self.name, self.call
        e, v = self.arg(0)
        if name == "eval":
            text = self.text(call.receiver)
            other = not self.bare and text != "binding"
            if not (other and re.search("redis", text, re.I)):
                self.add("code", v, "eval", other, "the receiver's eval may not run Ruby")
        elif name in ("instance_eval", "class_eval", "module_eval"):
            self.add("code", v, name)
        elif name in self._SENDS or name in self._NAMED:
            if _is_splat(e):
                self.add("code", v, name, True, "splat argument")
                return
            review, why = False, ""
            if e is not None and _suffixed(e):
                review, why = True, "literal text limits the names that can be reached"
            elif name in ("send", "__send__") and call.receiver is not None and re.search(
                    r"sock|\bws\b|channel|client|conn|udp|tcp|stream|queue|pipe", self.text(call.receiver), re.I):
                review, why = True, "the receiver may send data rather than call a method"
            elif name == "const_get" and call.receiver is not None and self.const not in ("Object", "Kernel"):
                review, why = True, "a lookup inside one module"
            elif name == "method" and len(call.args) != 1:
                return
            self.add("code", v, name, review, why)
        elif name in ("require", "load", "require_relative") and self.bare:
            self.add("code", v, name)
        elif name in ("constantize", "safe_constantize") and call.receiver is not None and not call.args:
            r = call.receiver                       # also `"#{x}Report".classify.constantize`
            review = _suffixed(r) or r.kind == "call" and r.receiver is not None and _suffixed(r.receiver)
            self.add("code", self.recv, name, review, "literal text limits the classes that can be named")

    def template(self) -> None:
        name, const = self.name, self.const
        if name == "render" and self.bare:
            self.add("template", self.kw("inline")[1], "render inline:")
        elif const == "ERB" and name == "new":
            self.add("template", self.arg(0)[1], "ERB.new")
        elif const == "Liquid::Template" and name == "parse":
            self.add("template", self.arg(0)[1], "Liquid::Template.parse", True, "Liquid limits what a template runs")
        elif const in ("Haml::Engine", "Slim::Template") and name == "new":
            self.add("template", self.arg(0)[1] if self.args else self.block, f"{const}.new")
        elif name in ("erb", "haml", "slim", "liquid") and self.bare and self.ctx.framework == "sinatra" \
:
            e, v = self.arg(0)
            if _is_call(e, "to_sym"):
                self.add("path", v, name, True, "the template is chosen by input")
            elif e is not None and e.kind != "sym":
                self.add("template", v, name, name == "liquid", "Liquid limits what a template runs")

    def ldap(self) -> None:
        if self.const == "Net::LDAP::Filter" and self.name == "construct":
            self.add("ldap", self.arg(0)[1], "Net::LDAP::Filter.construct")
        elif self.const == "Net::LDAP::Filter" and self.name in ("eq", "ne", "ge", "le"):     # these do not escape
            label = f"Net::LDAP::Filter.{self.name}"
            self.add("ldap", self.arg(0)[1], label, True, "the attribute name is chosen by input")
            self.add("ldap", self.arg(1)[1], label, True, "the value is not escaped: `*` acts as a wildcard")
        elif self.name == "search" and self.call.receiver is not None \
                and "ldap" in self.text(self.call.receiver).lower():
            e, v = self.kw("filter")
            if e is not None and not (e.kind == "call" and "Filter" in _const(e.receiver)):
                self.add("ldap", v, "search(filter:)")

    # -- files ---------------------------------------------------------------
    _FILE = frozenset("open read readlines write binread binwrite foreach new delete unlink rename chmod chown lchmod "
                      "lchown truncate symlink link readlink copy_stream".split())
    _IO = frozenset("read write open readlines foreach binread binwrite copy_stream".split())
    _DIR = frozenset("entries glob [] children each_child foreach mkdir rmdir delete unlink chdir open new "
                     "empty?".split())
    _FILEUTILS = frozenset("cp cp_r cp_lr mv rm rm_r rm_rf rm_f mkdir mkdir_p makedirs mkpath touch chmod chmod_R "
                           "chown chown_R ln ln_s ln_sf install copy move remove remove_dir remove_entry "
                           "remove_entry_secure remove_file rmtree rmdir copy_file copy_entry compare_file".split())
    _TWO = frozenset("rename symlink link copy_stream cp cp_r cp_lr mv ln ln_s ln_sf install copy move copy_file "
                     "copy_entry compare_file".split())
    _PATHNAME = frozenset("read write open readlines each_line binread binwrite delete unlink children entries "
                          "each_child mkdir mkpath rmtree rename glob foreach sysopen rmdir chmod chown "
                          "truncate".split())

    def file_arg(self, i: int, label: str) -> None:
        e, v = self.arg(i)
        if e is None:
            return
        if (e.kind == "call" and e.name in ("path", "tempfile") and not e.args and e.receiver is not None
                and e.receiver.kind == "call" and e.receiver.name in ("[]", "dig", "fetch", "require")
                and _root(e).name == "params"):
            return                                  # an upload's temporary file, named by the server
        renamed = any(x.kind == "call" and x.name == "original_filename" for x in mentioned([e]))
        self.add("path", v, label, renamed, "Rack strips the folders from an upload's name")

    def path(self) -> None:
        name, const, call = self.name, self.const, self.call
        kinds = {"File": self._FILE, "IO": self._IO, "Dir": self._DIR, "FileUtils": self._FILEUTILS}
        label = f"{const}.{name}"
        if name in kinds.get(const, ()):
            if const == "IO" and name in ("read", "readlines", "foreach", "binread"):
                self.pipe(label)
            if name in ("chmod", "lchmod", "chmod_R"):
                positions = range(1, len(call.args))
            elif name in ("chown", "lchown", "chown_R"):
                positions = range(2, len(call.args))
            elif name in self._TWO:
                positions = range(min(2, len(call.args)))
            else:
                positions = range(min(1, len(call.args)))
            for i in positions:
                self.file_arg(i, label)
        elif (const in ("YAML", "Psych") and name in ("load_file", "unsafe_load_file", "safe_load_file")
              or const == "Oj" and name == "load_file"):
            self.file_arg(0, label)
        elif const == "CSV" and name in ("foreach", "open", "read", "readlines"):
            self.add("path", self.arg(0)[1], label, True, "a file named by input")
        elif name == "open" and self.bare:
            self.pipe("open")
            self.file_arg(0, "open")
        elif name == "send_file" and self.bare:
            self.file_arg(0, "send_file")
        elif name == "render" and self.bare:
            self.render_path()
        elif name in self._PATHNAME and self.recv.tag == "pathname":
            self.add("path", self.recv, f"Pathname#{name}")

    def pipe(self, label: str) -> None:
        """`Kernel#open` and the `IO` readers run a command when the name starts with `|` (until Ruby 4)."""
        e, v = self.arg(0)
        if e is None or v.tag == "pathname" or version_at_least(self.ctx.project.versions.ruby, "4.0"):
            return
        prefix = _prefix(e, v)
        if prefix == SERVER_PREFIX:
            self.add("cmd", v, label, True, "runs a command only if the text before the input is empty")
        elif not prefix or prefix.startswith("|"):
            self.add("cmd", v, label)

    def render_path(self) -> None:
        chosen = "the template is chosen by input"
        self.add("path", self.kw("file")[1], "render file:")
        for key in ("template", "partial", "action"):
            self.add("path", self.kw(key)[1], f"render {key}:", True, chosen)
        e, v = self.arg(0)
        if e is not None and e.kind not in ("sym", "hash") and v.tag not in ("hash", "record", "relation") \
                and not _new_object(e, v) and not self.records_of(e, v):
            self.add("path", v, "render", True, chosen)

    # -- redirects -----------------------------------------------------------
    _SAFE_TARGET = re.compile(r"^(/[^/\\]|https?://[^/\\?#]+/)")
    _URL_PARTS = ("host", "domain", "subdomain", "protocol", "port", "only_path")
    _HOST_KEYS = ("host", "domain", "subdomain", "protocol")

    def location(self, e: Expr | None, v: Value, label: str) -> None:
        """A `Location` header set by hand: judged like a redirect target, never firm."""
        before = len(self.out)
        self.redirect_to(e, v, label)
        self.out[before:] = [replace(s, review=True, why="a Location header set by hand") for s in self.out[before:]]

    def route_helper(self, e: Expr) -> bool:
        """`url_for`, or an `x_path` / `x_url` that the route table certainly defines: bare or of the url helpers. Or a
        project method proven to return only those."""
        from languages.ruby.engine.route_helpers import only_routes
        from languages.ruby.engine.route_names import in_table, is_direct, is_route, resolved_by_block
        from languages.ruby.engine.solver_resolve import get_resolver
        r, resolver = e.receiver, get_resolver(self.ctx.project)
        if resolved_by_block(self.ctx.project, e):
            return False
        if r is not None and r.kind == "const":
            return self.built_of_routes(resolver, resolver.const(str(r.value), self.ctx.cls), e.name)
        if r is not None and r.kind != "self":
            to = self.text(r)
            if to.endswith(("url_helpers", "main_app")):
                return not is_direct(self.ctx.project, e.name)
            if to.endswith("request"):
                return True
            # `helpers.x` / `view_context.x` where the project writes an `x` of its own
            return to.endswith(("helpers", "view_context")) and not resolver.by_name(e.name) \
                and (e.name == "url_for" or is_route(resolver, e.name))
        cls = self.ctx.cls
        hit = resolver.lookup(cls, e.name, False, len(e.args)) if cls else None
        defs = [(m, cls) for m in hit[1]] if hit else [(m, c) for m, c, _ in resolver.bare(e.name, cls)]
        if not defs:
            if e.name == "url_for":
                return not (cls and resolver.defines(cls, e.name))
            return is_route(resolver, e.name)
        if in_table(self.ctx.project, e.name) or is_direct(self.ctx.project, e.name):
            return False            # a route and a method of the project: which one runs is not decided here
        return all(only_routes(resolver, m, c, self.route_url_is_safe) for m, c in defs)

    def built_of_routes(self, resolver, cls: str | None, name: str) -> bool:
        """`Links.title_path(x)` of a project module that has the url helpers and only calls them."""
        from languages.ruby.engine.route_helpers import module_helper, only_routes, url_module
        if not cls or not name.endswith(("_path", "_url")) or not url_module(resolver, cls):
            return False
        defs = module_helper(resolver, cls, name)
        return bool(defs) and all(only_routes(resolver, m, c, self.route_url_is_safe) for m, c in defs)

    def loose_options(self, e: Expr) -> bool:
        """`posts_url(opts)`, `url_for(record.url)`: an argument that may bring its own host."""
        if e.name.endswith("_path") or _only_path(e) or any(_is_call(x, "merge") and _only_path(x) for x in e.args):
            return False
        for a in e.args:
            v = None if a.kind == "hash" else self.ctx.peek(a)
            if v is None or v.tag in ("record", "relation") or not live(v) \
                    or e.name not in ("url_for", "polymorphic_url") and self.not_a_hash(a, v):
                continue
            if e.name != "url_for":
                key = a.kind == "call" and a.name in ("[]", "dig", "fetch", "require") and _root(a).name == "params"
                if key or v.tag == "attr" and not self.structured_column(a) or v.tag == "hash" and literal_keys(v) \
                        and not set(v.fields) & set(self._URL_PARTS):
                    continue
            return True
        return False

    def redirect(self) -> None:
        name = self.name
        if not self.bare:
            return
        if name == "__devise_redirect__":       # what a Devise path hook returns
            self.redirect_to(*self.arg(0), self.call.value)
            return
        if name == "__location__":
            self.location(*self.arg(0), "the Location header")
            return
        if name in ("head", "headers"):
            for key in ("location", "Location"):
                e, v = self.kw(key)
                if e is not None:
                    self.location(e, v, f"{name} {key}:")
            return
        if name in ("redirect_to", "redirect"):
            e, v = self.arg(0)
            if e is None:       # `redirect_to host: x, action: :y`
                for key in self._HOST_KEYS:
                    self.add("redirect", self.kw(key)[1], f"{name} {key}:", True, f"the {key} may come from input")
                return
        elif name == "redirect_back":
            e, v = self.kw("fallback_location")
        else:
            return
        self.redirect_to(e, v, name)

    def redirect_to(self, e: Expr | None, v: Value, label: str) -> None:
        if e is None or v.tag in ("record", "relation", "array"):
            return
        if e.kind in ("hash", "array", "sym") or v.tag == "hash" and e.kind != "call":
            key = next((k for k in self._HOST_KEYS if e.kind == "hash" and k in e.kwargs), None)
            if key:
                self.add("redirect", v, label, True, f"the {key} may come from input")
            return
        if _is_call(e, "merge") and _only_path(e) or self.current_page(e) or e.kind == "other" and self.own_address(e):
            return
        if e.kind == "call" and _root(e).name == "params" and (
                _is_call(e, "params") or e.name in ("merge", "permit", "permit!", "to_unsafe_h", "to_h", "except",
                                                    "slice")):
            self.add("redirect", v, label, True, "URL options taken from input; Rails refuses them unless permitted")
            return
        review, why = False, ""
        pieces = list(_pieces(e))
        first = pieces[0] if pieces else e
        if first.kind == "call" and (first.name.endswith(("_path", "_url")) or first.name == "url_for") \
                and self.route_helper(first):
            if not self.route_url_is_safe(first):
                self.add("redirect", v, label, *self.url_review())
                return
            if self.loose_options(first):
                self.add("redirect", v, label, True, "the options given to the url helper may name another host")
                return
            if len(pieces) == 1 or first.name.endswith("_url") \
                    or pieces[1].kind == "str" and str(pieces[1].value).startswith(("?", "#")):
                return
            review, why = True, "follows a route path that may be /"
        else:
            prefix = _prefix(e, v)
            if prefix == SERVER_PREFIX:
                review, why = True, "starts with a value of the server's"
            elif prefix and self._SAFE_TARGET.match(prefix):
                return
            elif e.kind == "call" and e.name == "path" and e.receiver is not None:
                review, why = True, "a path component"
        if not review:
            review, why = self.url_review()
        self.add("redirect", v, label, review, why)

    def url_review(self) -> tuple[bool, str]:
        """Rails 7 refuses a redirect to another host unless told otherwise."""
        if self.ctx.framework in ("sinatra", "grape"):
            return False, ""
        allow = self.call.kwargs.get("allow_other_host")
        if allow is not None:
            return (False, "") if allow.kind == "true" else (True, "allow_other_host is not true")
        versions = self.ctx.project.versions
        defaults = versions.load_defaults
        if defaults is not None and not version_at_least(defaults, "7.0"):
            return False, ""
        if defaults is None and version_at_least(versions.rails, "7.0") is False:
            return False, ""
        return True, "Rails 7 defaults refuse other hosts, or the Rails version is not known"

    def route_url_is_safe(self, e: Expr) -> bool:
        """A `*_path` / `*_url` / `url_for` call whose host and protocol cannot come from input."""
        if e.name.endswith("_path") or _only_path(e) or any(_is_call(a, "merge") and _only_path(a) for a in e.args):
            return True
        options = dict(e.kwargs)
        for a in e.args:
            if a.kind == "hash":
                options.update(a.kwargs)
        fixed = ("str", "sym", "true", "false", "nil", "const", "int")
        if any(k in options and options[k].kind not in fixed for k in self._URL_PARTS):
            return False
        if any(_is_splat(x, "hash_splat") or _is_splat(x) for x in [*options.values(), *e.args]):
            return False
        for a in e.args:
            if _is_call(a, "params") or a.kind == "call" and _root(a).name == "params" \
                    and (a.name in ("merge", "permit", "permit!", "to_unsafe_h", "to_h", "except", "slice")
                         or e.name == "url_for"):
                return False
        return True

    # -- outbound requests ---------------------------------------------------
    _ABSOLUTE = re.compile(r"^https?://[^/\\?#]+/")

    def ssrf(self) -> None:
        name, const, call = self.name, self.const, self.call
        if name in ("get", "post") and self.includes_httparty():
            e, v = self.arg(0)
            if e is not None:
                self.add("ssrf", v, f"HTTParty {name}", True, "a request of a class with its own base URL")
            return
        if name == "open" and call.receiver is not None and (
                _is_call(call.receiver, "parse", "URI") or _is_call(call.receiver, "URI")):
            self.url(call.receiver, self.recv, "URI#open")
            return
        if name in HTTP_CALLS.get(const, ()):
            label = f"{const}.{name}"
            for key in ("url", "base_uri"):
                e, v = self.kw(key)
                if e is not None:
                    self.url(e, v, f"{label} {key}:")
            e, v = self.arg(0)
            if e is not None and not _is_hash(e, v):
                self.url(e, v, label)
            return
        if name == "base_uri" and call.receiver is None:
            self.add("ssrf", self.arg(0)[1], name, True, "base URI of an HTTP client")
        elif name in HTTP_VERBS and call.receiver is not None and (
                self.recv.tag == "http_client" or _const(_root(call.receiver)) in ("HTTP", "Faraday")):
            e, v = self.arg(0)
            if e is not None and not _is_hash(e, v):
                self.add("ssrf", v, name, True, "a request of an HTTP client with its own base URL")

    def includes_httparty(self) -> bool:
        r = self.call.receiver
        cls = self.ctx.cls if r is None or r.kind == "self" else \
            self.ctx.project.resolve_const(self.const, [self.ctx.cls] if self.ctx.cls else []) if self.const else None
        return bool(cls) and "HTTParty" in self.ctx.project.ancestors(cls)

    def url(self, e: Expr, v: Value, label: str) -> None:
        while e.kind == "call" and (e.name in ("parse", "encode", "escape") and _const(e.receiver) == "URI"
                                    or e.name == "URI" and e.receiver is None) and len(e.args) == 1:
            e = e.args[0]
        prefix = _prefix(e, v)
        if prefix == SERVER_PREFIX:
            self.add("ssrf", v, label, True, "starts with a value of the server's")
        elif prefix and self._ABSOLUTE.match(prefix):
            self.add("ssrf", v, label, True, "the host is fixed")
        else:
            self.add("ssrf", v, label)

    # -- deserialization -----------------------------------------------------
    _OJ_SAFE = ("strict", "null", "compat", "json", "rails", "wab")

    def deser(self) -> None:
        name, const = self.name, self.const
        e, v = self.arg(0)
        label = f"{const}.{name}"
        if const == "Marshal" and name in ("load", "restore"):
            if not _is_call(e, "dump", "Marshal"):          # a deep copy
                self.add("deser", v, label)
        elif const in ("YAML", "Psych") and name == "unsafe_load":
            self.add("deser", v, label)
        elif const in ("YAML", "Psych") and name == "load":
            self.yaml_load(v, label)
        elif const == "Oj" and name == "object_load":
            self.add("deser", v, label)
        elif const == "Oj" and name == "load":
            mode = self.call.kwargs.get("mode")
            if mode is None and len(self.call.args) > 1:
                mode = self.call.args[1].kwargs.get("mode")
            if _lit_str(mode) in self._OJ_SAFE:
                return
            self.add("deser", v, label, _lit_str(mode) != "object", "Oj's default mode may be set elsewhere")
        elif const == "JSON" and name == "load":
            self.add("deser", v, label, True, "JSON.load creates objects only for some classes")
        elif const == "JSON" and name in ("parse", "parse!"):
            flag = self.call.kwargs.get("create_additions")
            if flag is not None and flag.kind == "true":
                self.add("deser", v, label)

    def yaml_load(self, v: Value, label: str) -> None:
        versions = self.ctx.project.versions
        safe = version_at_least(versions.psych, "4.0")
        if safe is None:
            safe = version_at_least(versions.ruby, "3.1")
        if safe:
            return
        self.add("deser", v, label, safe is None, "the YAML library's version is not known")

    # -- pages and logs ------------------------------------------------------
    def html(self) -> None:
        name, call = self.name, self.call
        escaped = "to_json escapes HTML characters by default"
        as_json = lambda e: _is_call(e, "to_json") and not json_unescaped(self.ctx.project)     # noqa: E731
        self.script_text()
        if name.startswith("__rb_body") and self.bare and self.arg(0)[1].tag != "record":   # a Sinatra body
            self.add("html", self.arg(0)[1], "the response body", name.endswith("unsure"),
                     "the content type may not be HTML")
        if name == "html_safe" and call.receiver is not None and not call.args and not _fixed_text(self.ctx, call.receiver, self.recv):
            self.add("html", self.recv, name, as_json(call.receiver), escaped)
        elif name == "raw" and self.bare and len(call.args) == 1 and not _fixed_text(self.ctx, *self.arg(0)):
            e, v = self.arg(0)
            self.add("html", v, name, as_json(e), escaped)
        elif name == "safe_concat":
            self.add("html", self.arg(0)[1], name)
        elif name in ("content_tag", "tag") or self.text(call.receiver) == "tag":
            flag = call.kwargs.get("escape") or call.kwargs.get("escape_attributes")
            positional = len(call.args) > 3 and call.args[3].kind == "false"
            if flag is not None and flag.kind == "false" or name == "content_tag" and positional:
                values = list(self.args) + [v for k, v in self.kwargs.items() if k != "escape"]
                self.add("html", join(*values), f"{name} escape: false")
        elif name == "render" and self.bare:
            self.add("html", self.kw("html")[1], "render html:", True, "escaped unless marked html_safe")
            kind = call.kwargs.get("content_type")
            if "html" in (_lit_str(kind) or "").lower():
                for key in ("plain", "body"):
                    self.add("html", self.kw(key)[1], f"render {key}: as HTML")
        if name == "render" and self.bare and "callback" in call.kwargs and "json" in call.kwargs:
            self.add("script", self.kw("callback")[1], "render json:, callback:", True, "JSONP callback name")

    _FIXED_START = re.compile(r"^(/[^/\\]|https?://[^/\\?#]+/|#|\?|mailto:)")

    # a target that starts like this cannot be a script URL; at worst it leads to another host
    _NO_SCRIPT = re.compile(r"^(/|https?:)", re.I)

    def address(self, e: Expr, v: Value, name: str, doubt: str = "") -> None:
        """`v` as the whole of a link target, or its beginning."""
        if self.a_record(e, v) or self.current_page(e) or e.kind == "other" and self.own_address(e):
            return
        first = next(iter(_pieces(e)), e)
        if first.kind == "call" and (first.name.endswith(("_path", "_url")) or first.name == "url_for") \
                and self.route_helper(first) and self.route_url_is_safe(first):
            if self.loose_options(first):
                self.add("url", v, name, True, "the options given to the url helper may name another host")
            return
        if first.kind == "call" and first.name in ("path", "fullpath") and _is_call(first.receiver, "request"):
            return
        prefix = _prefix(e, v)
        if prefix and self._FIXED_START.match(prefix):
            return
        review, why = False, ""
        if prefix == SERVER_PREFIX:
            review, why = True, "starts with a value of the server's"
        elif prefix and self._NO_SCRIPT.match(prefix):
            review, why = True, "starts like an address: it may lead to another host"
        elif name == "image_tag":
            review, why = True, "browsers do not run a script URL in an image"
        if doubt and not review:
            review, why = True, doubt
        self.add("url", v, name, review, why)

    def log(self) -> None:
        r = self.call.receiver
        if self.name not in ("debug", "info", "warn", "error", "fatal", "unknown") or r is None \
                or not self.text(r).endswith("logger"):
            return
        for e, v in [*zip(self.call.args, self.args), (None, self.block)]:
            # a hash or array is printed with `inspect`, which escapes line breaks
            inserted = [p for p in _pieces(e) if p.kind != "str"] if e is not None else []
            whole = bool(inserted) and all(_is_call(p, "params") for p in inserted)
            if not (whole or _is_hash(e, v) or _is_array(e, v)):
                self.add("log", v, f"logger.{self.name}")


def match_sinks(call: Expr, recv: Value, args: list[Value], kwargs: dict[str, Value], ctx: SinkCtx,
                keys: Value = CLEAN, block: Value = CLEAN) -> list[SinkArg]:
    """The dangerous arguments of `call`. `args[i]` and `kwargs[name]` are the values of `call.args[i]` and
    `call.kwargs[name]`; `keys` is the join of the values of `call.dyn_keys`, `block` the block's result."""
    if call.kind != "call" or ctx.resolved and _const(call.receiver) not in _LIBRARY:
        return []
    m = _Match(call, recv, args, kwargs, ctx, keys, block)
    for rule in (m.sql, m.cmd, m.code, m.template, m.ldap, m.path, m.redirect, m.ssrf, m.deser, m.html, m.page_url,
                 m.writers, m.view, m.log):
        rule()
    return m.out
