"""Sinatra's ERB escapes nothing: `<%= x %>` is raw unless `escape_html` is proven on, with erubi in the bundle.

A template rendered from a Sinatra app is parsed again here and its outputs are renamed to say so. Rails templates
never pass through this module."""
from __future__ import annotations

from languages.ruby.engine import deps
from languages.ruby.engine.config import rackup_files
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.solver_resolve import get_resolver
from languages.ruby.engine.taint_expr import mentioned
from languages.ruby.engine.views import Template, from_text, yield_places

ON, OFF = "on", "off"
NOT_READ = "whether ERB escapes output here is not certain: "
_BASES = frozenset({"Sinatra::Base", "Sinatra::Application"})
_RENDERS = frozenset("erb erubi erubis haml slim".split())
_ESCAPERS = frozenset({("", "h"), ("", "html_escape"), ("ERB::Util", "html_escape"), ("ERB::Util", "h"),
                       ("CGI", "escapeHTML"), ("CGI", "escape"), ("ERB::Util", "url_encode")})
# other spellings of an escaper, as the one the taint tables know
_SPELLED = {("Rack::Utils", "escape_html"): ("CGI", "escapeHTML"), ("CGI", "escape_html"): ("CGI", "escapeHTML"),
            ("Rack::Utils", "escape"): ("CGI", "escape"), ("Rack::Utils", "escape_path"): ("CGI", "escape"),
            ("", "escape_html"): ("CGI", "escapeHTML"), ("", "url_encode"): ("ERB::Util", "url_encode")}


def _receiver(x: Expr) -> str | None:
    r = x.receiver
    return "" if r is None else str(r.value).lstrip(":") if r.kind == "const" else None


# -- the setting ----------------------------------------------------------------------------------------------------------

def _literal(value: Expr | None) -> str:
    return ON if value is not None and value.kind == "true" else OFF if value is not None and value.kind == "false" else ""


def _options(options: dict) -> str:
    """What a literal options hash says: ON, OFF, "" when it cannot be told, None when it says nothing."""
    if any(k.startswith("<") for k in options):
        return ""
    if "escape" in options:             # erubi reads `escape` before `escape_html`
        return OFF if options["escape"].kind == "false" else ""
    return _literal(options["escape_html"]) if "escape_html" in options else None


def _key(e: Expr | None) -> str | None:
    return str(e.value) if e is not None and e.kind in ("sym", "str") else None


def _sets(x: Expr, key: str) -> bool:
    """Whether this call may write the template options `key`."""
    if x.kind != "call":
        return False
    if x.name in (key, key + "=") and x.receiver is not None:   # `settings.erb[..] = ..`, `Web.erb = ..`
        r = x.receiver
        return r.kind == "const" or r.kind in ("call", "lvar", "ivar") and str(r.name or r.value) == "settings"
    if x.name in ("enable", "disable"):
        return any(_key(a) == key for a in x.args)
    if x.name != "set":
        return False
    if key in x.kwargs or x.args and x.args[0].kind == "hash" and key in x.args[0].kwargs:
        return True
    if not x.args or x.args[0].kind == "hash":
        return False
    named = _key(x.args[0])
    return named == key or named is None and x.receiver is None


def _direct(stmts: list):
    """The calls that are statements of their own and run whenever `stmts` do."""
    for s in stmts:
        e = s.expr
        if s.kind != "expr" or e is None or e.kind != "call" or e.receiver is not None:
            continue
        if e.name == "configure" and not e.args and e.block is not None:
            yield from _direct(e.block.body)
        else:
            yield e


def _writes(project, key: str) -> tuple[dict, bool]:
    """({class, "" for the top level: [(file, what it sets)]}, True when something else may change the setting)."""
    cache = project.cache.setdefault("rb_erb_settings", {})
    if key in cache:
        return cache[key]
    table: dict = {}
    seen: set = set()
    everything: list = []
    for rel in sorted(project.files):
        fir = project.files[rel]
        bodies = [("", fir.top)]
        everything += fir.top + [s for m in fir.top_methods for s in m.body]
        for c in fir.classes:
            bodies.append((c.name, c.body))
            everything += c.body + c.concern_included
            everything += [s for m in c.methods + c.concern_class_methods for s in m.body]
        for owner, body in bodies:
            for e in _direct(body):
                if e.name != "set" or not _sets(e, key):
                    continue
                value = None
                if len(e.args) == 2 and _key(e.args[0]) == key:
                    value = e.args[1]
                elif len(e.args) == 1 and _key(e.args[0]) == key and e.kwargs:
                    value = Expr("hash", e.line, kwargs=e.kwargs)
                elif not e.args and key in e.kwargs:
                    value = e.kwargs[key]
                said = ""
                if value is not None and value.kind == "hash" and not value.dyn_keys:
                    said = _options(value.kwargs)
                    said = OFF if said is None else said
                table.setdefault(owner, []).append((rel, said))
                seen.add(id(e))
    everything += [s for fir in rackup_files(project).values() for s in fir.top]     # `Web.set` from outside
    stray = any(id(x) not in seen and _sets(x, key) for x in mentioned(everything))
    cache[key] = table, stray
    return cache[key]


def _last(writes: list) -> str:
    """What the writes of one class leave behind; files have no known order among themselves."""
    said = {rel: what for rel, what in writes}
    return next(iter(said.values())) if len(set(said.values())) == 1 else ""


def _setting(project, cls: str | None, key: str) -> str:
    """ON, OFF or "" (not certain) of the app `cls`; OFF when nothing sets it."""
    table, stray = _writes(project, key)
    if stray or cls is None:
        return ""
    if cls not in project.classes:          # a classic app: the top level
        return _last(table[""]) if "" in table else OFF
    ancestors = project.ancestors(cls)
    for name in ancestors:                  # the nearest class that sets it wins
        if name in table:
            return _last(table[name])
    return "" if "Sinatra::Application" in ancestors and "" in table else OFF


def _erubi(project, file: str) -> bool:
    if "rb_apps" not in project.cache:
        project.cache["rb_apps"] = deps.applications(project.root)
    apps = [a for a in project.cache["rb_apps"] if not a.folder or file.startswith(a.folder + "/")]
    if not apps:
        return False
    app = max(apps, key=lambda a: len(a.folder))
    lock = deps.read_lock(project.root, app.lockfile) if app.lockfile else None
    if lock is not None and "erubi" in lock.specs:
        return True
    gems = deps.read_gemfile(project, app.gemfile).gems if app.gemfile else []
    return any(g.name == "erubi" and not g.conditional and not g.groups & {"development", "test"} for g in gems)


def escaping(project, cls: str | None, call: Expr | None, options: dict, file: str) -> tuple[str, str]:
    """(ON, OFF or "", why when "") of the `<%= %>` of what the render call `call` of the app `cls` renders."""
    name = call.name if call is not None and call.name in ("erubi", "erubis") else "erb"
    extra = call.args[1:] if call is not None else []
    if any(a.kind != "hash" or a.dyn_keys for a in extra) or call is not None and call.dyn_keys:
        return "", NOT_READ + "the options of the render call are not literal"
    said = _options(options)
    if said is None:
        said = _setting(project, cls, name)
    if said == ON and not _erubi(project, file):
        return "", NOT_READ + "`escape_html` is set but erubi is not found in the bundle"
    return said, "" if said else NOT_READ + "the `escape_html` setting cannot be read"


# -- the response ---------------------------------------------------------------------------------------------------------

def _html(e: Expr) -> bool:
    return e.kind in ("sym", "str") and "htm" in str(e.value).lower()


def _types(x: Expr) -> bool:
    """Whether `x` may give the response a content type that is not HTML."""
    if x.kind == "str":
        return str(x.value).lower() == "content-type"
    if any(k.lower() == "content-type" for k in x.kwargs):      # `headers 'Content-Type' => ..`
        return True
    if x.kind != "call":
        return False
    r = x.receiver
    if x.name == "content_type" and r is not None and r.kind == "call" and r.name == "response":
        return True
    if x.name == "content_type=":
        return not (len(x.args) == 1 and _html(x.args[0]))
    return x.name == "content_type" and x.receiver is None and bool(x.args) and not _html(x.args[0])


def not_html(project, run, options: dict, helpers: dict) -> str:
    """Why what a render call writes may be no HTML page, "" when nothing says so."""
    given = options.get("content_type")
    said = given is not None and not _html(given)
    if not said and run is not None:
        # anywhere in the route, its filters or a helper they call: which paths run it is not followed
        todo, seen = [s for b in run.bodies for s in b.stmts], set()
        while todo and not said:
            for x in mentioned([todo.pop()]):
                said = said or _types(x)
                if x.kind == "call" and x.receiver is None and x.name in helpers and x.name not in seen:
                    seen.add(x.name)
                    todo += helpers[x.name].body
        table, stray = _writes(project, "default_content_type")
        said = said or stray or bool(table)
    return "the content type may not be HTML" if said else ""


# -- the template ---------------------------------------------------------------------------------------------------------

def sinatra_at(project, t: Template, where: str, escapes: str, why: str, helpers: dict) -> Template:
    """`t` as a Sinatra app renders it, read from where it lands."""
    if t.engine != "erb" or not t.text:
        return t
    own = frozenset(n for n in ("h", "html_escape", "escape_html", "url_encode")
                    if n in helpers or get_resolver(project).by_name(n))
    # a helper that is only Rack's escaper is read as one, here in the template and nowhere else
    rack = frozenset(n for n in own if n in helpers and _rack_escaper(helpers[n]))
    own -= rack
    cache = project.cache.setdefault("rb_sinatra_pages", {})
    key = (t.file, t.text, where, escapes, own, rack)
    if key not in cache:
        try:
            slots = yield_places(project) if "content_for" in t.text else {}
            page = from_text(t.file, t.text, t.engine, t.fmt, where, slots)
        except Exception:  # noqa: BLE001 -- the reading of the file alone stands, its gaps are recorded
            return t
        found = list(mentioned(page.stmts))
        for x in found:
            if x.kind != "call":
                continue
            spelled = (_receiver(x), x.name)
            if x.receiver is None and x.name in rack and len(x.args) == 1:
                x.name, x.receiver = "escapeHTML", Expr("const", x.line, value="CGI")
            elif spelled in _SPELLED and not (x.receiver is None and x.name in own):
                to, x.name = _SPELLED[spelled]
                x.receiver = Expr("const", x.line, value=to)
        for x in found:
            if x.kind == "call" and x.name == "__rb_out" and x.receiver is None and len(x.args) == 2 \
                    and escapes != ON and not _escaped(x.args[1], own):
                x.name = "__rb_raw"
                x.kwargs = {"erb": Expr("str", x.line, value=why)}
        cache[key] = page
    return cache[key]


def _rack_escaper(method) -> bool:
    """`def h(t) Rack::Utils.escape_html(t) end`, `t.to_s` included."""
    if len(method.params) != 1 or len(method.body) != 1 or method.body[0].kind not in ("expr", "return"):
        return False
    e = method.body[0].expr
    if e is None or e.kind != "call" or (_receiver(e), e.name) != ("Rack::Utils", "escape_html") or len(e.args) != 1:
        return False
    a = e.args[0]
    if a.kind == "call" and a.name == "to_s" and not a.args and a.receiver is not None:
        a = a.receiver
    return a.kind == "lvar" and str(a.value) == str(method.params[0])


def _escaped(e: Expr, own: frozenset) -> bool:
    """The whole output is an escaper's or another template's result: read as Rails reads `<%= %>`."""
    if e.kind == "other" and e.value in ("if_modifier", "unless_modifier") and e.args:
        return _escaped(e.args[0], own)
    if e.kind == "other" and e.value == "conditional" and len(e.args) == 3:
        return all(a.kind in ("str", "nil") or _escaped(a, own) for a in e.args[1:])
    if e.kind != "call":
        return False
    at = (_receiver(e), e.name)
    if e.receiver is None and e.name in _RENDERS:
        return True
    if e.receiver is None and e.name in ("url", "to", "uri"):
        return all(a.kind in ("str", "false", "true") for a in e.args)
    return at in _ESCAPERS and not (e.receiver is None and e.name in own)


def sinatra_view_roots(project) -> list[str]:
    """The `views` folders beside the Sinatra apps."""
    apps = project.cache.get("rb_sinatra", ([],))[0]
    bases = [a.file.rpartition("/")[0] for a in apps]
    return list(dict.fromkeys([f"{b}/views" if b else "views" for b in bases] + ["views"])) if apps else []
