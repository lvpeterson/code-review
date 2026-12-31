"""The gate on "protected": a route stays PROTECTED only when one of its trusted authenticators is a plain, proven
form (F1-F6, see the README). The resolvers decide as before; this module only looks at the authenticator they chose
and at the IR of its definition, and `gate` can only demote PROTECTED to UNKNOWN. Anything not recognised here is not
proven. Used by the Rails, Sinatra and Grape resolvers."""
from __future__ import annotations

import re

from languages.ruby.engine.deny import (_index, _is_deny_status, _is_store_read, _Run, _status,
                                        _trusted_store_read, expr_tree, stmt_exprs, walk_stmts)
from languages.ruby.engine.identity import LIMIT_REASON, engine
from languages.ruby.engine.identity_sources import _irs
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.outside import (ANY_NAME, RUBY_CORE, class_code, eval_methods, in_page_cache, outside_methods,
                                           reaches_request, with_owner)
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.session_user import loose
from languages.ruby.engine.tables import AUTHENTICATE_SCOPE_RE, IDENTITY_IVARS, USER_VALUE_RE
from languages.ruby.engine.versions import version_at_least

NOT_PROVEN = "authenticator form not on the proven list"

_HTTP_AUTH = {"authenticate_or_request_with_http_basic", "authenticate_or_request_with_http_token"}
_DECLARERS = {"delegate", "attr", "attr_reader", "attr_accessor", "mattr_reader", "mattr_accessor", "cattr_reader",
              "cattr_accessor", "thread_mattr_reader", "thread_mattr_accessor", "def_delegator", "def_delegators",
              "def_instance_delegator", "def_instance_delegators", "attribute"}
_LITERALS = {"sym", "str", "true", "false", "nil"}
_HOOKS = ("included", "extended", "prepended", "inherited", "append_features", "prepend_features", "extend_object")
# `authenticate_user_from_token!` and friends are not Devise's per-scope helper (many of them never deny)
_NOT_A_SCOPE = re.compile(r"_(?:from|with|by|if|unless)_")


def _declared_names(project: RubyProject) -> frozenset:
    """Names a class-level macro may define (`delegate`, `attr_reader` ...)."""
    hit = project.cache.get("proven_declared")
    if hit is None:
        out: set[str] = set()
        for f in project.files.values():
            stmts = list(f.top)
            for c in f.classes:
                stmts += c.body + c.concern_included
            out |= _declared_in(stmts)
        hit = project.cache["proven_declared"] = frozenset(out)
    return hit


def _declared_in(stmts: list[Stmt], keys: bool = True) -> set[str]:
    return {str(a.value).lstrip(":@") for st in walk_stmts(stmts, keys) for e in stmt_exprs(st, keys)
            for x in expr_tree(e, keys)
            if x.kind == "call" and x.name in _DECLARERS for a in x.args if a.kind in ("sym", "str")}


def _is_super(e: Expr) -> bool:
    return e.kind == "other" and e.value == "super" or e.kind == "call" and e.name == "super" and e.receiver is None


def _bare(e: Expr | None, name: str | None = None) -> bool:
    """A receiver-less call with no block (and the given name)."""
    return (e is not None and e.kind == "call" and e.receiver is None and e.block is None and e.block_pass is None
            and not e.safe_nav and (name is None or e.name == name))


def _no_args(e: Expr) -> bool:
    return not e.args and not e.kwargs


def _literal_args(e: Expr) -> bool:
    vals = [x for a in e.args for x in (kw_exprs(a) if a.kind == "hash" else [a])]
    return all(a.kind in _LITERALS for a in vals + kw_exprs(e))


def _options(e: Expr) -> dict:
    out = dict(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            out.update(a.kwargs)
    return out


def _value(s: Stmt) -> Expr | None:
    """The expression of a plain statement, with or without a leading `return`."""
    return s.expr if s.kind in ("expr", "return") else None


def _single_if(s: Stmt) -> Stmt | None:
    """The one statement of an `if` / `unless` that has nothing else in it."""
    if s.kind == "if" and s.cond is not None and len(s.then) == 1 and not s.orelse and not s.ensure and not s.rescues:
        return s.then[0]
    return None


# -- project-wide definitions that unprove a form ---------------------------------------------------------------------
_ROUTE_HELPERS = ("authenticate", "authenticated")
_MAPPER = "ActionDispatch::Routing"
_DEVISE_HELPERS = "Devise::Controllers::Helpers"


def _all_stmts(project: RubyProject):
    for f in project.files.values():
        stmts = list(f.top)
        methods = list(f.top_methods)
        for c in f.classes:
            stmts += c.body + c.concern_included
            methods += c.methods + c.concern_class_methods
        for m in methods:
            stmts += default_stmts(m) + m.body
        yield from walk_stmts(stmts)


def _const_text(e: Expr | None) -> str | None:
    return str(e.value).lstrip(":") if e is not None and e.kind == "const" else None


def _under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(prefix + "::")


def _reopens(project: RubyProject) -> frozenset:
    """Which of the router mapper / Devise controller helpers the project reopens or changes."""
    hit = project.cache.get("proven_reopens")
    if hit is None:
        out = {p for p in (_MAPPER, _DEVISE_HELPERS) if any(_under(c, p) for c in project.classes)}
        for st in _all_stmts(project):
            for e in stmt_exprs(st):
                for x in expr_tree(e):
                    text = _const_text(x) or (x.value if x.kind == "str" and isinstance(x.value, str) else None)
                    if text is not None and _under(text.lstrip(":"), _MAPPER):
                        out.add(_MAPPER)
                    if x.kind == "str" and isinstance(x.value, str) and _under(x.value.lstrip(":"), _DEVISE_HELPERS):
                        out.add(_DEVISE_HELPERS)
                    # `include Devise::Controllers::Helpers` is ordinary; a call ON the module changes it
                    text = _const_text(x.receiver) if x.kind == "call" else None
                    if text is not None and _under(text, _DEVISE_HELPERS):
                        out.add(_DEVISE_HELPERS)
        hit = project.cache["proven_reopens"] = frozenset(out)
    return hit


def _route_helpers_untouched(project: RubyProject) -> bool:
    """Nothing in the project may replace the `authenticate` / `authenticated` route helpers."""
    hit = project.cache.get("proven_route_helpers")
    if hit is None:
        idx = _index(project)
        aliases = engine(project).aliases
        declared = _declared_names(project)
        hit = not (idx.wild or _MAPPER in _reopens(project) or any(
            idx.defs.get(n) or n in idx.tricky or n in declared or n in aliases for n in _ROUTE_HELPERS))
        for st in _all_stmts(project) if hit else ():
            for e in stmt_exprs(st):
                for x in expr_tree(e):
                    if (x.kind == "call" and x.name in ("send", "__send__", "public_send") and len(x.args) > 1
                            and str(x.args[0].value) in ("define_method", "alias_method")
                            and str(x.args[1].value) in _ROUTE_HELPERS):
                        hit = False
        project.cache["proven_route_helpers"] = hit
    return hit


# -- framework entry points -------------------------------------------------------------------------------------------
_ENTRY = frozenset({"initialize", "process", "process_action", "dispatch", "send_action", "run_callbacks", "call",
                    "call!", "perform_action", "method_missing", "respond_to_missing?"})
_SINATRA_ENTRY = _ENTRY | {"dispatch!", "route!", "invoke", "filter!", "process_route"}
_MIXINS = ("include", "prepend", "extend")
_EVALS = ("class_eval", "class_exec", "module_eval", "instance_eval", "instance_exec")


def _only_super(m: MethodIR) -> bool:
    """The body is exactly `super`, or `super(<its own parameters>)`."""
    if m.partial or m.defaults or len(m.body) != 1 or m.body[0].kind != "expr" or m.body[0].expr is None:
        return False
    e = m.body[0].expr
    if e.kind == "other":
        return e.value == "super" and not e.args
    if e.kind != "call" or e.name != "super" or e.receiver is not None or e.block is not None:
        return False

    def is_local(x: Expr, name: str) -> bool:
        return x.kind == "lvar" and x.value == name

    def is_splat(x: Expr, kind: str, name: str) -> bool:
        if x.kind != "other" or x.value != kind:
            return False
        return not x.args if not name else len(x.args) == 1 and is_local(x.args[0], name)

    positional = [p for p in m.params if not p.endswith(":") and not p.startswith(("**", "&"))]
    keywords = [p[:-1] for p in m.params if p.endswith(":")]
    double = [p[2:] for p in m.params if p.startswith("**")]
    block = [p[1:] for p in m.params if p.startswith("&")]
    if len(e.args) != len(positional) or not all(
            is_splat(a, "splat", p[1:]) if p.startswith("*") else is_local(a, p) for a, p in zip(e.args, positional)):
        return False
    rest = dict(e.kwargs)
    if not all(k in rest and is_local(rest.pop(k), k) for k in keywords):
        return False
    if len(rest) != len(double) or not all(is_splat(v, "hash_splat", n) for v, n in zip(rest.values(), double)):
        return False
    return e.block_pass is None or bool(block) and is_local(e.block_pass, block[0])


def _mixed_in(x: Expr) -> tuple[str, list[Expr]] | None:
    """(name, arguments) of an include / prepend / extend call, also through `send`."""
    name, args = x.name, list(x.args)
    if name in ("send", "__send__", "public_send") and args and str(args[0].value) in _MIXINS:
        name, args = str(args[0].value), args[1:]
    return (name, args) if name in _MIXINS else None


def _definitions(stmts: list[Stmt]):
    """(name, how) of the methods `stmts` define other than by a plain `def` in a class body."""
    for st in walk_stmts(stmts):
        for e in stmt_exprs(st):
            for x in expr_tree(e):
                if x.kind == "other" and x.value == "alias" and x.args:
                    a = x.args[0]
                    yield (a.name if a.kind == "call" else str(a.value).lstrip(":")), "alias"
                elif x.kind == "lambda" and x.value == "def":
                    yield x.name, "nested def"
                elif x.kind == "call" and (x.name in _DECLARERS or x.name in ("alias_method", "define_method")):
                    names = x.args if x.name in _DECLARERS else x.args[:1]
                    for a in names:
                        if a.kind in ("sym", "str"):
                            yield str(a.value).lstrip(":"), x.name


def _outside(project: RubyProject) -> list[tuple[str, list[str], list[Stmt]]]:
    """(target, modules mixed in, statements of an eval block) for every change made to a named constant from
    outside its body, and for `on_load(:action_controller)` blocks (target "*controller")."""
    hit = project.cache.get("proven_outside")
    if hit is None:
        hit = []
        for st in _all_stmts(project):
            for e in stmt_exprs(st):
                for x in expr_tree(e):
                    if x.kind != "call":
                        continue
                    target = _const_text(x.receiver)
                    if target is not None:
                        target = project.resolve_const(target, []) or target
                        mix = _mixed_in(x)
                        if mix:
                            hit.append((target, [t for t in map(_const_text, mix[1]) if t], []))
                        elif x.name in _EVALS and x.block is not None:
                            hit.append((target, _mixins_in(x.block.body), x.block.body))
                    elif (x.name == "on_load" and x.block is not None and x.args
                          and str(x.args[0].value).startswith("action_controller")):
                        hit.append(("*controller", _mixins_in(x.block.body), x.block.body))
        project.cache["proven_outside"] = hit
    return hit


def _mixins_in(stmts: list[Stmt]) -> list[str]:
    out: list[str] = []
    for st in walk_stmts(stmts):
        for e in stmt_exprs(st):
            for x in expr_tree(e):
                mix = _mixed_in(x) if x.kind == "call" else None
                if mix:
                    out += [t for t in map(_const_text, mix[1]) if t]
    return out


def entry_override(project: RubyProject, roots: list[str], framework: str, helpers: dict | None = None) -> str | None:
    """Why project code may run before (or instead of) the callbacks: a framework entry point defined or aliased
    anywhere in the ancestry of `roots` (or in a route helper) with more than a call of `super`."""
    names = _SINATRA_ENTRY if framework == "sinatra" else _ENTRY
    for n, m in (helpers or {}).items():
        if n in names and not _only_super(m):
            return f"helper {n}"
    key = ("proven_entry", tuple(roots), framework)      # one walk per controller / app / API
    if key not in project.cache:
        project.cache[key] = _ancestry_override(project, roots, framework, names)
    return project.cache[key]


def _ancestry_override(project: RubyProject, roots: list[str], framework: str, names: frozenset) -> str | None:
    todo = list(roots)
    seen: set[str] = set()
    while todo:
        name = todo.pop()
        full = project.resolve_const(name, []) or name
        if full in seen:
            continue
        seen.add(full)
        todo += project.ancestors(full)
        for n in names if name in roots else ():
            if any(m.name == ANY_NAME or not _only_super(m) for m in outside_methods(project, full, n)):
                return f"{n} changed from outside {full}"
        for target, mods, stmts in _outside(project):
            if target == full or (target == "*controller" and framework == "rails"):
                todo += mods
                for n, how in _definitions(stmts):
                    if n in names:
                        return f"{how} {n} on {full}"
        info = project.classes.get(full)
        if info is None:
            continue
        todo += info.extends
        for d in info.defs:
            for m in d.methods + d.concern_class_methods:
                if m.name in names and not _only_super(m):
                    return f"{full}#{m.name} ({m.file}:{m.line})"
            stmts = d.body + d.concern_included
            for m in d.methods + d.concern_class_methods:
                stmts = stmts + default_stmts(m) + m.body
            todo += _mixins_in(stmts)
            for n, how in _definitions(stmts):
                if n in names:
                    return f"{how} {n} in {full}"
    return None


def entry_gate(project: RubyProject, route, info, roots: list, framework: str, helpers: dict | None = None):
    """Any state other than UNKNOWN becomes UNKNOWN when a framework entry point is overridden. Once the identity
    solver has hit its limit, every route resolved from then on is UNKNOWN for that reason."""
    set_aside = info.source if info.state == "protected" else ""
    if engine(project).limited:
        info.set_aside = set_aside
        info.reasons = [LIMIT_REASON] + (info.reasons if info.state == "unknown" else [])
        info.state, info.source = "unknown", "none"
        info.skipped, info.assumed = [], []
        project.gap(getattr(route, "file", ""), getattr(route, "line", 0), f"auth state unknown: {LIMIT_REASON}")
        return info
    why = entry_override(project, [r for r in roots if r], framework, helpers)
    if why is None or info.state == "unknown":
        return info
    info.set_aside = set_aside
    info.reasons = [f"framework entry point overridden: {why}"]
    info.state, info.source = "unknown", "none"
    info.skipped, info.assumed = [], []
    project.gap(getattr(route, "file", ""), getattr(route, "line", 0), f"auth state unknown: {info.reasons[0]}")
    return info


# -- redefined comparisons, framework code and Warden strategies (demote only) ----------------------------------------
# A project definition of one of these may change what a guard or a credential comparison answers: F3, F5 unproven.
_COMPARISONS = frozenset({"==", "!=", "eql?", "equal?", "!", "nil?", "blank?", "present?", "secure_compare"})
# A project definition of one of these may change what Devise, Warden, the router or the callback chain does when a
# proven form relies on it: every form is unproven. `current_user` is allowed as an F4 reader only.
_FRAMEWORK_NAMES = frozenset({
    "constraints", "constraints_for", "devise_controller?", "warden", "authenticate!", "authenticate?",
    "authenticated?", "performed?", "process_action", "redirect_to", "head", "render", "halt", "error!", "throw",
    "raise", "sign_in", "current_user"})
# Changing anything under one of these modules (reopen, *_eval, mixin) unproves every form.
_FRAMEWORKS = ("AbstractController", "ActionController", "ActionDispatch", "Devise", "Warden", "Rack", "Sinatra",
               "Grape")
_NAMERS = ("alias_method", "define_method", "define_singleton_method")
_CHANGERS = frozenset(_MIXINS + _EVALS + _NAMERS + ("module_exec", "remove_method", "undef_method", "helpers",
                                                     "register"))
_SENDS = ("send", "__send__", "public_send")
_STRATEGIES = ("Warden::Strategies", "Devise::Strategies")
# Devise asks the user model whose session it is: a model's own version of these decides who is signed in.
_SESSION_LOOKUPS = frozenset({"serialize_from_session", "serialize_into_session"})


def _file_defs(fir):
    """(MethodIR list, every statement) of one file, block bodies and `def`s inside any expression included."""
    stmts = list(fir.top)
    methods = list(fir.top_methods)
    for c in fir.classes:
        stmts += c.body + c.concern_included
        methods += c.methods + c.concern_class_methods
    for m in methods:
        stmts += default_stmts(m) + m.body
    return methods, list(walk_stmts(stmts))


def _sent(x: Expr) -> tuple[str, list[Expr]]:
    """(method, arguments) of a call, seen through `send`."""
    if x.name in _SENDS and x.args and x.args[0].kind in ("sym", "str"):
        return str(x.args[0].value), x.args[1:]
    return x.name, x.args


def _name_of(a: Expr | None) -> str | None:
    """The literal method name an argument of `alias` / `define_method` gives, else None."""
    if a is not None and a.kind in ("sym", "str") and isinstance(a.value, str):
        return a.value.lstrip(":")
    if a is not None and a.kind == "call" and a.receiver is None and not a.args:
        return a.name          # bareword in `alias new old`
    return None


# A view helper or an ordinary app class that has a method called `head` is not a change to the framework. Its `def`s are
# left out of the search for redefined names when the class cannot reach a controller; anything unsure still counts.
_APP_FILE = re.compile(r"(?:^|/)app/([^/]+)/(?:concerns/)?(.+)\.rb$")
_RUBY_CORE = RUBY_CORE


def _exprs(project: RubyProject):
    for fir in _irs(project):
        for st in _file_defs(fir)[1]:
            for e in stmt_exprs(st):
                yield from expr_tree(e)


def _reads_url_helpers(e: Expr) -> bool:
    """`include Rails.application.routes.url_helpers`: the framework's own path helpers."""
    return e.kind == "call" and e.name == "url_helpers" and not e.args and e.receiver is not None \
        and e.receiver.kind == "call" and e.receiver.name == "routes"


def _mentions(project: RubyProject) -> tuple[set[str], str, bool]:
    """(last segments of the constants used in code, every literal text, whether some mixin cannot be read).
    `helper X` only adds X to the views and is not a use."""
    hit = project.cache.get("proven_mentions")
    if hit is None:
        views = {id(a) for x in _exprs(project) if x.kind == "call" and x.receiver is None and x.name == "helper"
                 for a in x.args if a.kind == "const"}
        consts: set[str] = set()
        texts: list[str] = []
        unread = False
        for x in _exprs(project):
            if x.kind == "const" and id(x) not in views:
                consts.add(str(x.value).split("::")[-1])
            elif x.kind != "const" and isinstance(x.value, str):
                texts.append(x.value)
            if x.kind == "call":
                name, args = _sent(x)
                unread = unread or name in _MIXINS and any(
                    a.kind not in ("const", "self") and not _reads_url_helpers(a) for a in args)
        for info in project.classes.values():
            consts |= {str(m).split("::")[-1] for m in info.includes + info.extends + info.prepends}
        hit = project.cache["proven_mentions"] = (consts, "\n".join(texts), unread)
    return hit


def _cannot_reach_controllers(project: RubyProject, name: str) -> bool:
    """`name` is the app's own view helper that nothing mixes in anywhere, or the app's own class that is no
    controller, has no framework ancestor and is not inherited. "The app's own": every definition is in the file
    under app/ that Rails loads for that name, so it does not reopen a class of a gem or of Ruby."""
    info = project.classes[name]
    if info.partial or name in _RUBY_CORE or _framework_name(name):
        return False
    for d in info.defs:
        m = _APP_FILE.search(d.file)
        if m is None or m.group(1) == "controllers" or (info.kind == "module") != (m.group(1) == "helpers") \
                or m.group(2).replace("_", "").lower() != name.replace("::", "/").lower():
            return False
    if info.kind == "module":
        consts, texts, unread = _mentions(project)
        last = name.split("::")[-1]
        return not unread and last not in consts and last not in texts
    return (info.kind == "class" and not name.endswith("Controller")
            and not any(_framework_name(a.lstrip(":")) for a in project.ancestors(name))
            and not any(name in project.ancestors(c) for c in project.classes if c != name))


def _out_of_reach(project: RubyProject) -> frozenset:
    """The ids of the framework-named `def`s that stand directly in such a helper or class."""
    named: dict[str, list[int]] = {}
    for fir in _irs(project):
        for c in fir.classes:
            for m in c.methods:
                if m.name in _FRAMEWORK_NAMES:
                    named.setdefault(c.name, []).append(id(m))
    return frozenset(i for name, ids in named.items()
                     if name in project.classes and _cannot_reach_controllers(project, name) for i in ids)


def _defined(project: RubyProject, leave_out: frozenset = frozenset()):
    """(name, plain) for every method the project defines anywhere, in any way. `plain` is (params, defaults, body,
    partial) of a `def`, None for an alias, a macro or a `define_method`. A name that cannot be read is None.
    `leave_out` holds the ids of methods that do not count."""
    for fir in _irs(project):
        methods, stmts = _file_defs(fir)
        for m in methods:
            if id(m) not in leave_out:
                yield m.name, (m.params, m.defaults, m.body, m.partial)
        for st in stmts:
            for x in (x for e in stmt_exprs(st) for x in expr_tree(e)):
                if x.kind == "lambda" and x.value == "def":
                    b = x.block
                    yield x.name, (b.params, b.defaults, b.body, False) if b is not None else None
                elif x.kind == "other" and x.value == "alias" and x.args:
                    if x.args[0].kind != "gvar":
                        yield _name_of(x.args[0]), None
                elif x.kind == "call":
                    name, args = _sent(x)
                    if name in _NAMERS:
                        yield _name_of(args[0]) if args and args[0].kind in ("sym", "str") else None, None
                    elif name in _DECLARERS:
                        for a in args:
                            if a.kind in ("sym", "str"):
                                yield str(a.value).lstrip(":"), None
                    for m in eval_methods(x):
                        if m.name != ANY_NAME:
                            yield m.name, None


def _framework_name(name: str) -> bool:
    return any(_under(name, root) for root in _FRAMEWORKS)


def app_class_methods(project: RubyProject) -> frozenset:
    """The ids of the methods that stand directly in a class of the app's own. A literal or Rails' `params` is no
    instance of such a class, and a class (unlike a module) cannot be mixed into one that is."""
    hit = project.cache.get("proven_app_class_methods")
    if hit is None:
        hit = project.cache["proven_app_class_methods"] = frozenset(
            id(m) for fir in _irs(project) for c in fir.classes
            if c.kind == "class" and c.name in project.classes and project.classes[c.name].kind == "class"
            and c.name.split("::")[-1] not in _RUBY_CORE and not _framework_name(c.name.lstrip(":"))
            for m in c.methods if m.owner == c.name) | frozenset(
            id(m) for fir in _irs(project) for c in fir.classes for m in c.methods if m.singleton)
    return hit


def _root_const(e: Expr | None) -> str | None:
    """The constant a receiver names, also as `X.singleton_class`."""
    while e is not None and e.kind == "call" and e.name == "singleton_class":
        e = e.receiver
    text = _const_text(e)
    return None if text is None else text.lstrip(":")


def _reads_helpers(x: Expr) -> bool:
    """`ActionController::Base.helpers`: Rails' view helper object, only read. With anything given it is a DSL call."""
    return x.name == "helpers" and not x.args and not x.kwargs and x.block is None and x.block_pass is None


def _changes_framework(project: RubyProject) -> bool:
    if any(_framework_name(c) for c in project.classes):
        return True
    for fir in _irs(project):
        for st in _file_defs(fir)[1]:
            for x in (x for e in stmt_exprs(st) for x in expr_tree(e)):
                if x.kind != "call":
                    continue
                target = _root_const(x.receiver)
                if target is not None and _framework_name(target) and _sent(x)[0] in _CHANGERS \
                        and not _reads_helpers(x):
                    return True
                # `on_load(:action_controller)` runs its block inside ActionController::Base
                if (x.name == "on_load" and x.block is not None and x.args
                        and str(x.args[0].value).startswith(("action_controller", "action_dispatch"))
                        and any(reaches_request(y) if in_page_cache(own) else y.kind == "lambda" and y.value == "def"
                                or y.kind == "call" and _sent(y)[0] in _CHANGERS
                                for y, own in with_owner(x.block.body))):
                    return True
    return False


def _redefines_comparisons(project: RubyProject) -> bool:
    hit = project.cache.get("proven_comparisons")
    if hit is None:
        hit = project.cache["proven_comparisons"] = any(
            name is None or name in _COMPARISONS for name, _ in _defined(project))
    return hit


def _warden_strategies(project: RubyProject) -> bool:
    """The project registers a Warden strategy or defines how a user is read from the session: code of its own decides
    who Warden / Devise say the caller is."""
    hit = project.cache.get("proven_strategies")
    if hit is None:
        hit = any(_under(a.lstrip(":"), s) for c in project.classes for a in project.ancestors(c) for s in _STRATEGIES) \
            or any(name in _SESSION_LOOKUPS for name, _ in _defined(project))
        for fir in () if hit else _irs(project):
            for st in _file_defs(fir)[1]:
                for x in (x for e in stmt_exprs(st) for x in expr_tree(e)):
                    if x.kind == "call" and _sent(x)[0] == "add" and _root_const(x.receiver) == _STRATEGIES[0]:
                        hit = True
        project.cache["proven_strategies"] = hit
    return hit


def _framework_redefined(project: RubyProject) -> bool:
    """The project changes a framework method or module a proven form relies on."""
    hit = project.cache.get("proven_framework")
    if hit is None:
        forms = Forms(project, None, "rails")
        hit = _changes_framework(project) or any(
            name in _FRAMEWORK_NAMES and not (name == "current_user" and forms.plain_reader(name, plain))
            for name, plain in _defined(project, _out_of_reach(project)))
        project.cache["proven_framework"] = hit
    return hit


_REQUEST_WORDS = frozenset({"get?", "head?", "post?", "xhr?", "path", "fullpath", "original_fullpath", "url",
                            "original_url", "format", "referer", "referrer"})
_TEXT_WORDS = frozenset({"to_s", "to_json", "bytesize", "size", "length", "html?", "json?", "!", "&&", "||", "and", "or",
                         "not", "==", "!=", "<", "<=", ">", ">="})
_RETURN_KEY = re.compile(r"(?:^|_)(?:redirect|return|forward|previous|back|referr?er|location)(?:_|$)")
_ERROR_STATUSES = frozenset({400, 401, 403, 404, "bad_request", "unauthorized", "forbidden", "not_found"})


# -- F7: what may set the user without the engine seeing it -----------------------------------------------------------
# Class-level macros of Rails and Ruby: none of them loads a user.
_CALLBACK_MACRO = re.compile(r"^(?:skip_|prepend_|append_)?(?:before|after|around)_(?:action|filter)$")
_CLASS_MACROS = frozenset({
    "helper", "helper_method", "layout", "protect_from_forgery", "skip_forgery_protection", "rescue_from", "include",
    "extend", "prepend", "private", "protected", "public", "private_constant", "public_constant", "private_class_method",
    "public_class_method", "module_function", "attr", "attr_reader", "attr_writer", "attr_accessor", "delegate",
    "delegate_missing_to", "class_attribute", "cattr_reader", "cattr_writer", "cattr_accessor", "mattr_reader",
    "mattr_writer", "mattr_accessor", "alias_method", "define_method", "wrap_parameters", "respond_to", "caches_page",
    "caches_action", "cache_store", "content_security_policy", "content_security_policy_report_only",
    "permissions_policy", "rate_limit", "allow_browser", "require", "require_relative", "included", "prepended",
    "class_methods", "with_options", "lambda", "proc", "raise", "puts", "freeze", "add_flash_types", "etag"})
# their blocks do not run while the class is defined
_DEFERRED = frozenset({"rescue_from", "define_method", "helper_method", "helper", "lambda", "proc", "class_methods",
                       "content_security_policy", "content_security_policy_report_only", "permissions_policy", "etag",
                       "rate_limit"})
_KNOWN_MODULES = frozenset({"Pundit", "Pundit::Authorization", "Pagy::Backend", "Pagy::Method"})
_KNOWN_ROOTS = ("ActionController", "ActionView", "ActiveSupport", "AbstractController", "Rails")
# Methods of a controller and of Kernel that callback code may call without a receiver. None of them sets a user, and
# none has the name of a method that does or that names one.
_PLAIN_CALLS = frozenset({
    "params", "session", "cookies", "request", "response", "flash", "headers", "env", "logger", "helpers",
    "redirect_to", "redirect_back", "redirect_back_or_to", "render", "render_to_string", "head", "respond_to",
    "respond_with", "performed?", "url_for", "action_name", "controller_name", "controller_path", "fresh_when", "stale?",
    "expires_in", "expires_now", "send_data", "send_file", "reset_session", "verify_authenticity_token",
    "form_authenticity_token", "protect_against_forgery?", "devise_controller?", "t", "l",
    "raise", "fail", "rand", "sleep", "sprintf", "format", "printf", "puts", "print", "p", "pp", "warn", "lambda",
    "proc", "loop", "catch", "throw", "yield", "block_given?", "require", "require_relative", "freeze", "is_a?",
    "kind_of?", "respond_to?", "Array", "Integer", "String", "Float", "Hash", "Rational", "Complex", "it",
    "defined?", "response_body=", "status=", "content_type=", "formats="})
_PLAIN_SUFFIXES = ("_path", "_url")


def _known_module(name: str) -> bool:
    return name in _KNOWN_MODULES or any(_under(name, root) for root in _KNOWN_ROOTS)


def _url_helpers(e: Expr) -> bool:
    for name in ("url_helpers", "routes", "application"):
        if e.kind != "call" or e.name != name or e.args or e.receiver is None:
            return False
        e = e.receiver
    return e.kind == "const" and str(e.value).lstrip(":") == "Rails"


def _self_call(e: Expr) -> bool:
    return e.kind == "call" and bool(e.name) and (e.receiver is None or e.receiver.kind == "self")


def _class_run(stmts: list[Stmt], nested: bool = True):
    """The calls that run while a class body runs; without `nested`, not those of a class or module written inside it."""
    def ex(e: Expr | None):
        if e is None or e.kind == "lambda" or not nested and e.kind == "other" and e.value in ("class", "module"):
            return                          # a `def`, a lambda: runs later
        if e.kind == "call":
            yield e
        for x in (e.receiver, *e.args, *e.parts, *kw_exprs(e), e.block_pass):
            yield from ex(x)
        if e.block is not None and not (_self_call(e) and (e.name in _DEFERRED or _CALLBACK_MACRO.match(e.name))):
            yield from st(e.block.body)

    def st(lst: list[Stmt]):
        for s in lst:
            # `self.x = y` sets a setting; it is no macro
            roots = (s.expr, s.cond) if s.kind in ("assign", "opassign") else (s.target, s.expr, s.cond)
            for root in roots:
                yield from ex(root)
            for part in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues)):
                yield from st(part)

    yield from st(stmts)


class Forms:
    def __init__(self, project: RubyProject, cls: str | None, framework: str, helpers: dict | None = None):
        self.project, self.cls, self.framework, self.helpers = project, cls, framework, helpers
        self.run = _Run(project, cls, 0, "", helpers)

    # -- names --------------------------------------------------------------------------------------------------------
    def lookup(self, name: str):
        """The MethodIR `name` resolves to here, None when the project does not define it anywhere, or False when it
        is defined or redefined in a way that cannot be followed."""
        idx = _index(self.project)
        if self.run._tricky(name) or name in _declared_names(self.project) or name in engine(self.project).aliases:
            return False
        if outside_methods(self.project, self.cls, name):
            return False
        if self.helpers is not None:
            if name in self.helpers:
                return False if self.run._helper_conflict(name) else self.helpers[name]
            if name in idx.helper_names:
                return False
        m = self.project.find_method(self.cls, name) if self.cls else None
        if m is not None:
            return m
        return False if idx.defs.get(name) or idx.wild else None

    def gem(self, name: str) -> bool:
        return self.lookup(name) is None

    def devise(self, name: str) -> bool:
        """Devise defines its helpers in Rails controllers only."""
        return (self.framework == "rails" and self.run._has_devise() and self.gem(name)
                and not _warden_strategies(self.project)
                and _DEVISE_HELPERS not in _reopens(self.project))

    # -- F1 -----------------------------------------------------------------------------------------------------------
    def devise_helper(self, name: str) -> bool:
        return bool(AUTHENTICATE_SCOPE_RE.match(name)) and not _NOT_A_SCOPE.search(name) and self.devise(name)

    def devise_route(self, scope: str) -> bool:
        """A Rails `authenticate :scope` / `authenticated :scope` route block."""
        return self.devise_helper(f"authenticate_{scope}!") and _route_helpers_untouched(self.project)

    # -- F2 -----------------------------------------------------------------------------------------------------------
    def warden_object(self, r: Expr | None) -> bool:
        if _warden_strategies(self.project):
            return False
        if _bare(r, "warden"):
            return _no_args(r) and self.gem("warden")
        if r is None or r.kind != "call" or r.name != "[]" or len(r.args) != 1 or r.args[0].value != "warden":
            return False
        env = r.receiver
        if env is None or env.kind != "call" or env.name != "env" or not _no_args(env):
            return False
        if env.receiver is None:
            return self.gem("env")
        return _bare(env.receiver, "request") and self.gem("request")

    def warden_call(self, e: Expr) -> bool:
        return (e.kind == "call" and e.name == "authenticate!" and e.block is None and e.block_pass is None
                and not e.safe_nav and _literal_args(e) and self.warden_object(e.receiver))

    # -- F5 -----------------------------------------------------------------------------------------------------------
    def library(self, name: str) -> bool:
        """`name` is the library's constant: no project class is it, lies under it or can shadow it."""
        parts = name.split("::")
        return not any(_under(c, name) or parts[0] in c.split("::")[1:] or (len(parts) == 1 and _under(c, name))
                       for c in self.project.classes)

    def credential(self, x: Expr) -> bool:
        """A string literal, `ENV["LIT"]` or `ENV.fetch("LIT")`."""
        if x.kind == "str":
            return True
        return (x.kind == "call" and x.name in ("[]", "fetch") and _const_text(x.receiver) == "ENV" and x.block is None
                and x.block_pass is None and not x.kwargs and not x.safe_nav and len(x.args) == 1
                and x.args[0].kind == "str" and self.library("ENV"))

    def compares_one(self, x: Expr | None, param: str) -> bool:
        """`==` or a library `secure_compare` of the bare block parameter `param` with a credential."""
        if x is None or x.kind != "call" or x.block is not None or x.block_pass is not None or x.safe_nav or x.kwargs:
            return False
        recv = _const_text(x.receiver)
        if x.name == "secure_compare" and recv in ("ActiveSupport::SecurityUtils", "Rack::Utils") and self.library(recv):
            sides = list(x.args)
        elif x.name == "==" and x.receiver is not None:
            sides = [x.receiver, *x.args]
        else:
            return False
        if len(sides) != 2:
            return False
        return any(p.kind == "lvar" and p.value == param and self.credential(c) for p, c in (sides, sides[::-1]))

    def block_compares(self, b: Block | None) -> bool:
        """The body is exactly one comparison of the first block parameter `&&` one of the second."""
        if (b is None or len(b.params) != 2 or b.defaults or len(b.body) != 1 or b.body[0].kind != "expr"
                or _redefines_comparisons(self.project)):
            return False
        if any(not p or p[0] in "*&" or p.endswith(":") for p in b.params) or b.params[0] == b.params[1]:
            return False
        e = b.body[0].expr
        return (e is not None and e.kind == "call" and e.name == "&&" and e.receiver is not None and len(e.args) == 1
                and self.compares_one(e.receiver, b.params[0]) and self.compares_one(e.args[0], b.params[1]))

    def http_call(self, e: Expr) -> bool:
        return (e.kind == "call" and e.receiver is None and e.name in _HTTP_AUTH and self.gem(e.name)
                and self.block_compares(e.block))

    def basic_macro(self, kw: dict) -> bool:
        """`http_basic_authenticate_with name:, password:` with literal strings or constants."""
        return self.gem("http_basic_authenticate_with") and not _redefines_comparisons(self.project) and all(
            k in kw and kw[k].kind in ("str", "const") for k in ("name", "password"))

    # -- F4 -----------------------------------------------------------------------------------------------------------
    def trusted_key(self, e: Expr | None) -> bool:
        """`session[:lit]`, `cookies.signed / encrypted[:lit]` or a warden read, as deny.py trusts them."""
        if e is None or e.kind != "call" or e.safe_nav or not _is_store_read(e) or not _trusted_store_read(e):
            return False
        root = e.receiver
        while root.receiver is not None:
            root = root.receiver
        return self.gem(root.name)

    def lookup_value(self, e: Expr | None) -> bool:
        """`M.find_by(id: S)`, `M.find(S)` or `M.find_by_id(S)`."""
        if (e is None or e.kind != "call" or e.receiver is None or e.receiver.kind != "const" or e.block is not None
                or e.block_pass is not None):
            return False
        model = self.project.resolve_const(str(e.receiver.value).lstrip(":"), [])
        if model is not None and self.project.find_method(model, e.name, True) is not None:
            return False
        if e.name == "find_by":
            kw = _options(e)
            return set(kw) == {"id"} and all(a.kind == "hash" for a in e.args) and self.trusted_key(kw["id"])
        return e.name in ("find", "find_by_id") and not e.kwargs and len(e.args) == 1 and self.trusted_key(e.args[0])

    def assignment(self, s: Stmt, ops: tuple[str, ...]) -> str | None:
        """The `@current_x` a single F4 assignment sets (`||=` / `=`, optionally under `if S`), else None."""
        if s.kind == "if":
            inner = _single_if(s)
            if inner is None or s.negated or not self.trusted_key(s.cond):
                return None
            s = inner
        if s.kind not in ("assign", "opassign") or s.target is None or s.target.kind != "ivar":
            return None
        op = s.op if s.kind == "opassign" else "="
        name = str(s.target.value)
        if op not in ops or not USER_VALUE_RE.match(name.lstrip("@")) or not self.lookup_value(s.expr):
            return None
        return name

    def reader(self, name: str) -> bool:
        m = self.lookup(name)
        return isinstance(m, MethodIR) and self._plain(m) and self.assignment(m.body[0], ("||=",)) == "@" + name

    def plain_reader(self, name: str, plain: tuple | None) -> bool:
        """A definition given as (params, defaults, body, partial) is an F4 reader called `name`."""
        if plain is None:
            return False
        params, defaults, body, partial = plain
        return (not partial and not params and not defaults and len(body) == 1
                and self.assignment(body[0], ("||=",)) == "@" + name)

    @staticmethod
    def _plain(m: MethodIR) -> bool:
        return not m.partial and not m.params and not m.defaults and len(m.body) == 1

    # -- Devise token login (not an authenticator: earlier code that signs in only the holder of a token) ---------------
    def param_key(self, e: Expr) -> bool:
        """A literal, or `Model.name` whose body is one literal."""
        if e.kind in ("sym", "str"):
            return isinstance(e.value, str)
        if e.kind != "call" or not _no_args(e) or e.receiver is None or e.receiver.kind != "const":
            return False
        model = self.project.resolve_const(str(e.receiver.value).lstrip(":"), [])
        m = self.project.find_method(model, e.name, True) if model is not None else None
        v = _value(m.body[0]) if m is not None and self._plain(m) else None
        return v is not None and v.kind in ("sym", "str") and isinstance(v.value, str) and not self.run._tricky(e.name)

    def rails_params(self) -> bool:
        return self.rails_own("params")

    def rails_own(self, name: str) -> bool:
        """`params` (or `session`, `cookies`) is Rails' own here: whatever the project defines under that name stands
        directly in a class that is not in this controller's ancestry (a model with a `params` method)."""
        key = ("rails_own", self.cls, name)
        if key not in self.project.cache:
            self.project.cache[key] = self._rails_own(name)
        return self.project.cache[key]

    def _rails_own(self, name: str) -> bool:
        idx = _index(self.project)
        if idx.wild or self.run._tricky(name) or name in engine(self.project).aliases or self.cls is None:
            return False
        mine = set(self.project.ancestors(self.cls))
        elsewhere = 0
        for fir in _irs(self.project):
            for c in fir.classes:
                if (c.kind != "class" or c.partial or c.name in mine or c.name in _RUBY_CORE or _framework_name(c.name)):
                    continue
                elsewhere += sum(m.name == name for m in c.methods)
                for x in (st.expr for st in c.body if st.kind == "expr"):
                    if x is not None and x.kind == "call" and x.receiver is None and x.name in _DECLARERS:
                        elsewhere += sum(a.kind in ("sym", "str") and str(a.value).lstrip(":") == name for a in x.args)
        return elsewhere == sum(n == name for n, _ in _defined(self.project))

    def casts_to_text(self, model: str) -> bool:
        """A request can send a list or a hash as the token. Mongoid compares either as a whole with a String field, as
        long as `params` is not a Hash (Rails 5 on; before, `token[$ne]=x` is an operator). ActiveRecord reads a list as
        "any of these", which finds users whose token is empty: there only `token.to_s` will do."""
        return ("Mongoid::Document" in self.project.ancestors(model)
                and version_at_least(self.project.versions.rails, "5.0") is True
                and any(x is not None and x.kind == "call" and x.receiver is None and x.name == "field" and x.args
                        and x.args[0].kind in ("sym", "str")
                        and str(x.args[0].value).lstrip(":") == "authentication_token"
                        and _const_text(_options(x).get("type")) == "String"
                        for _, st in self.project.class_body(model) for x in (st.expr,)))

    def token_find(self, e: Expr, token: str) -> bool:
        """`M.find_by(authentication_token: token)` or `M.find_by_authentication_token(token)`, `M` a project class
        that does not define the finder."""
        if (e.kind != "call" or e.receiver is None or e.receiver.kind != "const" or e.safe_nav or e.block is not None
                or e.block_pass is not None or e.name not in ("find_by", "find_by_authentication_token")):
            return False
        model = self.project.resolve_const(str(e.receiver.value).lstrip(":"), [])
        if (model is None or self.project.classes[model].partial or self.project.is_dynamic(model)
                or not self.gem(e.name)):
            return False
        if e.name == "find_by":
            v = e.kwargs.get("authentication_token") if not e.args and len(e.kwargs) == 1 else None
        else:
            v = e.args[0] if len(e.args) == 1 and not e.kwargs else None
        if v is not None and v.kind == "call" and v.name == "to_s" and _no_args(v) and not v.safe_nav \
                and v.block is None and v.block_pass is None:
            v = v.receiver if self.gem("to_s") else None
        elif not self.casts_to_text(model):
            return False
        return v is not None and v.kind == "lvar" and v.value == token

    def token_login(self, name: str) -> bool:
        """Callback `name` is exactly Devise's documented token login:
        `t = params[K].presence`, `u = t && M.find_by(authentication_token: t)`, `sign_in u, store: false if u`.
        Who has no token is not signed in, so a check that runs later still decides."""
        m = self.lookup(name)
        if not isinstance(m, MethodIR) or m.partial or m.params or m.defaults or len(m.body) != 3:
            return False
        # a second definition may replace this one from outside the class (`ApplicationController.prepend M`)
        if sum(n == name for n, _ in _defined(self.project)) != 1:
            return False
        if _redefines_comparisons(self.project) or not self.devise("sign_in") or not self.rails_params() or not self.gem("presence"):
            return False
        t, u, last = m.body
        if any(s.kind != "assign" or s.target is None or s.target.kind != "lvar" or s.expr is None
               or s.expr.kind != "call" or s.expr.safe_nav for s in (t, u)):
            return False
        token, user = str(t.target.value), str(u.target.value)
        read, find = t.expr, u.expr
        key = read.receiver
        if (token == user or read.name != "presence" or not _no_args(read) or key is None or key.kind != "call"
                or key.name != "[]" or key.safe_nav or len(key.args) != 1 or key.kwargs or key.block is not None
                or not _bare(key.receiver, "params") or not _no_args(key.receiver) or not self.param_key(key.args[0])):
            return False
        if (find.name != "&&" or find.receiver is None or find.receiver.kind != "lvar" or find.receiver.value != token
                or len(find.args) != 1 or not self.token_find(find.args[0], token)):
            return False
        inner = _single_if(last)
        e = _value(inner) if inner is not None and not last.negated else None
        return (e is not None and _bare(e, "sign_in") and last.cond.kind == "lvar" and last.cond.value == user
                and len(e.args) == 1 and e.args[0].kind == "lvar" and e.args[0].value == user
                and set(e.kwargs) == {"store"} and e.kwargs["store"].kind == "false")

    # -- F3 -----------------------------------------------------------------------------------------------------------
    def deny(self, e: Expr | None) -> bool:
        if not _bare(e) or not self.gem(e.name):
            return False
        n, first = e.name, e.args[0] if e.args else None
        rails = self.framework == "rails"
        if n == "redirect_to":
            return first is not None
        if n == "head":
            return rails and _is_deny_status(_status(first if first is not None and first.kind != "hash"
                                                     else _options(e).get("status")))
        if n == "render":
            return rails and _is_deny_status(_status(_options(e).get("status")))
        if n == "raise":
            return first is not None and first.kind == "const" and len(e.args) <= 2
        if n == "halt":
            return self.framework == "sinatra" and _is_deny_status(_status(first))
        if n == "error!":
            return self.framework == "grape" and len(e.args) >= 2 and _is_deny_status(_status(e.args[1]))
        if n == "throw":
            return first is not None and first.kind == "sym" and first.value == "warden"
        return rails and n == "request_http_basic_authentication"

    def present(self, e: Expr | None, setters: set) -> bool:
        """`P`: truthy only for a signed-in caller."""
        if e is None:
            return False
        if e.kind == "ivar":
            return e.value in setters
        if e.kind != "call" or e.safe_nav or e.block is not None or e.block_pass is not None:
            return False
        r, n = e.receiver, e.name
        if r is None and _no_args(e):
            if USER_VALUE_RE.match(n):
                return self.devise(n) or self.reader(n)
            if n == "signed_in?":
                return self.devise(n)
            if n.endswith("_signed_in?"):
                user = "current_" + n[:-len("_signed_in?")]
                return self.devise(n) and (self.gem(user) or self.reader(user))
            return False
        if n == "[]":
            return (_bare(r, "session") and _no_args(r) and self.gem("session") and len(e.args) == 1
                    and e.args[0].kind in ("sym", "str") and isinstance(e.args[0].value, str) and not e.kwargs)
        if not (_bare(r, "warden") and self.warden_object(r) and _literal_args(e)):
            return False
        return n == "authenticated?" or (n == "user" and _no_args(e))

    def guard(self, s: Stmt, setters: set) -> bool:
        """`DENY unless P`, `DENY if !P`, `DENY if P.nil?` / `P.blank?`."""
        inner = _single_if(s)
        if inner is None or not self.deny(_value(inner)) or _redefines_comparisons(self.project):
            return False
        c = s.cond
        if s.negated:
            return self.present(c, setters)
        if c.kind != "call" or c.name not in ("!", "not", "nil?", "blank?") or c.safe_nav or c.args:
            return False
        return self.present(c.receiver, setters)

    # -- F7: the project's own login check on `@user` (Rails) ------------------------------------------------------------
    def user_test(self, c: Expr | None) -> tuple[str, bool] | None:
        """(ivar, what the test says for a signed-in caller) of `@user`, `!@user`, `@user.nil?` ..."""
        if c is None:
            return None
        if c.kind == "ivar":
            name = str(c.value)
            return (name, True) if name in IDENTITY_IVARS or USER_VALUE_RE.match(name.lstrip("@")) else None
        if c.kind != "call" or c.name not in ("!", "not", "nil?", "blank?", "present?") or c.safe_nav or c.args \
                or c.block is not None or _redefines_comparisons(self.project):
            return None
        inner = self.user_test(c.receiver) if c.receiver is not None and c.receiver.kind == "ivar" else None
        return None if inner is None else (inner[0], c.name == "present?")

    def _plain_read(self, e: Expr | None) -> bool:
        """Literals and reads of the request: nothing of the project runs, and nothing is changed."""
        if e is None or e.kind in ("str", "sym", "int", "float", "true", "false", "nil"):
            return True
        if e.kind == "interp":
            return all(self._plain_read(x) for x in e.parts)
        if e.kind != "call" or e.block is not None or e.block_pass is not None or e.kwargs \
                or not all(self._plain_read(a) for a in e.args):
            return False
        if e.receiver is None:
            return e.name == "request" and not e.args and self.gem("request")
        if _bare(e.receiver, "request"):
            return e.name in _REQUEST_WORDS and not e.args and self._plain_read(e.receiver)
        return e.name in _TEXT_WORDS and self._plain_read(e.receiver)

    def _keeps_note(self, s: Stmt) -> bool:
        """What a login check may do before it redirects: remember the page (`session[:return_to] = request.fullpath`)
        or a message (`flash[:x] = "..."`), under a condition that only reads the request."""
        if s.kind == "if":
            return self._plain_read(s.cond) and all(map(self._keeps_note, s.then + s.orelse))
        t = s.target
        if s.kind != "assign" or t is None or t.kind != "call" or t.name != "[]" or len(t.args) != 1 \
                or t.args[0].kind not in ("sym", "str") or not self._plain_read(s.expr):
            return False
        r = t.receiver
        if _bare(r, "session") and self.rails_own("session"):
            return bool(_RETURN_KEY.search(str(t.args[0].value)))
        if r is not None and r.kind == "call" and r.name == "now" and _no_args(r):
            r = r.receiver
        return _bare(r, "flash") and self.gem("flash")

    def _turns_away(self, stmts: list[Stmt]) -> bool:
        """Notes, then a redirect or an error answer, which ends the request; at most a literal after it."""
        if len(stmts) > 1 and stmts[-1].kind in ("expr", "return") and (
                stmts[-1].expr is None or stmts[-1].expr.kind in _LITERALS):
            stmts = stmts[:-1]
        if not stmts or not all(map(self._keeps_note, stmts[:-1])):
            return False
        e = _value(stmts[-1])
        if self.deny(e):
            return e.name in ("redirect_to", "head", "render", "raise")
        return (_bare(e, "render") and self.gem("render")
                and _status(_options(e).get("status")) in _ERROR_STATUSES)

    def user_guard(self, stmts: list[Stmt], depth: int = 0) -> str | None:
        """The ivar a login check tests: `if @user ... else <turn away> end` (any spelling of the test), or a call of
        such a check. Whatever follows runs only `if @user`, so for a caller without a user the request stays ended."""
        if not stmts:
            return None
        first, name = stmts[0], None
        if first.kind == "if" and not first.rescues and not first.ensure:
            test = self.user_test(first.cond)
            if test is not None:
                signed_in = test[1] != first.negated
                name = test[0] if self._turns_away(first.orelse if signed_in else first.then) else None
        elif first.kind == "expr" and depth == 0 and _bare(first.expr) and _no_args(first.expr):
            m = self.lookup(first.expr.name)
            if isinstance(m, MethodIR) and not m.partial and not m.params and not m.defaults:
                name = self.user_guard(m.body, 1)
        if name is None or not all(s.kind == "if" and not s.negated and not s.orelse and s.cond is not None
                                   and s.cond.kind == "ivar" and s.cond.value == name for s in stmts[1:]):
            return None
        return name

    def gem_macros(self) -> str:
        """Why a class-level line in the ancestry of the controller may set the user before the check ("" when none does):
        a gem's macro or module (`load_resource`), or a callback passed as `&something`."""
        project = self.project
        todo, seen = list(project.ancestors(self.cls)), set()
        elsewhere = class_code(project)
        for target in [*todo, *(["*controller"] if any(a.startswith("ActionController::") for a in todo) else [])]:
            for file, code in elsewhere.get(target, ()):
                why = self._macros(code, self.cls, [], file, todo, set(), nested=False)
                if why:
                    return why
        while todo:
            name = todo.pop(0)
            if name in seen:
                continue
            seen.add(name)
            info = project.classes.get(name)
            if info is None:
                if not _known_module(name):
                    return f"{name} is not in the project and may set the user"
                continue
            todo += info.extends
            for hook in _HOOKS:
                # as an instance method it is the hook of a class that extends the module
                for m in (info.singleton_methods.get(hook), info.methods.get(hook)):
                    if m is not None and not self._harmless_hook(m, info.defs[0].nesting + [name], todo):
                        return f"{name}.{hook} ({m.file}:{m.line}) may set the user"
            for d in info.defs:
                why = self._macros(d.body + d.concern_included, name, d.nesting + [d.name], d.file, todo, set())
                if why:
                    return why
        return ""

    def _harmless_hook(self, m: MethodIR, nesting: list[str], todo: list) -> bool:
        """`def self.included(base)` that only adds view helpers, or mixes modules of the project into `base` (they are
        put on `todo` to be read), also under `if base.respond_to?(...)`, and `super`. Any other call may run a gem's
        macro."""
        if m.partial or m.defaults or len(m.params) != 1:
            return False

        def on_base(e: Expr | None) -> bool:
            return e is not None and e.kind == "lvar" and e.value == m.params[0]

        def harmless(s: Stmt) -> bool:
            if s.kind == "if":
                c = s.cond
                return (c is not None and c.kind == "call" and c.name == "respond_to?" and on_base(c.receiver)
                        and _literal_args(c) and not s.rescues and not s.ensure
                        and all(map(harmless, s.then + s.orelse)))
            e = _value(s)
            if e is None:
                return s.kind == "return"
            if _is_super(e):
                return e.block is None and all(map(on_base, e.args))
            if e.kind != "call" or not on_base(e.receiver) or e.block is not None or e.block_pass is not None:
                return False
            name, args = _sent(e)
            if name in ("helper_method", "helper"):
                return all(a.kind in ("sym", "str", "const") for a in args)
            if name not in _MIXINS:
                return False
            for a in args:
                mod = self.project.resolve_const(str(a.value), nesting) if a.kind == "const" else None
                if mod is None:
                    return False
                todo.append(mod)
            return True

        return all(map(harmless, m.body))

    def _macros(self, stmts: list[Stmt], cls: str, nesting: list[str], file: str, todo: list, read: set,
                nested: bool = True) -> str:
        for e in _class_run(stmts, nested):
            name, args = _sent(e)
            where = f"{name} ({file}:{e.line})"
            if name not in _MIXINS and not name.endswith("?") and any(
                    a.kind == "self" for a in [*args, *kw_exprs(e)]):
                return f"{where} is given the controller class and may set the user"
            if not _self_call(e):
                continue
            if _CALLBACK_MACRO.match(name):
                if e.block_pass is not None and "after" not in name and not name.startswith("skip_"):
                    return f"{where} passes a callback that cannot be read"
            elif name in _MIXINS:
                for a in args:
                    text = str(a.value).lstrip(":") if a.kind == "const" else None
                    mod = self.project.resolve_const(str(a.value), nesting) if text else None
                    if mod is not None:
                        todo.append(mod)
                    elif not (_known_module(text) if text else a.kind == "self" or _url_helpers(a)):
                        return f"{where} of a module that is not in the project and may set the user"
            elif name in _SENDS:
                return f"{where} with a computed name may set the user"
            elif name not in _CLASS_MACROS:
                m = self.project.find_method(cls, name, singleton=True)
                if m is None or m.partial:
                    return f"{where} is not in the project and may set the user"
                if id(m) not in read:
                    read.add(id(m))
                    if len(read) > 50:
                        return f"{where} starts too long a chain of macros to read"
                    if any(x.kind == "call" and _CALLBACK_MACRO.match(x.name) for s in walk_stmts(m.body)
                           for x in stmt_exprs(s)):
                        return f"{where} declares callbacks of its own, which are not read"
                    if any(_is_super(x) for s in walk_stmts(default_stmts(m) + m.body) for y in stmt_exprs(s)
                           for x in expr_tree(y)):
                        return f"{where} calls a `super` that is not read and may set the user"
                    why = self._macros(m.body, cls, nesting, m.file, todo, read)
                    if why:
                        return why
        return ""

    def unread_code(self, methods: list, stmts: list[Stmt], names: list[str] = (), line: int = 0) -> str:
        """Why callback code may set any ivar: `methods`, the code `stmts`, the methods called `names` and everything
        they call. It is so when one makes a receiver-less call that is neither the project's (then its code is read
        too) nor a known method of a controller or Kernel. A work list, so a long chain of helpers is no deep recursion."""
        todo, read = list(methods), set()
        why = self._unread_stmts(stmts, todo)
        for name in names:
            why = why or self._unread_call(name, line, todo)
        while todo and not why:
            m = todo.pop()
            if id(m) not in read:
                read.add(id(m))
                why = self._unread_method(m, todo)
        return why

    def _unread_stmts(self, stmts: list[Stmt], todo: list) -> str:
        for st in walk_stmts(stmts):
            targets = [st.target] if st.kind in ("assign", "opassign") else []
            for e in stmt_exprs(st):
                if not _self_call(e) or e.name == "super":
                    continue                # `_unread_method` follows `super`: it needs the method's name
                name, _ = _sent(e)
                why = self._unread_call(name + "=" if any(e is t for t in targets) else name, e.line, todo)
                if why:
                    return why
        return ""

    def _unread_call(self, name: str, line: int, todo: list) -> str:
        project = self.project
        if name in _SENDS:
            return f"a call with a computed name (line {line})"
        found: list[MethodIR] = []
        eng = engine(project)
        line_of, mine = project.ancestors(self.cls), False
        for n in eng.alias_names(name):
            m = project.find_method(self.cls, n)
            found += [m] if m is not None else []
            found += outside_methods(project, self.cls, n)
            # a `define_method` anywhere is read, but only one of this controller's own makes the name known here
            defined = eng.dyn.get(n, [])
            todo += defined
            mine = mine or any(d.owner in line_of for d in defined)
        todo += found
        if found or mine or name in _PLAIN_CALLS or name.endswith(_PLAIN_SUFFIXES) or name in self._own_declared():
            return ""
        return f"{name} (line {line}) is not in the project and may set it"

    def _own_declared(self) -> set:
        """Names `delegate`, `attr_reader` ... define in the controller itself or a module or class it comes from."""
        key = ("proven_own_declared", self.cls)
        hit = self.project.cache.get(key)
        if hit is None:
            hit = self.project.cache[key] = set()
            for a in self.project.ancestors(self.cls):
                info = self.project.classes.get(a)
                for d in info.defs if info is not None else ():
                    hit |= _declared_in(d.body + d.concern_included, False)     # this makes a name known
        return hit

    def _unread_method(self, m: MethodIR, todo: list) -> str:
        if m.partial:
            return f"{m.name} ({m.file}:{m.line}) cannot be read"
        stmts = default_stmts(m) + m.body
        if any(e.kind == "other" and e.value == "super" or _self_call(e) and e.name == "super"
               for st in walk_stmts(stmts) for e in stmt_exprs(st)):
            line = self.project.ancestors(self.cls)
            above = line[line.index(m.owner) + 1:] if m.owner in line else []
            parent = next((self.project.classes[a].methods[m.name] for a in above
                           if a in self.project.classes and m.name in self.project.classes[a].methods), None)
            if parent is None:
                return f"super in {m.name} ({m.file}:{m.line}) is not in the project and may set it"
            todo.append(parent)
        return self._unread_stmts(stmts, todo)

    def own_login(self, name: str) -> str | None:
        """The ivar callback `name` checks, when it is a project's own login check."""
        # `session` / `cookies` of the project's own are not the ones Rails keeps the login in
        m = self.lookup(name) if self.framework == "rails" and all(map(self.rails_own, ("session", "cookies"))) else None
        if not isinstance(m, MethodIR) or m.partial or m.params or m.defaults:
            return None
        return self.user_guard(m.body)

    @staticmethod
    def own_login_slots(ivar: str) -> frozenset:
        """What earlier code may not touch: the ivar, any write to it that is not certainly the session's user, and
        every session and cookie key (the setter may read any of them)."""
        return frozenset({ivar, loose(ivar), "session:*", "cookies:*"})

    # -- the authenticators ---------------------------------------------------------------------------------------------
    def body(self, stmts: list[Stmt], setters: set, depth: int = 0) -> bool:
        """A method or filter block of exactly one statement: an F2, F3 or F5 form, or (depth 0 only, F6) one call
        to an F1 helper or to a method that is itself an F2, F3 or F5 form."""
        if len(stmts) != 1:
            return False
        s = stmts[0]
        if self.guard(s, setters):
            return True
        e = _value(s)
        if e is None or e.kind != "call":
            return False
        if self.warden_call(e) or self.http_call(e):
            return True
        if depth or e.block is not None or e.block_pass is not None or e.safe_nav \
                or not (e.receiver is None or e.receiver.kind == "self"):
            return False
        m = self.lookup(e.name)
        if m is None:
            return _literal_args(e) and self.devise_helper(e.name)
        return m is not False and _no_args(e) and self.method(m, setters, 1)

    def method(self, m: MethodIR, setters: set, depth: int = 0) -> bool:
        return not m.partial and not m.params and not m.defaults and self.body(m.body, setters, depth)

    def callback(self, name: str, setters: set) -> bool:
        m = self.lookup(name)
        if m is None:
            return self.devise_helper(name)
        return m is not False and self.method(m, setters)

    def block(self, b: Block, setters: set) -> bool:
        return not b.defaults and self.body(b.body, setters)

    def sets(self, stmts: list[Stmt]) -> set:
        """The `@current_x` an earlier callback of this body certainly sets: an F4 assignment, or a call of an F4
        reader."""
        if len(stmts) != 1:
            return set()
        e = _value(stmts[0])
        if _bare(e) and _no_args(e) and USER_VALUE_RE.match(e.name) and self.reader(e.name):
            return {"@" + e.name}
        name = self.assignment(stmts[0], ("||=", "="))
        return {name} if name else set()

    def callback_sets(self, name: str) -> set:
        if USER_VALUE_RE.match(name) and self.reader(name):
            return {"@" + name}
        m = self.lookup(name)
        return self.sets(m.body) if isinstance(m, MethodIR) and not m.partial else set()


def gate(project: RubyProject, route, info, proven: bool):
    """Demote a PROTECTED result none of whose trusted authenticators is a proven form. Never anything else."""
    if info.state != "protected" or (proven and not _framework_redefined(project)):
        return info
    info.reasons = [f"{NOT_PROVEN}: {info.source}"]
    info.state, info.source = "unknown", "none"
    project.gap(getattr(route, "file", ""), getattr(route, "line", 0), f"auth state unknown: {info.reasons[0]}")
    return info
