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
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt, default_stmts
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.tables import AUTHENTICATE_SCOPE_RE, USER_VALUE_RE

NOT_PROVEN = "authenticator form not on the proven list"

_HTTP_AUTH = {"authenticate_or_request_with_http_basic", "authenticate_or_request_with_http_token"}
_DECLARERS = {"delegate", "attr", "attr_reader", "attr_accessor", "mattr_reader", "mattr_accessor", "cattr_reader",
              "cattr_accessor", "thread_mattr_reader", "thread_mattr_accessor", "def_delegator", "def_delegators",
              "def_instance_delegator", "def_instance_delegators", "attribute"}
_LITERALS = {"sym", "str", "true", "false", "nil"}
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
            for st in walk_stmts(stmts):
                for e in stmt_exprs(st):
                    for x in expr_tree(e):
                        if x.kind == "call" and x.name in _DECLARERS:
                            out.update(str(a.value).lstrip(":@") for a in x.args if a.kind in ("sym", "str"))
        hit = project.cache["proven_declared"] = frozenset(out)
    return hit


def _bare(e: Expr | None, name: str | None = None) -> bool:
    """A receiver-less call with no block (and the given name)."""
    return (e is not None and e.kind == "call" and e.receiver is None and e.block is None and e.block_pass is None
            and not e.safe_nav and (name is None or e.name == name))


def _no_args(e: Expr) -> bool:
    return not e.args and not e.kwargs


def _literal_args(e: Expr) -> bool:
    vals = [x for a in e.args for x in (list(a.kwargs.values()) if a.kind == "hash" else [a])]
    return all(a.kind in _LITERALS for a in vals + list(e.kwargs.values()))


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


def _defined(project: RubyProject):
    """(name, plain) for every method the project defines anywhere, in any way. `plain` is (params, defaults, body,
    partial) of a `def`, None for an alias, a macro or a `define_method`. A name that cannot be read is None."""
    for fir in _irs(project):
        methods, stmts = _file_defs(fir)
        for m in methods:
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


def _framework_name(name: str) -> bool:
    return any(_under(name, root) for root in _FRAMEWORKS)


def _root_const(e: Expr | None) -> str | None:
    """The constant a receiver names, also as `X.singleton_class`."""
    while e is not None and e.kind == "call" and e.name == "singleton_class":
        e = e.receiver
    text = _const_text(e)
    return None if text is None else text.lstrip(":")


def _changes_framework(project: RubyProject) -> bool:
    if any(_framework_name(c) for c in project.classes):
        return True
    for fir in _irs(project):
        for st in _file_defs(fir)[1]:
            for x in (x for e in stmt_exprs(st) for x in expr_tree(e)):
                if x.kind != "call":
                    continue
                target = _root_const(x.receiver)
                if target is not None and _framework_name(target) and _sent(x)[0] in _CHANGERS:
                    return True
                # `on_load(:action_controller)` runs its block inside ActionController::Base
                if (x.name == "on_load" and x.block is not None and x.args
                        and str(x.args[0].value).startswith(("action_controller", "action_dispatch"))
                        and any(y.kind == "lambda" and y.value == "def"
                                or y.kind == "call" and _sent(y)[0] in _CHANGERS
                                for s in walk_stmts(x.block.body) for e in stmt_exprs(s) for y in expr_tree(e))):
                    return True
    return False


def _redefines_comparisons(project: RubyProject) -> bool:
    hit = project.cache.get("proven_comparisons")
    if hit is None:
        hit = project.cache["proven_comparisons"] = any(
            name is None or name in _COMPARISONS for name, _ in _defined(project))
    return hit


def _warden_strategies(project: RubyProject) -> bool:
    """The project registers a Warden strategy: code of its own decides who Warden / Devise say the caller is."""
    hit = project.cache.get("proven_strategies")
    if hit is None:
        hit = any(_under(a.lstrip(":"), s) for c in project.classes for a in project.ancestors(c) for s in _STRATEGIES)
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
            for name, plain in _defined(project))
        project.cache["proven_framework"] = hit
    return hit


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
