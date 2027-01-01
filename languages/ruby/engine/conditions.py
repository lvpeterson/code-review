"""The `if:` / `unless:` of a callback runs before the login check, and may log somebody in. So a condition counts as code
that may set the user, wherever its line stands and however it is written, unless every part of it is proven harmless here:
literals, plain reads of the request, an environment check, and a few Rails and Devise methods the project does not
redefine. A method of the project is harmless when its whole body is read and does nothing else."""
from __future__ import annotations

import re
from collections import Counter

from languages.ruby.engine.identity import engine
from languages.ruby.engine.ir import Block, Expr, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.outside import _EVALS, _sent, _text_of, other_hook, outside_methods, value_methods
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.proven import Forms, _RUBY_CORE, _defined, _framework_name

FORGERY_MACROS = ("protect_from_forgery", "skip_forgery_protection")
CALLBACK_MACRO = re.compile(r"^(?:(?:prepend|append|skip)_)?(?:before|after|around)_(?:action|filter)$|"
                            r"^skip_(?:action|filter|action_callback)$")
_LITERALS = ("sym", "str", "int", "float", "true", "false", "nil", "regex", "array", "hash", "range")
_OPERATORS = ("&&", "||", "and", "or", "!", "not", "==", "!=", "=~", "!~", "===")
_REQUEST = frozenset({
    "format", "get?", "post?", "put?", "patch?", "delete?", "head?", "options?", "xhr?", "xml_http_request?", "path",
    "fullpath", "original_fullpath", "url", "original_url", "host", "domain", "subdomain", "remote_ip", "ip", "method",
    "request_method", "content_type", "media_type", "content_mime_type", "user_agent", "referer", "referrer", "origin",
    "ssl?", "local?", "headers"})
_VALUE = frozenset({
    "json?", "html?", "xml?", "js?", "csv?", "pdf?", "rss?", "atom?", "turbo_stream?", "include?", "start_with?",
    "end_with?", "match?", "present?", "blank?", "nil?", "empty?", "in?", "key?", "has_key?", "to_s", "to_sym", "symbol",
    "downcase", "strip", "[]", "=="})
_RAILS = frozenset({"action_name", "controller_name", "controller_path", "params"})
_DEVISE = re.compile(r"^(?:devise_controller\?|is_navigational_format\?|current_(?:user|admin|account|member)|"
                     r"(?:user|admin|account|member)_signed_in\?)$")
_LAMBDAS = ("lambda", "proc")


def is_lambda(e: Expr) -> bool:
    return e.kind == "lambda" and e.value != "def" or e.kind == "call" and e.block is not None and not e.args and (
        e.receiver is None and e.name in _LAMBDAS
        or e.name == "new" and e.receiver is not None and e.receiver.kind == "const" and e.receiver.value == "Proc")


class Harmless:
    """Proves conditions of the callbacks of one controller harmless."""

    def __init__(self, forms: Forms):
        self.forms, self.project, self.cls = forms, forms.project, forms.cls

    def condition(self, e: Expr | None) -> bool:
        """The value of `if:` / `unless:`: a method name, a lambda, or an array of them."""
        if e is None:
            return False
        if e.kind == "array":
            return all(map(self.condition, e.args))
        if e.kind in ("sym", "str"):
            name = str(e.value).lstrip(":")
            return not e.parts and re.fullmatch(r"\w+[?!]?", name) is not None and self.method(name, frozenset())
        if is_lambda(e):
            return e.block is not None and self.block(e.block)
        return e.kind in ("true", "false", "nil")

    def block(self, b: Block) -> bool:
        me = {p.lstrip("*&").rstrip(":") for p in b.params}
        return not b.defaults and len(me) <= 1 and self.body(b.body, me, frozenset())

    def method(self, name: str, seen: frozenset) -> bool:
        """What a call of `name` without a receiver runs is harmless: every method of that name in the project is, or it
        has none and the name is one of the known ones."""
        project = self.project
        if name in seen or name in engine(project).aliases or outside_methods(project, self.cls, name) \
                or engine(project).dyn.get(name):
            return False
        if self.forms.rails_own(name) and project.find_method(self.cls, name) is None:
            return name in _RAILS or name == "request" or (_DEVISE.match(name) is not None and self.forms.run._has_devise())
        count, methods = self.names()
        found = methods.get(name, [])
        return (len(found) == count[name] and project.find_method(self.cls, name) is not None
                and all(not m.partial and not m.params and not m.defaults and self.body(m.body, set(), seen | {name})
                        for m in found))

    def body(self, stmts: list[Stmt], me: set, seen: frozenset) -> bool:
        for s in stmts:
            if s.rescues or s.ensure or s.target is not None:
                return False
            if s.kind == "if":
                if not (self.expr(s.cond, me, seen) and self.body(s.then, me, seen) and self.body(s.orelse, me, seen)):
                    return False
            elif s.kind not in ("expr", "return") or s.expr is not None and not self.expr(s.expr, me, seen):
                return False
        return True

    def expr(self, e: Expr | None, me: set, seen: frozenset) -> bool:
        if e is None or e.block is not None or e.block_pass is not None:
            return False
        if any(k.startswith(("<", "*")) for k in e.kwargs):
            return False
        if not all(self.expr(x, me, seen) for x in (*e.args, *e.parts, *kw_exprs(e))):
            return False
        if e.kind in _LITERALS or e.kind == "const":
            return True
        if e.kind == "other":
            return e.value == "conditional" and len(e.args) == 3
        if e.kind != "call":
            return False
        r = e.receiver
        if r is None or r.kind == "self" or r.kind == "lvar" and r.value in me:
            if r is None and e.name in _OPERATORS:
                return True
            return not e.args and not e.kwargs and self.method(e.name, seen)
        if e.name in _OPERATORS:
            return self.plain(e.name) and self.expr(r, me, seen)
        return self.reads(e, me, seen)

    def reads(self, e: Expr, me: set, seen: frozenset) -> bool:
        """A method call on a value: a chain that starts at the request, the parameters, a plain name or the environment."""
        r = e.receiver
        if r.kind == "const":
            text = str(r.value).lstrip(":")
            return (text == "Rails" and e.name == "env" and not e.args or text == "ENV" and e.name in ("[]", "fetch", "key?")
                    or text == "Mime" and e.name == "[]") and self.project.resolve_const(text, []) is None
        env = r.kind == "call" and r.name == "env" and r.receiver is not None and r.receiver.kind == "const"
        request = r.kind == "call" and r.name == "request"
        if not (e.name in _VALUE or request and e.name in _REQUEST and not e.args
                or env and re.fullmatch(r"\w+\?", e.name) and not e.args):
            return False
        user = r.kind == "call" and re.match(r"current_", r.name or "") is not None
        return (self.plain(e.name) and self.expr(r, me, seen)
                and not (user and self.names()[0][e.name]))

    def names(self) -> tuple[Counter, dict]:
        """How often the project defines each name, in any way, and the methods of each name that can be read."""
        hit = self.project.cache.get("conditions_names")
        if hit is None:
            methods: dict[str, list] = {}
            for f in self.project.files.values():
                for m in [*f.top_methods, *(m for c in f.classes for m in c.methods + c.concern_class_methods)]:
                    methods.setdefault(m.name, []).append(m)
            hit = self.project.cache["conditions_names"] = (Counter(n for n, _ in _defined(self.project)), methods)
        return hit

    def plain(self, name: str) -> bool:
        """The project gives no class of Ruby or Rails its own `name`."""
        made = self.project.cache.get("conditions_core_methods")
        if made is None:
            made = self.project.cache["conditions_core_methods"] = {
                m.name for f in self.project.files.values() for c in f.classes
                if c.name in _RUBY_CORE or _framework_name(c.name) for m in c.methods}
        return name not in made and not value_methods(self.project, name)


# -- where such a macro may stand ------------------------------------------------------------------------------------------
_NOWHERE = "<no controller>"


def placed_macros(project: RubyProject) -> list[tuple[str | None, str, Expr]]:
    """(class the line belongs to, file, call) for every macro of the project that may have a condition. The class is None
    when it cannot be told, as for `base.before_action` in a hook or for a method of a module: it may be any controller."""
    hit = project.cache.get("conditions_placed")
    if hit is None:
        hit = project.cache["conditions_placed"] = []
        for rel in sorted(project.files):
            fir = project.files[rel]
            groups = [(None, fir.top), *((None, default_stmts(m) + m.body) for m in fir.top_methods)]
            for c in fir.classes:
                known = c.name if c.kind == "class" else None
                groups += [(known, c.body), (c.name, c.concern_included),
                           *((known, default_stmts(m) + m.body) for m in c.methods),
                           *((c.name, default_stmts(m) + m.body) for m in c.concern_class_methods)]
            for owner, stmts in groups:
                hit += [(o, rel, e) for o, e in _placed(project, stmts, owner)]
    return hit


def _is_macro(e: Expr) -> bool:
    return (e.name in FORGERY_MACROS or e.name in ("rate_limit", "force_ssl") or CALLBACK_MACRO.match(e.name) is not None
            or e.name == "with_options" and e.block is not None and any(
                _is_macro(x) for _, x in _placed(None, e.block.body, None)))


def _placed(project: RubyProject | None, stmts: list[Stmt], owner: str | None):
    def of(r: Expr | None, own: str | None) -> str | None:
        while r is not None and r.kind == "call" and r.name == "singleton_class":
            r = r.receiver
        if r is None or r.kind == "self":
            return own
        if r.kind != "const" or project is None:
            return None
        return project.resolve_const(str(r.value).lstrip(":"), []) or str(r.value).lstrip(":")

    def ex(e: Expr | None, own: str | None):
        if e is None:
            return
        inner = own
        if e.kind == "call":
            name, args = _sent(e)
            sent = Expr("call", e.line, name=name or "", args=args, kwargs=e.kwargs, block=e.block, block_pass=e.block_pass,
                        dyn_keys=e.dyn_keys)
            if _is_macro(sent):
                yield of(e.receiver, own), sent
            if name in _EVALS:
                inner = of(e.receiver, own)
                text = _text_of(args[0]) if args and e.block is None else None
                if text and ("_action" in text or "_filter" in text or "forgery" in text or "rate_limit" in text):
                    yield from st(parse_source(text, "").top, inner)
            elif name == "on_load" and e.block is not None:
                inner = _NOWHERE if other_hook(e) else None
        elif e.kind == "other" and e.value in ("class", "module") and e.args and e.args[0].kind == "const":
            inner = of(e.args[0], own) if e.value == "class" else None
        for x in (e.receiver, *e.args, *e.parts, *kw_exprs(e), e.block_pass):
            yield from ex(x, inner if e.kind == "other" else own)
        if e.block is not None:
            yield from st(default_stmts(e.block) + e.block.body, inner)

    def st(lst: list[Stmt], own: str | None):
        for s in lst:
            for x in (s.target, s.expr, s.cond):
                yield from ex(x, own)
            for part in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues)):
                yield from st(part, own)

    yield from st(stmts, owner)
