"""What a call may do besides giving a value back: reject what it was handed, or end the request. For `taint_calls.py`."""
from __future__ import annotations

import re

from languages.ruby.engine.entry_ir import _halts_in_production
from languages.ruby.engine.ir import Expr, MethodIR, default_stmts
from languages.ruby.engine.sinks import SinkCtx, _is_model
from languages.ruby.engine.solver_resolve import get_resolver
from languages.ruby.engine.taint import mentioned, root_var
from languages.ruby.engine.taint_tables import (CLEAN_METHODS, CLEANSERS, FINDERS, MUTATORS, PASS_THROUGH,
                                                RELATION_METHODS)

_STOPS = frozenset("raise fail halt error! throw abort exit redirect redirect_to redirect_back head render".split())
# the framework's and the view's own calls: they are handed values all the time and reject none
_FRAMEWORK = frozenset("t translate l localize h j escape_javascript raw link_to button_to content_tag tag image_tag "
                       "url_for polymorphic_path polymorphic_url pluralize simple_format sanitize strip_tags safe_join "
                       "number_to_currency number_with_delimiter params require permit puts print p pp log render "
                       "redirect_to lambda proc logger".split())
_LIBRARIES = frozenset("File Pathname URI Addressable::URI JSON CGI ERB ERB::Util Base64 CSV Array Hash String Kernel "
                       "Time Date DateTime Rails I18n Shellwords SecureRandom Digest Digest::SHA256 Regexp Set "
                       "OpenStruct Math".split())
# a method that only runs one of these turns nothing away
_SINKS = frozenset("system exec spawn ` send_file send_data open".split())
_PLAIN = PASS_THROUGH | CLEAN_METHODS | frozenset(CLEANSERS) | RELATION_METHODS | FINDERS
_LOGS = frozenset("logger Rails".split())


def framework_call(name: str) -> bool:
    return name in _FRAMEWORK or name.endswith(("_path", "_url"))


def library(project, cls: str | None, r: Expr) -> bool:
    """A constant whose calls are no check of the project's: a known library, or a model's own query methods."""
    name = str(r.value).lstrip(":")
    return name in _LIBRARIES or _is_model(SinkCtx(project, cls, "", str, False), name)


def _reaches(project, method: MethodIR, cls: str | None, asks) -> bool:
    """`asks(method)` is True for this method or one it calls. It gives (found, the methods called). No recursion: a
    chain of calls may be very long. Cached per method."""
    cache = project.cache.setdefault("rb_reaches", {})
    key = (asks.__name__, method.file, method.line, method.name, cls)
    if key not in cache:
        stack, seen, cache[key] = [method], {(method.file, method.line)}, False
        while stack and not cache[key]:
            found, calls = asks(project, stack.pop(), cls)
            cache[key] = found
            for name, arity, singleton in calls:
                hit = get_resolver(project).lookup(cls, name, singleton, arity) if cls else None
                for m in hit[1] if hit else []:
                    if (m.file, m.line) not in seen:
                        seen.add((m.file, m.line))
                        stack.append(m)
    return cache[key]


def _may_stop(project, method: MethodIR, cls: str | None) -> tuple[bool, list]:
    """(something here may raise, end the request, change an argument or is not read; the own methods it calls)."""
    if method.partial:
        return True, []
    params = {p.lstrip("*&").rstrip(":") for p in method.params}
    calls: list = []
    for x in mentioned(default_stmts(method) + method.body):
        if x.kind == "other" and x.value in ("heredoc", "yield", "super"):
            return True, []
        if x.kind != "call":
            continue
        name, r = x.name, x.receiver
        if name in _STOPS or name.endswith("!") and name != "!" or name in ("super", "yield", "send", "eval") \
                or name in MUTATORS and root_var(r) in params:
            return True, []
        if r is None or r.kind == "self":
            if cls and get_resolver(project).lookup(cls, name, method.singleton, len(x.args)) is not None:
                calls.append((name, len(x.args), method.singleton))
            elif name not in _PLAIN and name not in _SINKS and not framework_call(name) \
                    and (x.args or x.kwargs or x.block is not None):
                return True, []
        elif r.kind == "const":
            if not library(project, cls, r):
                return True, []
        elif name[:1].isalpha() and name not in _PLAIN and not name.endswith("?"):
            while r.kind == "call" and r.receiver is not None:
                r = r.receiver
            if not (r.kind in ("call", "const") and str(r.name or r.value) in _LOGS):
                return True, []
    return False, calls


def _guards(project, method: MethodIR, cls: str | None) -> tuple[bool, list]:
    """(a statement here ends the request outside development and test; the own methods called as statements)."""
    calls = []
    for s in method.body:
        if _halts_in_production(s, "rails"):
            return True, []
        e = s.expr
        if s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None:
            calls.append((e.name, len(e.args), method.singleton))
    return False, calls


def harmless(project, method: MethodIR, cls: str | None) -> bool:
    """The method is read in full and provably neither raises, ends the request nor changes what it was handed."""
    return not _reaches(project, method, cls, _may_stop)


def leaves_in_production(project, method: MethodIR, cls: str | None) -> bool:
    """`def dev_only; raise unless Rails.env.development?`: in production the call does not come back."""
    return _reaches(project, method, cls, _guards)
