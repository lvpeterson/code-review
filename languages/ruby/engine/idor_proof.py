"""The two claims RB-IDOR-001 has to earn, both allow-lists over the code of one run.

`unproven`: why an id of a route cannot be cleared -- every read of it must be the key of a scoped lookup, in code that
was all read. `straight`: the record is found and written with nothing in between that could refuse the request."""
from __future__ import annotations

import os
import re
from pathlib import Path

from checks.idor import _is_id_like
from core.fsutil import _SKIP_DIRS, read_text_safe
from languages.ruby.engine.auth import _BENIGN_OPAQUE
from languages.ruby.engine.entries import _AUTH_CALLBACK
from languages.ruby.engine.entry_ir import _RENDERS
from languages.ruby.engine.idor_policy import owner_replaced
from languages.ruby.engine.idor_scope import Code, Judge, facts, inner, is_var, own_call, params_read, walk
from languages.ruby.engine.ir import Expr, Stmt, default_stmts
from languages.ruby.engine.lookups import chain_root, lookup_keys
from languages.ruby.engine.project import RUBY_SKIP_DIRS
from languages.ruby.engine.rails_actions import _find_template
from languages.ruby.engine.rules_auth import _gem_present

_HARMLESS_CALLS = frozenset("render redirect_to redirect_back redirect_back_or_to head respond_to respond_with params "
                            "session flash cookies raise fail logger t l translate localize authorize authorize! "
                            "policy_scope authorized_scope current_ability permitted_to? can? cannot? allowed_to? puts "
                            "halt redirect content_type status headers json body error! present declared request env "
                            "erb haml slim".split())
_CONVERSIONS = frozenset({"to_i", "to_s", "to_param", "presence"})
_SAFE_REQUEST = frozenset("xhr? format remote_ip user_agent method get? post? put? patch? delete? ssl? local? "
                          "variant".split())
_MACROS = frozenset(
    "before_action after_action around_action prepend_before_action append_before_action prepend_around_action "
    "before_filter after_filter around_filter skip_before_action skip_after_action skip_around_action "
    "skip_before_filter protect_from_forgery skip_forgery_protection helper_method helper layout rescue_from include "
    "extend prepend load_and_authorize_resource authorize_resource check_authorization skip_authorization_check "
    "skip_authorize_resource respond_to private public protected attr_reader attr_accessor attr_writer "
    "wrap_parameters http_basic_authenticate_with verify_authorized verify_policy_scoped add_flash_types "
    "rescue_from_unauthorized self primary_abstract_class "
    # Sinatra and Grape
    "get post put patch delete head options before after helpers set enable disable use configure error not_found "
    "version format prefix resource resources namespace params requires optional desc route_param mount content_type "
    "default_format default_error_formatter group route".split())
_MODULES = frozenset({"Pundit", "Pundit::Authorization", "CanCan::ControllerAdditions", "ActionController::Live",
                      "ActionController::MimeResponds", "ActiveStorage::SetCurrent", "ActionPolicy::Controller"})
_MODEL_MACROS = frozenset("belongs_to has_many has_one has_and_belongs_to_many validates validates_presence_of "
                          "validates_uniqueness_of validates_length_of enum attr_accessor attr_reader attr_readonly "
                          "primary_abstract_class has_one_attached has_many_attached has_rich_text delegate scope "
                          "accepts_nested_attributes_for has_secure_password devise".split())
_MODEL_BASES = frozenset({"ApplicationRecord", "ActiveRecord::Base"})
_STOCK_CHECKS = frozenset("presence uniqueness length format inclusion exclusion numericality allow_nil "
                          "allow_blank on message".split())
_FINDERS = frozenset("find find! find_by find_by! find_by_id find_by_id! where first take".split())
_PLAIN_STEPS = frozenset("includes preload eager_load lock".split())
WRITES = frozenset("destroy destroy! delete update update! update_attribute update_attributes update_column "
                    "update_columns update_all delete_all destroy_all toggle! increment! decrement!".split())
# `params` as a whole, or anything of `request` that is not known to carry no id
_PARAMS_SOURCE = re.compile(r"params(?!\s*\[\s*(?::\w+|\"\w+\"|'\w+')\s*\])(?![\w?])|\brequest\s*\[|\brequest\."
                            r"(?!(?:xhr\?|format|remote_ip|user_agent|method|get\?|post\?|put\?|patch\?|delete\?|ssl\?|"
                            r"local\?|variant)(?![\w?]))")
_VIEWS = (".erb", ".haml", ".slim", ".jbuilder", ".builder", ".rabl", ".arb")
_VIEW_CODE = frozenset({"helpers", "components", "views"})
_ENGINES = frozenset("erb haml slim erubi liquid markdown builder nokogiri sass scss".split())
_URL_OPTIONS = ("default_url_options", "url_options")
_SURE = frozenset("destroy destroy! delete delete_all destroy_all".split())
_UPDATES = frozenset("update update! update_attribute update_attributes update_column update_columns update_all".split())
_REQUEST_STEPS = frozenset("[] require permit fetch dig to_i to_s presence".split())
_TENANT_GEMS = ("apartment", "ros-apartment", "acts_as_tenant", "activerecord-multi-tenant")
_REOPENS = frozenset("class_eval class_exec instance_eval include prepend extend send __send__ public_send "
                     "default_scope define_method alias_method before_destroy before_update before_save after_find "
                     "after_initialize validate set_callback attr_readonly".split())
_PARAMS_KEY = re.compile(r"params\s*\[\s*[:\"'](\w+)")


# -- what a view can read -------------------------------------------------------------------------------------------------

def view_reads(project) -> tuple[bool, frozenset]:
    """(some view or view helper takes `params` as a whole, the keys they read). Views are not followed."""
    hit = project.cache.get("rb_view_reads")
    if hit is None:
        texts = []
        for top, dirs, files in os.walk(project.root):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and d not in RUBY_SKIP_DIRS]
            parts = set(os.path.relpath(top, project.root).replace("\\", "/").split("/"))
            # presenters, serializers and the like may be handed the controller or the view
            helper = bool(_VIEW_CODE & parts) or "app" in parts and "controllers" not in parts
            texts += [read_text_safe(Path(top) / f) for f in files
                      if f.endswith(_VIEWS) or helper and f.endswith(".rb")]
        for info in project.classes.values():
            for _, s in project.class_body(info.name) if info.name.endswith("Controller") else []:
                e = s.expr
                if e is not None and e.kind == "call" and e.name == "helper":
                    mods = [str(a.value).lstrip(":") for a in e.args if a.kind == "const"]
                    methods = [m for x in mods if x in project.classes for m in project.classes[x].methods.values()]
                    bodies = [m.body for m in methods] + ([e.block.body] if e.block is not None else [])
                    if any(x.kind == "call" and x.name in ("params", "request") for b in bodies for x in inner(b)):
                        texts.append("params")
                if e is None or e.kind != "call" or e.name != "helper_method":
                    continue
                for a in e.args:
                    m = project.find_method(info.name, str(a.value).lstrip(":"))
                    if m is not None and any(x.kind == "call" and x.name == "params" for x in inner(m.body)):
                        texts.append("params")
        hit = project.cache["rb_view_reads"] = (any(_PARAMS_SOURCE.search(t or "") for t in texts),
                                                frozenset(k for t in texts for k in _PARAMS_KEY.findall(t or "")))
    return hit


# -- clearing an id -------------------------------------------------------------------------------------------------------

def login_only(project, unresolved: str) -> bool:
    """A missing callback that is a library's login of a person: it loads nothing by an id of the route."""
    match = _AUTH_CALLBACK.fullmatch(unresolved)
    if match is None:
        return False
    name = match.group(1)
    return name == "verify_authenticity_token" or name[len("authenticate_"):-1] in facts(project).people


def _reads_request(stmts: list) -> bool:
    return any(x.kind == "call" and x.name in ("params", "request") and x.receiver is None for x in inner(stmts))


def _fixed_options(body: list) -> bool:
    """`{ locale: I18n.locale }`: nothing but literals and the locale."""
    return all(x.kind in ("hash", "str", "sym", "int", "nil", "const")
               or x.kind == "call" and x.receiver is not None and str(x.receiver.value) == "I18n"
               for x in inner(body))


def error_handlers_read(project) -> bool:
    """`error do` / `not_found do` of a Sinatra app reads the request."""
    hit = project.cache.get("rb_idor_errors")
    if hit is None:
        tops = [s for rel in sorted(project.files) for s in project.files[rel].top]
        tops += [s for name in sorted(project.classes) for _, s in project.class_body(name)]
        hit = project.cache["rb_idor_errors"] = any(
            x.kind == "call" and x.name in ("error", "not_found") and x.receiver is None and x.block is not None
            and _reads_request(x.block.body) for x in inner(tops))
    return hit


def class_doubt(project, cls: str | None) -> str:
    """Why the class may run code that is not seen."""
    for name in project.ancestors(cls) if cls else []:
        info = project.classes.get(name)
        if info is None:
            if name not in _BENIGN_OPAQUE | _MODULES | {"Sinatra::Base", "Sinatra::Application", "Grape::API",
                                                        "Grape::API::Instance", "Object"}:
                return "a class or module the controller takes code from is not in the project"
            continue
        if info.partial:
            return "the controller could not be fully read"
        for options in _URL_OPTIONS:
            if options in info.methods and not _fixed_options(info.methods[options].body):
                return "the options of every URL are built by code that was not followed"
        for _, s in project.class_body(name):
            e = s.expr
            if s.kind in ("assign", "opassign"):
                continue
            if e is None:
                return "the class body has code that was not followed"
            if e.kind == "call" and (e.receiver is not None and e.receiver.kind != "self" or e.name not in _MACROS):
                return "a class-level macro that was not read may add behaviour"
            if e.kind == "call" and e.name == "layout" and any(a.kind not in ("str", "false", "nil") for a in e.args):
                return "the layout is picked by code that was not followed"
            if e.kind == "call" and e.name == "rescue_from":
                handlers = [x for a in (e.block_pass, *e.kwargs.values()) if a is not None
                            for x in [project.find_method(cls, str(a.value).lstrip(":"))] if x is not None]
                bodies = [m.body for m in handlers] + ([e.block.body] if e.block is not None else [])
                if any(x.kind == "call" and x.name in ("params", "request") for b in bodies for x in inner(b)):
                    return "an error handler reads the request"
    return ""


def _run_doubt(project, result) -> str:
    run = result.run
    if not run.bodies:
        return "the route's code was not found or not read"
    if result.unread:
        return result.unread
    if run.notes or run.doubt:
        return "part of what runs for this route was not read"
    missing = [b for b in run.bodies if b.unresolved and not login_only(project, b.unresolved)]
    if missing:
        return "a callback of this route is not in the project"
    if not result.complete and not any(b.unresolved for b in run.bodies):
        return "part of what runs for this route was not read"
    if run.changed:
        return "`params` is changed or handed on as a whole"
    if any(b.method is not None and b.method.partial for b in run.bodies):
        return "a method of this route could not be fully read"
    return class_doubt(project, run.cls)


def _is_params(e: Expr) -> bool:
    return e.kind == "call" and (e.name == "params" and own_call(e)
                                 or e.name == "declared" and e.receiver is None)


def _literals(e: Expr) -> list:
    return [str(x.value).lstrip(":") for x in walk(e) if x.kind in ("str", "sym")]


class _Reads:
    """Every statement of the run: the first thing that reads the id outside a scoped lookup, or cannot be told."""

    def __init__(self, code: Code, name: str, allowed: set):
        self.code, self.name, self.allowed = code, name, allowed

    def chain(self, steps: list) -> str:
        """`params` and what is called on it, innermost first."""
        if not steps:
            return "`params` is used as a whole"
        first = steps[0]
        args = [*first.args, *first.kwargs.values()]
        if first.name in ("[]", "require", "fetch", "dig", "key?", "has_key?", "include?"):
            key = first.args[0] if first.args else None
            if key is None or key.kind not in ("str", "sym"):
                return "a `params` key is computed"
            key = str(key.value).lstrip(":")
            if key in ("captures", "splat"):
                return "a captured path part is read"
            if key == self.name and not (id(first) in self.allowed
                                         and all(s.name in _CONVERSIONS for s in steps[1:])):
                return "it is read outside a scoped lookup"
            return ""
        if first.name == "permit" and args and all(a.kind in ("str", "sym") for a in first.args) and not first.kwargs:
            return "it is read outside a scoped lookup" if self.name in _literals(first) else ""
        return "`params` is used as a whole"

    def expr(self, e: Expr | None) -> str:
        if e is None:
            return ""
        why = ""
        steps: list = []
        x = e
        while x.kind == "call" and x.receiver is not None and not _is_params(x):
            steps.append(x)
            x = x.receiver
        if _is_params(x):
            why = self.chain(steps[::-1])
            for s in steps:
                for a in (*s.args, *s.kwargs.values(), s.block_pass):
                    why = why or self.expr(a)
                if s.block is not None:
                    why = why or self.stmts(s.block.body)
            return why
        if e.kind == "call":
            why = self.call(e)
            if why:
                return why
            if e.receiver is not None and e.receiver.kind == "call" and e.receiver.name in ("request", "env") \
                    and e.receiver.receiver is None:
                if e.name not in _SAFE_REQUEST:
                    return "the request is read directly"
                skip = True
            else:
                skip = False
            if e.receiver is not None and e.receiver.kind != "self" and not skip:
                why = self.expr(e.receiver)
        elif e.kind == "other" and e.value == "super":
            return "`super` is not followed"
        elif e.kind == "self":
            return "the controller itself is handed on"
        elif e.kind == "ivar" and str(e.value) in ("@_params", "@params", "@_request"):
            return "the request is read directly"
        for a in (e.block_pass, *e.args, *e.parts, *e.dyn_keys, *e.kwargs.values()):
            why = why or self.expr(a)
            if why:
                return why
        return self.stmts(e.block.body) if e.block is not None else ""

    def call(self, e: Expr) -> str:
        if not own_call(e):
            return ""
        name = e.name
        if name in ("request", "env"):
            return "the request is read directly"
        if self.code.method_of(name) is not None:     # its body is walked with the others
            return "" if name in self.code.readers else "the calls go deeper than was followed"
        if name in _HARMLESS_CALLS or name.endswith(("_path", "_url")):
            return ""
        if not e.args and name.startswith("current_") \
                and (name[len("current_"):] in facts(self.code.project).people or name == "current_ability"):
            return ""
        if name.startswith("__rb_body"):
            return ""
        return f"`{name}` is not in the project and may read it"

    def stmts(self, stmts: list) -> str:
        for s in stmts:
            for x in (s.target, s.expr, s.cond):
                why = self.expr(x)
                if why:
                    return why
            for inside in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues)):
                why = self.stmts(inside)
                if why:
                    return why
        return ""


def _rendered(e: Expr) -> list:
    """The templates `render` names, None for one that cannot be told."""
    out = []
    for a in e.args:
        if a.kind in ("str", "sym"):
            out.append(str(a.value).lstrip(":"))
        elif a.kind == "call" and a.name == "new":
            out.append(None)
    options = dict(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            options.update(a.kwargs)
    out += [str(v.value).lstrip(":") if v.kind in ("str", "sym") else None
            for k, v in options.items() if k.lstrip(":") in ("template", "action")]
    return out


def _unseen_template(project, run, action) -> str:
    calls = [x for b in run.bodies for x in inner(b.stmts) if x.kind == "call" and x.receiver is None]
    if run.framework == "rails":
        controller = str(run.route.meta.get("controller"))
        renders = [x for x in calls if x.name in _RENDERS]
        own = action is not None and any(x.kind == "call" and x.name in _RENDERS and x.receiver is None
                                         for x in inner(action.body))
        if action is not None and not own and _find_template(project, run.cls, controller, action.name) is None:
            return "the template this action renders was not found"
        for x in renders:
            for name in _rendered(x) if x.name == "render" else []:
                if name is None or _find_template(project, run.cls, controller, name.rsplit("/", 1)[-1]) is None \
                        and not _template_file(project, name):
                    return "a template or view object this route renders was not found"
        return ""
    renders = [x for x in calls if x.name in _ENGINES]
    if not renders:
        return ""
    if any(_has_end(project, rel) for rel in sorted(project.files)) \
            or any(not x.args or x.args[0].kind not in ("sym", "str")
                   or not _template_file(project, str(x.args[0].value).lstrip(":")) for x in renders):
        return "a template this route renders is not a file of the project"
    return error_handlers_read(project) and "an error handler reads the request" or ""


def _has_end(project, rel: str) -> bool:
    key = ("rb_idor_end", rel)
    if key not in project.cache:
        project.cache[key] = bool(re.search(r"^__END__\r?$", read_text_safe(Path(project.root) / rel) or "", re.M))
    return project.cache[key]


def _template_file(project, name: str) -> bool:
    files = project.cache.get("rb_idor_templates")
    if files is None:
        files = set()
        for top, dirs, found in os.walk(project.root):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and d not in RUBY_SKIP_DIRS]
            rel = os.path.relpath(top, project.root).replace("\\", "/")
            if "views" in rel.split("/"):
                under = rel.split("views", 1)[1].strip("/")
                for f in found:
                    if not f.endswith(".rb"):
                        stem = f.split(".")[0].lstrip("_")
                        files.update({stem, f"{under}/{stem}".lstrip("/")})
        project.cache["rb_idor_templates"] = files
    return name in files


def unproven(project, result, names: list, code: Code | None, judge: Judge | None) -> dict:
    """{id name: why the route cannot be cleared of it}."""
    why = _run_doubt(project, result) if result is not None else "the route's code was not found or not read"
    if why:
        return dict.fromkeys(names, why)
    run = result.run
    out: dict = {}
    views, keys = view_reads(project)
    action = getattr(run.action, "method", None)
    why = _unseen_template(project, run, action)
    if not why and run.framework != "rails" and any(b.method is None and getattr(b.src, "params", None)
                                                    for b in run.bodies):
        why = "the block takes path parts as parameters"
    elif not why and run.framework != "rails" and error_handlers_read(project):
        why = "an error handler reads the request"
    elif not why and views:
        why = "a view or view helper, which is not followed, takes `params` as a whole"
    if why:
        return dict.fromkeys(names, why)
    allowed: set = set()
    for sites in code.sites.values():
        for site in sites:
            keyed = lookup_keys(site.expr) if site.expr.kind == "call" else []
            if keyed and judge.scoped(site):
                allowed.update(id(params_read(x)) for _, x in keyed if params_read(x) is not None)
    bodies = [b.stmts for b in run.bodies] + [default_stmts(m) + m.body for m in code.readers.values()]
    loader = judge.cancan_loader()
    for name in names:
        if loader is not None and not (loader[0] and name == loader[1]):
            out[name] = "CanCan loads a record before the action, and its check is not shown to cover it"
            continue
        if name in keys:
            out[name] = "a view or view helper, which is not followed, reads it"
            continue
        reads = _Reads(code, name, allowed)
        for stmts in bodies:
            why = reads.stmts(stmts)
            if why:
                out[name] = why
                break
    return out


# -- a certain finding ----------------------------------------------------------------------------------------------------

def clean_model(project, name: str) -> bool:
    """A model of the project that declares whose its records are, with nothing that could scope or refuse by
    itself."""
    info = project.classes.get(name)
    if info is None or _hooked_records(project) or not _owned(project, name) \
            or owner_replaced(project, name):
        return False
    if _changed_outside(project) & set(project.ancestors(name)):
        return False
    for a in project.ancestors(name):
        info = project.classes.get(a)
        if info is None:
            if a not in _MODEL_BASES | {"Object"}:
                return False
            continue
        if info.partial or info.singleton_methods.keys() & (_FINDERS | WRITES | {"all", "default_scope"}) \
                or info.methods.keys() & (WRITES | {"readonly?"}) or info.includes or info.extends or info.prepends:
            return False
        for _, s in project.class_body(a):
            e = s.expr
            if s.kind in ("assign", "opassign"):
                continue
            if e is None or e.kind != "call" or e.name not in _MODEL_MACROS:
                return False
            options = [k for x in (e, *(y for y in e.args if y.kind == "hash")) for k in x.kwargs]
            if e.name.startswith("validates") and any(k.lstrip(":") not in _STOCK_CHECKS for k in options):
                return False
            # `scope :find`, `delegate :destroy`
            if e.name in ("scope", "delegate") and any(a.kind in ("sym", "str")
                                                       and str(a.value).lstrip(":") in _FINDERS | WRITES | {"all"}
                                                       for a in e.args):
                return False
        bodies = [s for _, s in project.class_body(a)]
        bodies += [s for t in (info.methods, info.singleton_methods) for m in t.values() for s in m.body]
        if any(x.kind == "const" and str(x.value) == "Current" or x.kind == "call" and x.name.startswith("current_")
               for x in inner(bodies)):
            return False
    return True


def _owned(project, name: str) -> bool:
    """The person model, or one that `belongs_to :user`."""
    return name == "User" or any(
        e is not None and e.kind == "call" and e.name == "belongs_to" and e.args
        and str(e.args[0].value).lstrip(":") == "user" for e in (s.expr for _, s in project.class_body(name)))


def _hooked_records(project) -> bool:
    """Code that adds to every model from outside: `on_load(:active_record)`, `ActiveRecord::Base.include(..)`."""
    hit = project.cache.get("rb_hooked_records")
    if hit is None:
        hit = project.cache["rb_hooked_records"] = any(
            x.kind == "call" and (x.name == "on_load" and any(str(a.value).lstrip(":") == "active_record" for a in x.args)
                                  or x.receiver is not None and x.receiver.kind == "const"
                                  and str(x.receiver.value).lstrip(":") in _MODEL_BASES
                                  and x.name in ("include", "prepend", "extend", "send", "class_eval", "default_scope"))
            for rel in sorted(project.files) for x in inner(project.files[rel].top))
    return hit


def _changed_outside(project) -> set:
    """Classes that code elsewhere reopens through a call: `Post.class_eval`, `Post.include(..)`, an observer."""
    hit = project.cache.get("rb_changed_classes")
    if hit is None:
        hit = set()
        for rel in sorted(project.files):
            fir = project.files[rel]
            bodies = [fir.top, *(m.body for m in fir.top_methods)]
            bodies += [m.body for c in fir.classes for m in (*c.methods, *c.concern_class_methods)]
            bodies += [[s for _, s in project.class_body(name)] for name in [c.name for c in fir.classes]
                       if name in project.classes]
            hit |= {str(x.receiver.value).lstrip(":") for b in bodies for x in inner(b)
                    if x.kind == "call" and x.name in _REOPENS and x.receiver is not None and x.receiver.kind == "const"}
        if any(n.endswith("Observer") for n in project.classes):
            hit |= set(project.classes)
        project.cache["rb_changed_classes"] = hit
    return hit


def _conditions(c: Expr) -> tuple:
    pairs = dict(c.kwargs)
    for a in c.args:
        if a.kind == "hash":
            pairs.update(a.kwargs)
    return pairs, [a for a in c.args if a.kind != "hash"]


def _single(c: Expr) -> bool:
    """The call picks by one id and by nothing else."""
    pairs, plain = _conditions(c)
    if c.name in ("find", "find!") or c.name.startswith("find_by_"):
        return len(plain) == 1 and not pairs
    return not plain and len(pairs) == 1 and _is_id_like(next(iter(pairs)).lstrip(":"))


def finder(project, e: Expr) -> bool:
    """`Post.find(..)`, `Post.includes(..).find_by(..)`: straight off a clean model, by one id and nothing else."""
    if e.kind != "call" or e.receiver is None:
        return False
    x, picks = e, []
    while x.kind == "call" and x.receiver is not None:
        if x.name in _FINDERS and not (x.name in ("first", "take") and not x.args):
            picks.append(x)
        elif x.name not in _PLAIN_STEPS | {"first", "take"}:
            return False
        x = x.receiver
    return x.kind == "const" and len(picks) == 1 and _single(picks[0]) \
        and clean_model(project, str(x.value).lstrip(":"))


def _tenants(project) -> bool:
    """Something outside the models may limit whose rows a query sees: a tenant gem, a session setting, middleware."""
    hit = project.cache.get("rb_idor_tenants")
    if hit is None:
        gems = any(_gem_present(project, g) for g in _TENANT_GEMS)
        tops = [s for rel in sorted(project.files) for s in project.files[rel].top]
        tops += [s for name in sorted(project.classes) for _, s in project.class_body(name)]
        calls = inner(tops)
        hit = project.cache["rb_idor_tenants"] = gems or any(
            x.kind == "call" and (
                x.name == "execute" and any(y.kind == "str" and str(y.value).upper().startswith("SET ")
                                            for a in x.args for y in walk(a))
                or x.name in ("use", "insert", "insert_before", "insert_after", "unshift")
                and getattr(x.receiver, "name", "") == "middleware"
                and any(a.kind == "const" and not str(a.value).lstrip(":").startswith("Rack::") for a in x.args))
            for x in calls)
    return hit


def _from_request(code: Code, v: Expr, deeper: bool = True) -> bool:
    """The value is provably what the request sent: `params[:x]`, or a `*_params` method that is nothing else."""
    while v.kind == "call" and v.receiver is not None and v.name in _REQUEST_STEPS:
        v = v.receiver
    if not own_call(v) or v.args:
        return False
    if v.name == "params":
        return True
    m = code.method_of(v.name) if deeper and v.name.endswith("_params") else None
    return m is not None and len(m.body) == 1 and m.body[0].kind == "expr" \
        and _from_request(code, m.body[0].expr, False)


def _sure_write(code: Code, e: Expr, by_id: bool = False) -> bool:
    """A destroy or delete, or an update with a value of the request (`Post.update(id, ..)`: not the id itself)."""
    if e.name in _SURE:
        return True
    if e.name not in _UPDATES:
        return False
    values = [*e.args[1 if by_id else 0:], *e.kwargs.values()]
    values += [v for a in values if a.kind == "hash" for v in a.kwargs.values()]
    return any(_from_request(code, v) for v in values)


def _by_id(project, code: Code, e: Expr, found: set) -> bool:
    """A write that takes the id itself: `Post.destroy(id)`, `Post.where(id: x).update_all(..)`."""
    if not _sure_write(code, e, id(e) in found):
        return False
    if id(e) in found:
        return e.receiver is not None and e.receiver.kind == "const" \
            and clean_model(project, str(e.receiver.value).lstrip(":"))
    r = e.receiver
    return r is not None and id(r) in found and finder(project, r)


def _current(stmt) -> bool:
    return any(x.kind == "call" and x.name.startswith("current_") or x.kind == "const" and str(x.value) == "Current"
               for x in inner([stmt]))


def straight(project, code: Code, run, found: set) -> int:
    """The line where the record of one of the lookups `found` (ids of its expressions) is written, when every
    statement up to there is a plain load; 0 otherwise."""
    if _tenants(project):
        return 0
    bound: set = set()
    budget = [200]

    def write(e: Expr | None) -> bool:
        if e is None or e.kind != "call":
            return False
        if _by_id(project, code, e, found):
            return True
        return _sure_write(code, e) and is_var(e.receiver) and str(e.receiver.value) in bound

    def load(e: Expr) -> bool:
        if id(e) in found or e.kind == "call" and finder(project, e):
            return True
        root = chain_root(e)
        return root.kind == "call" and root.name == "params" or e.kind in ("str", "sym", "int", "nil", "true", "false")

    def go(stmts: list, stack: tuple) -> int | None:
        """The line of the write, 0 when something else is on the way, None when the list ends first."""
        for s in stmts:
            budget[0] -= 1
            e = s.expr
            if budget[0] < 0 or e is None and s.kind != "if" or _current(s):
                return 0
            if s.kind == "if":
                return s.line if write(s.cond) else 0
            if write(e) and s.kind in ("expr", "assign"):
                return s.line
            if s.kind in ("assign", "opassign") and is_var(s.target) and (s.kind == "assign" or s.op == "||="):
                if not load(e):
                    return 0
                name = str(s.target.value)
                bound.discard(name)
                if id(e) in found and finder(project, e):
                    bound.add(name)
                continue
            m = code.method_of(e.name) if s.kind == "expr" and own_call(e) and not e.args and e.block is None else None
            if m is None or m.name in stack or m.partial:
                return 0
            got = go(default_stmts(m) + m.body, (*stack, m.name))
            if got is not None:
                return got
        return None

    for b in run.bodies:
        if b.role == "after":
            continue
        if b.unresolved:
            if login_only(project, b.unresolved) and "admin" not in b.unresolved:
                continue
            return 0
        if b.maybe or b.role == "around":
            return 0
        got = go(b.stmts, ())
        if got is not None:
            return got
    return 0


__all__ = ["WRITES", "class_doubt", "clean_model", "login_only", "straight", "unproven", "view_reads"]
