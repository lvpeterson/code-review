"""Is a record lookup limited to what the logged-in person may see? Judged on the code of one route's run.

Quiet is a closed list; everything else stays reported:
  * a chain from the person that stays inside what they have (`has_many` / `has_one` / a scope of the model; or one
    `belongs_to` group followed by its `has_many`), with no raw SQL condition;
  * a condition on the person in the same chain;
  * a policy scope or `accessible_by` whose policy or ability puts an owner condition on the person;
  * an `authorize` of that very record (its policy compares the record's owner), or a guard comparing its owner whose
    refusal does nothing with the record, on every path before anything uses it;
  * CanCan's `load_and_authorize_resource` of this very record, unchanged, with an ability with an owner condition.

A creating finder is never quiet, and a role test never proves ownership. Without a proven login no policy, scope or
ability is proof: the missing person's nil owns the records nobody owns."""
from __future__ import annotations

from checks.idor import _is_id_like
from languages.ruby.engine.auth import _applies, class_events
from languages.ruby.engine.idor_code import SAME_RECORD, Code, Site, inner, is_var, leaves, own_call, params_read, reaches, walk
from languages.ruby.engine.idor_owner import QUERY as _QUERY, WIDENS, camel, facts
from languages.ruby.engine.idor_policy import authorizers, owner_replaced
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.lookups import chain_root

_OWNERS = frozenset("user owner author creator account organization organisation org company team tenant member "
                    "customer workspace".split())
_WRITERS = frozenset("destroy destroy! delete update update! destroy_by delete_by find_or_create_by "
                     "find_or_create_by!".split())
# these may make the record the id names
_CREATING = frozenset("find_or_create_by find_or_create_by! find_or_initialize_by first_or_create first_or_create! "
                      "first_or_initialize create_or_find_by create_or_find_by! build new create create!".split())
_DENIALS = ("NotAuthorized", "AccessDenied")
# steps that pick records out, and what is done to the records picked
_FINDERS = frozenset("find find! first first! last last! take take! find_by find_by! find_by_id find_by_id! sole "
                     "find_sole_by find_sole exists? "
                     "destroy destroy! delete update update! destroy_by delete_by update_all delete_all destroy_all "
                     "pluck count".split())
_RAW_WHERE = frozenset("where not having find_by find_by! rewhere destroy_by delete_by".split())
_CONDITIONS = frozenset("where find_by find_by! find_sole_by exists? destroy_by delete_by".split())
_HALTS = frozenset("raise fail halt error! throw abort redirect".split())     # `redirect` is Sinatra's, it halts
_RESPONDS = frozenset("render redirect_to redirect_back redirect_back_or_to head redirect".split())
_REFUSALS = _HALTS | _RESPONDS
_RENDER_OPTIONS = frozenset({"plain", "json", "status", "text", "nothing"})
_CANCAN_LOADS = frozenset({"load_and_authorize_resource", "load_resource"})
_CANCAN_MACROS = _CANCAN_LOADS | {"authorize_resource"}
# calls between a lookup and its check that cannot be what uses the record
_QUIET_CALLS = frozenset("params logger t l translate localize session flash authorize authorize! policy_scope "
                         "authorized_scope current_ability raise fail head halt redirect_to redirect render".split())
# a relation stays one, of no more rows, through these
_NARROWING = frozenset("where includes preload eager_load joins left_joins left_outer_joins order reorder select "
                       "distinct lock references readonly strict_loading".split())


# -- judging ---------------------------------------------------------------------------------------------------------------

def _noun(value: Expr) -> str:
    return value.name[len("current_"):]


def _raw(x: Expr) -> bool:
    """A condition that is not given as keys and values."""
    return x.name in _RAW_WHERE and any(a.kind != "hash" for a in x.args)


def _const(x: Expr) -> str:
    return str(x.value).lstrip(":") if x is not None and x.kind == "const" else ""


class Judge:
    def __init__(self, code: Code, project, login: bool = False, action: str | None = None):
        self.code, self.facts = code, facts(project)
        self.allow = authorizers(project)
        self.project = project
        self.login, self.action = login, action
        self._busy: set = set()

    def person(self, x: Expr | None) -> bool:
        return own_call(x) and not x.args and self.facts.owner(x.name)

    def owner_pair(self, key: str, value: Expr) -> bool:
        """`user: current_user`, `user_id: current_user.id`, `account_id: current_user.account_id`."""
        base = key[:-3] if key.endswith("_id") else key
        if self.person(value):
            return base in _OWNERS or base == _noun(value)
        if value.kind == "call" and not value.args and self.person(value.receiver):
            attr = value.name
            if attr == "id":
                return base in ("user", "owner", "author", "creator") or base == _noun(value.receiver)
            return base == (attr[:-3] if attr.endswith("_id") else attr) and base in _OWNERS
        return False

    def walk_steps(self, model: str, steps: list, owner: bool, picked: bool = False) -> str | None:
        """The model of what `steps` (innermost first) give from records of `model`; None: they may leave them."""
        deep = not owner
        for i, s in enumerate(steps):
            name = s.name
            if name in WIDENS | _CREATING or _raw(s):
                return None
            declared = self.facts.declared(model)
            if name in declared:
                macro, target, through, narrow = declared[name]
                if not narrow:
                    return None
                if macro == "scope":
                    if picked:
                        return None
                    continue
                if s.args or s.block is not None:
                    return None
                if macro == "belongs_to":
                    # `current_user.team.posts`: the rows of the person's own team, by the approved exception
                    after = steps[i + 1].name if i + 1 < len(steps) else ""
                    many = self.facts.declared(target).get(after, ("",))[0]
                    if not (owner and i == 0 and name in _OWNERS and many in ("has_many", "has_and_belongs_to_many")):
                        return None
                    model = target
                    continue
                if through and deep:
                    return None
                model, deep, picked = target, True, macro == "has_one"
            elif picked:
                if name not in SAME_RECORD:
                    return None
            elif name in _FINDERS or name.startswith("find_by_"):
                picked = True
            elif name not in _QUERY:
                return None
        return model

    def chain(self, e: Expr) -> str | None:
        """The model, when the chain ending in `e` is limited to the person; None when that is not shown."""
        steps = []
        x = e
        while x.kind == "call" and x.receiver is not None and x.receiver.kind != "self":
            steps.append(x)
            x = x.receiver
        steps.reverse()
        if any(s.name in WIDENS or _raw(s) for s in steps):
            return None
        if self.person(x):
            return self.walk_steps(camel(_noun(x)), steps, True)
        if is_var(x):
            model = self.variable(str(x.value))
            return None if model is None else self.walk_steps(model, steps, False)
        if own_call(x):
            if x.name in ("policy_scope", "authorized_scope", "authorized"):
                model = _const(x.args[0]) if len(x.args) == 1 and not x.kwargs else ""
                if not self.login or self.facts.defs.get(x.name) or not self.stock() or not self.allow.scope(model):
                    return None
                return self.walk_steps(model, steps, False)
            if not x.args and x.name in self.code.readers and x.name not in self._busy:
                model = self.reader(x.name)
                return None if model is None else self.walk_steps(model, steps, False)
        model = _const(x)
        if not model:
            return None
        for i, s in enumerate(steps):
            if any(t.name not in _QUERY for t in steps[:i]):
                return None
            if s.name == "accessible_by":
                ability = len(s.args) >= 1 and own_call(s.args[0]) and s.args[0].name == "current_ability" \
                    and self.stock()
                if self.login and ability and self.allow.ability(model):
                    return self.walk_steps(model, steps[i + 1:], False)
            if s.name in _CONDITIONS:
                pairs = dict(s.kwargs)
                for a in s.args:
                    if a.kind == "hash":
                        pairs.update(a.kwargs)
                if not any(k.startswith("<") for k in pairs) \
                        and any(self.owner_pair(k.lstrip(":"), v) and self._signed_in(v) for k, v in pairs.items()):
                    return self.walk_steps(model, steps[i + 1:], False, s.name not in _QUERY)
        return None

    def _signed_in(self, value: Expr) -> bool:
        """Without a login, `current_user` and `current_user&.id` are nil and pick the records nobody owns."""
        return self.login or not (self.person(value) or value.safe_nav)

    def reader(self, name: str) -> str | None:
        """What a method of the run gives, when its last expression is the only thing it can give."""
        body = self.code.readers[name].body
        last = body[-1] if body else None
        if last is None or last.expr is None or any(leaves(s) or s.rescues or s.ensure for s in body):
            return None
        self._busy.add(name)
        try:
            return self.expression(last.expr, last)
        finally:
            self._busy.discard(name)

    def expression(self, rhs: Expr, stmt: Stmt) -> str | None:
        if rhs.kind != "call":
            return None
        model = self.chain(rhs)
        if model is not None:
            return model
        for site in self.code.sites.get((self.code.files.get(id(stmt)), rhs.line), []):
            if site.stmt is stmt:
                return self.model_of(rhs) if self.refused(site, rhs) else None
        return None

    def variable(self, name: str) -> str | None:
        """Every assignment the run makes to `name` is scoped, and one of them always happens."""
        found = self.code.assigns.get(name)
        if not found or name in self._busy or name in self.code.odd or not any(top for _, top, _ in found):
            return None
        self._busy.add(name)
        try:
            models, again = set(), []
            for stmt, _, _ in found:
                rhs = stmt.expr
                if rhs is None or stmt.kind == "opassign" and stmt.op != "||=":
                    return None
                root = chain_root(rhs)
                if is_var(root) and str(root.value) == name:        # `scope = scope.where(..)`
                    steps = []
                    while rhs.kind == "call" and rhs.receiver is not None:
                        steps.append(rhs)
                        rhs = rhs.receiver
                    again.append(steps[::-1])
                    continue
                models.add(self.expression(rhs, stmt))
            if len(models) != 1 or None in models:
                return None
            model = models.pop()
            if any(self.walk_steps(model, steps, False) != model for steps in again):
                return None
            return model
        finally:
            self._busy.discard(name)

    def model_of(self, found: Expr) -> str:
        """The model a lookup gives a record of, "" when not known."""
        root = chain_root(found)
        if _const(root):
            steps = []
            x = found
            while x.kind == "call" and x.receiver is not None:
                steps.append(x.name)
                x = x.receiver
            return _const(root) if all(s in _QUERY or s in _FINDERS or s.startswith("find_by_") for s in steps) else ""
        return ""

    # -- the record is checked after it is found ------------------------------------------------------------------------
    def stock(self) -> bool:
        """The library picks the policy and the ability, and a refusal of it only refuses."""
        if "rb_idor_stock" not in self.project.cache:
            self.project.cache["rb_idor_stock"] = False
            names = self.facts.redefined()
            self.project.cache["rb_idor_stock"] = names is not None \
                and not names & {"policy", "pundit_user", "current_ability", "policy_class"} and self._refusals_plain()
        return self.project.cache["rb_idor_stock"]

    def _refusals_plain(self) -> bool:
        """Every `rescue_from`, `error` block and `rescue` that may catch a refusal does nothing with the record."""
        for cls in sorted(self.project.classes):
            for _, s in self.project.class_body(cls):
                e = s.expr
                if e is None or e.kind != "call" or e.receiver is not None or e.name not in ("rescue_from", "error"):
                    continue
                errors = [str(a.value) for a in e.args if a.kind in ("const", "str")]
                if errors and len(errors) == len(e.args) \
                        and not any(w in x for x in errors for w in (*_DENIALS, "StandardError", "Exception")):
                    continue
                given = e.kwargs.get("with", e.block_pass)
                method = self.project.find_method(cls, str(given.value).lstrip(":")) \
                    if given is not None and given.kind == "sym" else None
                body = e.block.body if e.block is not None else method.body if method is not None else None
                if body is None or not self.refusal_only(body, set()):
                    return False
            stack = [s for m in self.project.classes[cls].methods.values() for s in m.body]
            while stack:
                s = stack.pop()
                stack += [*s.then, *s.orelse, *s.ensure, *(x for r in s.rescues for x in r.body)]
                if any(any(w in c for c in r.classes for w in _DENIALS) and not self.refusal_only(r.body, set())
                       for r in s.rescues):
                    return False
        return True

    def permits(self, call: Expr, model: str, query: str = "") -> bool:
        """The rule `authorize`, `can?` or `allowed_to?` asks names the person."""
        name = call.name
        args = call.args
        options = {k.lstrip(":"): v for a in args if a.kind == "hash" for k, v in a.kwargs.items()}
        options.update({k.lstrip(":"): v for k, v in call.kwargs.items()})
        if set(options) - {"to"} or not self.login or not self.stock():
            return False
        args = [a for a in args if a.kind != "hash"]
        if name in ("can?", "cannot?") or name == "authorize!" and args and args[0].kind == "sym":
            return self.allow.ability(model)
        if "to" in options:
            query = str(options["to"].value)
        elif name == "allowed_to?" and args and args[0].kind == "sym":
            query = str(args[0].value)
        elif name in ("authorize", "authorize!") and len(args) > 1:
            query = str(args[1].value) if args[1].kind == "sym" else ""
        elif not query:
            query = f"{self.action}?" if self.action else ""
        query = query.lstrip(":")
        return bool(query) and self.allow.policy(model, query)

    def may_authorize(self, call: Expr, model: str) -> bool:
        if not own_call(call) or call.name not in ("authorize", "authorize!"):
            return False
        defs = self.facts.defs.get(call.name)
        if not defs:
            return self.facts.gems and self.permits(call, model)
        return self.stock() and all(self.owner_guard(m) for m in defs)

    def owner_guard(self, m) -> bool:
        """A project's own `authorize` is nothing but the guard on the owner of what it is given."""
        return not m.partial and bool(m.params) and len(m.body) == 1 and m.body[0].kind == "if" \
            and self.guards(m.body[0], {m.params[0]}, "method", "")

    def authorizes(self, e: Expr | None, names: set, found: Expr) -> bool:
        if not own_call(e) or e.name not in ("authorize", "authorize!"):
            return False
        return any(reaches(y, found) or is_var(y) and str(y.value) in names
                   or own_call(y) and not y.args and y.name in names for y in e.args) \
            and self.may_authorize(e, self.model_of(found))

    def refused(self, site: Site, found: Expr) -> bool:
        """`authorize record` or an owner guard, on every path, before anything else uses the record."""
        s = site.stmt
        top = s.expr
        if top is None or found.name in _WRITERS:       # a check after a write is too late
            return False
        if own_call(top) and top.name in ("authorize", "authorize!") \
                and any(reaches(a, found) for a in top.args):
            return self.may_authorize(top, self.model_of(found)) and not (site.after and site.after[0].caught)
        # a loader called by name: its first call must be on the straight line, and no later call may look up anew
        if site.reader and not (self.code.first_call.get(site.reader)
                                and (s.op == "||=" or self.code.calls.get(site.reader, 0) <= 1)):
            return False
        if not reaches(top, found):
            return False
        if s.kind in ("assign", "opassign") and is_var(s.target):
            names = {str(s.target.value)}
        elif site.method is not None and s.kind in ("expr", "return") and site.after and site.after[0].alias \
                and site.after[0].start == len(site.after[0].stmts):
            names = set()
        else:
            return False
        done: set = set()       # methods walked through: their bare call has run
        for seg in site.after:
            for stmt in seg.stmts[seg.start:]:
                sure = not seg.maybe and not seg.caught
                e = stmt.expr
                if stmt.kind == "expr" and own_call(e) and e.name in done and not e.args and e.block is None:
                    continue
                if sure and stmt.kind in ("expr", "assign") and self.authorizes(e, names, found):
                    return True
                if sure and stmt.kind == "if" and self.guards(stmt, names, seg.role if not seg.alias else "method",
                                                              self.model_of(found)):
                    return True
                if self.code.mentions([stmt], names, set(done)) or leaves(stmt) or self.unknown_call(stmt, done) \
                        or any(x.kind == "call" and x.name in _RESPONDS and x.receiver is None
                               or x.kind == "other" and x.value == "return" for x in inner([stmt])):
                    return False
            if seg.alias:
                if self.gives(seg.alias, names, found):
                    names = names | {seg.alias}
                done.add(seg.alias)
        return False

    def gives(self, method: str, names: set, found: Expr) -> bool:
        """The method's result is the record."""
        body = self.code.readers[method].body if method in self.code.readers else []
        last = body[-1] if body else None
        if last is None or last.expr is None:
            return False
        if last.kind in ("assign", "opassign") and is_var(last.target):
            return str(last.target.value) in names
        return is_var(last.expr) and str(last.expr.value) in names or reaches(last.expr, found)

    def refusal_only(self, stmts: list, names: set) -> bool:
        """The branch that turns the person away does nothing with the record."""
        def clean(x: Expr) -> bool:
            stmt = Stmt("expr", x.line, expr=x)
            return not self.code.mentions([stmt], names, set()) and not any(
                y.kind == "ivar" or own_call(y) and self.code.method_of(y.name) is not None for y in inner([stmt]))

        def harmless(e: Expr | None) -> bool:
            if e is None or e.kind in ("str", "sym", "int", "nil", "true", "false"):
                return True
            if e.kind == "other" and e.value == "return":
                return all(harmless(a) for a in e.args)
            if e.kind != "call":
                return False
            if e.name in ("&&", "and", "||", "or"):
                return harmless(e.receiver) and all(harmless(a) for a in e.args)
            given = [*e.args, *e.kwargs.values()]
            if e.name == "render" and own_call(e):
                keys = [k for a in e.args if a.kind == "hash" for k in a.kwargs] + list(e.kwargs)
                return all(a.kind == "hash" for a in e.args) \
                    and all(k.lstrip(":") in _RENDER_OPTIONS for k in keys) and all(clean(a) for a in given)
            logs = "logger" in (chain_root(e).name, getattr(e.receiver, "name", ""))
            return (own_call(e) and e.name in _REFUSALS or logs) and all(clean(a) for a in given)

        for x in stmts:
            flash = x.kind == "assign" and x.target is not None and x.target.kind == "call" \
                and x.target.receiver is not None and x.target.receiver.name == "flash"
            if x.kind == "return" or x.kind == "expr":
                if not harmless(x.expr):
                    return False
            elif not (flash and clean(x.expr)):
                return False
        return True

    def unknown_call(self, s: Stmt, done: set) -> bool:
        """A call that may use the record without naming it: `super`, a gem's helper."""
        for x in inner([s]):
            if x.kind == "other" and x.value == "super":
                return True
            if own_call(x) and x.name not in _QUIET_CALLS and x.name not in done and self.code.method_of(x.name) is None \
                    and not x.name.startswith("current_") and not x.name.endswith(("_path", "_url")):
                return True
        return False

    def guards(self, s: Stmt, names: set, role: str, model: str) -> bool:
        def record(x: Expr) -> bool:
            return is_var(x) and str(x.value) in names or own_call(x) and not x.args and x.name in names

        def compared(c: Expr, op: str) -> bool:
            if c.kind != "call" or c.name != op or c.receiver is None or len(c.args) != 1:
                return False
            for a, b in ((c.receiver, c.args[0]), (c.args[0], c.receiver)):
                if a.kind == "call" and not a.args and a.receiver is not None and record(a.receiver) \
                        and self.owner_pair(a.name, b) and self._signed_in(b) \
                        and not owner_replaced(self.project, model):
                    return True
                if record(a) and self.person(b) and self.login:
                    return True
            return False

        def permitted(c: Expr, names_: tuple) -> bool:
            return own_call(c) and c.name in names_ and any(record(a) for a in c.args) and self.facts.gems \
                and not self.facts.defs.get(c.name) and self.permits(c, model)

        def negated(c: Expr) -> Expr | None:
            if c.kind == "call" and c.name in ("!", "not"):
                return c.receiver if c.receiver is not None else (c.args[0] if c.args else None)
            return None

        def differs(c: Expr) -> bool:
            """True whenever the record is someone else's."""
            n = negated(c)
            if n is not None:
                return matches(n)
            if compared(c, "!=") or permitted(c, ("cannot?",)):
                return True
            return c.kind == "call" and c.name in ("||", "or") and c.receiver is not None and len(c.args) == 1 \
                and (differs(c.receiver) or differs(c.args[0]))

        def matches(c: Expr) -> bool:
            """True only for the owner."""
            if compared(c, "==") or permitted(c, ("can?", "allowed_to?")):
                return True
            return c.kind == "call" and c.name in ("&&", "and") and c.receiver is not None and len(c.args) == 1 \
                and (matches(c.receiver) or matches(c.args[0]))

        def halts(stmts: list) -> bool:
            # in a callback or a called method `return` only leaves that method; where rendering ends a callback,
            # `entry_ir.halting` has put a raise
            for x in stmts:
                e = x.expr
                if x.kind == "return" and role == "action":
                    return True
                if x.kind == "expr" and e is not None and e.kind == "call":
                    if e.receiver is None and e.name in _HALTS:
                        return True
                    if role == "action" and e.name in ("&&", "and") \
                            and any(y.kind == "other" and y.value == "return" for y in e.args):
                        return True
            return False

        def denies(stmts: list) -> bool:
            return halts(stmts) and self.refusal_only(stmts, names)

        if s.cond is None:
            return False
        if s.negated:
            return denies(s.then) and matches(s.cond)
        return denies(s.then) and differs(s.cond) or denies(s.orelse) and matches(s.cond)

    # -- CanCan ------------------------------------------------------------------------------------------------------
    def cancan_loader(self) -> tuple | None:
        """None: CanCan loads nothing before this action. Else (proven, the id it loads by, the model). Proven only for
        one `load_and_authorize_resource` of this very controller, with no option but `only:` / `except:`."""
        cls, action = self.code.cls, self.action
        if not cls:
            return None
        macros, skips = [], False
        for owner, s in self.project.class_body(cls):
            e = s.expr
            if e is None or e.kind != "call":
                continue
            if e.name in _CANCAN_MACROS:
                macros.append((owner, e.name))
            skips = skips or e.name.startswith(("skip_authorize", "skip_load", "skip_authorization"))
        if not any(name in _CANCAN_LOADS for _, name in macros):
            return None
        events, _ = class_events(self.project, cls)
        loads = [ev for ev in events if ev.macro in _CANCAN_LOADS]
        if loads and all(action is not None and _applies(ev, action) is False for ev in loads):
            return None
        short = cls.split("::")[-1].removesuffix("Controller")
        own = short[:-1] if short.endswith("s") else short
        if macros != [(cls, "load_and_authorize_resource")] or skips or len(loads) != 1 or action is None \
                or not self.facts.gems:
            return False, "", ""
        ev = loads[0]
        named = [str(a.value).lstrip(":") for a in ev.argexprs if a.kind == "sym"]
        options = {k.lstrip(":") for a in ev.argexprs if a.kind == "hash" for k in a.kwargs}
        if ev.cond or _applies(ev, action) is not True or options - {"only", "except"} or len(named) > 1:
            return False, "", ""
        model = camel(named[0]) if named else own
        key = "id" if not named or model == camel(own) else f"{named[0]}_id"
        # CanCan builds a new record, or only asks about the class: the record of that id is not checked
        unloaded = key == "id" and action in ("new", "create", "index")
        return self.login and not unloaded and self.stock() and self.allow.ability(model), key, model

    def cancan(self, e: Expr) -> bool:
        """`e` is the record CanCan has loaded and checked for this action."""
        loader = self.cancan_loader()
        if loader is None or not loader[0] or e.name not in ("find", "find!") or len(e.args) != 1:
            return False
        read = params_read(e.args[0])
        return read is not None and str(read.args[0].value).lstrip(":") == loader[1] and _const(e.receiver) == loader[2]

    def _made_later(self, site: Site) -> bool:
        """The lookup gives a relation, and the run calls a creating finder on a variable or a method of its own."""
        e = site.stmt.expr
        if e is None or e.kind != "call" or e.name not in _NARROWING:
            return False
        return any(x.expr.kind == "call" and x.expr.name in _CREATING and x.expr.receiver is not None
                   and (is_var(chain_root(x.expr)) or own_call(chain_root(x.expr)))
                   for found in self.code.sites.values() for x in found)

    def scoped(self, site: Site) -> bool:
        e = site.expr
        if e.name in _CREATING or self._made_later(site):
            return False
        outer = []
        # a later step of the same chain may narrow (`where(id: x).where(user: current_user)`) or widen (`.or(..)`)
        for head in (site.stmt.expr, site.stmt.cond):
            for x in walk(head):
                r = x.receiver if x.kind == "call" else None
                while r is not None and r is not e:
                    r = r.receiver
                if r is e:
                    outer.append(x)
        for x in outer:
            r = x.receiver
            while r is not e and r.name in _NARROWING | _CONDITIONS:
                r = r.receiver
            if r is e and x.name in _CREATING:
                return False
        narrowing = []      # the later conditions that still speak of the same rows
        for x in outer:
            r = x
            while r is not e and r.name in _NARROWING | _CONDITIONS:
                r = r.receiver
            if r is e:
                narrowing.append(x)
        if any(x.name in ("or", "unscoped", "unscope", "rewhere") for x in outer):
            return False
        if any(x.name in WIDENS or _raw(x) for x in outer):
            return False
        return self.chain(e) is not None or e.name == "where" and any(self.chain(x) is not None for x in narrowing) \
            or self.cancan(e) or self.refused(site, e)


__all__ = ["Code", "Judge", "Site", "facts", "inner", "walk"]
