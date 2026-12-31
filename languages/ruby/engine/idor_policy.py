"""Does a policy, ability or policy scope limit what it lets through to the person's own records? A short allow-list:
the body that applies is one owner comparison (`record.user == user`), alone or in an `&&`; a scope or `can` rule has a
hash condition on the person (`user: user`). Roles, `||`, early returns, helpers, blocks and a stand-in for a
missing person (`user ||= User.new`, `user&.id`) prove nothing."""
from __future__ import annotations

from languages.ruby.engine.ir import Expr, Stmt

_OWNERS = frozenset("user owner author creator".split())
_HOOKS = frozenset("pre_check default_rule alias_rule verify define_method alias_method prepend".split())
# query steps of a policy scope that give no more rows than they are given
_STEPS = frozenset("where includes preload eager_load joins left_joins left_outer_joins order reorder select distinct "
                   "lock references readonly strict_loading".split())


def walk_all(e: Expr | None):
    """`e` and every expression under it, block bodies included."""
    stack: list = [e] if e is not None else []
    while stack:
        x = stack.pop()
        if isinstance(x, Stmt):
            stack += [y for y in (x.target, x.expr, x.cond) if y is not None]
            stack += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
            continue
        yield x
        stack += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *x.dyn_keys, *x.kwargs.values())
                  if y is not None]
        stack += x.block.body if x.block is not None else []


def is_person(e: Expr) -> bool:
    if e.kind in ("lvar", "ivar"):
        return str(e.value).lstrip("@") in ("user", "current_user")
    return e.kind == "call" and (e.receiver is None or e.receiver.kind == "self") \
        and e.name in ("user", "current_user") and not e.args


def _stands_in(stmts: list) -> bool:
    """`user ||= User.new`, `user = user || Guest.new`, `user&.id`: something is put where no person is."""
    for s in stmts:
        if s.target is not None and is_person(s.target) \
                and (s.op == "||=" or s.expr is not None and s.expr.name in ("||", "or")):
            return True
        for head in (s.target, s.expr, s.cond):
            for x in walk_all(head):
                if x.safe_nav and x.receiver is not None and is_person(x.receiver) \
                        or x.block is not None and _stands_in(x.block.body):
                    return True
        if any(_stands_in(x) for x in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues))):
            return True
    return False


def _hands_itself(head: Expr | None) -> bool:
    """`self` anywhere but before a call: what gets it may add rules that are not seen here."""
    found = list(walk_all(head))
    called = {id(x.receiver) for x in found if x.receiver is not None}
    return any(x.kind == "self" and id(x) not in called for x in found)


def _owner_pair(key: str, value: Expr) -> bool:
    """`user: user`, `user_id: user.id`."""
    if key in _OWNERS:
        return is_person(value)
    return key.endswith("_id") and key[:-3] in _OWNERS and value.kind == "call" and value.name == "id" \
        and not value.args and value.receiver is not None and is_person(value.receiver)


def _owner_hash(e: Expr) -> bool:
    """A condition of the call is the person as owner, and no splat or computed key can replace it."""
    pairs = dict(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            pairs.update(a.kwargs)
    return not any(k.startswith("<") for k in pairs) \
        and any(_owner_pair(k.lstrip(":"), v) for k, v in pairs.items())


def _compares(e: Expr) -> bool:
    """`record.user == user`, `record.user_id == user.id` (either order), alone or in an `&&`."""
    if e.kind != "call" or e.receiver is None or len(e.args) != 1:
        return False
    if e.name in ("&&", "and"):
        return _compares(e.receiver) or _compares(e.args[0])
    if e.name != "==":
        return False
    for a, b in ((e.receiver, e.args[0]), (e.args[0], e.receiver)):
        r = a.receiver if a.kind == "call" and not a.args else None
        if r is not None and not r.args and r.receiver is None \
                and str(r.name or r.value).lstrip("@") == "record" and _owner_pair(a.name, b):
            return True
    return False


def _scoped(e: Expr) -> bool:
    """`scope.where(user: user)`, with further narrowing steps."""
    owned = False
    while e.kind == "call" and e.receiver is not None:
        if e.name not in _STEPS or e.block is not None or e.block_pass is not None:
            return False
        owned = owned or e.name == "where" and _owner_hash(e)
        e = e.receiver
    return owned and not e.args and str(e.name or e.value).lstrip("@") == "scope"


def owner_replaced(project, model: str) -> bool:
    """The model answers `record.user` / `record.user_id` with a method of its own."""
    return model in project.classes \
        and any(project.find_method(model, n + end) is not None for n in _OWNERS for end in ("", "_id"))


class Authorizers:
    def __init__(self, project):
        self.project = project
        self._rules = None

    # -- policies ----------------------------------------------------------------------------------------------------
    def _plain(self, cls: str) -> bool:
        if cls not in self.project.classes:
            return False
        for a in self.project.ancestors(cls):
            info = self.project.classes.get(a)
            if info is not None and info.partial:
                return False
        return not any(self.project.find_method(cls, n) is not None for n in ("user", "record", "scope")) \
            and not any(s.expr is not None and (s.expr.kind == "call" and s.expr.name in _HOOKS
                                                or s.expr.value == "alias")
                        for _, s in self.project.class_body(cls))

    def policy(self, model: str, query: str) -> bool:
        return bool(model) and not owner_replaced(self.project, model) \
            and self._method(f"{model}Policy", query, _compares)

    def scope(self, model: str) -> bool:
        return bool(model) and self._method(f"{model}Policy::Scope", "resolve", _scoped)

    def _method(self, cls: str, name: str, holds) -> bool:
        """The method that applies is this one expression."""
        m = self.project.find_method(cls, name) if self._plain(cls) else None
        if m is None or m.partial or len(m.body) != 1 or _stands_in(m.body):
            return False
        for a in self.project.ancestors(cls):
            info = self.project.classes.get(a)
            init = info.methods.get("initialize") if info is not None else None
            if init is not None and _stands_in(init.body):
                return False
        s = m.body[0]
        return s.kind in ("expr", "return") and s.expr is not None and not s.rescues and not s.ensure \
            and not any(x.block is not None for x in walk_all(s.expr)) and holds(s.expr)

    # -- CanCan's ability ----------------------------------------------------------------------------------------------
    def ability(self, model: str) -> bool:
        """Every `can` rule that reaches the model narrows, and there is one."""
        if self._rules is None:
            self._rules = self._read_rules()
        if not self._rules or not model or owner_replaced(self.project, model):
            return False
        names = {model, *self.project.ancestors(model)} if model in self.project.classes else {model}
        names |= {":all"}
        mine = [narrow for subjects, narrow in self._rules if subjects & names]
        return bool(mine) and all(mine)

    def _read_rules(self) -> list:
        """[(subjects, the rule narrows)]; [] when a part of the ability cannot be read."""
        found = []
        for name in sorted(self.project.classes):
            info = self.project.classes[name]
            if name != "Ability" and "CanCan::Ability" not in info.includes:
                continue
            if info.partial or set(info.includes) - {"CanCan::Ability"} or info.prepends \
                    or set(self.project.ancestors(name)) - {name, "CanCan::Ability", "Object"}:
                return []
            for m in info.methods.values():
                if m.partial or _stands_in(m.body) or not self._collect(m.body, found):
                    return []
        return found

    def _collect(self, stmts: list, out: list) -> bool:
        for s in stmts:
            for head in (s.target, s.expr, s.cond):
                if _hands_itself(head):
                    return False
                for e in walk_all(head):
                    if e.kind != "call" or e.receiver is not None and e.receiver.kind != "self":
                        continue
                    if e.name == "merge":
                        return False
                    if e.name == "can" and not self._rule(e, out):
                        return False
            inner = [*(x for r in s.rescues for x in r.body), *s.ensure]
            if not all(self._collect(x, out) for x in (s.then, s.orelse, inner)):
                return False
        return True

    def _rule(self, e: Expr, out: list) -> bool:
        if len(e.args) < 2:
            return False
        subject = e.args[1]
        subjects = set()
        for x in subject.args if subject.kind == "array" else [subject]:
            if x.kind == "const" and str(x.value).lstrip(":") in self.project.classes:     # `ALL` may be a list
                subjects.add(str(x.value).lstrip(":"))
            elif x.kind == "sym":
                subjects.add(":" + str(x.value).lstrip(":"))
            else:
                return False
        out.append((subjects, e.block is None and e.block_pass is None and _owner_hash(e)
                    and all(a.kind == "hash" for a in e.args[2:])))
        return True


def authorizers(project) -> Authorizers:
    if "rb_idor_authorizers" not in project.cache:
        project.cache["rb_idor_authorizers"] = Authorizers(project)
    return project.cache["rb_idor_authorizers"]


__all__ = ["Authorizers", "authorizers", "is_person", "owner_replaced", "walk_all"]
