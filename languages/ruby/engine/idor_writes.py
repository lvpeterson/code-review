"""Is a record found through another column (a slug, a name) changed afterwards? A read alone is not reported.

The record is followed by name, without regard to order: through variables, the methods of the run that give it or are
given it, blocks over it and what is reached from it. A check that proves the login (`authenticate`, a secret of the
record) on every path before each write makes a lookup by e-mail or user name quiet."""
from __future__ import annotations

import re

from languages.ruby.engine.idor_code import inner, is_var, own_call
from languages.ruby.engine.idor_owner import facts
from languages.ruby.engine.ir import Expr, Stmt, default_stmts
from languages.ruby.engine.lookups import chain_root, column_keys, secret_column

_WRITERS = frozenset("update update_attribute update_attributes update_column update_columns update_all destroy delete "
                     "destroy_all delete_all destroy_by delete_by save create insert_all upsert_all toggle increment! "
                     "decrement! touch purge purge_later attach detach update_counters reset_counters".split())
# these mean something else on a string, an array or a hash: only on the record itself or an association of a model
_COLLECTION = frozenset("<< push concat clear delete".split())
_READ_BANGS = frozenset("! take! first! last! find! find_by! find_sole_by! reload! lock! valid! validate! authorize! "
                        "sign_in!".split())
_VERB = re.compile(r"(?:create|destroy|delete|remove|update|add|regenerate|mark|reset|send_reset)_\w+")
# what follows one of these is no longer the record
_CONVERTED = frozenset("attributes dup clone as_json to_h to_s to_json to_xml serializable_hash serialize errors slice "
                       "pluck map ids id count size length sum to_i to_param present? blank? nil? exists? any? empty? "
                       "persisted? valid? class model_name".split())
_ITERATORS = frozenset("each map each_with_index each_with_object find_each tap then with_lock flat_map collect select "
                       "filter reject".split())
# a call that changes a record given to it, by its name
_ACTS_ON = re.compile(r"(?:destroy|delete|remove|archive|publish|cancel|approve|reset|disable|deactivate|purge)\w*!?")

_IDENTITY = frozenset("email username user_name login phone phone_number".split())
_CHECKS = frozenset("authenticate authenticate! valid_password? authenticated? verify_password authenticate_password "
                    "valid_otp? verify_otp authenticate_otp".split())
_HALTS = frozenset("raise fail halt error! throw abort".split())
_LITERALS = frozenset("str sym int float nil true false const".split())
_STORES = frozenset("session cookies flash logger Rails".split())       # keeping or logging a record changes nothing


def written(project, run, code, site, method, cls) -> int | None:
    """The line where the record `site` finds (or one reached from it) is changed; 0 when it cannot be told; None when
    nothing changes it, or the login it was picked for is checked first. `method`, `cls`: the method holding the lookup,
    when it is not code of the run."""
    bodies = [b for b in run.bodies if not b.unresolved] if run is not None else []
    stmts = [s for b in bodies for s in b.stmts]
    methods = dict(code.readers) if code is not None else {}
    if method is not None:
        info = project.classes.get(cls) if cls else None
        methods.update({m.name: m for m in (info.methods.values() if info is not None else ())})
        methods[method.name] = method
    for m in methods.values():
        stmts += default_stmts(m) + m.body
    record = _Record(project, site.expr, methods, method.name if method is not None else "")
    record.follow(stmts)
    writes = record.writes(stmts)
    if not writes:
        outside = method is not None and run is not None and method.name in record.names \
            and not any(x.kind == "call" and x.name == method.name for b in bodies for x in inner(b.stmts))
        return 0 if outside else None       # handed to code that was not followed
    if _identity_only(site.expr) and (_checked_in_chain(stmts, site.expr) or record.guarded(bodies, writes)):
        return None
    return min(x.line for x in writes)


def _identity_only(e: Expr) -> bool:
    columns = [k for k, _ in column_keys(e)]
    return bool(columns) and all(k in _IDENTITY for k in columns)


def _checked_in_chain(stmts: list, found: Expr) -> bool:
    """`User.find_by(email: e)&.authenticate(password)`: what goes on is the person, or nothing."""
    for x in inner(stmts):
        if x.kind == "call" and (x.name in _CHECKS or x.name in ("try", "try!") and x.args
                                 and str(x.args[0].value).lstrip(":") in _CHECKS):
            r = x.receiver
            while r is not None and r is not found:
                r = r.receiver
            if r is found:
                return True
    return False


def _is_model(info) -> bool:
    return any("models" in d.file.replace("\\", "/").split("/") for d in info.defs)


class _Record:
    def __init__(self, project, found: Expr, methods: dict, outside: str):
        self.project, self.found, self.methods = project, found, methods
        self.outside = outside      # the method outside the run whose value may be the record
        self.names: set = set()     # variables and own methods that give the record or what is reached from it
        if "rb_idor_assocs" not in project.cache:
            project.cache["rb_idor_assocs"] = {name for model in project.classes
                                               for name, v in facts(project).declared(model).items() if v[0] != "scope"}
        self.assocs = project.cache["rb_idor_assocs"]

    # -- following -------------------------------------------------------------------------------------------------------
    def is_record(self, e: Expr | None) -> bool:
        if e is None:
            return False
        if e is self.found:
            return True
        if is_var(e):
            return str(e.value) in self.names
        if e.kind == "other":
            if e.value in ("assignment", "operator_assignment"):
                return len(e.args) == 2 and self.is_record(e.args[1])
            return e.value in ("conditional", "parenthesized_statements") and any(map(self.is_record, e.args))
        if e.kind != "call":
            return False
        if e.name in ("||", "or", "&&", "and"):
            return self.is_record(e.receiver) or any(map(self.is_record, e.args))
        if own_call(e):
            return e.name in self.names and not chain_root(e).name.startswith("current_")
        if self.outside and e.name == self.outside and e.name in self.names:
            return True
        return e.name not in _CONVERTED and self.is_record(e.receiver)

    def _name(self, target: Expr | None, value: Expr | None) -> None:
        if target is None or not self.is_record(value):
            return
        if is_var(target):
            self.names.add(str(target.value))
        elif target.kind == "array":
            self.names.update(str(t.value) for t in target.args if is_var(t))

    def _statements(self, stmts: list):
        stack = list(stmts)
        while stack:
            s = stack.pop()
            yield s
            stack += [*s.then, *s.orelse, *s.ensure, *(x for r in s.rescues for x in r.body)]
            for x in inner([Stmt("expr", s.line, expr=y) for y in (s.expr, s.cond) if y is not None]):
                if x.block is not None:
                    stack += x.block.body

    def follow(self, stmts: list) -> None:
        for _ in range(6):
            before = len(self.names)
            for s in self._statements(stmts):
                if s.kind in ("assign", "opassign"):
                    self._name(s.target, s.expr)
                elif s.kind == "loop" and s.target is not None:
                    self._name(s.target, s.cond)
            for x in inner(stmts):
                if x.kind == "other" and x.value in ("assignment", "operator_assignment") and len(x.args) == 2:
                    self._name(x.args[0], x.args[1])
                if x.kind != "call":
                    continue
                if x.block is not None and x.name in _ITERATORS and self.is_record(x.receiver):
                    self.names.update(p.lstrip("*&").rstrip(":") for p in x.block.params)
                m = self.methods.get(x.name) if own_call(x) else None
                if m is not None:
                    self.names.update(p.lstrip("*&").rstrip(":") for p, a in zip(m.params, x.args)
                                      if self.is_record(a))
            for name, m in self.methods.items():
                body = m.body
                given = [s.expr for s in self._statements(body) if s.kind == "return"]
                if body:
                    last = body[-1]
                    given.append(last.target if last.kind in ("assign", "opassign") else last.expr)
                if any(map(self.is_record, given)):
                    self.names.add(name)
            if len(self.names) == before:
                return

    # -- writing ---------------------------------------------------------------------------------------------------------
    def _writer(self, name: str, x: Expr) -> bool:
        if name in _COLLECTION:
            r = x.receiver
            assoc = r.kind == "call" and r.name in self.assocs
            if name == "delete":
                return assoc or not x.args or r is self.found
            return assoc
        if name in _WRITERS or name.endswith("_ids=") or _VERB.fullmatch(name) and (x.args or x.kwargs):
            return True
        if name.endswith("!"):
            return name not in _READ_BANGS and not name.startswith("find_")
        return name in self._model_writers()

    def _model_writers(self) -> set:
        """Methods of the models that write on their own record."""
        cache = self.project.cache
        if "rb_idor_writers" not in cache:
            out = set()
            for info in self.project.classes.values():
                if not _is_model(info):
                    continue
                for m in info.methods.values():
                    if any(x.kind == "call" and x.name in _WRITERS and (x.receiver is None or x.receiver.kind == "self")
                           for x in inner(m.body)):
                        out.add(m.name)
            cache["rb_idor_writers"] = out
        return cache["rb_idor_writers"]

    def writes(self, stmts: list) -> list:
        out = []
        if self.found.name in ("destroy_by", "delete_by"):
            out.append(self.found)
        for x in inner(stmts):
            if x.kind != "call":
                continue
            if x.receiver is not None and self.is_record(x.receiver):
                by_name = x.block_pass is not None and x.block_pass.kind == "sym" \
                    and str(x.block_pass.value).lstrip(":") in _WRITERS
                sent = x.name in ("send", "public_send", "__send__") and x.args and x.args[0].kind in ("sym", "str") \
                    and str(x.args[0].value).lstrip(":") in _WRITERS
                if by_name or sent or self._writer(x.name, x):
                    out.append(x)
            elif self._given_away(x):
                out.append(x)
        return out

    def _given_away(self, x: Expr) -> bool:
        """`Posts::Destroy.call(post)`, `Archiver.new(post).publish!`: other code changes what it is given."""
        root = chain_root(x)
        if own_call(x) and x.name in self.methods or root.name.startswith("current_") \
                or (str(root.value).lstrip(":") if root.kind == "const" else root.name) in _STORES:
            return False
        given, r = [], x
        while r is not None and r.kind == "call":
            given += [*r.args, *r.kwargs.values()]
            r = r.receiver
        if not any(self.is_record(a) and (is_var(a) or a is self.found or own_call(a)) for a in given):
            return False
        const = str(r.value).lstrip(":") if r is not None and r.kind == "const" else ""
        info = self.project.classes.get(const)
        writing = info is not None and not _is_model(info) and any(
            y.kind == "call" and y.name in _WRITERS
            for t in (info.methods, info.singleton_methods) for m in t.values() for y in inner(m.body))
        return bool(_ACTS_ON.fullmatch(x.name) or const and _ACTS_ON.search(const.split("::")[-1].lower())
                    or writing and x.name in ("call", "perform", "perform_later", "perform_async", "run", "execute",
                                              "save", "submit"))

    # -- a checked login -------------------------------------------------------------------------------------------------
    def _secret_of(self, e: Expr) -> bool:
        return e.kind == "call" and secret_column(e.name) and self.is_record(e.receiver)

    def _compares(self, sides: list) -> bool:
        """A secret of the record against a value that is not written in the code."""
        secret = [any(self._secret_of(y) for y in inner([Stmt("expr", x.line, expr=x)])) for x in sides]
        return any(secret) and any(not s and x.kind not in _LITERALS for s, x in zip(secret, sides))

    def holds(self, c: Expr | None, truth: bool) -> bool:
        """`c` being `truth` shows that the person knows the record's password or secret."""
        if c is None:
            return False
        if c.kind == "other":
            if c.value in ("assignment", "operator_assignment") and len(c.args) == 2:
                return self.holds(c.args[1], truth)
            return c.value == "parenthesized_statements" and len(c.args) == 1 and self.holds(c.args[0], truth)
        if c.kind != "call":
            return False
        sides = [y for y in (c.receiver, *c.args) if y is not None]
        if c.name in ("!", "not") and len(sides) == 1:
            return self.holds(sides[0], not truth)
        if c.name in ("&&", "and", "||", "or"):
            either = (c.name in ("&&", "and")) == truth
            return (any if either else all)(self.holds(y, truth) for y in sides)
        if c.name == "!=":
            return not truth and self._compares(sides)
        if not truth:
            return False
        if c.name in _CHECKS:
            return self.is_record(c.receiver)
        if c.name == "==":
            return self._compares(sides)
        if c.name in ("secure_compare", "fixed_length_secure_compare"):
            return self._compares(c.args)
        return c.name == "is_password?" and self._compares(sides)

    def guarded(self, bodies: list, writes: list) -> bool:
        """Each write comes after the check on every path. Writes in methods called by name are not looked into."""
        safe: set = set()

        def mark(e: Expr | None, sure: bool) -> None:
            if e is None:
                return
            if sure:
                safe.add(id(e))
            if e.kind == "call" and e.name in ("&&", "and", "||", "or") and e.receiver is not None:
                mark(e.receiver, sure)
                for a in e.args:
                    mark(a, sure or self.holds(e.receiver, e.name in ("&&", "and")))
                return
            if e.kind == "other" and e.value == "conditional" and len(e.args) == 3:
                mark(e.args[0], sure)
                mark(e.args[1], sure or self.holds(e.args[0], True))
                mark(e.args[2], sure or self.holds(e.args[0], False))
                return
            for y in (e.receiver, e.block_pass, *e.args, *e.parts, *e.kwargs.values()):
                mark(y, sure)
            for s in e.block.body if e.block is not None else []:
                walk([s], sure)

        def walk(stmts: list, sure: bool) -> bool:
            """Whether what follows `stmts` is checked."""
            for s in stmts:
                if s.kind == "if":
                    mark(s.cond, sure)
                    then = sure or self.holds(s.cond, not s.negated)
                    other = sure or self.holds(s.cond, s.negated)
                    then_end, other_end = walk(s.then, then), walk(s.orelse, other)
                    if _leaves(s.then):
                        sure = other_end
                    elif _leaves(s.orelse):
                        sure = then_end
                    else:
                        sure = then_end and other_end
                    continue
                mark(s.target, sure)
                mark(s.expr, sure)
                mark(s.cond, sure)
                for inside in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues)):
                    walk(inside, sure)
            return sure

        sure = False
        for b in bodies:
            end = walk(b.stmts, sure)
            sure = sure if b.maybe else end
        return all(id(x) in safe for x in writes)


def _leaves(stmts: list) -> bool:
    for s in stmts:
        e = s.expr
        if s.kind == "return" or e is not None and e.kind == "call" and (
                e.receiver is None and e.name in _HALTS
                or e.name in ("&&", "and") and any(a.kind == "other" and a.value == "return" for a in e.args)):
            return True
    return False


__all__ = ["written"]
