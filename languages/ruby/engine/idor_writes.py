"""Is a record found through another column (a slug, a name) changed afterwards? A read alone is not reported.

The record is followed by name, without regard to order: through variables, the methods of the run that give it or are
given it, blocks over it and what is reached from it. A check that proves the login (`authenticate`, a secret of the
record) on every path before each write makes a lookup by e-mail or user name quiet."""
from __future__ import annotations

import re

from languages.ruby.engine.idor_code import SAME_RECORD, inner, is_var, own_call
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
_HALTS = frozenset("raise fail halt error! throw abort redirect".split())     # `redirect` is Sinatra's, it halts
_RENDERS = frozenset("render redirect_to redirect_back redirect_back_or_to head".split())
# `Post.destroy(post.id)`, `Post.where(id: post.id).update_all(..)`
_BY_ID = frozenset("destroy delete update update! update_all delete_all destroy_all destroy_by delete_by".split())
_SENDS = ("send", "public_send", "__send__", "try", "try!")
_ATTRS = ("attr", "attr_reader", "attr_writer", "attr_accessor")
_JOBS = frozenset("perform_later perform_async perform_in perform_at".split())
_LITERALS = frozenset("str sym int float nil true false const".split())
_STORES = frozenset("session cookies flash logger Rails".split())       # keeping or logging a record changes nothing


def _values(e: Expr) -> list:
    """The expressions a `begin`, `if`, `case` or rescue modifier written as a value can give."""
    kind = lambda a, names: a.kind == "other" and a.value in names
    if e.value == "begin":
        main = [a for a in e.args if not kind(a, ("rescue", "ensure", "else"))]
        return main[-1:] + [a for a in e.args if kind(a, ("rescue", "else"))]
    if e.value in ("if", "unless", "elsif", "conditional"):
        return e.args[1:]
    if e.value in ("case", "case_match"):
        return [a for a in e.args if kind(a, ("when", "in_clause", "else"))]
    if e.value in ("when", "in_clause", "rescue"):
        return [a for a in e.args[-1:] if kind(a, ("then",))]
    if e.value in ("then", "else"):
        return e.args[-1:]
    return e.args if e.value in ("rescue_modifier", "parenthesized_statements") else []


def _tails(stmts: list):
    """The expressions a method can end with."""
    if not stmts:
        return
    s = stmts[-1]
    if s.kind in ("assign", "opassign"):
        yield s.target
    elif s.kind == "begin":
        yield from _tails(s.orelse or s.then)
        for r in s.rescues:
            yield from _tails(r.body)
    elif s.kind == "if":
        yield from _tails(s.then)
        yield from _tails(s.orelse)
    elif s.kind == "case":
        for clause in s.then:
            yield from _tails(clause.then)
        yield from _tails(s.orelse)
    else:
        yield s.expr


def written(project, run, code, site, method, cls) -> int | None:
    """The line where the record `site` finds (or one reached from it) is changed; 0 when it cannot be told; None when
    nothing changes it, or the login it was picked for is checked first. `method`, `cls`: the method holding the lookup,
    when it is not code of the run."""
    bodies = [b for b in run.bodies if not b.unresolved] if run is not None else []
    stmts = [s for b in bodies for s in b.stmts]
    methods = dict(code.readers) if code is not None else {}
    every = list(methods.values())
    owner, finders = "", set()      # the class of `method`, and its methods called on the class
    scope = method is not None and method.visibility == "scope"
    if method is not None:
        info = project.classes.get(cls) if cls else None
        if info is not None:
            found = list(info.methods.values())
            concern = [m for d in info.defs for m in getattr(d, "concern_class_methods", ())]
            if method.singleton or method in concern:
                called = [*info.singleton_methods.values(), *concern, method]
                owner, finders = cls.removesuffix("::ClassMethods"), {m.name for m in called}
                found += called
            every += found
            methods.update({m.name: m for m in found})
        every.append(method)
        methods[method.name] = method
    every = list({id(m): m for m in every}.values())
    for m in every:
        stmts += default_stmts(m) + m.body
    outside = method.name if method is not None and not scope else ""    # a scope: only on its own model
    record = _Record(project, site.expr, methods, outside)
    record.every, record.owner, record.finders = every, owner, finders
    record.declared([cls, run.cls if run is not None and method is None else None])
    record.follow(stmts)
    writes = record.writes(stmts)
    checked = lambda seen: _identity_only(site.expr) \
        and (_checked_in_chain(stmts, site.expr) or record.guarded(bodies, seen))
    if not writes:
        handed = scope or outside and run is not None and outside in record.names \
            and not any(x.kind == "call" and x.name == outside for b in bodies for x in inner(b.stmts))
        if handed:
            return 0        # to code that was not followed
        gone = record.escapes(stmts)
        return 0 if gone and not checked(gone) else None
    if checked(writes):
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


def _names_person(e: Expr) -> bool:
    """`Post.mine(current_user, s)`: the finder is given the person, which is not looked into."""
    given = []
    while e is not None and e.kind == "call":
        given += [*e.args, *e.kwargs.values()]
        e = e.receiver
    return any(y.kind == "call" and y.name.startswith("current_")
               for y in inner([Stmt("expr", a.line, expr=a) for a in given]))


def _is_model(info) -> bool:
    return any("models" in d.file.replace("\\", "/").split("/") for d in info.defs)


class _Record:
    def __init__(self, project, found: Expr, methods: dict, outside: str):
        self.project, self.found, self.methods = project, found, methods
        self.outside = outside      # the method outside the run whose value may be the record
        self.names: set = set()     # variables and own methods that give the record or what is reached from it
        self.lists: set = set()     # variables holding a list written with it
        self.every: list = []       # every method looked into; `methods` has one for each name
        self.owner, self.finders = "", set()
        self.readers: set = set()
        self.writers: set = set()
        if "rb_idor_assocs" not in project.cache:
            project.cache["rb_idor_assocs"] = {name for model in project.classes
                                               for name, v in facts(project).declared(model).items() if v[0] != "scope"}
        self.assocs = project.cache["rb_idor_assocs"]

    def declared(self, classes: list) -> None:
        for cls in filter(None, classes):
            for _, s in self.project.class_body(cls):
                for x in inner([s]):
                    if x.kind == "call" and x.receiver is None and x.name in _ATTRS:
                        names = {str(a.value).lstrip(":") for a in x.args if a.kind in ("sym", "str")}
                        if x.name != "attr_writer":
                            self.readers |= names
                        if x.name in ("attr_writer", "attr_accessor"):
                            self.writers |= names

    def _of_owner(self, root: Expr) -> bool:
        const = str(root.value).lstrip(":") if root.kind == "const" else ""
        return bool(const) and (const == self.owner
                                or const in self.project.classes and self.owner in self.project.ancestors(const))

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
            return any(map(self.is_record, _values(e)))
        if e.kind != "call":
            return False
        if e.name in ("||", "or", "&&", "and"):
            return self.is_record(e.receiver) or any(map(self.is_record, e.args))
        if own_call(e):
            return e.name in self.names and not chain_root(e).name.startswith("current_")
        if e.name in self.names and (self.outside and e.name == self.outside
                                     or e.name in self.finders and self._of_owner(chain_root(e))
                                     and not _names_person(e)):
            return True
        return e.name not in _CONVERTED and self.is_record(e.receiver)

    def _holds_record(self, e: Expr | None) -> bool:
        """The record, or a list written with it: `[post]`."""
        return self.is_record(e) or e is not None and (e.kind == "array" and any(map(self.is_record, e.args))
                                                       or is_var(e) and str(e.value) in self.lists)

    def _name(self, target: Expr | None, value: Expr | None) -> None:
        if target is not None and is_var(target) and value is not None and value.kind == "array" \
                and self._holds_record(value):
            self.lists.add(str(target.value))
        if target is None or not self.is_record(value):
            return
        if target.kind == "call" and target.receiver is not None and target.receiver.kind == "self" \
                and target.name in self.writers:
            self.names.add("@" + target.name)
        elif is_var(target):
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
            before = len(self.names) + len(self.lists)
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
                if x.block is not None and x.name in _ITERATORS and self._holds_record(x.receiver):
                    self.names.update(p.lstrip("*&").rstrip(":") for p in x.block.params)
                m = self.methods.get(x.name) if own_call(x) else None
                if x.name == "new" and (own_call(x) or x.receiver is not None and self._of_owner(x.receiver)):
                    m = self.methods.get("initialize")
                if m is not None:
                    self.names.update(p.lstrip("*&").rstrip(":") for p, a in zip(m.params, x.args)
                                      if self.is_record(a))
            for m in self.every:
                name, body = m.name, m.body
                given = [s.expr for s in self._statements(body) if s.kind == "return"]
                given += _tails(body)
                if any(map(self.is_record, given)):
                    self.names.add(name)
            self.names.update([n[1:] for n in self.names if n.startswith("@") and n[1:] in self.readers])
            if len(self.names) + len(self.lists) == before:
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
        for s in self._statements(stmts):       # `post.tag_ids = ..`, `post.comments = []` save at once
            t = s.target
            if s.kind in ("assign", "opassign") and t is not None and t.kind == "call" and self.is_record(t.receiver) \
                    and (t.name.endswith("_ids") or t.name.endswith("s") and t.name in self.assocs):
                out.append(t)
        for x in inner(stmts):
            if x.kind != "call":
                continue
            if x.receiver is not None and (self.is_record(x.receiver)
                                           or x.name in _ITERATORS and self._holds_record(x.receiver)):
                by_name = x.block_pass is not None and x.block_pass.kind == "sym" \
                    and str(x.block_pass.value).lstrip(":") in _WRITERS
                sent = x.name in _SENDS and x.args and x.args[0].kind in ("sym", "str") \
                    and self._writer(str(x.args[0].value).lstrip(":"), x)
                if by_name or sent or self._writer(x.name, x):
                    out.append(x)
            elif self._by_id(x) or self._given_away(x):
                out.append(x)
        return out

    def _by_id(self, x: Expr) -> bool:
        """A model told to change the record it is given, or the rows that name it, and not the visitor's own."""
        root = chain_root(x)
        if x.name not in _BY_ID or root.kind != "const" or str(root.value).lstrip(":") in _STORES:
            return False
        given, r = [], x
        while r is not None and r.kind == "call":
            given += [*r.args, *r.kwargs.values()]
            r = r.receiver
        if any(y.kind == "call" and y.name.startswith("current_")
               for y in inner([Stmt("expr", x.line, expr=a) for a in given])):
            return False
        return any(self.is_record(a) or a.kind == "call" and a.name == "id" and self.is_record(a.receiver)
                   for a in given)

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
        writing = r is not None and self._writing(r)
        return bool(_ACTS_ON.fullmatch(x.name) or const and _ACTS_ON.search(const.split("::")[-1].lower())
                    or writing and x.name in ("call", "perform", "perform_later", "perform_async", "run", "execute",
                                              "save", "submit"))

    # -- going on unfollowed ---------------------------------------------------------------------------------------------
    def _itself(self, e: Expr) -> bool:
        """The record, not something read from it."""
        if e.kind == "call" and e.receiver is not None and e is not self.found and not own_call(e) \
                and e.name not in SAME_RECORD | self.finders | {self.outside, "||", "or", "&&", "and"}:
            return False
        return self.is_record(e)

    def _carries(self, e: Expr | None) -> bool:
        if e is None:
            return False
        if e.kind in ("hash", "array"):
            return any(map(self._carries, [*e.args, *e.kwargs.values()]))
        return self._itself(e)

    def escapes(self, stmts: list) -> list:
        """Where the record goes that is not followed: another object, a hash, a destructuring, a block, a job."""
        out = []
        for s in self._statements(stmts):
            t = s.target
            if s.kind not in ("assign", "opassign") or t is None or s.expr is None:
                continue
            if t.kind == "call":
                root = chain_root(t)
                stored = (str(root.value).lstrip(":") if root.kind == "const" else root.name) in _STORES
                followed = t.receiver is not None and t.receiver.kind == "self" and t.name in self.writers
                if not stored and not followed and self._carries(s.expr):
                    out.append(s.expr)
            elif (t.kind == "array" or s.expr.kind == "hash") and self._carries(s.expr):
                out.append(s.expr)
        for x in inner(stmts):
            if x.kind != "call":
                continue
            if x.name == "yield" and x.receiver is None:
                gone = any(map(self._carries, x.args))
            elif x.name == "instance_variable_set":
                gone = len(x.args) == 2 and self._carries(x.args[1])
            elif x.name in _JOBS:
                gone = any(self._carries(a) or a.kind == "call" and a.name == "id" and a.receiver is not None
                           and self._itself(a.receiver) for a in [*x.args, *x.kwargs.values()])
            else:
                gone = x.name == "new" and x.receiver is not None and self._writing(x.receiver) \
                    and any(map(self._carries, [*x.args, *x.kwargs.values()]))
            if gone:
                out.append(x)
        return out

    def _writing(self, r: Expr) -> bool:
        """A class of the project, no model, that changes records."""
        info = self.project.classes.get(str(r.value).lstrip(":")) if r.kind == "const" else None
        return info is not None and not _is_model(info) and any(
            y.kind == "call" and y.name in _WRITERS
            for t in (info.methods, info.singleton_methods) for m in t.values() for y in inner(m.body))

    # -- a checked login -------------------------------------------------------------------------------------------------
    def _secret_of(self, e: Expr) -> bool:
        """A secret on the record itself, not on something reached from it."""
        r = e.receiver
        return e.kind == "call" and (secret_column(e.name) or e.name == "code") and r is not None \
            and (r is self.found or (is_var(r) or own_call(r)) and str(r.value if is_var(r) else r.name) in self.names)

    def _compares(self, sides: list) -> bool:
        """A secret of the record against a value that is not written in the code and is not the record's own."""
        parts = [list(inner([Stmt("expr", x.line, expr=x)])) for x in sides]
        secret = [any(map(self._secret_of, p)) for p in parts]
        return any(secret) and any(not s and x.kind not in _LITERALS and not any(map(self.is_record, p))
                                   for s, x, p in zip(secret, sides, parts))

    def _targets(self, t: Expr) -> bool:
        return any(is_var(x) and str(x.value) in self.names for x in (t.args if t.kind == "array" else [t]))

    def _rebinds(self, *nodes, seen: frozenset = frozenset()) -> bool:
        """A name of the record is given a value in `nodes`: what was checked may be somebody else now."""
        stack = [n for n in nodes if n is not None]
        while stack:
            x = stack.pop()
            if isinstance(x, Stmt):
                if x.kind in ("assign", "opassign", "loop") and x.target is not None and self._targets(x.target) \
                        and not (x.kind == "loop" and self.is_record(x.cond)):
                    return True
                stack += [y for y in (x.target, x.expr, x.cond) if y is not None]
                stack += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
                continue
            if x.kind == "other" and x.value in ("assignment", "operator_assignment") and x.args \
                    and self._targets(x.args[0]):
                return True
            if x.block is not None:
                if not self._holds_record(x.receiver) \
                        and self.names & {p.lstrip("*&").rstrip(":") for p in x.block.params}:
                    return True
                stack += x.block.body
            m = self.methods.get(x.name) if own_call(x) and x.name not in seen else None
            if m is not None and self._sets_ivar(m.body, seen | {x.name}):
                return True
            stack += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *x.kwargs.values()) if y is not None]
        return False

    def _sets_ivar(self, stmts: list, seen: frozenset) -> bool:
        """A called method gives a record's instance variable a new value (`||=` keeps the old one)."""
        for s in self._statements(stmts):
            if s.kind == "assign" and s.target is not None and s.target.kind == "ivar" and self._targets(s.target):
                return True
            for x in inner([Stmt("expr", s.line, expr=y) for y in (s.expr, s.cond) if y is not None]):
                m = self.methods.get(x.name) if own_call(x) and x.name not in seen else None
                if m is not None and self._sets_ivar(m.body, seen | {x.name}):
                    return True
        return False

    def _still_hold(self, c: Expr) -> list:
        """The sides of `a && b` that still speak of the record: a new value after a check ends it."""
        sides = [y for y in (c.receiver, *c.args) if y is not None]
        return sides[-1:] if self._rebinds(*sides[1:]) else sides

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
        if c.name in ("&&", "and", "||", "or"):
            sides = self._still_hold(c)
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
        """Each write comes after the check on every path, with no name of the record given a new value in between.
        Writes in methods called by name are not looked into."""
        safe: set = set()
        callback = False            # in a callback a plain `return` lets the action run
        left: list = []             # such returns, taken before the check

        def mark(e: Expr | None, sure: bool) -> None:
            if e is None:
                return
            if sure:
                safe.add(id(e))
            if e.kind == "call" and e.name in ("&&", "and", "||", "or") and e.receiver is not None:
                mark(e.receiver, sure)
                kept = sure and not self._rebinds(e.receiver)
                for a in e.args:
                    mark(a, kept or self.holds(e.receiver, e.name in ("&&", "and")))
                return
            if e.kind == "other" and e.value == "conditional" and len(e.args) == 3:
                mark(e.args[0], sure)
                kept = sure and not self._rebinds(e.args[0])
                mark(e.args[1], kept or self.holds(e.args[0], True))
                mark(e.args[2], kept or self.holds(e.args[0], False))
                return
            for y in (e.receiver, e.block_pass, *e.args, *e.parts, *e.kwargs.values()):
                mark(y, sure)
            if e.block is not None:
                kept = sure and not self._rebinds(e)
                for s in e.block.body:
                    walk([s], kept)

        def walk(stmts: list, sure: bool) -> bool:
            """Whether what follows `stmts` is checked."""
            for i, s in enumerate(stmts):
                if s.kind == "if":
                    mark(s.cond, sure)
                    sure = sure and not self._rebinds(s.cond)
                    then = sure or self.holds(s.cond, not s.negated)
                    other = sure or self.holds(s.cond, s.negated)
                    then_end, other_end = walk(s.then, then), walk(s.orelse, other)
                    if _leaves(s.then, callback):
                        sure = other_end
                    elif _leaves(s.orelse, callback):
                        sure = then_end
                    else:
                        sure = then_end and other_end
                    continue
                if callback and not sure and _returns(s) and not _answered(stmts[:i + 1]):
                    left.append(s)
                mark(s.target, sure)
                mark(s.expr, sure)
                mark(s.cond, sure)
                for inside in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues)):
                    walk(inside, sure)
                sure = sure and not self._rebinds(s)
            return sure

        sure = False
        for b in bodies:
            callback = b.role != "action"
            del left[:]
            end = walk(b.stmts, sure)
            if left or b.maybe:
                end = end and sure
            sure = end
        return all(id(x) in safe for x in writes)


def _returns(s: Stmt) -> bool:
    e = s.expr
    return s.kind in ("return", "next") or e is not None and e.kind == "call" and e.name in ("&&", "and", "||", "or") \
        and any(a.kind == "other" and a.value == "return" for a in e.args)


def _answered(stmts: list) -> bool:
    """The last of `stmts` leaves after an answer was given, which ends the request."""
    return any(x.kind == "call" and x.receiver is None and x.name in _RENDERS for x in inner(stmts))


def _leaves(stmts: list, callback: bool) -> bool:
    for i, s in enumerate(stmts):
        e = s.expr
        if e is not None and e.kind == "call" and e.receiver is None and e.name in _HALTS:
            return True
        if _returns(s) and (not callback or _answered(stmts[:i + 1])):
            return True
    return False


__all__ = ["written"]
