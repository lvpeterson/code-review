"""The expressions and calls of `taint.py`: request sources, the call hook, sinks, blocks, lambdas and the tables that
say what a call keeps of its input."""
from __future__ import annotations

import re
from dataclasses import replace

from languages.ruby.engine import exposures
from languages.ruby.engine.ir import Expr
from languages.ruby.engine import lookups
from languages.ruby.engine.rejects import framework_call, harmless, library
from languages.ruby.engine.sinks import SinkCtx, match_sinks
from languages.ruby.engine.solver_resolve import get_resolver, reader_ivars
from languages.ruby.engine.taint import (MAX_DEPTH, _VARS, Rendered, _answers, covered, exits_expr, literal_after, live,
                                         merge, plain, root_var, tested, text, unguarded)
from languages.ruby.engine.view_lookup import RENDERS
from languages.ruby.engine.view_sinks import script_place
from languages.ruby.engine.taint_expr import never_runs
from languages.ruby.engine.stores import interactor, plain_write, read_back, written
from languages.ruby.engine.taint_blocks import _bare_call, _const
from languages.ruby.engine.taint_results import (_CONVERTERS, _PASS_CONSTS, Results, _placed, last_is_mixed)
from languages.ruby.engine.taint_sources import _INDEX, _SOURCES, _direct
from languages.ruby.engine.taint_tables import CLEAN_METHODS, CLEANSERS, MUTATORS, PASS_THROUGH, REQUEST_ATTRS
from languages.ruby.engine.taint_values import CLEAN, KEYS, Value, add_hop, cleanse, rows_of, weaken

# the framework's own objects: what is put into them is not read back as this object's state
_FRAMEWORK_OBJECTS = _SOURCES | {"session", "flash", "response", "logger"}
_SENDS = frozenset({"send", "public_send", "__send__"})
_OUTPUTS = frozenset({"__rb_out", "__rb_raw"})      # what `views.py` makes of an output tag
CONTENT = "__content_"
# calls whose result is thrown away and that are no check of what they are given
_NO_CHECK = frozenset(("__rb_body __rb_body_unsure puts print p pp log debug info warn error fatal render redirect_to "
                       "redirect head halt body raise fail send_file send_data respond_to create create! save save! "
                       "update update! insert __devise_redirect__ perform_later perform_async deliver_later deliver_now set_header "
                       "expires_in fresh_when stale? content_type status headers URI String Array Hash format sprintf __rb_out __rb_raw content_for provide").split())
_VALIDATOR = re.compile(r"(validate|check|verify|assert|ensure|authorize|sanitize|restrict)")


def _not_a_page(e: Expr) -> bool:
    """`render plain:`, `json:`, `body:`, or any body with a content type that is not HTML."""
    if e.name != "render" or e.receiver is not None:
        return False
    kind = e.kwargs.get("content_type")
    if kind is not None:
        return kind.kind in ("str", "sym") and "htm" not in str(kind.value).lower()
    return "html" not in e.kwargs and any(k in e.kwargs for k in ("plain", "json", "body", "xml", "js"))


def _content_key(e: Expr | None) -> str:
    """The instance variable that stands for what `content_for` collects under a written name."""
    return f"@{CONTENT}{str(e.value).lstrip(':')}" if e is not None and e.kind in ("sym", "str") else ""


class Calls(Results):
    # -- expressions ---------------------------------------------------------------------------------------------------
    def expr(self, e: Expr | None) -> Value:
        if e is None:
            return CLEAN
        if self.depth >= MAX_DEPTH:
            return self.give_up([e], e.line)
        self.depth += 1
        try:
            return self._expr(e)
        finally:
            self.depth -= 1

    def _expr(self, e: Expr) -> Value:
        k = e.kind
        if k == "call":
            return self.call(e)
        if k in _VARS:
            return self.read(str(e.value))
        if k == "const":
            return self.read(str(e.value))
        if k == "str":
            return Value({}, literal=str(e.value))
        if k == "sym":
            return CLEAN
        if k in ("interp", "regex"):
            values = [self.expr(p) for p in e.parts]
            prefix = ""
            for i, p in enumerate(e.parts):
                if p.kind == "str":
                    prefix += str(p.value)
                else:
                    values[i] = _placed(prefix, values[i])
            if not values:
                return Value({}, literal=e.value) if isinstance(e.value, str) else CLEAN
            return replace(plain(*values), literal=literal_after(values, e.parts))
        if k == "array":
            return self.array(e)
        if k == "hash":
            return self.hash(e)
        if k == "range":
            return plain(*[self.expr(a) for a in e.args])
        if k == "lambda":
            if e.block is not None:
                self.pending[id(e.block)] = (e.block, e.value == "def")
            return CLEAN
        if k == "other":
            return self.other(e)
        return CLEAN

    def array(self, e: Expr) -> Value:
        values = [self.expr(a) for a in e.args]
        if not values:
            return Value({}, "array")
        out = plain(*values)
        if all(rows_of(v) is not None or v.tag == "record" for v in values):     # `[User.first, User.last]`
            models = {rows_of(v) or v.cls or "" for v in values}
            out = replace(out, rows=models.pop() if len(models) == 1 else "")
        splat = any(a.kind == "other" and a.value == "splat" for a in e.args)
        fields = {} if splat or len(values) > 64 else {str(i): v for i, v in enumerate(values)}
        return Value(out.flows, "array", fields=fields, rows=out.rows)

    def hash(self, e: Expr) -> Value:
        fields = {k: self.expr(v) for k, v in e.kwargs.items()}
        keys = plain(*[self.expr(k) for k in e.dyn_keys])
        out = plain(keys, *fields.values())
        fields = {k: v for k, v in fields.items() if not k.startswith("<")}
        if keys.flows:
            fields[KEYS] = keys
        if len(fields) > 64:
            fields = {KEYS: keys} if keys.flows else {}
        return Value(out.flows, "hash", fields=fields)

    def other(self, e: Expr) -> Value:
        """A construct the IR keeps only as its parts."""
        kind = e.value
        if kind == "heredoc":
            self.frame.gap(e.line, "taint: a heredoc that could not be read")
            return self.mention_join(e.args)
        if kind == "yield" and self.frame.framework == "view":
            args = [a for group in e.args for a in (group.args if group.kind == "other" else [group])]
            key = _content_key(args[0] if args else None)
            if key:
                return self.env.ivars.get(key, CLEAN)
        if kind in ("if_modifier", "unless_modifier") and self.frame.framework == "view" and len(e.args) == 2:
            self.condition(e.args[1])       # what is written is the value, never the condition
            return weaken(self.expr(e.args[0]))
        if kind == "super":       # without arguments or parentheses it passes on the method's own
            return self.call(Expr("call", e.line, name="super", args=e.args, value=None if e.args else "zsuper"))
        if kind in ("return", "next", "break"):
            v = merge(*[self.expr(a) for a in e.args])
            self.jump(kind, v)
            return CLEAN
        if kind in ("conditional", "if", "unless", "elsif") and e.args:
            tests = self.condition(e.args[0])
            true, false = self.refine(e.args[0], False)
            keys = unguarded(tests, true + false)
            if kind == "unless":
                true, false = false, true
            rest = e.args[1:]
            effects = [true, false] + [[]] * len(rest)
            dead = never_runs(e.args[0])
            if kind == "unless":
                dead = dead[::-1]
            arms = [(effects[i], lambda a=a, why=dead[i] if i < 2 else "": (False, self.doubted_expr(why, a)))
                    for i, a in enumerate(rest)]
            if len(arms) == 1:
                arms.append((false, lambda: (False, CLEAN)))
            return self.branches(keys, arms)[1] if arms else CLEAN
        if kind in ("case", "case_match") and e.args:
            subject = e.args[0]
            keys: set = set()
            rest = e.args
            if not (subject.kind == "other" and subject.value in ("when", "in_clause", "else")):
                self.mentions.append(keys)
                try:
                    self.expr(subject)
                finally:
                    self.mentions.pop()
                rest = e.args[1:]
            arms = [([], lambda a=a: (False, self.expr(a))) for a in rest]
            return self.branches(keys, arms)[1] if arms else CLEAN
        if kind in ("when", "in_clause"):
            for a in e.args:
                if a.kind == "other" and a.value == "pattern":
                    self.expr(a)
            return merge(*[self.expr(a) for a in e.args if not (a.kind == "other" and a.value == "pattern")])
        # `Integer(x) rescue nil` goes on when the conversion fails; `defined?` runs nothing
        before = self.env.copy() if kind in ("rescue_modifier", "defined?") else None
        if kind == "rescue_modifier" and len(e.args) == 2:     # the fallback runs when the check did not pass
            first = self.expr(e.args[0])
            self.env = before.join(self.env)
            values = [first, self.expr(e.args[1])]
        else:
            values = [self.expr(a) for a in e.args]
        if before is not None:
            self.env.absorb(before)
        if kind in ("assignment", "operator_assignment") and len(e.args) == 2:
            self.store(e.args[0], values[1], e.args[1], e.line)
            return values[1]
        out = plain(*values) if len(values) != 1 else values[0]
        if kind in ("splat", "hash_splat", "interpolation", "then", "else", "begin", "parenthesized_statements",
                    "pattern", "defined?", "scope_resolution", "rest_assignment", "block_body", "rescue", "ensure",
                    "do"):
            return out
        return weaken(out)

    def doubted_expr(self, why: str, e: Expr) -> Value:
        if not why:
            return self.expr(e)
        self.doubts.append(why)
        try:
            return self.expr(e)
        finally:
            self.doubts.pop()

    # -- chains ---------------------------------------------------------------------------------------------------------
    def chain(self, e: Expr, names: tuple) -> list:
        """The operands of a left-deep chain of one operator, left to right: no recursion however long it is."""
        out: list = []
        while e.kind == "call" and e.name in names and e.receiver is not None and len(e.args) == 1 and e.block is None:
            out.append(e.args[0])
            e = e.receiver
        out.append(e)
        out.reverse()
        return out

    def boolean(self, e: Expr) -> Value:
        is_and = e.name in ("&&", "and")
        operands = self.chain(e, ("&&", "and") if is_and else ("||", "or"))
        side = 0 if is_and else 1       # what the operands before have to have been for the next one to run

        def tested_by(x: Expr) -> tuple[Value, set]:
            value, mine = self.evaluated(x)
            true, false = self.refine(x, False)
            return value, set() if id(x) in covered(true + false) else mine

        first, found = tested_by(operands[0])
        values, keys, every = [first], set(), set(found)
        for i, x in enumerate(operands[1:], 1):
            before = self.env.copy()
            if is_and:
                keys = keys | found
            self.guarded.append(keys)
            for left in operands[:i]:
                self.apply(self.refine(left, False)[side])
            exits = exits_expr(x, self.frame.framework)
            try:
                value, mine = tested_by(x)
            finally:
                self.guarded.pop()
            values.append(value)
            if any((o.kind, o.detail) in keys for o in value.flows):     # `ok?(x) && x`
                self.checked |= keys
            if exits and all(never_runs(a)[1 if is_and else 0] for a in operands[:i]):
                self.left_in_production = True      # `Rails.env.development? or return`
            if exits:       # `valid?(x) || halt`: from here on, only what did not leave
                self.env = before
                whole = e
                for _ in operands[i:]:
                    whole = whole.receiver
                effects = self.refine(whole, False)[1 if is_and else 0]
                self.apply(effects)
                if not all(_answers(a) for a in operands[:i]):      # `redirect_to x and return` decides nothing
                    done = {(o.kind, o.detail) for g in effects if "*" in g.kinds
                            for o in (self.env.get(g.target) or CLEAN).flows}
                    self.checked |= every - done
            else:
                self.env.absorb(before)
            found = mine
            every |= mine
        return values[-1] if is_and else merge(*values)

    def concat(self, e: Expr) -> Value:
        operands = self.chain(e, ("+",))
        values = [self.expr(x) for x in operands]
        prefix = ""
        for i, x in enumerate(operands):
            if x.kind == "str":
                prefix += str(x.value)
            else:
                values[i] = _placed(prefix, values[i])
        out = plain(*values)
        first = values[0]
        if first.tag in ("array", "pathname"):
            return Value(out.flows, first.tag)
        return replace(out, literal=literal_after(values, operands))

    def forget_params(self, r: Expr | None) -> None:
        """A change to `params` undoes every check of its keys."""
        while r is not None and r.kind == "call" and r.receiver is not None:
            r = r.receiver
        if _bare_call(r, "params"):
            for name in [n for n in self.env.locals if n.startswith("params[")]:
                del self.env.locals[name]

    def roots(self, r: Expr | None, v: Value) -> list:
        """The variables a change through `r` reaches: a variable, or what a reader of the object hands out."""
        name = root_var(r)
        x = r
        while x is not None and x.kind == "call" and x.receiver is not None and x.receiver.kind != "self":
            x = x.receiver
        if x is None or x.kind != "call" or x.args or x.block is not None or x.name == "[]" \
                or x.name in _FRAMEWORK_OBJECTS or x.name in self.env.locals:
            return [name] if name else []
        ivars, whole = reader_ivars(self.frame, x.name)
        if not whole and x is r and not name and live(v):
            self.frame.gap(x.line, f"taint: a value was added to what `{x.name}` returns and is not followed")
        return sorted({*ivars, *([name] if name else [])})

    def append(self, e: Expr) -> Value:
        operands = self.chain(e, ("<<",))
        base = operands[0]
        value = self.expr(base)
        self.forget_params(base)
        if len(operands) == 2:          # `DB << sql` is a call of a database client
            self.sinks(e, value, [self.expr(operands[1])], {}, CLEAN, None, False)
        for x in operands[1:]:
            v = self.expr(x)
            out = None
            for name in self.roots(base, v):
                got = self.mutate(name, v, x)
                out = got if name == root_var(base) else out
            value = out if out is not None else merge(value, plain(v))
        return value

    # -- calls -----------------------------------------------------------------------------------------------------------
    def call(self, e: Expr) -> Value:
        name = e.name
        if e.receiver is not None:
            if name in ("&&", "||", "and", "or") and len(e.args) == 1:
                return self.boolean(e)
            if name == "+" and len(e.args) == 1 and e.block is None:
                return self.concat(e)
            if name == "<<" and len(e.args) == 1 and e.block is None:
                return self.append(e)
            if name in ("!", "not") and not e.args and not e.kwargs:      # `where.not(a: 1)` is no negation
                return tested(self.expr(e.receiver))
        elif name in ("!", "not") and e.args:
            return tested(merge(*[self.expr(a) for a in e.args]))
        if e.receiver is None and not e.args and name in self.env.locals \
                and (name in ("it", "_1") or self.frame.framework == "view" and not e.kwargs and e.block is None):
            return self.read(name)
        closure = self.closures(e)
        if closure:
            self.pending[id(closure[0])] = (closure[0], False)
            return CLEAN
        if name in ("call", "[]", "===", "yield"):
            blocks = self.closures(e.receiver)
            if blocks:
                values = [self.expr(a) for a in e.args] + [self.expr(v) for v in e.kwargs.values()]
                return merge(*[self.run_lambda(b, values) for b in blocks])
        source = self.source(e)
        if source is not None:
            return source
        handed = read_back(self.frame, e)
        if handed is not None:
            return handed
        if name in _SENDS and e.args:
            return self.dispatch(e)
        if self.frame.framework == "view" and e.receiver is None and name in ("content_for", "provide"):
            return self.content(e)
        return self.invoke(e)

    def content(self, e: Expr) -> Value:
        """`content_for :x, v` keeps `v`, escaped, for the place that yields `:x`."""
        key = _content_key(e.args[0] if e.args else None)
        if not key or e.block is not None:
            return self.invoke(e)
        if len(e.args) < 2:
            self.invoke(e)
            return self.env.ivars.get(key, CLEAN)
        from languages.ruby.engine.views import yield_places
        place, self.place = self.place, yield_places(self.frame.project).get(key[len(CONTENT) + 1:], "")
        try:        # a partial rendered here is read where `:x` is yielded
            self.invoke(e)
            value = cleanse(self.expr(e.args[1]), "html")       # raw text is reported where it is marked
        finally:
            self.place = place
        old = self.env.ivars.get(key)
        self.env.ivars[key] = value if old is None else merge(old, value)
        return CLEAN

    def dispatch(self, e: Expr) -> Value:
        first = e.args[0]
        if first.kind in ("sym", "str") and isinstance(first.value, str):
            return self.invoke(Expr("call", e.line, name=first.value.lstrip(":"), receiver=e.receiver, args=e.args[1:],
                                    kwargs=e.kwargs, block=e.block, block_pass=e.block_pass, dyn_keys=e.dyn_keys,
                                    safe_nav=e.safe_nav))
        chosen: dict = {}
        out = self.invoke(e, chosen)
        if not live(chosen.get("name", CLEAN)):
            self.frame.gap(e.line, "taint: dynamic dispatch not evaluated")
        return weaken(out)

    def hooked(self, e: Expr, recv: Value, args: list, kwargs: dict):
        """Ask the solver; apply everything it says about the callee's effects."""
        if self.frame.call is None:
            return None
        result = self.frame.call(self.frame, e, recv, args, kwargs, self.env)
        if result is None:
            return None
        result = exposures.doubted(self.frame.project, result)
        self.checked |= result.checked
        for h in result.hits:
            self.add_hit(h.kind, h.label, h.file, h.line, h.origin, h.flow, h.review, h.why)
        for where, v in result.arg_out.items():
            x = e.args[where] if isinstance(where, int) and where < len(e.args) else e.kwargs.get(where)
            for name in [where[1:]] if x is None and str(where).startswith("$") else self.roots(x, v):
                self.mutate(name, v)
        name = root_var(e.receiver)
        if result.recv_out is not None and name:
            fields = result.recv_out.fields
            self.mutate(name, result.recv_out)
            held = self.env.get(name)
            if fields and held is not None:     # an object of the project: its instance variables, kept apart
                self.write(name, replace(held, fields=fields))
        for ivar, v in result.ivars_out.items():
            self.write(ivar, merge(self.env.get(ivar), v))
        return result

    def redefined(self, e: Expr) -> bool:
        """A method of this name in the project that a call without a constant may reach."""
        name, classes = e.name, self.frame.project.classes
        if e.receiver is None or e.receiver.kind == "self":
            return bool(get_resolver(self.frame.project).by_name(name))
        if name in _CONVERTERS:
            return False
        return any(name in classes[c].methods for c in ("String", "Object", "Kernel") if c in classes)

    def validated(self, e: Expr, args: list, result) -> None:
        """`validate!(x)`, `check_path(x)`: it may raise, so it may be a check. A method that is known checks only
        what it hands on; what it tests itself its summary and `Frame.guard` have said."""
        r = e.receiver
        if not _VALIDATOR.match(e.name) or r is not None and r.kind not in ("self", "const") or e.name in CLEANSERS:
            return
        if result is not None and result.certain and result.method is not None and hasattr(self.frame.guard, "handed_on"):
            used = self.frame.guard.handed_on(result.method, e)
            values = [args[i] for i in used if isinstance(i, int) and i < len(args)]
            values += [self.expr(e.kwargs[k]) for k in used if k in e.kwargs]
        else:
            values = args
        self.checked |= {(o.kind, o.detail) for v in values for o in v.flows}

    def passed_checks(self, e: Expr) -> None:
        """`Integer(x)`, `need_listed(x)`: what holds now that the call has returned."""
        always = getattr(self.frame.guard, "always", None)
        if always is None:
            return
        effects = always(e, self.frame, self.env)
        self.apply(effects)
        for g in effects:
            if "*" not in g.kinds:      # complete for some sinks only
                self.checked |= {(o.kind, o.detail) for o in (self.env.get(g.target) or CLEAN).flows}

    def invoke(self, e: Expr, chosen: dict | None = None) -> Value:
        indexing = e.name in _INDEX and e.args and _direct(e.receiver)
        if indexing:        # `params[:a]` in a condition tests that key, not all of `params`
            self.mentions.append(None)
            try:
                recv = self.expr(e.receiver)
            finally:
                self.mentions.pop()
        else:
            recv = self.expr(e.receiver)
        if e.receiver is not None and recv.tag == "request":
            value = self.request_attr(e)
            if value.flows or e.name in REQUEST_ATTRS:
                for a in e.args:
                    self.expr(a)
                return value
        indexed = self.indexed(e, recv)
        if indexed is not None:
            return indexed
        if indexing:
            self.mention(recv)
        nonhtml = _not_a_page(e)
        output = e.name in _OUTPUTS and e.receiver is None and bool(e.args)
        script = output and e.args[0].value in ("script", "jsbare")
        if e.receiver is not None and not e.args and not e.kwargs:     # `x.name`: what class `x` is
            self.arg_values[id(e.receiver)] = recv
        place = self.place
        if where := script_place(e):
            self.place = where
        if output:
            self.place = "" if e.args[0].value == "html" else str(e.args[0].value)
        elif e.name in ("j", "escape_javascript") and e.receiver is None:
            self.place = ""         # what `j` is given is read as HTML
        self.nonhtml += nonhtml
        self.in_script += script
        try:
            return self.argued(e, recv, chosen)
        finally:
            self.place = place
            self.nonhtml -= nonhtml
            self.in_script -= script

    def rendered(self, e: Expr, args: list, kwargs: dict) -> None:
        values = {"first": args[0]} if args else {}
        each = kwargs.get("collection", values.get("first"))
        if each is not None:
            values["each"] = self.element(each, e) if rows_of(each) is not None or "collection" in kwargs else each
        self.frame.renders.append(Rendered(e, args, kwargs, values, dict(self.env.ivars), self.frame.file,
                                           self.doubts[-1] if self.doubts else "", self.place))

    def argued(self, e: Expr, recv: Value, chosen: dict | None) -> Value:
        """`invoke` from the arguments on."""
        args = [self.expr(a) for a in e.args]
        if e.name.endswith("_url") or e.name in ("url_for", "merge"):
            self.arg_values.update((id(a), v) for a, v in zip(e.args, args))
        kwargs = {k: self.expr(v) for k, v in e.kwargs.items()}
        keys = plain(*[self.expr(k) for k in e.dyn_keys]) if e.dyn_keys else CLEAN
        if self.frame.renders is not None and e.receiver is None and e.name in RENDERS:
            self.rendered(e, args, kwargs)
        if chosen is not None and args:
            chosen["name"] = args[0]
        passed = e.block_pass
        by_name = passed is not None and (passed.kind == "sym" or _bare_call(passed, "method"))
        lambdas = self.closures(passed) if passed is not None else ()
        given = self.expr(passed) if passed is not None and not by_name and not lambdas else CLEAN

        if e.name in ("call", "call!") and e.receiver is not None and e.receiver.kind == "const":
            self.handed(e, kwargs)
        result = self.hooked(e, recv, args, kwargs)
        block_value = self.apply_block(e, recv, args, kwargs, lambdas, result)
        if given.flows:
            block_value = merge(block_value or CLEAN, weaken(given))
        sure = result is not None and result.certain
        sink = self.sinks(e, recv, args, kwargs, keys, block_value, sure, result is not None and not sure)
        lookups.record(self, e, recv, args, kwargs)
        if e is self.discarded and not sure and not sink and e.name not in RENDERS and self.may_reject(e):
            # it takes the value and gives nothing back that is used: it may be what rejects it
            self.checked |= {(o.kind, o.detail) for v in (*args, *kwargs.values()) for o in v.flows}
        if e is not self.discarded and not sink and (args or kwargs) and e.name not in RENDERS \
                and self.may_reject_kept(e, result):
            # `r = reject_bad(x)`: the result is kept, and the call may still be what turns x away
            self.checked |= {(o.kind, o.detail) for v in (*args, *kwargs.values()) for o in v.flows}
        if result is not None and result.leaves:
            self.left_in_production = True
        self.validated(e, [*args, *kwargs.values()], result)
        self.passed_checks(e)
        if result is not None:
            ret = result.ret
            if result.yields and block_value is not None:
                ret = merge(ret, block_value)
            if not result.certain and not result.read:  # it may as well be a call nothing is known about
                ret = merge(ret, weaken(self.unresolved(e, recv, args, kwargs, keys, block_value)))
                ret = self.kept_rows(e, recv, args, ret, block_value)
            return self.current(e, ret)
        ret = self.unresolved(e, recv, args, kwargs, keys, block_value)
        return self.current(e, self.kept_rows(e, recv, args, ret, block_value))

    def handed(self, e: Expr, kwargs: dict) -> None:
        """An interactor's arguments: its `context` reads them back only when they are the request's, plainly."""
        f = self.frame
        if not interactor(f.project, f.project.resolve_const(str(e.receiver.value), [f.cls] if f.cls else [])):
            return
        for key, v in kwargs.items():
            if live(v) and not plain_write(e.kwargs.get(key)):
                f.gap(e.line, f"taint: request data written to context ({key}) is not plainly the request's; where "
                              "it is read it is not followed")

    def may_reject(self, e: Expr) -> bool:
        """A call made for what it does, not for what it returns: `reject_bad(x)`, `Rules.run(x)`, `x.check!`."""
        name, r = e.name, e.receiver
        if name in _NO_CHECK or name in MUTATORS:
            return False
        if (name in CLEAN_METHODS or name in PASS_THROUGH) and (r is None or r.kind != "const" or not (last_is_mixed(_const(r)) or _const(r) in _PASS_CONSTS)):
            return False        # `Date.parse(x)` on its own is there to raise
        return r is None or r.kind in ("self", "const") or name.endswith("!")

    def may_reject_kept(self, e: Expr, result) -> bool:
        """A call of the project or an unknown one, its result used: it may raise, redirect or halt on a value."""
        f, r = self.frame, e.receiver
        if result is not None and result.certain:       # the one method that runs, read
            return result.method is not None and not harmless(f.project, result.method, f.cls)
        return self.may_reject(e) and not framework_call(e.name) and e.name not in CLEANSERS \
            and not (r is not None and r.kind == "const" and library(f.project, f.cls, r))

    def sinks(self, e, recv, args, kwargs, keys, block_value, resolved: bool, doubted: bool = False) -> bool:
        """Report what is dangerous here; True when the call is a known dangerous one."""
        f = self.frame
        ctx = SinkCtx(f.project, f.cls, f.framework, text, resolved, lambda a: self.arg_values.get(id(a)),
                      f.form_fields)
        found = match_sinks(e, recv, args, kwargs, ctx, keys, block_value or CLEAN)
        for s in found:
            kind = "script" if self.in_script and s.kind == "html" else s.kind
            for origin, flow in s.value.flows.items():
                self.add_hit(kind, s.label, f.file, e.line, origin, flow, s.review or doubted,
                             s.why or "a project method of this name may be what runs")
        return bool(found)

    # -- what a call keeps ------------------------------------------------------------------------------------------------
    def header_sinks(self, t: Expr, v: Value, args: list, expr: Expr | None, line: int) -> None:
        """`response.headers["Location"] = x`, `response.location = x`, `self.response_body = x`."""
        r = text(t.receiver)
        location = t.name == "[]" and r in ("headers", "response.headers", "response") and len(t.args) == 1 \
            and t.args[0].kind == "str" and str(t.args[0].value).lower() == "location" \
            or t.name == "location" and r == "response"
        if location and expr is not None:
            fake = Expr("call", line, name="__location__", args=[expr])
        elif t.name == "response_body" and r == "self" and expr is not None:
            fake = Expr("call", line, name="__rb_body_unsure", args=[expr])
        else:
            return
        self.line = line
        self.sinks(fake, CLEAN, [v], {}, CLEAN, None, False)
    def setter(self, t: Expr, v: Value, expr: Expr | None, line: int) -> None:
        """`a[:x] = v`, `a.b = v`."""
        self.forget_params(t)
        setter = "[]=" if t.name == "[]" else t.name + "="
        value = expr if expr is not None else Expr("nil", line)
        fake = Expr("call", line, receiver=t.receiver, name=setter, args=[*t.args, value])
        recv = self.expr(t.receiver)
        args = [self.expr(a) for a in t.args]
        result = self.hooked(fake, recv, [*args, v], {})
        self.header_sinks(t, v, args, expr, line)
        for mechanism, key, value in written(replace(fake, args=[*t.args, value])):
            if live(v) and not plain_write(expr):
                self.frame.gap(line, f"taint: request data written to {mechanism} ({key}) is not plainly the "
                                     "request's; where it is read it is not followed")
        if result is not None and result.certain:
            return
        if v.flows:
            v = add_hop(v, self.frame.file, line, f"{text(t)} = {text(expr) if expr is not None else '...'}")
        for name in [root_var(t)] if root_var(t) else self.roots(t.receiver, v):
            self.mutate(name, merge(v, *args))
