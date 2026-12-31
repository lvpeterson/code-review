"""Blocks and lambdas for `taint.py`: what their parameters are bound to and what they give back."""
from __future__ import annotations

from dataclasses import replace

from languages.ruby.engine.ir import Block, Expr, default_stmts
from languages.ruby.engine.taint import MAX_LAMBDA_RUNS, _VARS, Evaluator, merge, plain, root_var
from languages.ruby.engine.taint_values import CLEAN, KEYS, Value, from_request, rows_of, weaken

# block methods whose parameters are the receiver's elements
_ELEMENTS = frozenset(
    "each map collect flat_map select filter reject filter_map find detect sort_by group_by partition min_by max_by "
    "sum any? all? none? count each_slice each_cons map! select! reject! find_each find_in_batches uniq each_char "
    "each_line each_pair each_key each_value each_entry reverse_each take_while drop_while index_by each_record "
    "in_batches".split())
# block methods that hand a model's records out one by one, or in batches
_ITERATES = _ELEMENTS | frozenset("each_with_index each_with_object inject reduce".split())
_CLOSURES = frozenset({"lambda", "proc"})
_ELEM = "%element"      # no Ruby local can have this name


def _name(param: str) -> str:
    return param.lstrip("*&").rstrip(":")


def _const(e: Expr | None) -> str:
    return str(e.value).lstrip(":") if e is not None and e.kind == "const" else ""


def literal_keys(v: Value) -> bool:
    """A hash whose keys are all written ones and whose values are all kept apart."""
    if v.tag != "hash" or KEYS in v.fields:
        return False
    held = {o for x in v.fields.values() for o in x.flows}
    return all(o in held for o in v.flows)


def _bare_call(e: Expr | None, *names: str) -> bool:
    return e is not None and e.kind == "call" and e.receiver is None and e.name in names


class Blocks(Evaluator):
    def __init__(self, frame, env):
        super().__init__(frame, env)
        self.pending: dict = {}         # id(block) -> a lambda nobody has called yet
        self.done: dict = {}            # id(block) -> how often it ran
        self.running: set = set()
        self.last_block: list = []      # `next` / `break` values of the block just run
        self.arg_values: dict = {}      # id(argument of a url helper) -> its value

    def closures(self, e: Expr | None) -> tuple:
        """The blocks of the lambdas `e` may be."""
        if e is None:
            return ()
        if e.kind in _VARS:
            return self.env.lambdas.get(str(e.value), ())
        if e.kind == "call" and e.receiver is None and not e.args and e.block is None and e.name in self.env.lambdas:
            return self.env.lambdas[e.name]     # `f = -> { f.call }`: the frontend reads the inner `f` as a call
        if e.kind == "lambda" and e.value != "def" and e.block is not None:
            return (e.block,)
        if e.kind == "call" and e.block is not None and (
                e.receiver is None and e.name in _CLOSURES or e.name == "new" and _const(e.receiver) == "Proc"):
            return (e.block,)
        return ()

    def bind(self, block: Block, values: list, spread: bool) -> dict:
        saved = {}
        for i, p in enumerate(block.params):
            name = _name(p)
            saved[name] = (self.env.locals.get(name), self.env.aliases.get(name), self.env.lambdas.get(name))
            self.unalias(name)
            self.env.lambdas.pop(name, None)
            if p.startswith(("*", "&")) or p.endswith(":"):
                v = plain(*values)
            elif i < len(values):
                v = values[i]
            else:
                v = plain(*values) if spread else CLEAN
            self.env.locals[name] = v
        return saved

    def unbind(self, saved: dict) -> None:
        for name, (value, group, lambdas) in saved.items():
            self.unalias(name)
            for table, old in ((self.env.locals, value), (self.env.aliases, group), (self.env.lambdas, lambdas)):
                if old is None:
                    table.pop(name, None)
                else:
                    table[name] = old

    def block_value(self, block: Block, values: list, keep: str = "") -> Value:
        """Run a block given to a call, its parameters bound from `values`; what it yields back. `keep` names the
        parameter whose final value is wanted instead (`each_with_object`)."""
        if not block.params:
            first = values[0] if values else CLEAN
            values = [first, first]
            bound = Block(["it", "_1"], block.body, block.line, block.end_line)
        else:
            bound = block
        out: list = []
        kept: list = []

        def once() -> None:
            saved = self.bind(bound, values, len(values) == 1)
            try:
                defaults = default_stmts(block)
                if defaults:
                    self.run(defaults)
                _, v = self.run(bound.body)
                out.append(v)
                if keep:
                    kept.append(self.env.locals.get(keep, CLEAN))
            finally:
                self.unbind(saved)

        self.repeat(once, block.line)
        return merge(*kept) if keep else merge(*out, *self.last_block)

    def repeat(self, once, line: int) -> None:
        jumped: list = []

        def wrapped() -> None:
            once()
            ctx = self.ctxs[-1]
            jumped[:] = [*ctx.nexts, *ctx.breaks]

        super().repeat(wrapped, line)
        self.last_block = jumped

    def element(self, v: Value, e: Expr | None = None) -> Value:
        """One of what `v` holds. An element of a collection of records is a record: it holds what was saved."""
        if v.tag in ("params", "meta"):
            return Value(v.flows, v.tag)
        rows = rows_of(v)
        if rows is None:
            return Value(v.flows)
        held = merge(Value(v.flows), self.stored(e)).flows if e is not None else v.flows
        # request data that got into the collection is not hidden behind the record's quiet redirects
        record = v.tag == "relation" or not from_request(v)
        return Value(held, "record" if record else "", rows or None, rows=rows)

    def block_params(self, e: Expr, recv: Value, args: list, kwargs: dict) -> list:
        name = e.name
        width = max(1, len(e.block.params) if e.block is not None else 1)
        element = lambda: self.element(recv, e)     # noqa: E731
        if e.receiver is not None:
            if name in _ITERATES and rows_of(recv) is None and e.receiver.kind == "const" and self.model(e.receiver):
                recv = replace(recv, rows=self.model(e.receiver))
            if name in ("then", "yield_self", "tap"):
                return [recv]
            if name == "times":
                return [CLEAN]
            if name == "each_with_index":
                return [element(), CLEAN]
            if name == "each_with_object":
                return [element(), args[0] if args else CLEAN]
            if name in ("inject", "reduce"):
                return [merge(args[0] if args else element()), element()]
            if name in _ELEMENTS and width == 2 and literal_keys(recv):
                return [CLEAN, Value(recv.flows)]
            if name in _ELEMENTS or name == "with_index":
                return [element()] * width
        if name == "subscribe" and _const(e.receiver) == "ActiveSupport::Notifications":
            return [Value({}, "meta")] * width
        if recv.tag == "http_client" or name == "start" and _const(e.receiver) == "Net::HTTP":
            return [Value({}, "http_client")]
        return [weaken(plain(recv, *args, *kwargs.values()))] * width

    def apply_block(self, e: Expr, recv: Value, args: list, kwargs: dict, lambdas: tuple, result) -> Value | None:
        """The block's value, or None when the call has no block."""
        yields = result.yields if result is not None else None
        passed = e.block_pass
        if e.block is None:
            if passed is None:
                return None
            if passed.kind == "sym" or _bare_call(passed, "method"):
                named = passed.value if passed.kind == "sym" else (
                    passed.args[0].value if passed.args and passed.args[0].kind in ("sym", "str") else None)
                if not isinstance(named, str):
                    return None
                values = [y[0] if y else CLEAN for y in yields] if yields else self.block_params(e, recv, args, kwargs)
                self.env.locals[_ELEM] = values[0] if values else CLEAN
                element = Expr("lvar", e.line, value=_ELEM)
                call = (Expr("call", e.line, name=named.lstrip(":"), receiver=element) if passed.kind == "sym"
                        else Expr("call", e.line, name=named.lstrip(":"), args=[element]))
                try:
                    return self.expr(call)
                finally:
                    self.env.locals.pop(_ELEM, None)
            if lambdas:
                values = self.block_params(e, recv, args, kwargs)
                return merge(*[self.run_lambda(b, values) for b in lambdas])
            return None
        if result is not None:
            yields = yields or [[]]
            if not result.certain:
                yields = [*yields, self.block_params(e, recv, args, kwargs)]
            width = max(len(y) for y in yields)
            return self.block_value(e.block, [merge(*[y[i] for y in yields if i < len(y)]) for i in range(width)])
        if _bare_call(e, "define_method", "scope") or e.receiver is None and e.name in ("helpers", "class_eval"):
            return self.block_value(e.block, [CLEAN])
        values = self.block_params(e, recv, args, kwargs)
        keep = _name(e.block.params[1]) if e.name == "each_with_object" and len(e.block.params) > 1 else ""
        out = self.block_value(e.block, values, keep)
        if keep and e.args:
            name = root_var(e.args[0])
            if name:
                self.mutate(name, out)
        return out

    def run_lambda(self, block: Block, values: list) -> Value:
        key = id(block)
        self.pending.pop(key, None)
        if key in self.running or self.done.get(key, 0) >= MAX_LAMBDA_RUNS:
            self.frame.gap(block.line, "taint: a lambda called again was not followed")
            return weaken(plain(*values))
        self.done[key] = self.done.get(key, 0) + 1
        self.running.add(key)
        saved = self.bind(block, values, False)
        self.returns.append([])
        outer, self.ctxs = self.ctxs, []
        try:
            defaults = default_stmts(block)
            if defaults and not values:
                self.run(defaults)
            exited, v = self.run(block.body)
            return merge(*self.returns[-1], *([] if exited else [v]))
        finally:
            self.ctxs = outer
            self.returns.pop()
            self.unbind(saved)
            self.running.discard(key)

    def finish_lambdas(self) -> None:
        """A lambda nobody called is still read once, with clean parameters, over what it captured."""
        final = self.env
        while self.pending:
            key = next(iter(self.pending))
            block, is_def = self.pending[key]
            self.env = final.copy()
            if is_def:
                self.env.locals, self.env.aliases, self.env.lambdas = {}, {}, {}
            self.run_lambda(block, [])
        self.env = final
