"""The SQL rows of `sinks.py`: model and relation calls, database connections and raw database clients."""
from __future__ import annotations

import re

from core.fsutil import read_text_safe
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint_expr import mentioned

from languages.ruby.engine.sink_reading import (_const, _elements, _from_request, _is_array, _is_call, _is_hash,
                                               _is_splat, _prefix)
from languages.ruby.engine.taint_tables import RELATION_METHODS
from languages.ruby.engine.taint_values import KEYS, join
from languages.ruby.engine.versions import version_at_least


def _is_model(ctx, name: str | None) -> bool:
    if not name:
        return False
    if name == "ActiveRecord::Base":
        return True
    resolved = ctx.project.resolve_const(name, [ctx.cls] if ctx.cls else [])
    return resolved is not None and any(a in ("ActiveRecord::Base", "ApplicationRecord", "Sequel::Model")
                                        for a in ctx.project.ancestors(resolved))


_TO_TEXT = frozenset("+ % to_s to_str to_sql name concat join".split())      # these make text of a node


def _symbols_or_nodes(e: Expr) -> bool:
    """`*names.map(&:to_sym)`, `*names.map { |c| arel_table[c] }`: symbols and Arel nodes are no SQL text."""
    x = e.args[0] if len(e.args) == 1 else None
    if x is None or x.kind != "call" or x.name not in ("map", "collect", "filter_map"):
        return False
    if x.block_pass is not None:
        return x.block_pass.kind == "sym" and str(x.block_pass.value).lstrip(":") == "to_sym"
    body = x.block.body if x.block is not None else []
    if not body or body[-1].expr is None:
        return False
    last = body[-1].expr
    if last.kind == "call" and last.name == "to_sym":
        return True
    while last.kind == "call" and last.receiver is not None and last.name not in _TO_TEXT:
        if last.name == "arel_table":
            return True
        last = last.receiver
    return last.kind == "call" and last.name == "arel_table"


# -- raw database clients ----------------------------------------------------

_CONSTRUCTORS = {"Sequel": frozenset("connect sqlite postgres mysql2 mock odbc oracle ado jdbc".split()),
                 "PG": frozenset({"connect"}), "PG::Connection": frozenset("new open connect".split()),
                 "Mysql2::Client": frozenset({"new"}), "SQLite3::Database": frozenset("new open".split())}
_CLIENT_NAMES = frozenset("db conn connection client database DB".split())
_LENDS = frozenset("with then with_connection".split())      # a pool hands the client to its block
_RAW_METHODS = frozenset("[] fetch run execute with_sql exec exec_params query async_exec prepare execute2".split())
_DRIVER_GEM = re.compile(r"""^\s*(?:gem\s+["'](?:sequel|pg|mysql2|sqlite3)["']|(?:sequel|pg|mysql2|sqlite3) \()""", re.M)


def _constructs(e: Expr | None) -> bool:
    return e is not None and any(
        x.kind == "call" and x.receiver is not None and x.name in _CONSTRUCTORS.get(_const(x.receiver), ())
        for x in mentioned([e]))


def _bare_name(name: str) -> str:
    return name.lstrip("@$:").rsplit("::", 1)[-1]


def _clients(project) -> tuple[frozenset, frozenset, bool]:
    """(the names a database client was seen assigned to or returned under, the block parameters a pool of them is
    handed to, whether a driver gem is listed)."""
    found = project.cache.get("rb_clients")
    if found is not None:
        return found
    names: set = set()
    lent: list = []         # (receiver name, block parameters) of `pool.with { |c| }`

    def walk(stmts: list, method: str) -> None:
        stack = list(stmts)
        while stack:
            s = stack.pop()
            if method and _constructs(s.expr):
                names.add(method)
            if s.kind in ("assign", "opassign") and s.target is not None and _constructs(s.expr):
                t = s.target
                names.add(_bare_name(str(t.value)) if t.value is not None else t.name)
            stack += [*s.then, *s.orelse, *s.ensure, *(x for r in s.rescues for x in r.body)]
        for x in mentioned(stmts):
            if x.kind != "call":
                continue
            if x.name == "set" and len(x.args) == 2 and x.args[0].kind == "sym" and _constructs(x.args[1]):
                names.add(str(x.args[0].value).lstrip(":"))
            elif x.name in _LENDS and x.block is not None and x.receiver is not None:
                r = x.receiver
                held = r.name if r.kind == "call" else _bare_name(str(r.value))
                lent.append((held, [p.lstrip("*&").rstrip(":") for p in x.block.params]))

    for f in project.files.values():
        walk(f.top, "")
        for m in f.top_methods:
            walk(m.body, m.name)
        for c in f.classes:
            walk(c.body, "")
            for m in c.methods + c.concern_class_methods:
                walk(m.body, m.name)
    listed = any(_DRIVER_GEM.search(read_text_safe(project.root / n) or "") for n in ("Gemfile.lock", "Gemfile"))
    pooled = frozenset(p for held, params in lent if held in names for p in params)
    project.cache["rb_clients"] = frozenset(names), pooled, listed
    return project.cache["rb_clients"]


def raw_client(m) -> None:
    """Sequel, pg, mysql2 and sqlite3 take SQL text: REVIEW where input is built into it."""
    name, r = m.name, m.call.receiver
    if name not in _RAW_METHODS and name != "<<" or r is None or name == "<<" and m.recv.tag in ("array", "hash"):
        return
    seen, pooled, listed = _clients(m.ctx.project)
    chain, x = [], r
    while x is not None:
        chain.append(_bare_name(str(x.value)) if x.kind != "call" and x.value is not None else x.name)
        x = x.receiver if x.kind == "call" else None
    if name in ("[]", "<<"):    # not a hash lookup: the receiver itself has to be the database
        if not (chain[0] in seen or chain[0] == "DB") or len(chain) > 1 and r.receiver is not None:
            return
    elif not (chain[-1] in pooled or any(c in seen or listed and c in _CLIENT_NAMES for c in chain if c != "[]")):
        return
    last = 2 if name == "prepare" else 1
    for i in range(min(last, len(m.call.args))):
        e, v = m.arg(i)
        if e is None or e.kind in ("sym", "hash", "array") or v.tag in ("hash", "array", "arel"):
            continue
        m.add("sql", v, f"{name} on a database client", True, "a raw database call")


class SqlSinks:
    """Mixed into `sinks._Match`."""

    # -- sql -----------------------------------------------------------------
    _CALCULATIONS = frozenset("sum average minimum maximum".split())
    _SQL_FIRST = frozenset("where not rewhere having find_by find_by! order reorder group joins left_joins "
                           "left_outer_joins select pluck from lock update_all delete_by destroy_by".split())
    _SQL_EVERY = frozenset("order reorder group joins left_joins left_outer_joins select pluck".split())
    _SQL_DIRECT = frozenset("find_by_sql count_by_sql".split())
    _SQL_CONN = frozenset("execute exec_query exec_update exec_delete exec_insert select_all select_one "
                          "select_value select_values select_rows".split())
    _SQL_TEXT = re.compile(r"\s*(select|insert|update|delete|with)\b", re.I)

    def model_receiver(self) -> bool:
        r = self.call.receiver
        if r is None or r.kind == "self":
            return _is_model(self.ctx, self.ctx.cls)
        if self.recv.tag == "relation" or self.text(r).endswith("connection"):
            return True
        while r.kind == "call" and r.name in RELATION_METHODS:
            if r.receiver is None:
                return _is_model(self.ctx, self.ctx.cls)
            r = r.receiver
        return _is_model(self.ctx, _const(r))

    def sql(self) -> None:
        name, call = self.name, self.call
        if name in ("sql", "lit") and self.const == ("Arel" if name == "sql" else "Sequel"):
            self.add("sql", self.arg(0)[1], f"{self.const}.{name}")
            return
        if self.const in ("File", "Dir", "FileTest", "Arel", "Sequel"):
            return
        raw_client(self)
        r = call.receiver
        if name == "select" and self.form_select():
            return
        # request objects, hashes, clients and literals have these method names too
        if self.recv.tag in ("params", "hash", "array", "http_client", "http_response", "upload", "pathname") \
                or (r is not None and r.kind in ("array", "hash", "str")):
            return
        if name in self._SQL_CONN:
            self.sql_connection()
        elif name in self._SQL_DIRECT:
            self.sql_arg(0)
        elif name == "exists?":
            self.sql_exists()
        elif name == "calculate":
            self.sql_arg(1)
        elif name in self._CALCULATIONS and r is not None and call.block is None and call.block_pass is None \
                and len(call.args) == 1 and self.model_receiver():
            self.sql_arg(0, review=True, why="a column expression")
        elif name in self._SQL_FIRST:
            if name == "not" and not (r is not None and r.kind == "call" and r.name == "where"):
                return
            if (r is None and name in ("select", "from", "lock", "group", "joins")
                    and not _is_model(self.ctx, self.ctx.cls) and (self.ctx.framework == "view" or name == "select")):
                return                              # the form helper / Kernel's IO.select
            count = len(call.args) if name in self._SQL_EVERY else min(1, len(call.args))
            for i in range(count):
                self.sql_arg(i)
        if name in self._SQL_FIRST or name == "exists?":
            keys = [self.keys] + [v.fields[KEYS] for v in self.args if KEYS in v.fields]
            self.add("sql", join(*keys), name, True, "the column name is taken from input")

    def sql_arg(self, i: int, review: bool | None = None, why: str = "") -> None:
        e, v = self.arg(i)
        if v.tag == "arel" or v.tag in ("relation", "record") and v.cls:
            return                                  # nodes, which Arel quotes; a relation or record is no text
        if _is_splat(e):
            if not _symbols_or_nodes(e):
                self.add("sql", v, self.name, True, "splat argument")
            return
        if _is_array(e, v):
            items = _elements(e, v)
            if items is None:
                self.add("sql", v, self.name, True, "the array's contents are not known")
                return
            if not items:
                return
            e, v = items[0]
        if _is_hash(e, v):
            return
        if e is not None:
            if e.kind == "sym" or _is_call(e, "to_sym") or _is_call(e, "sql", "Arel") or _is_call(e, "lit", "Sequel"):
                return                              # a quoted column name, or reported at the inner call
            if e.kind == "call" and e.name in ("permit", "slice", "to_unsafe_h", "to_h") and _from_request(e):
                return                              # a hash of conditions
        if review is None:
            review = not self.model_receiver()
        if review and not why:
            why = "the receiver is not known to be a model or relation"
        if self.name in ("order", "reorder", "pluck") \
                and version_at_least(self.ctx.project.versions.rails, "6.1") is not False:
            review, why = True, "Rails 6.1 and later reject raw SQL here"
        self.add("sql", v, self.name, review, why)

    def sql_connection(self) -> None:
        text = self.text(self.call.receiver)
        e, v = self.arg(0)
        if text.endswith("connection") or self.const == "ActiveRecord::Base":
            self.sql_arg(0, review=False)
        elif (self._SQL_TEXT.match(_prefix(e, v) or "")
              or self.name != "execute" and self.name.startswith(("exec_", "select_"))
              or re.search(r"conn|db\b|database|sql|\bpg\b", text, re.I)):
            self.sql_arg(0, review=True, why="the receiver is not known to be a database connection")

    def sql_exists(self) -> None:
        e, v = self.arg(0)
        if _is_array(e, v):
            self.sql_arg(0)
        elif e is not None and e.kind not in ("interp", "str") and not _is_call(e, "+"):
            # a string is read as an id; only an array (which a request can send) is read as SQL
            self.sql_arg(0, review=True, why="SQL only when the value is an array")
