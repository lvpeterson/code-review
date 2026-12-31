"""What a call that `taint_calls.py` did not resolve gives back: records, known libraries and pass-through
methods."""
from __future__ import annotations

import re
from dataclasses import replace

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.records import association, carries_text, harmless_column, many
from languages.ruby.engine.sinks import SinkCtx, _is_model
from languages.ruby.engine.taint import live, merge, plain, root_var, tested, text
from languages.ruby.engine.taint_blocks import _const, literal_keys
from languages.ruby.engine.taint_sources import _JARS, Sources
from languages.ruby.engine.taint_tables import (CLEAN_METHODS, CLEANSERS, FINDERS, HTTP_CALLS, HTTP_CLIENTS,
                                                HTTP_READERS, HTTP_VERBS, MUTATORS, PARAMS_HASH_METHODS,
                                                PARAMS_METHODS, PASS_THROUGH, RELATION_METHODS, SAFE_RECORD_ATTRS,
                                                SAFE_UPLOAD_ATTRS, SQL_SANITIZERS, UPLOAD_ATTRS)
from languages.ruby.engine.taint_values import (CLEAN, KEYS, RECORD, Flow, Origin, Value, cleanse, from_request, rows_of,
                                                weaken)

# pass-through methods whose arguments become part of the string or collection at full strength
_ARG_BUILDERS = frozenset("+ % format sprintf join concat merge gsub gsub! sub sub! center ljust rjust".split())
_PASS_CONSTS = frozenset("JSON URI Base64 CGI Addressable::URI CSV Array Hash String Kernel".split())
# these keep the literal start of their receiver
_KEEPS_START = frozenset("to_s to_str dup clone freeze presence strip rstrip chomp chop squish squeeze encode "
                         "force_encoding scrub to_sym encode64 b".split())
_SAME_OBJECT = frozenset("dup clone freeze presence itself".split())
_PATHNAME_KEEPS = frozenset("join + / expand_path cleanpath realpath sub sub_ext dirname parent children to_path".split())
_MAPPERS = frozenset("map collect flat_map filter_map map! then yield_self".split())
# `update` / `add` on an object that is not known to be a string or collection may not keep the argument in it
_LOOSE_MUTATORS = frozenset("update add store insert replace fill".split())
_RECORD_VERBS = frozenset("save save! destroy destroy! delete valid? persisted?".split())
_RECORD_KEEPS = frozenset("reload dup freeze lock!".split())
_BUILDERS = frozenset("new create create! build".split())
_FILTERS = frozenset("gsub gsub! sub sub! tr tr! delete delete! squeeze scan match".split())
# what a quoting method's result is safe for depends on whether the text around it opens quotes
_QUOTERS = {"quote": "sql", "quote_string": "sql", "quote_column_name": "sql", "quote_table_name": "sql",
            "shellescape": "cmd", "Shellwords.escape": "cmd", "Shellwords.shellescape": "cmd"}
# written like this an argument is no SQL text (a symbol, or a hash of conditions), which its value does not show
_NO_TEXT = frozenset("permit slice to_unsafe_h to_h to_sym".split())
# a hash given to one of these has its values quoted, not its keys
_OF_A_HASH = frozenset("sanitize_sql sanitize_sql_for_conditions sanitize_sql_for_assignment".split())
_CONVERTERS = frozenset("to_i to_f to_d to_r".split())
_DECODERS = frozenset("unescape unescapeHTML decode64 strict_decode64 urlsafe_decode64 b64decode unpack unpack1".split())
_TEXT_CONSTS = frozenset("String Pathname URI File Array Hash".split())
_ASSIGNS = frozenset("update update! assign_attributes update_attributes update_columns".split())
_MAY_BUILD = frozenset("find_or_create_by find_or_create_by! find_or_initialize_by first_or_create "
                       "first_or_initialize".split())
_PLUCKS = frozenset("pluck ids pick".split())
# the other ways to read a column by its name
_READERS = frozenset("[] read_attribute _read_attribute read_attribute_before_type_cast".split())
_KEYED = frozenset("[] fetch dig".split())
_TYPE_NAMES = frozenset("class model_name".split())
_REWRITES = frozenset("gsub gsub! sub sub! tr tr!".split())
# what describes a model's columns and associations, and is no record -- asked of a class; on a record the
# same name may be an association or a column
_META = frozenset("columns columns_hash column_for_attribute reflections reflect_on_association "
                  "reflect_on_all_associations".split())
_META_OF = frozenset("column_for_attribute reflect_on_association".split())     # take a name, so no column
_META_KEEPS = frozenset("[] values fetch first last to_a select reject sort_by each".split())
# what a model or a collection of records answers with that is no records
_NOT_ROWS = frozenset(
    "map collect flat_map filter_map pluck ids pick count sum size length average minimum maximum to_sql to_json "
    "as_json to_xml to_csv to_s inspect join keys inject reduce each_with_object explain column_names attribute_names "
    "columns columns_hash table_name human_attribute_name model_name name defined_enums primary_key arel_table "
    "reflections reflect_on_association reflect_on_all_associations column_for_attribute class sanitize_sql "
    "sanitize_sql_array sanitize_sql_like connection".split())
_ONE_ROW = frozenset("first last take sample find detect min_by max_by".split())
_OF_A_BATCH = frozenset("select filter reject sort sort_by to_a compact uniq reverse each map".split())
# these answer with what their block gives back
_FROM_BLOCK = frozenset("map collect flat_map filter_map then yield_self fetch cache".split())


_NAMED_BIND = re.compile(r"(?<!:):[a-zA-Z]\w*")
_DIRECTIVE = re.compile(r"%(?:%|[-+ #0]*[0-9]*(?:\.[0-9]+)?([a-zA-Z]))")


def _numbers(fmt: str, count: int) -> list:
    """Which of the arguments of a format string are written as a number."""
    if re.search(r"%[-+ #0-9.]*[*<{]", fmt):
        return []
    kinds = [m.group(1) for m in _DIRECTIVE.finditer(fmt) if m.group(1)]
    return [k in "dioxXbBfeEgG" for k in kinds] if len(kinds) == count else []


def _undoes_checks(e: Expr) -> bool:
    """The call can build from a checked value what the check ruled out: it decodes, or writes new characters."""
    if e.name in _DECODERS:
        return True
    if e.name not in _REWRITES:
        return False
    if e.block is not None or e.block_pass is not None:
        return True
    new = e.args[1] if len(e.args) == 2 else None
    return new is None or new.kind != "str" or not all(c.isalnum() or c in "_ " for c in str(new.value))


def _unchecked(v: Value) -> Value:
    return replace(v, flows={o: replace(f, cleansed=frozenset()) for o, f in v.flows.items()},
                   fields={k: _unchecked(x) for k, x in v.fields.items()})


def _template(written: Expr | None, first: Value) -> str:
    """The written text of the statement a `sanitize_sql` array starts with, as far as it is visible."""
    if written is not None:
        if written.kind == "call" and len(written.args) == 1:        # `Arel.sql("..")`
            written = written.args[0]
        if written.kind == "str":
            return str(written.value)
        if written.kind == "interp":
            return "".join(str(p.value) for p in written.parts if p.kind == "str")
    return first.literal or ""


def _unquoted_format(template: str, hashed: bool) -> bool:
    """Without `?` or `:name` with a hash, Rails fills `%s` in escaped but unquoted: safe only between single
    quotes."""
    if "?" in template or hashed and _NAMED_BIND.search(template):
        return False
    return any(m.group() == "%s" and _open_quote(template[:m.start()]) != "'"
               for m in re.finditer("%%|%s", template))


def _chain_root(e: Expr) -> Expr:
    while e.kind == "call" and e.receiver is not None:
        e = e.receiver
    return e


def _open_quote(prefix: str) -> str:
    """The quote character `prefix` leaves open, or ""."""
    open_ = ""
    for c in prefix:
        if not open_ and c in "'\"`":
            open_ = c
        elif c == open_:
            open_ = ""
    return open_


def _placed(prefix: str, v: Value) -> Value:
    """`v`, the result of a quoting method, put after the literal text `prefix`."""
    if not v.tag.startswith("q:"):
        return v
    name, quote = v.tag[2:], _open_quote(prefix)
    if name == "quote_string":          # escapes, and is safe only between single quotes
        return cleanse(v, "sql") if quote == "'" else v
    wrong = quote == "'" if name.startswith("quote_") and name != "quote_string" else bool(quote)
    if not wrong:
        return v
    kind = _QUOTERS[name]
    flows = {o: Flow(f.cleansed - {kind}, True, f.path) for o, f in v.flows.items()}
    return Value(flows)


class Results(Sources):
    def model(self, r: Expr | None) -> str | None:
        """The model class a receiver written as `r` is."""
        ctx = SinkCtx(self.frame.project, self.frame.cls, self.frame.framework, text, False)
        if r is None or r.kind == "self":
            return self.frame.cls if self.frame.singleton and _is_model(ctx, self.frame.cls) else None
        name = _const(r)
        if not _is_model(ctx, name):
            return None
        return self.frame.project.resolve_const(name, [self.frame.cls] if self.frame.cls else []) or name

    def of_class(self, r: Expr) -> bool:
        """`Post`, `x.class`, `self` in a model's class method: the receiver is a class, not a record."""
        if r.kind == "const":
            return last_is_mixed(_const(r))
        if r.kind == "self":
            return self.model(r) is not None
        return r.kind == "call" and r.name == "class" and not r.args

    def kept_rows(self, e: Expr, recv: Value, args: list, ret: Value, block_value: Value | None) -> Value:
        """What a call nothing certain is known about gives back of a model or of records: records still."""
        name, r = e.name, e.receiver
        if name in _FROM_BLOCK and block_value is not None:
            got = rows_of(block_value)
            if got is None and block_value.tag == "record":
                if name in ("fetch", "cache"):
                    return replace(ret, tag="record", cls=block_value.cls) if not ret.tag else ret
                got = block_value.cls or ""
            if got is not None:
                return replace(ret, rows=got)
        if ret.tag == "record":
            return ret
        if r is None:       # `policy_scope(User)`, `authorized_scope(User.all)`
            got = (rows_of(args[0]) if args else None) or self.model(e.args[0] if e.args else None)
            return replace(ret, rows=got) if "scope" in name and args and got is not None else ret
        rows = rows_of(recv)
        if rows is None and r.kind == "const" and name not in FINDERS:
            rows = self.model(r)
        if rows is None or name in _NOT_ROWS or name.endswith(("?", "=")):
            return ret
        # a record with `rows` is one of a batch or a group: only what walks or reorders it gives records again
        if recv.tag == "record" and name not in _OF_A_BATCH:
            return ret
        if name in _ONE_ROW and not e.args and rows_of(recv) is not None:
            one = self.element(recv, e)
            return merge(ret, one) if one.tag != "record" else replace(one, flows=merge(ret, one).flows, rows=None)
        return replace(ret, rows=rows)

    def current(self, e: Expr, ret: Value) -> Value:
        """`current_user`: the record of that model that is signed in."""
        if e.receiver is not None or e.args or not e.name.startswith("current_") or ret.tag or ret.cls:
            return ret
        word = "".join(p.title() for p in e.name[len("current_"):].split("_"))
        model = self.model(Expr("const", e.line, value=word))
        return Value(merge(plain(ret), self.stored(e)).flows, "record", model) if model else ret

    def records(self, e: Expr, recv: Value, args: list, every: list) -> Value | None:
        """Finders, relations, associations and attribute reads of a database record."""
        name, r = e.name, e.receiver
        model = self.model(r) if r is None or r.kind == "const" else None
        cls = model or (recv.cls if recv.tag in ("record", "relation") else None)
        source = bool(model) or recv.tag == "relation"
        owned = r is not None and r.kind == "call" and _chain_root(r).kind == "call" \
            and _chain_root(r).name.startswith("current_") and not from_request(recv)
        narrowing = name not in ("first", "last", "take", "find", "sole") or bool(e.args)
        # an association read off a record: `@account.docs.find(id)`
        held = recv.tag == "attr" and e.block is None and e.block_pass is None and bool(e.args)
        if recv.tag == "relation" and (name == "to_sql" or name in _PLUCKS and self.harmless_pluck(e, cls)):
            return CLEAN
        if recv.tag == "record" and name in _TYPE_NAMES and not e.args:
            return CLEAN
        if name in _BUILDERS | _MAY_BUILD and (source or owned):
            return Value(weaken(plain(*every)).flows, "record", cls)
        cut = recv.tag == "attr" and name in ("first", "last") and e.args      # `url.first(200)` is a part of it
        if name in FINDERS and not cut and (source or owned or recv.tag == "record" and narrowing
                                or recv.tag == "attr" and narrowing and (name != "find" or held)):
            return Value(self.found(e, recv, every), "record", cls)
        if name in RELATION_METHODS and (source or owned or recv.tag == "record" or held):
            return Value(self.found(e, recv, every), "relation", cls)
        if name in _KEYED and self.harmless_key(e, r, recv):
            return CLEAN
        if r is None or r.kind == "self":
            return self.own_column(e)
        if name in _READERS and recv.tag == "record" and e.args:
            if self.harmless_key(e, r, recv):
                return CLEAN
            return merge(self.stored(e), Value(weaken(recv).flows, "attr"))
        # `@account.docs`: the object is not known, but a model declares an association of this name
        if r.kind != "const" and not from_request(recv) and recv.tag in ("", "attr", "record") and not e.args \
                and e.block is None and (recv.tag != "record" or association(self.frame.project, recv.cls, name) is None) \
                and not (name in _META and recv.tag == "record" and carries_text(self.frame.project, recv.cls, name)):
            declared = many(self.frame.project, name)
            if declared is not None:
                return Value({}, *declared)
        if recv.tag != "record":
            return None
        if name in _ASSIGNS and root_var(r):
            self.mutate(root_var(r), plain(*every))
        if name in _RECORD_KEEPS:
            return recv
        if name in SAFE_RECORD_ATTRS or name.endswith("?") or name in _RECORD_VERBS:
            return tested(recv)
        if e.args or e.kwargs or e.block is not None or name in MUTATORS or name.endswith("!"):
            return None
        declared = association(self.frame.project, recv.cls, name)
        if declared is not None:
            return Value(weaken(recv).flows, *declared)
        if harmless_column(self.frame.project, recv.cls, name):
            return tested(recv)
        if name in CLEAN_METHODS or name in CLEANSERS:
            return None
        return merge(self.stored(e), Value(weaken(recv).flows, "attr"))

    def found(self, e: Expr, recv: Value, every: list) -> dict:
        """What a record or relation carries: looked up by a request value, it holds what somebody saved."""
        held = weaken(plain(recv)).flows
        if not live(plain(*every)):
            return held
        return merge(Value(held), Value(self.stored(e).flows)).flows

    def harmless_pluck(self, e: Expr, cls: str | None) -> bool:
        """`ids`, `pluck(:id)`: only columns that cannot carry text."""
        return all(a.kind in ("sym", "str") and isinstance(a.value, str)
                   and harmless_column(self.frame.project, cls, a.value.lstrip(":")) for a in e.args) \
            and (bool(e.args) or e.name == "ids")

    def stored(self, e: Expr) -> Value:
        o = Origin("stored", text(e), self.frame.file, e.line)
        return Value({o: Flow(weak=True)}, "attr")

    def in_model(self) -> bool:
        f = self.frame
        return not f.singleton and bool(f.cls) and _is_model(SinkCtx(f.project, f.cls, f.framework, text, False), f.cls)

    def harmless_key(self, e: Expr, r: Expr | None, recv: Value) -> bool:
        """`self[:size]`, `attributes["size"]`: a written column name that cannot hold text."""
        if not e.args or e.args[0].kind not in ("str", "sym") or not isinstance(e.args[0].value, str):
            return False
        if e.name not in _READERS or r is not None and r.kind == "call" and r.name == "attributes":
            if not (r is not None and r.kind == "call" and r.name == "attributes" and not r.args):
                return False
            r = r.receiver
        if r is None or r.kind == "self":
            cls = self.frame.cls if self.in_model() else None
        else:
            cls = recv.cls if recv.tag in ("record", "attr") else None
        return bool(cls) and harmless_column(self.frame.project, cls, e.args[0].value.lstrip(":"))

    def column(self, e: Expr) -> Value:
        """A column of the record the method runs on: what was stored, and what the record was just given."""
        given = Value({Origin("ivar", RECORD, "", 0): Flow(weak=True)}, "attr")
        return merge(self.stored(e), given)

    def own_column(self, e: Expr) -> Value | None:
        """`url`, `self.url`, `self[:url]` or `read_attribute(:url)` inside a model's instance method, when it is no
        method of the project."""
        f, name = self.frame, e.name
        if name in _READERS and len(e.args) == 1 and self.in_model():
            return CLEAN if self.harmless_key(e, e.receiver, CLEAN) else self.column(e)
        if f.singleton or not f.cls or e.args or e.kwargs or e.block is not None or name.endswith(("?", "!")) \
                or name in CLEAN_METHODS or name in CLEANSERS or name in SAFE_RECORD_ATTRS:
            return None
        if not self.in_model():
            return None
        declared = association(f.project, f.cls, name)
        if declared is not None:
            return Value({}, *declared)
        if harmless_column(f.project, f.cls, name):
            return CLEAN
        return self.column(e)

    def response(self, e: Expr) -> Value:
        o = Origin("external", text(e), self.frame.file, e.line)
        return Value({o: Flow()}, "http_response")

    def unresolved(self, e: Expr, recv: Value, args: list, kwargs: dict, keys: Value, block_value: Value | None) -> Value:
        name, r = e.name, e.receiver
        const = _const(r)
        every = [recv, *args, *kwargs.values(), keys] + ([block_value] if block_value is not None else [])
        if name.startswith("__rb_body") and r is None and args:
            return args[0]
        if name in MUTATORS and r is not None and recv.tag not in ("record", "relation", "http_client"):
            added = merge(plain(*args, *kwargs.values(), keys), plain(block_value or CLEAN))
            self.forget_params(r)
            targets = self.roots(r, added)
            for other in targets:
                if other != root_var(r):
                    self.mutate(other, weaken(added))
            target = root_var(r)
            if target:
                known = recv.tag in ("array", "hash", "params") or recv.literal is not None
                if name in _LOOSE_MUTATORS and not known:
                    added = weaken(added)
                out = self.mutate(target, added, e.args[0] if len(e.args) == 1 else None)
                if name in _FILTERS:
                    out = weaken(out)
                    if _undoes_checks(e):
                        out = _unchecked(out)
                    self.write(target, out)
                return out
        cleanser = f"{const}.{name}" if const and f"{const}.{name}" in CLEANSERS else name
        if cleanser in CLEANSERS:
            v = plain(recv, *args, *kwargs.values())
            kinds = CLEANSERS[cleanser]
            if not kinds:
                return v
            if cleanser == name and self.redefined(e):      # the project's own may be what runs
                return weaken(v)
            if name in SQL_SANITIZERS:
                if args:
                    return self.sanitized(e, args[0])
                return merge(cleanse(plain(*kwargs.values()), "sql"), weaken(keys))
            if cleanser == "quote_string":                  # not safe until it is between quotes
                return replace(weaken(v), tag="q:quote_string")
            out = cleanse(v, *sorted(kinds))
            return replace(out, tag="q:" + cleanser) if cleanser in _QUOTERS else out
        if const == "File" and name == "join":
            return plain(*args)
        if const == "File" and name in ("expand_path", "realpath"):
            return Value(plain(*args, *kwargs.values()).flows, "expanded")
        if const and f"{const}.{name}" in HTTP_CLIENTS:
            return Value({}, "http_client")
        if name in HTTP_CALLS.get(const, ()):
            return Value({}, "http_client") if name in ("new", "start") else self.response(e)
        if recv.tag == "http_client" or const == "HTTP":
            return self.response(e) if name in HTTP_VERBS else Value({}, "http_client")
        if recv.tag == "http_response":
            return plain(recv) if name in ("body", "to_s", "to_str", "body_str", "read") else (
                Value(recv.flows, "http_response") if name in HTTP_READERS else tested(recv)
                if name.endswith("?") else weaken(plain(*every)))
        if r is not None and (name in _META and (name in _META_OF and e.args or self.of_class(r))
                              or recv.tag == "meta" and name in _META_KEEPS
                              or name == "new" and const == "ActiveSupport::Notifications::Event"):
            return Value(plain(recv, *args).flows, "meta")
        record = self.records(e, recv, args, [*args, *kwargs.values()])
        if record is not None:
            return record
        if name == "[]" and r is not None and r.kind == "call" and r.name == "arel_table" or recv.tag == "arel" \
                and name not in ("to_sql", "to_s"):
            return Value(plain(recv, *args).flows, "arel")
        if name == "new" and r is not None and r.kind == "const" and const not in _TEXT_CONSTS:
            return Value(weaken(plain(*every)).flows, "new")
        if name in CLEAN_METHODS:
            return tested(plain(*every))
        if const == "Rails" and name == "root":
            return Value({}, "pathname")
        if name == "new" and const == "Pathname" or recv.tag == "pathname" and name in _PATHNAME_KEEPS:
            out = plain(*every)
            return Value(cleanse(out, "path").flows if name == "basename" else out.flows, "pathname")
        if recv.tag == "pathname" and name in ("to_s", "basename"):
            return cleanse(plain(recv), "path") if name == "basename" else plain(recv)
        if name == "html_safe" and r is not None:
            return replace(recv, tag="html_safe")
        if name == "keys" and literal_keys(recv):
            return CLEAN
        if recv.tag == "params":
            if name in PARAMS_HASH_METHODS:
                return Value(plain(recv).flows, "hash")
            if name in PARAMS_METHODS or name in _JARS:
                out = Value(plain(recv, *args).flows, "params")
                return weaken(out) if any(a.kind == "regex" for a in e.args) else out
            if name in SAFE_UPLOAD_ATTRS:
                return tested(recv)
            if name in UPLOAD_ATTRS:
                return plain(recv)
        if name in ("String", "Array", "URI") and r is None and name not in self.frame.helpers:
            return plain(*args)
        if name in ("[]", "fetch", "dig") and r is not None:
            out = self.element_of(e, recv, args, block_value)
            return weaken(out) if any(a.kind == "regex" for a in e.args) else out
        if block_value is not None and r is not None and name in _MAPPERS | {"inject", "reduce", "each_with_object"}:
            return merge(block_value, plain(*args)) if name in ("inject", "reduce") else block_value
        if block_value is not None and r is not None and name in ("each", "each_with_index", "each_pair", "tap"):
            return recv
        if name in PASS_THROUGH:
            out = self.passed(e, recv, args, kwargs, keys, block_value)
            if _undoes_checks(e):
                out = _unchecked(out)
            # characters may have been taken out or escaped: whether that makes it safe is not understood
            return weaken(out) if name in _FILTERS or any(a.kind == "regex" for a in e.args) else out
        return weaken(plain(*every))

    def sanitized(self, e: Expr, v: Value) -> Value:
        """`sanitize_sql*(v)`. A string comes back unchanged; of an array, the statement does and what is bound
        to it is quoted."""
        given = e.args[0]
        if v.tag == "hash" and e.name in _OF_A_HASH:
            keys = v.fields.get(KEYS)
            if keys is not None:
                return merge(cleanse(plain(v), "sql"), weaken(keys))
            return cleanse(plain(v), "sql") if literal_keys(v) else weaken(plain(v))
        if given.kind == "call" and given.name in _NO_TEXT:
            return weaken(plain(v))
        if v.tag != "array" or not v.flows:
            return v
        written = given.args[0] if given.kind == "array" and given.args else None
        first = v.fields.get("0")
        if written is not None and written.kind == "str":
            first = Value({}, literal=str(written.value))
        elif first is None or any(all(o not in x.flows for x in v.fields.values()) for o in v.flows):
            return weaken(plain(v))     # which element is the statement is not known
        template = _template(written, first)
        if e.name == "sanitize_sql_for_order" and "?" not in template:      # the array comes back as it is
            return v if written is not None and written.kind == "str" else weaken(plain(v))
        if _unquoted_format(template, "1" in v.fields and v.fields["1"].tag == "hash"):
            alone = given.kind == "array" and len(given.args) == 2 and given.args[1].value != "splat"
            # of several values, which one lands outside the quotes is not worked out
            return plain(v) if alone else merge(weaken(plain(v)), plain(first))
        if any(not f.cleansed & {"sql", "*"} for f in first.flows.values()):
            bound = plain(*[x for k, x in v.fields.items() if k != "0"])
            return merge(cleanse(bound, "sql"), plain(first))
        return cleanse(plain(v), "sql")

    def element_of(self, e: Expr, recv: Value, args: list, block_value: Value | None) -> Value:
        """`x[k]`: what `x` holds, plus the default of `fetch`; the key does not come back."""
        const = _const(e.receiver)
        last = const.rsplit("::", 1)[-1]
        if const and last != last.upper():
            return weaken(plain(recv, *args))
        keyed = self.keyed(e, recv)
        if keyed is not None:
            extra = args[1:] + ([block_value] if block_value is not None else []) if e.name == "fetch" else []
            return merge(keyed, plain(*extra)) if extra else keyed
        base = Value(recv.flows, recv.tag if recv.tag in ("params", "attr") else "")
        if e.name != "fetch":
            return base
        extra = args[1:] + ([block_value] if block_value is not None else [])
        if not recv.flows and recv.tag not in ("hash", "array", "params") and not const:
            return merge(base, weaken(plain(*args, *extra)))
        return merge(base, plain(*extra)) if extra else base

    def keyed(self, e: Expr, recv: Value) -> Value | None:
        """`h[:dur]` of a hash built from literal keys: the value under that key, not all the hash holds."""
        if e.name == "dig" and len(e.args) != 1 or not e.args or not recv.fields or not literal_keys(recv):
            return None
        key = e.args[0]
        if key.kind not in ("str", "sym") or not isinstance(key.value, str):
            return None
        return recv.fields.get(key.value.lstrip(":"), CLEAN)

    def formatted(self, e: Expr, recv: Value, args: list) -> list:
        """The arguments of `%` / `format`, each quoted one judged by the text in front of its place."""
        if e.name == "%" and e.receiver is not None and len(args) == 1:
            fmt, values = recv.literal, args
            listed = args[0].tag == "array" and bool(args[0].fields)
            if listed:
                values = [args[0].fields[k] for k in sorted(args[0].fields, key=int)]
        elif e.name in ("format", "sprintf") and e.receiver is None and args:
            fmt, values, listed = args[0].literal, args[1:], False
        else:
            return args
        if fmt is None:
            return args
        numbers = _numbers(fmt, len(values))
        if any(numbers):
            values = [cleanse(v, "*") if n else v for v, n in zip(values, numbers)]
            if e.name == "%":
                return [merge(*[plain(v) for v in values])] if listed else values
            args = [args[0], *values]
        if not any(v.tag.startswith("q:") for v in values):
            return args
        pieces = re.split(r"%[-+ 0-9.]*[a-z]", fmt)
        placed = [_placed("".join(pieces[:i + 1]), v) for i, v in enumerate(values)]
        if e.name == "%":
            return [merge(*[plain(v) for v in placed])] if listed else placed
        return [args[0], *placed]

    def passed(self, e: Expr, recv: Value, args: list, kwargs: dict, keys: Value, block_value: Value | None) -> Value:
        """A known string, array or hash method."""
        name, r = e.name, e.receiver
        args = self.formatted(e, recv, args)
        const = _const(r)
        rest = [*args, *kwargs.values(), keys]
        if r is None:
            out = plain(*rest) if name in ("format", "sprintf") else weaken(plain(*rest))
        elif const and const not in _PASS_CONSTS and last_is_mixed(const):
            out = weaken(plain(*rest))
        else:
            full = name in _ARG_BUILDERS or const in _PASS_CONSTS
            out = plain(recv, plain(*rest) if full else weaken(plain(*rest)))
        if block_value is not None and name in ("gsub", "gsub!", "sub", "sub!", "scan"):
            out = merge(out, plain(block_value))
        if name in _SAME_OBJECT and r is not None:
            return recv
        if name in ("format", "sprintf") and r is None or name == "%":
            first = args[0] if r is None and args else recv
            if first.literal is not None:
                return replace(out, literal=first.literal.split("%", 1)[0])
        lit = recv.literal
        if lit is None:
            return out
        if name in _KEEPS_START:
            return replace(out, literal=lit)
        return weaken(out) if lit else out


def last_is_mixed(const: str) -> bool:
    """A class or module, not a SCREAMING_CASE value."""
    last = const.rsplit("::", 1)[-1]
    return last != last.upper()
