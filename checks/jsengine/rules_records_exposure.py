"""JS-AUTHZ-006, a whole record with a secret field sent in a response. It follows no request data.
"""
from __future__ import annotations

import re
from typing import NamedTuple, Optional

from checks.jsengine.bindings import resolve_function, resolve_value
from checks.jsengine.exprs import pattern_names, text as render
from checks.jsengine.findings import js_finding
from checks.jsengine.ir import _walk, body_nodes, iter_calls
from checks.jsengine.taint_tables_records import EXPOSURE_RULE, READS
from checks.jsengine.rules_records_common import (_DB_PACKAGES, _sensitive, _method, _links, Code, Where, _value_of,
                                                  _props, _prop, _key_of, Schemas, _strings_of, _state, _name, Entry)


# -- exposure ---------------------------------------------------------------------

_SENDS = {"json", "send", "jsonp"}
_RECORD_READS = READS | {"create", "findByIdAndUpdate", "findOneAndUpdate", "findByIdAndDelete",
                         "findOneAndDelete", "save", "upsert", "update", "findAndCountAll"}
_SAME_RECORD = {"lean", "exec", "populate", "sort", "limit", "skip", "where", "toJSON", "toObject", "get", "map",
                "filter", "then", "catch", "orFail", "session", "slice", "reload", "select"}
_THROUGH = ("map", "flatMap", "then")
_PLAIN = ("lean", "toObject", "toJSON", "get")
_RAW = ("_doc", "dataValues")
# calls that answer a new secret: what they are written to still holds one
_SECRET_MAKERS = re.compile(r"^(hash|hashSync|sign|randomBytes|randomUUID|uuid|uuidv4|nanoid|generateToken|"
                            r"createHash|createHmac|digest|toString)$")
_BLANK, _SECRET, _OTHER = "blank", "secret", "other"
# calls that are given a record and leave it as it is
_LEAVES_IT = _SENDS | {"save", "insert", "stringify"}


_COMPARISONS = {"==", "===", "!=", "!==", "<", ">", "<=", ">="}


class Rec(NamedTuple):
    model: str
    fields: set  # the sensitive ones it still holds
    sure: bool
    line: int
    live: bool  # a document: `delete` and a rest copy do not take a field out of it
    why: str = ""  # what was seen that may take a field out, when that is not certain


class Exposure:
    def __init__(self, code: Code, schemas: Schemas, where: Where):
        self.code, self.schemas, self.where = code, schemas, where
        self.env: dict = {}  # (function, name) -> the records a callback is given under that name
        self.at = None  # (function, the blocks around, line) of what is being sent
        self.partly = False  # a list of fields could not be read

    def leaked(self, fn, e, depth=0) -> list:
        """[Rec] of the whole records inside what is sent."""
        code = self.code
        if not isinstance(e, dict) or depth > 8:
            return []
        k = e.get("k")
        if k in ("await", "spread"):
            return self.leaked(fn, e.get("e"), depth + 1)
        if k == "obj":
            return self._object(fn, e, depth)
        if k == "arr":
            return [x for i in e.get("items") or [] for x in self.leaked(fn, i, depth + 1)]
        if k == "cond":
            return self.leaked(fn, e.get("then"), depth + 1) + self.leaked(fn, e.get("else"), depth + 1)
        if k == "bin" and e.get("op") in ("||", "??", "&&"):
            return self.leaked(fn, e.get("l"), depth + 1) + self.leaked(fn, e.get("r"), depth + 1)
        if k in ("call", "new"):
            return self._query(fn, e, depth)
        if k == "member":
            key = _key_of(e)
            index = key is None and (e.get("computed") or {}).get("k") == "num" or str(key).isdigit()
            if key in _RAW:  # the plain object under a document
                return [r._replace(live=False) for r in self.leaked(fn, e.get("obj"), depth + 1)]
            if index or key == "rows" or (e.get("computed") or {}).get("k") == "num":
                return self.leaked(fn, e.get("obj"), depth + 1)
            return []
        if k != "name":
            return []
        if (fn.id, e.get("id")) in self.env:
            return self.env[fn.id, e.get("id")]
        found = code.lookup(fn, e.get("id"))
        if found is None:
            return []
        what, owner, got = found
        if (owner.id, e.get("id")) in self.env:
            return self.env[owner.id, e.get("id")]
        if what == "param":
            index, keys = got
            if keys:
                return []
            bound = self._bound(owner, index, depth)
            if bound is None:
                bound = [x for c, a in self.where.arguments(owner, index) for x in self.leaked(c, a, depth + 1)]
            return self._without(owner, e.get("id"), bound)
        if len([1 for value, _ in got if value is not None]) > 1 and not any(keys for _, keys in got):
            found = self._in_turn(owner, e.get("id"), len(got), depth)
            if found:
                return self._without(owner, e.get("id"), found[0], found[1])
        out = []
        for value, keys in got:
            if not keys:
                out += self.leaked(owner, value, depth + 1)
            elif keys[-1] is None and f"...{e.get('id')}" in code.source_of(owner):
                removed = self._removed(owner, e.get("id"))  # `const {password, ...safe} = user`
                if removed or keys == (None,) and not self._position(owner, e.get("id")):
                    out += [r if r.live else r._replace(fields=r.fields - removed)
                            for r in self.leaked(owner, value, depth + 1)]
            else:
                out += self._taken(owner, value, keys, e.get("id"), depth)
        return self._without(owner, e.get("id"), out)

    def _in_turn(self, fn, name, count, depth) -> Optional[tuple]:
        """(records, line of the last value) of `user = await ..; user = user.toObject()`: the value that was
        given last, and every one that may have been when that cannot be told. None when they are not all
        statements of their own."""
        defs = [(blocks, s) for blocks, s in _statements(fn.body)
                if s.get("k") == "var" and s.get("name") == name
                or s.get("k") == "assign" and s.get("op") in (None, "=") and (s.get("target") or {}).get("id") == name]
        if len(defs) != count:
            return None
        sent = self.at and self.at[0] is fn
        cur, since, key = [], 0, (fn.id, name)
        for blocks, s in defs:
            value = s.get("init") if s["k"] == "var" else s.get("value")
            if value is None or sent and s.get("line", 0) > self.at[2]:
                continue
            self.env[key] = cur
            found = self.leaked(fn, value, depth + 1)
            del self.env[key]
            around = self.at[1] if sent else blocks[:1]
            if blocks == around[:len(blocks)]:
                cur, since = found, s.get("line", 0)
            else:
                cur = [r._replace(sure=False) for r in cur + found]
        return cur, since

    def _position(self, fn, name) -> Optional[int]:
        """Where `name` stands in an array pattern: `const [n, users] = ..`."""
        for d in body_nodes(fn):
            pattern = d.get("pattern") if d.get("k") == "var" else None
            if pattern and pattern.get("k") == "arr":
                for i, item in enumerate(pattern.get("items") or []):
                    if (item or {}).get("k") == "name" and item.get("id") == name:
                        return i
        return None

    def _taken(self, fn, value, keys, name, depth) -> list:
        """A record taken out of a pair or a result: `[a, users]`, `{ rows }`, `const [user] = ..`."""
        if len(keys) != 1:
            return []
        inner = value
        while (inner or {}).get("k") == "await":
            inner = inner.get("e")
        if keys[0] == "rows":
            return self.leaked(fn, inner, depth + 1)
        index = self._position(fn, name) if keys[0] is None else None
        if index is None:
            return []
        if (inner or {}).get("k") == "call" and render(inner.get("callee") or {}) in ("Promise.all",
                                                                                     "Promise.allSettled"):
            given = (inner.get("args") or [{}])[0].get("items") or []
            return self.leaked(fn, given[index], depth + 1) if index < len(given) else []
        if any(_method(c) == "findAndCount" for c in _links(inner)) and index:
            return []
        return self.leaked(fn, inner, depth + 1)

    def _without(self, fn, name, found, since=0) -> list:
        """What is left of the records held by `name` after what `fn` does to them. A field is out only when it
        is taken out on every path, from the object itself, before that is sent; anything else that looks like
        taking it out makes the record uncertain."""
        gone, deleted, unsure, doubts = set(), set(), set(), []  # doubts: (fields or None, only a plain one, why)

        def takes(f, held, after=0, outer=None):
            written, removed, unread, doubtful = self._takes(f, held, after)
            for field, is_delete, why in doubtful:
                doubts.append(({field}, is_delete, why))
            if outer:  # the loop or the call that runs the removals is itself not on every path
                for fields, is_delete in ((written, False), (removed, True)):
                    if fields:
                        doubts.append((fields, is_delete, outer))
            else:
                gone.update(written)
                deleted.update(removed)
            unsure.update(unread)
        aliases = {}  # the name of a loop or a callback for the elements -> why its removals do not count
        for d in body_nodes(fn):
            if d.get("k") == "call" and _method(d) in ("forEach", "map") and d.get("args") \
                    and ((d.get("callee") or {}).get("obj") or {}).get("id") == name:
                each = self.code.function(d["args"][0].get("ref")) if d["args"][0].get("k") == "func" else None
                if each and each.params and _method(d) == "forEach":
                    takes(each, each.params[0].name, outer=self._not_plain(fn, d, name))
            elif d.get("k") == "loop" and d.get("of") and d.get("body") \
                    and ((d.get("head") or [{}])[0] or {}).get("id") == name:
                aliases[d["body"][0].get("name")] = d
        for alias, loop in aliases.items():
            if alias is None:
                continue
            body = loop["body"]
            written, removed, unread, doubtful = self._takes(fn, alias, 0, ((id(fn.body), id(body)), 10 ** 9), body)
            doubts.extend(({field}, is_delete, why) for field, is_delete, why in doubtful)
            outer = self._not_plain(fn, loop, name)
            for fields, is_delete, into in ((written, False, gone), (removed, True, deleted)):
                if outer and fields:
                    doubts.append((fields, is_delete, outer))
                elif not outer:
                    into.update(fields)
            unsure.update(unread)
        takes(fn, name, since)
        for c in iter_calls(fn):
            args = c.get("args") or []
            at = [i for i, a in enumerate(args) if a.get("id") == name]
            inside = [i for i, a in enumerate(args) if _raw_of(a) == name]
            if not at and not inside:
                continue
            targets = self.code.called(fn, c)
            for t in targets:
                if at and at[0] < len(t.params):
                    takes(t, t.params[at[0]].name, outer=self._not_plain(fn, c, name))
                    if self._picks_keys(t):
                        doubts.append((None, False, f"`{render(c.get('callee') or {})}` takes out keys that are "
                                                    "only known as it runs"))
            if (not targets or inside) and self._may_change(c, at + inside):
                doubts.append((None, False, f"`{render(c.get('callee') or {})}` is given the record, and what it "
                                            "does to it was not read"))
        for other in self._other_names(fn, name):
            if self._changed(fn, other):
                doubts.append((None, False, f"`{other}` is another name for the record and is changed"))
        out = []
        for r in found:
            fields = r.fields - gone - (set() if r.live else deleted)
            if not fields:
                continue
            why = next((w for hit, is_delete, w in doubts
                        if (hit is None or hit & fields) and not (is_delete and r.live)), "")
            sure = r.sure and not why and not fields & unsure
            out.append(r._replace(fields=fields, sure=sure, why=r.why or why))
        return out

    def _may_change(self, call, at) -> bool:
        """Can the call, whose code was not read, change the record that stands at `at` in its arguments?"""
        label = render(call.get("callee") or {})
        if _method(call) in _LEAVES_IT or label.startswith("console."):
            return False
        return label != "Object.assign" or 0 in at

    def _other_names(self, fn, name) -> set:
        """`const d = user._doc`: the other names of the record."""
        out = set()
        for d in body_nodes(fn):
            value = d.get("init") if d.get("k") == "var" else d.get("value") if d.get("k") == "assign" else None
            other = d.get("name") if d.get("k") == "var" else (d.get("target") or {}).get("id")
            value = value or {}
            if other and other != name and (value.get("id") == name or _raw_of(value) == name):
                out.add(other)
        return out

    def _changed(self, fn, name) -> bool:
        written, deleted, unsure, doubtful = self._takes(fn, name, 0)
        if written or deleted or unsure or doubtful:
            return True
        return any(self._may_change(c, at) for c in iter_calls(fn)
                   if (at := [i for i, a in enumerate(c.get("args") or []) if a.get("id") == name]))

    def _refs(self, fn, name) -> list:
        """[(blocks, line)] of where the record leaves `fn`: the send, the callback that sends, or the returns."""
        if self.at:
            chain = self.code.chain(self.at[0])
            if chain[0] is fn:
                return [(self.at[1], self.at[2])]
            for child, parent in zip(chain, chain[1:]):
                if parent is fn:
                    node = next((d for d in body_nodes(fn) if d.get("k") == "func" and d.get("ref") == child.id), None)
                    if node is not None:
                        _, blocks, line = _place(fn, node)
                        return [(blocks, line)]
        found = [(blocks, s.get("line", 0)) for blocks, s in _statements(fn.body)
                 if s.get("k") == "return" and any(x.get("k") == "name" and x.get("id") == name
                                                   for x in _walk(s.get("e") or {}))]
        return found or [((id(fn.body),), 10 ** 9)]

    def _not_plain(self, fn, node, name, ref=None) -> str:
        """"" when `node` runs on every path before the record leaves `fn`, else what keeps it from that."""
        _, blocks, line = _place(fn, node)
        for around, last in [ref] if ref else self._refs(fn, name):
            if line > last:
                return f"the field is taken out after it is sent (line {line})"
            if blocks != around[:len(blocks)] or _under_condition(fn, node):
                return f"the field is taken out only on some paths (line {line})"
        return ""

    def _puts(self, fn, value, depth=0) -> str:
        """What a value written to a secret field leaves in it: nothing of it, a new secret, or what cannot
        be told. A name with several values is judged by all of them."""
        v = value or {}
        for _ in range(5):
            while v.get("k") == "await":
                v = v.get("e") or {}
            found = v.get("k") == "name" and self.code.lookup(fn, v.get("id"))
            if not found or found[0] != "var" or any(keys for _, keys in found[2]):
                break
            values = [x for x, _ in found[2] if x is not None]
            if len(values) == 1:
                fn, v = found[1], values[0]
                continue
            if values and depth < 3:
                kinds = {self._puts(found[1], x, depth + 1) for x in values}
                return kinds.pop() if len(kinds) == 1 else _SECRET if _SECRET in kinds else _OTHER
            break
        k = v.get("k")
        if k in ("null", "str", "num", "bool") or k == "name" and v.get("id") == "undefined" \
                or k == "unary" and v.get("op") in ("!", "void") \
                or k == "bin" and v.get("op") in _COMPARISONS:
            return _BLANK
        if k == "cond":
            found = {self._puts(fn, v.get("then"), depth + 1), self._puts(fn, v.get("else"), depth + 1)}
            return found.pop() if len(found) == 1 else _OTHER
        if k == "call" and (_method(v) == "Boolean" or _SECRET_MAKERS.match(_method(v))):
            return _BLANK if _method(v) == "Boolean" else _SECRET
        return _SECRET if self.where.client_read(fn, v) else _OTHER

    def _takes(self, fn, name, since=0, ref=None, within=None) -> tuple:
        """(fields written over, fields deleted, fields given a value that could not be told, [(field, is it a
        delete, why it does not count)]) of `name`. The last write of a field is the one that stands."""
        events = []  # (line, field, "written" | "deleted" | "secret" | "unread", node, the object it is in)
        for d in _walk(within if within is not None else fn.body):
            if d.get("k") == "unary" and d.get("op") == "delete":
                if d.get("line", since) < since:  # taken out of what the name held before
                    continue
                target, value = d.get("e") or {}, None
            elif d.get("k") == "call" and _method(d) in ("set", "setDataValue") and d.get("args"):
                # `user.set('password', undefined)`, `user.set({ password: null })`
                if render((d.get("callee") or {}).get("obj") or {}) != name:
                    continue
                first = d["args"][0]
                pairs = [(first.get("v"), d["args"][1])] if first.get("k") == "str" and len(d["args"]) > 1 else \
                    [(p.get("key"), p.get("value")) for p in first.get("props") or []]
                for key, given in pairs:
                    events.append((d.get("line", 0), key, self._puts(fn, given or {}), d, [name]))
                continue
            elif d.get("k") == "assign":
                target, value = d.get("target") or {}, d.get("value") or {}
                if render(value) == render(target):
                    continue
            else:
                continue
            path = render(target.get("obj") or {}).split(".") if target.get("k") == "member" else [None]
            if path[0] != name:
                continue
            if value is None:  # a delete from the plain object under a document takes effect
                raw = path[1:] and path[1] in _RAW
                events.append((d.get("line", 0), _key_of(target), "written" if raw else "deleted", d, path))
                continue
            events.append((d.get("line", 0), _key_of(target), self._puts(fn, value), d, path))
        written, deleted, unsure, doubtful = set(), set(), set(), {}
        for _, field, kind, node, path in sorted(events, key=lambda x: x[0]):
            if kind in (_BLANK, "written", "deleted"):
                nested = path[1:] and not (len(path) == 2 and path[1] in _RAW)
                why = f"the field is taken out of a nested object, `{'.'.join(path)}`" if nested \
                    else self._not_plain(fn, node, name, ref)
                if why:
                    if field not in written | deleted:
                        doubtful[field] = (kind == "deleted", why)
                    continue
                (deleted if kind == "deleted" else written).add(field)
                unsure.discard(field)
            else:  # a value that is not blank puts the field back
                written.discard(field)
                deleted.discard(field)
                if kind == _OTHER:
                    unsure.add(field)
                else:
                    doubtful.pop(field, None)
        return written, deleted, unsure, [(f, d, w) for f, (d, w) in doubtful.items() if f not in written | deleted]

    def _picks_keys(self, fn) -> bool:
        """Does the helper take keys out that are only known as it runs?"""
        for d in body_nodes(fn):
            if d.get("k") == "unary" and d.get("op") == "delete" and _key_of(d.get("e") or {}) is None:
                return True
            if d.get("k") == "call" and _method(d) in ("fromEntries", "keys", "entries"):
                return True
        return False

    def _first_party(self, fn, call) -> bool:
        """Is what is called code of the project: a relative import, or a member of one?"""
        root = re.split(r"[.(]", render(call.get("callee") or {}))[0]
        return any(n.get("local") == root and i.spec.startswith((".", "/", "@/", "~"))
                   for i in self.code.model.ir[self.code.rel(fn)].imports for n in i.names)

    def _object(self, fn, e, depth) -> list:
        spread, rest = [], []
        for p in e.get("props") or []:
            value = p.get("value")
            if p.get("spread"):
                spread += self.leaked(fn, value, depth + 1)
                continue
            key = p.get("key")
            if key and not ((value or {}).get("k") == "member" and value.get("prop") == key):
                # a key after the spread takes its place; a copy of a document still carries `_doc`
                puts = self._puts(fn, value)
                if puts == _BLANK:
                    spread = [r if r.live else r._replace(fields=r.fields - {key}) for r in spread]
                elif puts == _OTHER:
                    spread = [r._replace(sure=False) if not r.live and key in r.fields else r for r in spread]
            rest += self.leaked(fn, value, depth + 1)
        return [r for r in spread if r.fields] + rest

    def _bound(self, fn, index, depth) -> Optional[list]:
        """The records a callback of a query is given: `.then(users => ..)`, `find({}, (err, users) => ..)`."""
        code = self.code
        for outer in code.chain(fn)[1:2]:
            for c in iter_calls(outer):
                args = c.get("args") or []
                at = next((i for i, a in enumerate(args) if a.get("k") == "func" and a.get("ref") == fn.id), None)
                if at is None:
                    continue
                holder = (c.get("callee") or {}).get("obj")
                if _method(c) in _THROUGH + ("forEach", "filter"):
                    return self.leaked(outer, holder, depth + 1) if index == 0 else []
                if _method(c) in _RECORD_READS and at == len(args) - 1 and at > 0 or \
                        _method(c) in _RECORD_READS and at == len(args) - 1 and _method(c) in ("find", "findAll"):
                    plain = {**c, "args": args[:-1]}
                    return self.leaked(outer, plain, depth + 1) if index == 1 else []
        return None

    def _mapped(self, fn, call, depth) -> Optional[list]:
        """`.map(cb)` and `.then(cb)`: what is sent is what the callback answers with."""
        code = self.code
        args = call.get("args") or []
        if not args:
            return None
        if args[0].get("k") == "func":
            f = code.function(args[0].get("ref"))
        else:
            got = resolve_function(code.model, code.rel(fn), args[0], fn)
            f = got and got[1]
        base = self.leaked(fn, (call.get("callee") or {}).get("obj"), depth + 1)
        if not f:
            return [r._replace(sure=False) for r in base]
        if f.params:
            p = f.params[0]
            if p.name:
                self.env[f.id, p.name] = self._without(f, p.name, base)
            else:
                names = list(pattern_names(p.pattern))
                removed = {path[0] for _, path, _ in names if path and path[0]}
                for node, path, _ in names:
                    if path == (None,):  # the rest of `({ password, ...u }) => u`
                        self.env[f.id, node.get("id")] = [
                            r if r.live else r._replace(fields=r.fields - removed) for r in base
                            if r.live or r.fields - removed]
                    else:
                        self.env[f.id, node.get("id")] = []
        return [x for d in body_nodes(f) if d.get("k") == "return" and d.get("e")
                for x in self.leaked(f, d["e"], depth + 1)]

    def _removed(self, fn, rest) -> set:
        for d in body_nodes(fn):
            if d.get("k") == "var" and d.get("pattern"):
                names = list(pattern_names(d["pattern"]))
                if rest in [n.get("id") for n, _, _ in names]:
                    return {path[0] for n, path, _ in names if n.get("id") != rest and path and path[0]}
        return set()

    def _made(self, fn, call) -> list:
        """`new User({ .. })`: a record that was not loaded, so nothing is kept back from it."""
        name, _ = self.schemas.of(fn, call.get("callee"))
        model = self.schemas.get(name)
        if not model:
            return []
        rec = self._record(model, _all_sensitive(self.schemas, model.name, made=True), True, call.get("line", 0))
        rec = rec._replace(live=model.library in ("mongoose", "sequelize"))
        return [rec] if rec.fields else []

    def _record(self, model, fields, sure, line, lean=False) -> Rec:
        """The record as its JSON form sends it: a lean one has no `toJSON`."""
        change = self.schemas.transforms.get(model.name.lower())
        if change and not lean:
            fields = fields - change.removed
            if change.kept is not None:
                fields = fields & change.kept
            sure = sure and not change.unread
        return Rec(model.name, fields, sure, line, False)

    def _table(self, fn, links) -> Optional[list]:
        """A query that starts at a table: Drizzle `.returning()`, Knex `knex('users')`."""
        names = [_method(c) for c in links]
        inner = links[-1] if links else {}
        args = inner.get("args") or []
        if "returning" in names and not links[names.index("returning")].get("args"):
            for c in links:
                if _method(c) in ("insert", "update", "delete") and c.get("args"):
                    table = self.schemas.get(c["args"][0].get("id") or c["args"][0].get("prop"))
                    if table and table.library == "drizzle":
                        fields = _all_sensitive(self.schemas, table.name)
                        return [Rec(table.name, fields, True, c.get("line", 0), False)] if fields else []
        if (inner.get("callee") or {}).get("k") == "name" and args and args[0].get("k") == "str" \
                and re.match(r"(?i)^(user|account)s?$", args[0].get("v", "")) and self._imports_database(self.code.rel(fn)) \
                and set(names[:-1]) <= {"select", "where", "andWhere", "first", "orderBy", "limit", "offset", "whereIn",
                                        "then"} \
                and not any(a.get("v") != "*" for c in links[:-1] if _method(c) == "select" for a in c.get("args") or []):
            return [Rec(args[0]["v"], {"password"}, False, inner.get("line", 0), False)]
        return None

    def _query(self, fn, call, depth) -> list:
        code, schemas = self.code, self.schemas
        if call.get("k") == "new":
            return self._made(fn, call)
        links = _links(call)
        for c in links:
            if _method(c) in _THROUGH and (c.get("args") or [{}])[0].get("k") in ("func", "name"):
                got = self._mapped(fn, c, depth)
                if got is not None:
                    return got
        selected = self._selected(fn, links)
        if selected is None:
            selected = self._table(fn, links)
        if selected is not None:
            return selected
        reads = [i for i, c in enumerate(links) if _method(c) in _RECORD_READS]
        at = next((i for i in reads if schemas.of(fn, (links[i].get("callee") or {}).get("obj"))[0]), None)
        if at is None:
            at = next((i for i in reads
                       if re.match(r"^(User|Account)s?$", render((links[i].get("callee") or {}).get("obj") or {}))
                       and self._imports_database(code.rel(fn))), None)
        if at is None:
            return self._other(fn, call, depth)
        query, after = links[at], links[:at]
        if any(_method(c) not in _SAME_RECORD for c in after):
            return []
        receiver = (query.get("callee") or {}).get("obj")
        name, traced = schemas.of(fn, receiver)
        model = schemas.get(name)
        line = query.get("line", 0)
        self.partly = False
        selects, chosen_objects = [], []
        for c in after:
            for a in (c.get("args") or []) if _method(c) == "select" else []:
                g, value = _held(code, fn, a)
                if (value or {}).get("k") == "obj":
                    chosen_objects.append(value)
                    continue
                listed = self._listed(fn, a)
                selects += listed or []
                self.partly = self.partly or listed is None
        args = query.get("args") or []
        options, options_fn = None, fn
        for a in args:
            g, value = _held(code, fn, a)
            if (value or {}).get("k") == "obj":
                options, options_fn = value, g
                break
            if a.get("k") == "name" and self._first_party(fn, {"callee": a}):
                self.partly = True  # options that are held elsewhere and could not be read
        if model is None:
            plain = name or render(receiver or {})
            narrowed = any(k in ("select", "omit", "attributes", "projection")
                           for a in args for k, _, _ in _props(code, fn, a) or ())
            if re.match(r"^(user|account)s?$", plain or "", re.I) and not selects and not chosen_objects \
                    and not narrowed:
                return [Rec(plain, {"password"}, False, line, False)]
            return []
        # what is only just made or saved was not loaded, so `select: false` kept nothing back
        made = _method(query) in ("create", "save")
        fields = _all_sensitive(schemas, model.name, made) | {f for f in model.hidden if f"+{f}" in selects}
        if selects:
            if all(s.startswith(("-", "+")) for s in selects):
                fields -= {s[1:] for s in selects if s.startswith("-")}
            else:
                fields &= set(selects) | {s[1:] for s in selects if s.startswith("+")}
        for obj in chosen_objects:
            picked = {p.get("key") for p in obj.get("props") or [] if (p.get("value") or {}).get("v") not in (0, False)}
            dropped = {p.get("key") for p in obj.get("props") or []} - picked
            fields = fields & picked if picked else fields - dropped
        if model.library == "mongoose" and len(args) > 1 and _method(query) in ("find", "findOne", "findById"):
            g, value = _held(code, fn, args[1])
            kind = (value or {}).get("k")
            if kind == "obj":
                on = {p.get("key") for p in value.get("props") or [] if (p.get("value") or {}).get("v") not in (0, False)}
                fields = fields & on if on else fields - {p.get("key") for p in value.get("props") or []}
            elif kind not in ("func", "null", None) and not (kind == "name" and value.get("id") == "undefined"):
                projection = self._listed(fn, args[1])
                if projection is None:
                    self.partly = True
                elif projection:
                    fields = fields - {s[1:] for s in projection} if all(s.startswith("-") for s in projection) \
                        else fields & set(projection)
        fields = self._options(options_fn, options, fields)
        methods = {_method(c) for c in after}
        lean = "lean" in methods or any(
            k in ("raw", "lean") and (v or {}).get("v") is True for k, v, _ in _props(code, fn, options) or ())
        live = model.library in ("mongoose", "sequelize") and not lean and not methods & set(_PLAIN) \
            and render(receiver or {}).split(".")[-2:-1] != ["prisma"]
        rec = self._record(model, fields, traced and not self.partly, line, lean)._replace(live=live)
        out = [rec] if rec.fields else []
        return out + self._related(options_fn, model, after, options, traced, line, live)

    def _other(self, fn, call, depth) -> list:
        """A call that is no query: a helper, or a way of copying what it is given."""
        code = self.code
        name, args = _method(call), call.get("args") or []
        holder = (call.get("callee") or {}).get("obj")
        targets = code.called(fn, call)
        if targets:
            out = [x for t in targets for d in body_nodes(t) if d.get("k") == "return" and d.get("e")
                   for x in self.leaked(t, d["e"], depth + 1)]
            return [r._replace(sure=False) for r in out] if any(self._picks_keys(t) for t in targets) else out
        if name in _PLAIN:
            return [r._replace(live=False) for r in self.leaked(fn, holder, depth + 1)]
        if name in ("filter", "slice", "sort", "reverse", "at", "find") and holder:
            return self.leaked(fn, holder, depth + 1)
        if name == "save" and not args:  # `await user.save()` answers with the record
            return self.leaked(fn, holder, depth + 1)
        label = render(call.get("callee") or {})
        if label in ("JSON.stringify", "Object.assign", "Promise.all", "Promise.resolve", "structuredClone"):
            return [x for a in args for x in self.leaked(fn, a, depth + 1)]
        if name == "omit" and args:
            left = {t for a in args[1:] for t in _strings_of(code, fn, a)}
            return [r._replace(fields=r.fields - left) for r in self.leaked(fn, args[0], depth + 1) if r.fields - left]
        if self._first_party(fn, call):
            return [r._replace(sure=False) for a in args for r in self.leaked(fn, a, depth + 1)]
        return []

    def _selected(self, fn, links) -> Optional[list]:
        """drizzle `db.select().from(users)`: every column of the table. None when it is no such chain."""
        names = [_method(c) for c in links]
        if "from" not in names or "select" not in names:
            return None
        source = links[names.index("from")].get("args") or []
        if links[names.index("select")].get("args") or not source:
            return []  # the columns are named
        table = self.schemas.get(source[0].get("id") or source[0].get("prop"))
        if not table or table.library != "drizzle":
            return []
        fields = _all_sensitive(self.schemas, table.name)
        return [Rec(table.name, fields, True, links[0].get("line", 0), False)] if fields else []

    def _imports_database(self, rel) -> bool:
        return any(_DB_PACKAGES.match(i.spec) or i.resolved for i in self.code.model.ir[rel].imports)

    def _listed(self, fn, e, depth=0) -> Optional[list]:
        """The names a list of fields holds, imports followed; None when not all of it can be read."""
        fn, v = _held(self.code, fn, e)
        v = v or {}
        if v.get("k") == "str":
            return v.get("v", "").split()
        if v.get("k") == "arr" and depth < 4:
            found = [self._listed(fn, i, depth + 1) for i in v.get("items") or []]
            return None if None in found else [s for part in found for s in part]
        if v.get("k") == "call" and _method(v) == "join" and depth < 4:
            return self._listed(fn, (v.get("callee") or {}).get("obj"), depth + 1)
        return None

    def _options(self, fn, options, fields) -> set:
        code = self.code
        for key, value, f in (_props(code, fn, options) or ()) if options is not None else ():
            if key not in ("select", "projection", "attributes", "columns", "omit"):
                continue
            f, value = _held(code, f, value)
            got = _props(code, f, value)
            if got is not None and any(k is None for k, _, _ in got):
                self.partly = True
                continue
            if got is None:
                if (value or {}).get("k") in ("bool", "null"):
                    continue
                chosen = self._listed(f, value)
                if chosen is None:
                    self.partly = True
                elif key != "omit":
                    fields = fields & set(chosen)
                continue
            if key in ("select", "projection", "columns"):
                on = {k for k, v, _ in got if (v or {}).get("v") not in (False, 0)}
                fields = fields & on if on else fields - {k for k, _, _ in got}
            elif key == "omit":
                fields = fields - {k for k, _, _ in got or ()}
            elif key == "attributes":
                for k, v, g in got:
                    if k == "exclude":
                        left = self._listed(g, v)
                        self.partly = self.partly or left is None
                        fields = fields - set(left or ())
        return fields

    def _related(self, fn, model, after, options, traced, line, live) -> list:
        """Records pulled in with the one asked for: `populate`, `include`, `relations`."""
        code, schemas = self.code, self.schemas
        refs = dict(model.refs)
        wanted = []  # (model name, the sensitive fields that come with it)
        for c in after:
            args = c.get("args") or []
            if _method(c) != "populate" or not args:
                continue
            if args[0].get("k") == "str":
                chosen = _strings_of(code, fn, args[1]) if len(args) > 1 else []
                wanted += [(refs.get(part), self._chosen(refs.get(part), chosen)) for part in args[0]["v"].split()]
            else:
                path = _prop(code, fn, args[0], "path")
                select = _prop(code, fn, args[0], "select")
                if path:
                    name = refs.get((path[1] or {}).get("v"))
                    wanted.append((name, self._chosen(name, _strings_of(code, *select) if select else [])))
        keys = ("include", "relations", "populate") + (("select",) if model.library == "prisma" else ())
        for key, value, f in (_props(code, fn, options) or ()) if options is not None else ():
            if key in keys:
                wanted += self._included(f, model, value, 0)
        out = []
        for name, fields in wanted:
            other = schemas.get(name)
            if other and fields:
                rec = self._record(other, fields, traced and not self.partly, line)._replace(live=live)
                if rec.fields:
                    out.append(rec)
        return out

    def _chosen(self, name, chosen) -> set:
        fields = _all_sensitive(self.schemas, name)
        if chosen:
            fields = fields - {s[1:] for s in chosen} if all(s.startswith("-") for s in chosen) \
                else fields & set(chosen)
        return fields

    def _included(self, fn, model, value, depth) -> list:
        """[(model name, sensitive fields)] of what `include` or `relations` names, however deep."""
        code, schemas = self.code, self.schemas
        if depth > 4 or not value:
            return []
        refs = dict(model.refs) if model else {}
        fn, v = _value_of(code, fn, value)
        out = []

        def add(name, options):
            other = schemas.get(name)
            if not other:
                return
            fields = _all_sensitive(schemas, other.name)
            if options is not None:
                fields = self._options(fn, options, fields)
                for key, nested, g in _props(code, fn, options) or ():
                    if key in ("include", "relations", "select", "populate"):
                        out.extend(self._included(g, other, nested, depth + 1))
            out.append((other.name, fields))

        if (v or {}).get("k") == "str":
            current = model
            for part in v.get("v", "").split("."):
                name = dict(current.refs).get(part) if current else None
                add(name, None)
                current = schemas.get(name)
        elif (v or {}).get("k") == "arr":
            for item in v.get("items") or []:
                _, inner = _value_of(code, fn, item)
                if (inner or {}).get("k") == "obj":
                    given = _prop(code, fn, item, "model")
                    if given:
                        add(schemas.of(*given)[0] or render(given[1]), item)
                elif (inner or {}).get("k") == "str":
                    out += self._included(fn, model, inner, depth + 1)
                else:
                    add(schemas.of(fn, item)[0] or render(item or {}), None)
        elif (v or {}).get("k") == "obj":
            for key, nested, g in _props(code, fn, v) or ():
                if key in refs and (nested or {}).get("v") is not False:
                    other = schemas.get(refs[key])
                    if model.library != "prisma" and (nested or {}).get("k") == "obj" and other:
                        add(other.name, None)  # TypeORM: the keys are relations of the relation
                        out += self._included(g, other, nested, depth + 1)
                    else:
                        add(refs[key], nested if (nested or {}).get("k") == "obj" else None)
        return out


def _all_sensitive(schemas, name, made=False) -> set:
    model = schemas.get(name)
    if not model:
        return set()
    hidden = model.excluded if made else model.hidden
    return {f for f in model.fields if _sensitive(f)} - set(hidden) \
        - {f for m, f in schemas.omitted if m == model.name.lower()}


def _held(code: Code, fn, e) -> tuple:
    """(function, expr) of what a name or a member stands for, imports followed."""
    fn, e = _value_of(code, fn, e)
    if isinstance(e, dict) and e.get("k") in ("name", "member", "call"):
        if e.get("k") != "call" or render(e.get("callee") or {}) == "require":
            found = resolve_value(code.model, code.rel(fn), e, fn, deep=True)
            if found and found[0] is not e:
                return found[2], found[0]
    return fn, e


def _statements(body, blocks=()):
    """(the blocks around it, statement) of every statement, in source order."""
    blocks = blocks + (id(body),)
    for s in body or []:
        if not isinstance(s, dict):
            continue
        yield blocks, s
        for key in ("then", "else", "body", "catch", "finally"):
            if isinstance(s.get(key), list):
                yield from _statements(s[key], blocks)
        for case in s.get("cases") or []:
            yield from _statements(case.get("body"), blocks)


def _place(fn, e) -> tuple:
    """(function, the blocks around, line) of the statement that holds `e`."""
    found = (fn, (id(fn.body),), 10 ** 9)
    for blocks, s in _statements(fn.body):
        if any(x is e for x in _walk(s)):
            found = (fn, blocks, s.get("line", 0))  # the innermost comes last
    return found


def _sent(code: Code, entry: Entry) -> list:
    """[(function, expr, line)] of what the route answers with."""
    out = []
    handler = entry.handler
    framework = entry.route.meta.get("framework") or "express"
    inner = [handler]
    for fn in inner:  # the callbacks, and theirs
        inner += [f for d in body_nodes(fn) if d.get("k") == "func" and (f := code.function(d.get("ref")))
                  and len(inner) < 40]
    for fn in inner:
        for d in body_nodes(fn):
            k = d.get("k")
            if k == "call" and _method(d) in _SENDS and d.get("args"):
                holder = (d.get("callee") or {}).get("obj") or {}
                root = re.split(r"[.(]", render(holder))[0]
                if root in ("res", "response", "reply", "ctx", "c", "NextResponse", "Response") \
                        or holder.get("k") == "call":
                    out.append((fn, d["args"][0], d.get("line", 0)))
            elif k == "assign" and render(d.get("target") or {}) in ("ctx.body", "ctx.response.body"):
                out.append((fn, d.get("value"), d.get("line", 0)))
    if framework in ("nestjs", "fastify", "hono") or entry.route.handler_name == "getServerSideProps":
        out += [(handler, d["e"], d.get("line", 0)) for d in body_nodes(handler)
                if d.get("k") == "return" and d.get("e")]
    return out


def _nest_layers(code: Code, entry: Entry) -> list:
    """Interceptors and decorators that were not read: any of them may serialise what is returned."""
    out = []
    handler = entry.handler
    rel = code.rel(handler)
    cls = code.program.class_of(handler.id)
    for d in list(handler.decorators) + (code.program.classes[cls].decorators if cls else []):
        label = render(d.get("callee") or {})
        root = label.split(".")[0]
        spec = next((i.spec for i in code.model.ir[rel].imports for n in i.names if n.get("local") == root), "")
        if label == "UseInterceptors":
            out += [render((a.get("callee") if a.get("k") in ("new", "call") else a) or {})
                    for a in d.get("args") or []]
        elif not spec.startswith("@nestjs/"):
            found = resolve_function(code.model, rel, d.get("callee") or {}, handler)
            if not found or "Interceptor" in code.source_of(found[1]):
                out.append(label)
    text = code.settings()
    for given in re.findall(r"useGlobalInterceptors\(([^;]*)", text):
        out += re.findall(r"new\s+([\w.]+)", given)
    out += re.findall(r"APP_INTERCEPTOR[\s\S]{0,80}?use(?:Class|Value|Factory|Existing)\s*:\s*(?:\([^)]*\)\s*=>\s*)?"
                      r"(?:new\s+)?(\w+)", text)
    return [n for n in out if n != "ClassSerializerInterceptor"]


_REWRITES = (r"\b(?:res|response|express\.response)\.(?:json|send)\s*=(?!=)", r"['\"]json replacer['\"]",
             r"['\"]express-mung['\"]", r"addHook\(\s*['\"](?:preSerialization|onSend)['\"]",
             r"\bset(?:ReplySerializer|SerializerCompiler)\b")


def _schema_names(code: Code, fn, e, depth=0) -> Optional[tuple]:
    """(the properties of the value itself, or of each item of a list; those at any depth) that a JSON schema
    lets out; None when not all of it can be read."""
    fn, e = _held(code, fn, e)
    if (e or {}).get("k") != "obj" or depth > 6:
        return None
    given = {p.get("key"): p.get("value") or {} for p in e.get("props") or []}
    if None in given or set(given) & {"$ref", "anyOf", "oneOf", "allOf", "patternProperties"} \
            or given.get("additionalProperties", {}).get("v", False) is not False:
        return None
    kind = given.get("type", {}).get("v")
    if "items" in given:
        return _schema_names(code, fn, given["items"], depth + 1)
    if "properties" not in given:
        return (set(), set()) if kind in ("string", "number", "integer", "boolean", "null") else None
    f, props = _held(code, fn, given["properties"])
    if (props or {}).get("k") != "obj":
        return None
    top, deep = set(), set()
    for p in props.get("props") or []:
        inner = _schema_names(code, f, p.get("value"), depth + 1) if p.get("key") else None
        if inner is None:
            return None
        top.add(p["key"])
        deep |= inner[1] | {p["key"]}
    return top, deep


def _response_schema(code: Code, route, statuses: Optional[set]) -> tuple:
    """(what the response schema lets out of an answer with one of these statuses, as `_schema_names` gives
    it, or None when not every status has one; whether there is one that was not read)."""
    for fn, call in code.calls_by_line.get((route.file, route.line), ()):
        for a in call.get("args") or []:
            f, options = _held(code, fn, a)
            found = _prop(code, f, options, "schema") if (options or {}).get("k") == "obj" else None
            if not found:
                continue
            f, schema = _held(code, *found)
            if (schema or {}).get("k") != "obj":
                return None, True
            found = _prop(code, f, schema, "response")
            if not found:
                return None, False
            f, response = _held(code, *found)
            if (response or {}).get("k") != "obj":
                return None, True
            given = {str(p.get("key")).lower(): p.get("value") for p in response.get("props") or []}
            if "none" in given or statuses is None:
                return None, True
            top, deep = set(), set()
            for status in statuses:
                key = next((k for k in (str(status), f"{status // 100}xx", "default") if k in given), None)
                if key is None:
                    return None, False  # this status is sent whole
                inner = _schema_names(code, f, given[key])
                if inner is None:
                    return None, True
                top |= inner[0]
                deep |= inner[1]
            return (top, deep), False
    return None, False


def _status_of(call) -> Optional[int]:
    args = call.get("args") or []
    v = args[0].get("v") if args and args[0].get("k") == "num" else None
    return int(v) if v is not None else None


def _statuses(code: Code, entry: Entry, fn, e) -> Optional[set]:
    """The statuses `e` may be sent with: the one on its own send, else what the handler sets beside it, 200
    when it sets none. None when a status is not written out."""
    params = entry.handler.params
    replies = {"reply", "res", "response"} | ({params[1].name} if len(params) > 1 and params[1].name else set())

    def sets(c):
        holder = (c.get("callee") or {}).get("obj") or {}
        return _method(c) in ("code", "status") and re.split(r"[.(]", render(holder))[0] in replies
    chained, standalone, top = set(), [], None  # calls that stand before a send
    functions = [entry.handler] + ([fn] if fn is not entry.handler else [])
    for f in functions:
        for c in iter_calls(f):
            if _method(c) in _SENDS:
                before = [x for x in _links((c.get("callee") or {}).get("obj")) if sets(x)]
                chained |= {id(x) for x in before}
                if before and any(a is e for a in c.get("args") or []):
                    status = _status_of(before[0])
                    return None if status is None else {status}
        for blocks, s in _statements(f.body):
            for d in _walk(s):
                if d.get("k") == "assign" and render(d.get("target") or {}).endswith(".statusCode"):
                    v = d.get("value") or {}
                    standalone.append((None, int(v["v"]) if v.get("k") == "num" else None))
        standalone += [(c, _status_of(c)) for c in iter_calls(f) if sets(c)]
    found = [status for c, status in standalone if c is None or id(c) not in chained]
    if not found:
        return {200}
    if None in found:
        return None
    for blocks, s in _statements(entry.handler.body):
        # a status set on every path before the answer replaces 200
        if len(blocks) == 1 and s.get("k") not in ("if", "loop", "switch", "try", "return"):
            top = next((status for c, status in standalone
                        if c is not None and id(c) not in chained and any(x is c for x in _walk(s))), top)
    return {top} if top is not None else {200, *found}


def _exposure_findings(code: Code, schemas: Schemas, entries: list, wheres: dict) -> list:
    sites: dict = {}
    rewrites = next((p for p in _REWRITES if re.search(p, code.settings())), None)
    for entry in entries:
        if entry.handler is None:
            continue
        judge = Exposure(code, schemas, wheres[id(entry)])
        found = []
        for fn, e, line in _sent(code, entry):
            judge.at = _place(fn, e)
            found += [(x, fn, line, e) for x in judge.leaked(fn, e) if x.fields]
        framework = entry.route.meta.get("framework")
        layers = _nest_layers(code, entry) if found and framework == "nestjs" else []
        doubt = f"`{layers[0]}`" if layers else "Code that rewrites the response" if rewrites else None
        if found and framework == "fastify":
            kept = []
            for x, fn, line, e in found:
                names, unread = _response_schema(code, entry.route, _statuses(code, entry, fn, e))
                if names is not None:
                    top, deep = names
                    x = x._replace(fields=x.fields & deep)
                    wrapped = (_value_of(code, fn, e)[1] or {}).get("k") == "obj"
                    if x.fields and (wrapped or not x.fields <= top):
                        x = x._replace(sure=False, why=x.why or "the response schema names the field, and it was "
                                                                "not matched to where the record stands")
                elif unread:
                    x = x._replace(sure=False, why=x.why or "the response schema of the route may take it out, "
                                                            "and it could not be read")
                if x.fields:
                    kept.append((x, fn, line, e))
            found = kept
        if not found:
            continue
        best, fn, line, _ = max(found, key=lambda x: (x[0].sure, -x[2]))
        others = sorted({x.model for x, _, _, _ in found} - {best.model})
        sites.setdefault((code.rel(fn), line, best.model),
                         (best.fields, best.sure and not doubt, entry.route, others, doubt, best.why))
    out = []
    for (rel, line, name), (fields, sure, route, others, doubt, why) in sorted(sites.items(), key=lambda x: x[0]):
        many = len(fields) > 1
        text = (f"A whole {name} record is sent in the response, with the field{'s' if many else ''} "
                f"{', '.join(sorted(fields))}. No select, exclude, toJSON transform or serializer was found that "
                f"removes {'them' if many else 'it'}. Route: {_name(route)}.")
        if others:
            text += f" The same route also sends records with secret fields of {', '.join(others)}."
        if doubt:
            text += f" {doubt} may take fields out of what is sent, and what it does was not read."
        elif why:
            text += f" Not certain: {why}."
        elif not sure:
            text += " The schema, the model or what changes the record on the way could not be fully read."
        if _state(route) == "unprotected":
            text += " The route has no login (JS-AUTHZ-001)."
        out.append(js_finding(
            EXPOSURE_RULE, "medium", "A record with a secret field is sent whole", text, rel, line,
            model=code.model, route=route, api_surface=bool(route.meta.get("api_surface")),
            confidence="REVIEW"))  # never certain: what takes a field out may stand where it is not seen
    return out


def _raw_of(e) -> Optional[str]:
    """The name of the record whose plain object `e` is: `user._doc`."""
    if (e or {}).get("k") == "member" and e.get("prop") in _RAW:
        return (e.get("obj") or {}).get("id")
    return None


def _under_condition(fn, node) -> bool:
    """Is `node` behind `&&`, `||`, `??` or `?:` in its statement?"""
    def walk(e, under):
        if e is node:
            return under
        if isinstance(e, list):
            return next((got for x in e if (got := walk(x, under)) is not None), None)
        if not isinstance(e, dict):
            return None
        for key, value in e.items():
            if isinstance(value, (dict, list)):
                behind = e.get("k") == "cond" and key in ("then", "else") \
                    or e.get("k") == "bin" and e.get("op") in ("&&", "||", "??") and key == "r"
                got = walk(value, under or behind)
                if got is not None:
                    return got
        return None
    return bool(walk(fn.body, False))
