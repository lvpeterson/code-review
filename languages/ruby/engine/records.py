"""What the project says about its database records: the column types of `db/schema.rb` and the associations the
model classes declare. A column of a type that cannot carry text makes a value read from it harmless."""
from __future__ import annotations

import re

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint_expr import mentioned
from languages.ruby.engine.taint_values import rows_of

_NOT_TEXT = frozenset("integer bigint smallint primary_key boolean float decimal numeric date datetime timestamp "
                      "timestamptz time references belongs_to".split())
_ONE = frozenset({"belongs_to", "has_one"})
_MANY = frozenset({"has_many", "has_and_belongs_to_many"})


def _lit(e: Expr | None) -> str | None:
    return str(e.value).lstrip(":") if e is not None and e.kind in ("str", "sym") and isinstance(e.value, str) else None


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _plural(word: str) -> str:
    if re.search(r"[^aeiou]y$", word):
        return word[:-1] + "ies"
    return word + ("es" if re.search(r"(s|x|z|ch|sh)$", word) else "s")


def _singular(word: str) -> str:
    if word.endswith("ies"):
        return word[:-3] + "y"
    if re.search(r"(ses|xes|zes|ches|shes)$", word):
        return word[:-2]
    return word[:-1] if word.endswith("s") else word


def _tables(project) -> dict:
    """{table: {column: whether it can carry text}} from every `db/schema.rb`."""
    found = project.cache.get("rb_schema")
    if found is None:
        found = project.cache["rb_schema"] = {}
        kinds = project.cache["rb_column_kinds"] = {}
        for rel in sorted(project.files):
            if not ("/" + rel).endswith("/db/schema.rb"):
                continue
            for x in mentioned(project.files[rel].top):
                if x.kind != "call" or x.name != "create_table" or x.block is None or not x.args:
                    continue
                columns = found.setdefault(_lit(x.args[0]) or "", {})
                typed = project.cache.setdefault("rb_table_kinds", {}).setdefault(id(columns), {})
                for s in x.block.body:
                    e = s.expr
                    if e is None or e.kind != "call" or e.receiver is None or not e.args:
                        continue
                    name, kind = _lit(e.args[0]), e.name
                    if kind == "column" and len(e.args) > 1:
                        kind = _lit(e.args[1])
                    if name is None or kind == "index":
                        continue
                    if kind in ("references", "belongs_to"):
                        name += "_id"
                    columns[name] = kind not in _NOT_TEXT or "array" in e.kwargs
                    typed[name] = "array" if "array" in e.kwargs else kind
                    kinds.setdefault(name, set()).add(typed[name])
    return found


def _table_of(project, cls: str) -> dict | None:
    tables = _tables(project)
    for name in project.ancestors(cls):
        if name not in project.classes:
            break
        if any(x.kind == "call" and x.name.startswith("table_name")
               for x in mentioned([s for _, s in project.class_body(name)])):
            return None
        parts = [_snake(p) for p in name.split("::")]
        for candidate in (_plural("_".join(parts)), _plural(parts[-1])):
            if candidate in tables:
                return tables[candidate]
    return None


def carries_text(project, cls: str | None, column: str) -> bool | None:
    """False: the column cannot hold text. True: it can. None: the schema does not say."""
    if cls:
        table = _table_of(project, cls)
        return None if table is None else table.get(column)
    kinds = [t[column] for t in _tables(project).values() if column in t]
    return True if any(kinds) else None         # which model this is, is not known


def harmless_column(project, cls: str | None, column: str) -> bool:
    text = carries_text(project, cls, column)
    if text is None:
        return column == "id" or column.endswith("_id")
    return not text


def many(project, name: str) -> tuple[str, str | None] | None:
    """A `has_many` of this name in any model of the project: ("relation", the model when only one is meant)."""
    found = project.cache.get("rb_many")
    if found is None:
        found = project.cache["rb_many"] = {}
        for cls in sorted(project.classes):
            association(project, cls, "")
            for key, (kind, target) in project.cache["rb_associations"].get(cls, {}).items():
                if kind == "relation":
                    found.setdefault(key, set()).add(target)
    targets = found.get(name)
    if targets is None:
        return None
    return "relation", next(iter(targets)) if len(targets) == 1 else None


def looks_like(project, written: str, cls: str) -> bool:
    """A receiver called `written` (`user`, `@new_user`, `current_user`, `author`) may well hold a `cls`."""
    own = _snake(cls.split("::")[-1])
    if written in (own, _plural(own)) or written.endswith("_" + own):
        return True
    return any((association(project, c, written) or (None, None))[1] == cls for c in project.classes)


def association(project, cls: str | None, name: str) -> tuple[str, str | None] | None:
    """("record" | "relation", the model or None) when the class declares an association of this name."""
    if not cls or cls not in project.classes:
        return None
    found = project.cache.setdefault("rb_associations", {}).get(cls)
    if found is None:
        found = project.cache["rb_associations"][cls] = {}
        for _, s in project.class_body(cls):
            e = s.expr
            if e is None or e.kind != "call" or e.receiver is not None or e.name not in _ONE | _MANY or not e.args:
                continue
            key = _lit(e.args[0])
            if key is None:
                continue
            many = e.name in _MANY
            written = _lit(e.kwargs.get("class_name"))
            if written is None and "polymorphic" not in e.kwargs:
                written = "".join(p.title() for p in (_singular(key) if many else key).split("_"))
            target = project.resolve_const(written, [cls]) if written else None
            found[key] = ("relation" if many else "record", target)
    return found.get(name)


# -- what a name can stand for: proof by the receiver's class, or by every meaning of the name -----------------------------

_STRINGS = frozenset({"string", "text", "citext", "uuid"})
_SCALARS = _STRINGS | _NOT_TEXT
# macros that give a name a meaning that is not read
_REDECLARES = frozenset("serialize store store_accessor attribute field attr attr_reader attr_accessor alias_attribute "
                        "alias_method define_method class_attribute".split())
# a Hash or a list answers these itself, so where the class is unknown they prove nothing
_CORE = frozenset("keys values first last min max sum default to_h to_hash dup clone itself find detect tap then".split())
_TO_TEXT = frozenset("to_s to_i to_f parameterize delete_prefix delete_suffix remove squish strip downcase upcase "
                     "titleize humanize capitalize truncate join".split())
_FINDERS = frozenset("find find_by find_by! first last take create create! new find_or_create_by "
                     "find_or_initialize_by".split())


_QUERIES = frozenset("all where not includes preload eager_load joins left_joins left_outer_joins references order "
                     "reorder reverse_order limit offset distinct unscoped lock readonly rewhere".split())


def _resolver(project):
    from languages.ruby.engine.solver_resolve import get_resolver
    return get_resolver(project)


def _macro_names(project, cls: str) -> set:
    """The names `cls` defines by a macro, not by a `def`."""
    cache = project.cache.setdefault("rb_macro_names", {})
    if cls not in cache:
        m = _resolver(project).members(cls)
        found = set(m.declared) | set(m.delegates) | set(m.aliases) | set(m.made)
        for info in project.classes[cls].defs if cls in project.classes else []:
            for s in [*info.body, *info.concern_included]:
                e = s.expr
                if e is not None and e.kind == "call" and e.receiver is None and e.name in _REDECLARES:
                    found |= {_lit(a) for a in e.args}
        cache[cls] = found
    return cache[cls]


def _redeclared(project) -> set:
    found = project.cache.get("rb_redeclared")
    if found is None:
        found = project.cache["rb_redeclared"] = set()
        for cls in sorted(project.classes):
            found |= _macro_names(project, cls)
        for _, _, fields, _ in _resolver(project).structs().values():
            found |= set(fields)
    return found


def class_of(project, v) -> str | None:
    """The project class of the one record a value holds, when that is known."""
    return v.cls if v is not None and v.tag == "record" and rows_of(v) is None and v.cls in project.classes else None


def _family(project, cls: str) -> list:
    """The class, what it comes from, and what comes from it: any of them may be what answers."""
    cache = project.cache.setdefault("rb_family", {})
    if cls not in cache:
        below = [c for c in sorted(project.classes) if cls in project.ancestors(c)]
        cache[cls] = list(dict.fromkeys(a for c in [cls, *below] for a in project.ancestors(c)
                                        if a in project.classes))
    return cache[cls]


def _own_defs(project, cls: str, name: str) -> list | None:
    """[(method, class)] the family of `cls` writes for `name`; None when a macro gives it a meaning."""
    family = _family(project, cls)
    if any(name in _macro_names(project, c) for c in family):
        return None
    return [(m, c) for c in family for m in _resolver(project).members(c).inst.get(name, [])]


def _returned(stmts: list) -> list | None:
    """Everything a method body can give back, None when that cannot be told."""
    from languages.ruby.engine.route_helpers import _results
    out = _results(stmts)
    if out is None:
        return None
    todo = list(stmts)
    while todo:
        s = todo.pop()
        if s.kind == "return":
            out.append(s.expr)
        todo += [*s.then, *s.orelse, *s.ensure, *(y for r in s.rescues for y in r.body)]
        for x in mentioned([y for y in (s.target, s.expr, s.cond) if y is not None]):
            if x.block is not None:
                todo += x.block.body
    return out


def _scalar_method(project, method, owner: str | None, depth: int = 0) -> bool:
    """Every value the method gives back is text, a number or nil."""
    out = None if method.partial or depth > 2 else _returned(method.body)
    return out is not None and all(_scalar(project, e, owner, depth) for e in out)


def _scalar(project, e: Expr | None, owner: str | None, depth: int) -> bool:
    if e is None or e.kind in ("str", "interp", "int", "float", "nil", "true", "false", "sym"):
        return True
    if e.kind == "other" and e.value == "conditional" and len(e.args) == 3:
        return all(_scalar(project, a, owner, depth) for a in e.args[1:])
    if e.kind != "call":
        return False
    if e.name in ("||", "&&", "or", "and") and e.receiver is not None:
        return all(_scalar(project, a, owner, depth) for a in (e.receiver, *e.args))
    if e.name in _TO_TEXT and e.receiver is not None:
        return True
    if (e.receiver is None or e.receiver.kind == "self") and not e.args and not e.kwargs and owner:
        return scalar_reader(project, owner, e.name, depth + 1)
    return False


def scalar_reader(project, cls: str | None, name: str, depth: int = 0) -> bool:
    """`x.name` is text, a number, nil or a record: nothing that could be a Hash of options. `cls`: the class of `x`,
    None when unknown, and then every meaning of the name in the project has to be so."""
    tables = _tables(project)
    if depth > 2:
        return False
    if cls:
        defs = _own_defs(project, cls, name)
        if defs is None:
            return False
        if defs:
            return all(_scalar_method(project, m, c, depth) for m, c in defs)
        table = _table_of(project, cls)
        if table is not None and name in table:
            return project.cache["rb_table_kinds"][id(table)][name] in _SCALARS
        return association(project, cls, name) is not None
    if not tables or name in _CORE or name in _redeclared(project):
        return False
    kinds = project.cache.get("rb_column_kinds", {}).get(name, set())
    defs = _resolver(project).by_name(name)
    if not (kinds or defs or _declared_record(project, name) or many(project, name)):
        return False
    return kinds <= _SCALARS and all(_scalar_method(project, m, c, depth) for m, c, _ in defs)


def holds_structure(project, cls: str | None, name: str) -> bool:
    """The column `name` is one a Hash may be read from: `json`, `hstore`, an array, a serialized one."""
    tables = _tables(project)
    if cls:
        if any(name in _macro_names(project, c) for c in _family(project, cls)):
            return True
        table = _table_of(project, cls)
        return bool(tables) and table is not None and name in table \
            and project.cache["rb_table_kinds"][id(table)][name] not in _SCALARS
    kinds = project.cache.get("rb_column_kinds", {}).get(name, set())
    return bool(kinds - _SCALARS)


def _declared_record(project, name: str) -> bool:
    return any((association(project, c, name) or ("",))[0] == "record" for c in project.classes)


def _record_method(project, method, owner: str | None) -> bool:
    out = None if method.partial else _returned(method.body)
    return out is not None and all(_record(project, e, owner) for e in out)


def _record(project, e: Expr | None, owner: str | None) -> bool:
    if e is None or e.kind == "nil":
        return True
    if e.kind != "call":
        return False
    if e.name in ("||", "or") and e.receiver is not None:
        return all(_record(project, a, owner) for a in (e.receiver, *e.args))
    if e.receiver is None:
        return not e.args and (association(project, owner, e.name) or ("",))[0] == "record"
    r = e.receiver
    while r is not None and r.kind == "call":
        r = r.receiver
    if e.name not in _FINDERS or r is None or r.kind != "const":
        return False
    return (_chain(project, e, owner) or ("", None))[0] == "record"


def _chain(project, e: Expr, owner: str | None) -> tuple[str, str | None] | None:
    """("class" | "relation" | "record", the model) of a chain that starts at a known model and has nothing between but
    plain query calls, finders and associations; None for anything else."""
    from languages.ruby.engine.sinks import SinkCtx, _is_model
    if e.kind == "const":
        cls = project.resolve_const(str(e.value), [owner] if owner else [])
        return ("class", cls) if cls and _is_model(SinkCtx(project, cls, "", str, False), cls) else None
    base = _chain(project, e.receiver, owner) if e.kind == "call" and e.receiver is not None else None
    if base is None or base[1] is None:
        return None
    kind, cls = base
    if kind != "record" and e.name in _FINDERS | _QUERIES and e.block_pass is None \
            and (e.block is None or e.name in _FINDERS):
        if _resolver(project).lookup(cls, e.name, True, 0) is not None:
            return None         # the model writes its own
        return ("record" if e.name in _FINDERS else "relation"), cls
    found = association(project, cls, e.name) if not e.args and e.block is None else None
    if found is None or _own_defs(project, cls, e.name) != []:
        return None
    return found


def is_record(project, cls: str | None, name: str, stored: bool) -> bool:
    """`x.name` gives a record or nil."""
    tables = _tables(project)
    if cls:
        defs = _own_defs(project, cls, name)
        if defs is None:
            return False
        if defs:
            return all(_record_method(project, m, c) for m, c in defs)
        return (association(project, cls, name) or ("",))[0] == "record"
    if not stored or not tables or name in _CORE or name in project.cache.get("rb_column_kinds", {}) \
            or name in _redeclared(project) or many(project, name) is not None:
        return False
    defs = _resolver(project).by_name(name)
    return (bool(defs) or _declared_record(project, name)) \
        and all(_record_method(project, m, c) for m, c, _ in defs)


def is_relation(project, cls: str | None, name: str) -> bool:
    """`x.name` is the `has_many` of a known class. Where the class is unknown this proves nothing."""
    return bool(cls) and _own_defs(project, cls, name) == [] \
        and (association(project, cls, name) or ("",))[0] == "relation"
