"""What the project says about its database records: the column types of `db/schema.rb` and the associations the
model classes declare. A column of a type that cannot carry text makes a value read from it harmless."""
from __future__ import annotations

import re

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint_expr import mentioned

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
        for rel in sorted(project.files):
            if not ("/" + rel).endswith("/db/schema.rb"):
                continue
            for x in mentioned(project.files[rel].top):
                if x.kind != "call" or x.name != "create_table" or x.block is None or not x.args:
                    continue
                columns = found.setdefault(_lit(x.args[0]) or "", {})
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
