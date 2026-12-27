"""Which attribute is the partition key of the DynamoDB table a call reaches, as the project declares it.

Read from Terraform (checks/tf_graph.py), SAM, CloudFormation and serverless files, and boto3
`create_table`. A schema answers for a call only when its declaration is the only one in the project
that can be the table, and is unconditional and literal. The table is named by the same literal, or by
an environment variable that every definition in the project sets to tables of one schema. A name is
followed only where it has one value on every path. Everything else is unknown (None), and the caller
then judges without a schema.

Nothing is executed. Test files are not read, so a test's own table cannot speak for the real one.
The YAML reader knows the block and flow forms a template uses; anchors, merges and functions other
than `Ref` are unreadable.
"""
from __future__ import annotations

import ast
import functools
import json
import os
import re
from pathlib import Path
from typing import Optional

from checks.py import aws_clients, env
from checks.py.callgraph import enclosing_class
from checks.py.localpath import in_root, root_spellings
from checks.py.project import PyProject, Symbol
from core.fsutil import iter_files, read_text_safe

_CACHE = "_dynamo_declarations"
_SUFFIXES = (".yml", ".yaml", ".json", ".template")
_MAX_BYTES = 2_000_000
_MAX_DEPTH = 40
_MAX_LINE = 20_000
_TABLES = ("AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable")
_SIMPLE = "AWS::Serverless::SimpleTable"
_FUNCTIONS = ("AWS::Serverless::Function", "AWS::Lambda::Function")
_UNREAD = object()                       # a value that is there and cannot be read
_CHANGES = frozenset({"append", "extend", "insert", "remove", "pop", "reverse", "sort", "clear", "update",
                      "setdefault", "popitem"})
_BRANCHES = (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.BoolOp, ast.ExceptHandler,
             ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp) \
    + tuple(getattr(ast, n) for n in ("Match", "TryStar") if hasattr(ast, n))
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_TF_TABLE = re.compile(r"\$\{\s*aws_dynamodb_table\.([\w-]+)\.(?:name|id)\s*\}")


class _Table:
    """One declaration. `name` is None for a table the service names itself, _UNREAD for a name that
    cannot be read; `sure` is False for one that may not be created."""

    def __init__(self, name, schema=None, indexes: Optional[dict] = None, sure: bool = True):
        self.name, self.schema, self.indexes, self.sure = name, schema, indexes or {}, sure


class _Declared:
    def __init__(self):
        self.tables: list = []           # every declaration read
        self.named: dict = {}            # literal table name -> [_Table]
        self.variables: dict = {}        # environment variable -> [_Table, a literal name, or None]
        self.unreadable = False          # some definition could set any variable
        self.module_text: list = []      # arguments of Terraform modules, which may set variables

    def table(self, table: _Table) -> _Table:
        self.tables.append(table)
        if isinstance(table.name, str):
            self.named.setdefault(table.name, []).append(table)
        return table

    def unread(self) -> None:
        """Something that may declare a table of any name."""
        self.table(_Table(_UNREAD, sure=False))

    @functools.cached_property
    def nameless(self) -> list:
        return [t for t in self.tables if t.name is _UNREAD]

    def only(self, table: _Table) -> bool:
        """Is `table` the only declaration that can be the table it declares?"""
        same = self.named.get(table.name, []) if isinstance(table.name, str) else [table]
        return table.sure and len({id(t) for t in [table, *same, *self.nameless]}) == 1

    def variable(self, name: str, value) -> None:
        self.variables.setdefault(name, []).append(value)


def _schema(keys) -> Optional[tuple]:
    """(partition key, sort key or None) of a `KeySchema` list."""
    if not isinstance(keys, list):
        return None
    got: dict = {}
    for k in keys:
        name, kind = (k.get("AttributeName"), k.get("KeyType")) if isinstance(k, dict) else (None, None)
        if not isinstance(name, str) or kind not in ("HASH", "RANGE") or kind in got or "${" in name:
            return None
        got[kind] = name
    return (got["HASH"], got.get("RANGE")) if "HASH" in got else None


def _indexes(props: dict) -> dict:
    out: dict = {}
    for kind in ("GlobalSecondaryIndexes", "LocalSecondaryIndexes"):
        items = props.get(kind)
        for i in items if isinstance(items, list) else ():
            if isinstance(i, dict) and isinstance(i.get("IndexName"), str):
                out[i["IndexName"]] = _schema(i.get("KeySchema"))
    return out


def _literal(text) -> Optional[str]:
    return text if isinstance(text, str) and text and "${" not in text else None


# -- YAML ----------------------------------------------------------------------------


def _uncommented(line: str) -> str:
    quote = ""
    for i, c in enumerate(line):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'" and (i == 0 or line[i - 1] in " [{,:"):
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


_KEY_END = re.compile(r":(?=\s|$)")
# The closing quote is optional so that no quote is ever scanned from twice.
_FLOW_TOKEN = re.compile(r""""(?:[^"\\]|\\.)*"?|'[^']*'?|[{}\[\],]|:(?=\s)|(?:[^{}\[\],:'"\s]|:(?!\s))+""")
_QUOTED = re.compile(r""""(?:[^"\\]|\\.)*"|'[^']*'""")


def _scalar(text: str):
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _flow(text: str):
    if "${" in text:
        return _UNREAD
    tokens = _FLOW_TOKEN.findall(text)
    pos = 0

    def value(depth):
        nonlocal pos
        if depth > _MAX_DEPTH or pos >= len(tokens):
            raise ValueError("flow")
        token = tokens[pos]
        pos += 1
        if token[0] in "\"'" and not _QUOTED.fullmatch(token):
            raise ValueError("unterminated")
        if token in ("{", "["):
            end = "}" if token == "{" else "]"
            out: list = []
            while tokens[pos] != end:
                if tokens[pos] == ",":
                    pos += 1
                    continue
                item = value(depth + 1)
                if tokens[pos] == ":":
                    pos += 1
                    item = (item, value(depth + 1))
                out.append(item)
            pos += 1
            if token == "[":
                return out
            if not all(isinstance(x, tuple) and isinstance(x[0], str) for x in out):
                return _UNREAD
            return dict(out)
        if token.startswith("!"):
            arg = value(depth + 1)
            return ("ref", arg) if token == "!Ref" and isinstance(arg, str) else _UNREAD
        return _scalar(token)

    try:
        return value(0)
    except (ValueError, IndexError, RecursionError):
        return _UNREAD


class _Yaml:
    def __init__(self, lines: list):
        self.lines = lines               # [indent, content]
        self.i = 0

    def dash(self) -> bool:
        content = self.lines[self.i][1]
        return content == "-" or content.startswith("- ")

    def deeper(self, indent: int) -> bool:
        return self.i < len(self.lines) and self.lines[self.i][0] > indent

    def skip(self, indent: int) -> None:
        while self.deeper(indent):
            self.i += 1

    def block(self, depth: int = 0):
        if depth > _MAX_DEPTH:
            raise ValueError("too deep")
        indent = self.lines[self.i][0]
        return self.sequence(indent, depth) if self.dash() else self.mapping(indent, depth)

    def sequence(self, indent: int, depth: int) -> list:
        out: list = []
        while self.i < len(self.lines) and self.lines[self.i][0] == indent and self.dash():
            content = self.lines[self.i][1]
            rest = content[1:].lstrip()
            if not rest:
                self.i += 1
                out.append(self.block(depth + 1) if self.deeper(indent) else None)
            elif rest.startswith("- ") or _KEY_END.search(rest) and rest[0] not in "{[!":
                inner = indent + len(content) - len(rest)
                self.lines[self.i] = [inner, rest]
                out.append(self.block(depth + 1))
            else:
                out.append(self.value(rest, indent, depth))
        return out

    def mapping(self, indent: int, depth: int) -> dict:
        out: dict = {}
        while self.i < len(self.lines) and self.lines[self.i][0] == indent and not self.dash():
            content = self.lines[self.i][1]
            quoted = re.match(r""""[^"]*"|'[^']*'""", content)
            end = _KEY_END.search(content, quoted.end() if quoted else 0)
            if end is None:
                self.i += 1
                self.skip(indent)
                continue
            key, rest = _scalar(content[:end.start()].strip()), content[end.end():].strip()
            if rest:
                got = self.value(rest, indent, depth)
            else:
                self.i += 1
                below = self.deeper(indent) or self.i < len(self.lines) and self.lines[self.i][0] == indent \
                    and self.dash()
                got = self.block(depth + 1) if below else None
            out[key] = _UNREAD if key == "<<" else got
        return out

    def value(self, text: str, indent: int, depth: int):
        """What follows `key:` or `- ` on its own line."""
        self.i += 1
        if text[0] in "{[":
            parts, open_ = [text], sum(map(text.count, "{[")) - sum(map(text.count, "}]"))
            while open_ > 0 and self.i < len(self.lines):
                more = self.lines[self.i][1]
                open_ += sum(map(more.count, "{[")) - sum(map(more.count, "}]"))
                parts.append(more)
                self.i += 1
            return _flow(" ".join(parts))
        if self.deeper(indent) or text[0] in "&*|>":
            self.skip(indent)
            return _UNREAD
        if text.startswith("!"):
            tag, _, arg = text.partition(" ")
            return ("ref", _scalar(arg.strip())) if tag == "!Ref" and arg.strip() else _UNREAD
        return _scalar(text)


def load_yaml(text: str) -> list:
    """The documents of a YAML text, each as far as this reader goes."""
    documents: list = [[]]
    for line in text.split("\n"):
        if len(line) > _MAX_LINE:
            raise ValueError("line too long")
        line = _uncommented(line)
        content = line.lstrip(" ")
        if line.startswith("---"):
            documents.append([])
        elif content:
            documents[-1].append([len(line) - len(content), content])
    out = []
    for lines in documents:
        if lines and lines[0][1].startswith("{"):
            out.append(_flow(" ".join(content for _i, content in lines)))
        elif lines:
            out.append(_Yaml(lines).block())
    return out


# -- templates -----------------------------------------------------------------------


def _get(node, *keys):
    """The value down `keys`; None when absent, _UNREAD when something on the way cannot be read."""
    for k in keys:
        if node is None:
            return None
        if not isinstance(node, dict) or "<<" in node:
            return _UNREAD
        node = node.get(k)
    return node


def _resources(doc: dict) -> dict:
    out: dict = {}
    parts = [doc.get("Resources")]
    extra = doc.get("resources")
    parts += [_get(x, "Resources") for x in (extra if isinstance(extra, list) else [extra])]
    for part in parts:
        if isinstance(part, dict):
            out.update(part)
    return out, any(p is _UNREAD or isinstance(p, dict) and "<<" in p or isinstance(p, str) for p in parts)


def _template(doc, serverless: bool, declared: _Declared) -> None:
    if not isinstance(doc, dict):
        if doc is _UNREAD:
            declared.unread()
        return
    tables: dict = {}
    functions = []
    resources, unread = _resources(doc)
    if unread:
        declared.unread()
    for logical, resource in resources.items():
        kind = _get(resource, "Type")
        if kind is _UNREAD:
            declared.unread()
        props = _get(resource, "Properties")
        if kind in _FUNCTIONS:
            functions.append(_get(props, "Environment"))
            continue
        if kind not in _TABLES and kind != _SIMPLE:
            continue
        sure = _get(resource, "Condition") is None
        if not isinstance(props, dict) or "<<" in props:
            tables[logical] = declared.table(_Table(_UNREAD, sure=False))
            continue
        written = props.get("TableName")
        name = None if written is None else _literal(written) or _UNREAD
        if kind == _SIMPLE:
            key = _get(props, "PrimaryKey", "Name")
            schema = ("id", None) if key is None else (key, None) if isinstance(key, str) else None
        else:
            schema = _schema(props.get("KeySchema"))
        tables[logical] = declared.table(_Table(name, schema, _indexes(props), sure))

    functions.append(_get(doc, "Globals", "Function", "Environment"))
    maps = []
    for environment in functions:
        maps.append(_UNREAD if environment is _UNREAD else _get(environment, "Variables"))
    if serverless or "provider" in doc:
        maps.append(_get(doc, "provider", "environment"))
        named = doc.get("functions")
        for f in named.values() if isinstance(named, dict) else ():
            maps.append(_get(f, "environment"))
        if named is not None and not isinstance(named, dict):
            declared.unreadable = True
    for variables in maps:
        if variables is None:
            continue
        if not isinstance(variables, dict) or "<<" in variables:
            declared.unreadable = True
            continue
        for name, value in variables.items():
            if name.startswith("Fn::"):
                declared.unreadable = True
            if isinstance(value, dict) and list(value) == ["Ref"]:
                value = ("ref", value["Ref"])
            if isinstance(value, tuple):
                value = tables.get(value[1]) if isinstance(value[1], str) else None
            else:
                value = _literal(value)
            declared.variable(name, value)


def _templates(project: PyProject, declared: _Declared) -> None:
    root = Path(project.root)
    written = root_spellings(project)
    for found in sorted(iter_files(root, _SUFFIXES)):
        path = in_root(written, os.path.normpath(os.path.abspath(found)))
        if path is None or os.path.islink(path) or env.is_test_file(found.relative_to(root).as_posix()):
            continue
        serverless = path.name in ("serverless.yml", "serverless.yaml")
        try:
            if path.stat().st_size > _MAX_BYTES:
                with open(path, "rb") as handle:
                    if serverless or b"AWS::" in handle.read(_MAX_BYTES):
                        declared.unread()
                continue
        except OSError:
            continue
        text = read_text_safe(path)
        if not serverless and "AWS::" not in text:
            continue
        try:
            documents = [json.loads(text)] if path.suffix == ".json" else load_yaml(text)
            for doc in documents:
                _template(doc, serverless, declared)
        except (ValueError, RecursionError, IndexError, TypeError, AttributeError):
            declared.unreadable = True   # a function in it may set anything
            declared.unread()


# -- Terraform -----------------------------------------------------------------------


def _written_text(block, name: str) -> Optional[str]:
    """An attribute as written: a value taken from a variable may differ between deployments."""
    a = block.attr(name) if block is not None else None
    return None if a is None else (a.raw if a.raw is not None else a.value).strip()


def _tf_string(block, name: str) -> Optional[str]:
    text = _written_text(block, name)
    if text and len(text) >= 2 and text[0] == text[-1] == '"' and text.count('"') == 2:
        return _literal(text[1:-1])
    return None


def _tf_name(block):
    """A table's name; None when none is written, so the service makes one."""
    return None if block.attr("name") is None else _tf_string(block, "name") or _UNREAD


def _tf_schema(block, hash_key: Optional[str]) -> Optional[tuple]:
    range_key = _tf_string(block, "range_key")
    if hash_key is None or block.blocks("key_schema") or range_key is None and block.attr("range_key"):
        return None
    return hash_key, range_key


def _terraform(project: PyProject, declared: _Declared) -> None:
    from checks import tf_graph
    from checks.hcl import expr_to_py

    root = Path(project.root)
    if next(iter(tf_graph.iter_tf_files(root)), None) is None:
        return
    try:
        tf = tf_graph.load(root)
    except Exception:  # noqa: BLE001 -- unread Terraform leaves every schema unknown
        declared.unreadable = True
        declared.unread()
        return

    def real(block) -> bool:
        try:
            return not env.is_test_file(block.file.relative_to(root).as_posix())
        except ValueError:
            return True

    tables: dict = {}
    for b in tf.by_type.get("aws_dynamodb_table", []):
        if len(b.labels) < 2 or not real(b):
            continue
        hash_key = _tf_string(b, "hash_key")
        indexes = {}
        for kind in ("global_secondary_index", "local_secondary_index"):
            for i in b.blocks(kind):
                indexes[_tf_string(i, "name")] = _tf_schema(
                    i, _tf_string(i, "hash_key") if kind.startswith("global") else hash_key)
        tables[(b.file.parent, b.labels[1])] = declared.table(_Table(
            _tf_name(b), _tf_schema(b, hash_key), indexes, not (b.attr("count") or b.attr("for_each"))))

    for b in tf.by_type.get("aws_lambda_function", []):
        if not real(b):
            continue
        if any(c.kind == "dynamic" and "environment" in c.labels for c in b.children):
            declared.unreadable = True
        for block in b.blocks("environment"):
            text = _written_text(block, "variables")
            if text is None:
                continue
            values = expr_to_py(text) if text.startswith("{") and text.endswith("}") else None
            if not isinstance(values, dict):
                declared.unreadable = True
                continue
            for name, value in values.items():
                got = None
                if isinstance(value, str):
                    ref = _TF_TABLE.fullmatch(value)
                    got = tables.get((b.file.parent, ref[1])) if ref else _literal(value)
                declared.variable(name, got)

    for b in tf.by_type.get("module", []):
        if real(b) and b.attr("hash_key"):  # a module that makes a table
            declared.table(_Table(_tf_name(b), sure=False))
        declared.module_text += [a.value for a in b.attrs.values()]
        declared.module_text += [a.raw for a in b.attrs.values() if a.raw]


# -- names with one value ------------------------------------------------------------


def _own(node):
    """Every node of a scope, not those of the functions and classes inside it."""
    todo = list(ast.iter_child_nodes(node))
    while todo:
        n = todo.pop()
        yield n
        if not isinstance(n, (*_FUNC, ast.ClassDef, ast.Lambda)):
            todo.extend(ast.iter_child_nodes(n))


def _stores(nodes) -> dict:
    """name -> the values it is bound to by those nodes; None for a binding that is not read."""
    out: dict = {}
    read: set = set()
    pairs: list = []
    nodes = list(nodes)
    for n in nodes:
        if isinstance(n, ast.Assign):
            pairs += [(t, n.value) for t in n.targets]
        elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
            pairs.append((n.target, n.value))
    for target, value in pairs:
        if isinstance(target, ast.Name):
            read.add(id(target))
            out.setdefault(target.id, []).append(value)
    for n in nodes:
        names: list = []
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load) and id(n) not in read:
            names = [n.id]
        elif isinstance(n, (*_FUNC, ast.ClassDef)):
            names = [n.name]
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            names = [(a.asname or a.name).partition(".")[0] for a in n.names]
        for name in names:
            out.setdefault(name, []).append(None)
    return out


def _params(fn) -> set:
    a = fn.args
    return {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if p is not None}


def _facts(project: PyProject, module: str) -> tuple:
    """(id of a function -> the functions around it and itself, module-level name -> values,
    names that are bound conditionally or changed in place), once per module."""
    cache = project.__dict__.setdefault("_dynamo_scopes", {})
    got = cache.get(module)
    if got is None:
        tree = project.module(module).pf.tree
        chains: dict = {}
        todo = [(tree, [])]
        while todo:
            node, outer = todo.pop()
            for child in ast.iter_child_nodes(node):
                inner = [*outer, child] if isinstance(child, _FUNC) else outer
                if isinstance(child, _FUNC):
                    chains[id(child)] = inner
                todo.append((child, inner))
        top = _stores(_own(tree))
        direct = {id(st.value) for st in tree.body if isinstance(st, (ast.Assign, ast.AnnAssign))
                  and st.value is not None}
        shaky = {name for name, values in top.items() if len(values) != 1 or id(values[0]) not in direct}
        for n in ast.walk(tree):
            if isinstance(n, ast.Global):
                shaky.update(n.names)  # a function may bind it again
            elif isinstance(n, ast.Subscript) and not isinstance(n.ctx, ast.Load):
                if isinstance(n.value, ast.Name):
                    shaky.add(n.value.id)
                elif isinstance(n.value, ast.Call) and aws_clients._dotted(n.value.func) == "globals":
                    shaky.update(top if not isinstance(n.slice, ast.Constant) else {str(n.slice.value)})
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                    and isinstance(n.func.value, ast.Name) and n.func.attr in _CHANGES:
                shaky.add(n.func.value.id)
        got = cache[module] = (chains, top, shaky)
    return got


def _everywhere(project: PyProject) -> tuple:
    """(attribute -> (module, id of the object's name, value) for every store, class name ->
    [(module, ClassDef)]), once per project."""
    got = project.__dict__.get("_dynamo_attributes")
    if got is None:
        stores: dict = {}
        classes: dict = {}
        for name, mod in project.modules.items():
            if mod.is_test or mod.pf.tree is None:
                continue
            values: dict = {}
            for n in ast.walk(mod.pf.tree):
                if isinstance(n, ast.ClassDef):
                    classes.setdefault(n.name, []).append((name, n))
                elif isinstance(n, ast.Assign):
                    values.update({id(t): n.value for t in n.targets})
                elif isinstance(n, ast.AnnAssign) and n.value is not None:
                    values[id(n.target)] = n.value
            for n in ast.walk(mod.pf.tree):
                if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):
                    on = n.value.id if isinstance(n.value, ast.Name) else ""
                    stores.setdefault(n.attr, []).append((name, on, n, values.get(id(n))))
                elif isinstance(n, ast.Call) and aws_clients._dotted(n.func) == "setattr" and len(n.args) == 3:
                    key = n.args[1]
                    attr = key.value if isinstance(key, ast.Constant) else ""
                    stores.setdefault(attr, []).append((name, "", n, None))
        got = project.__dict__["_dynamo_attributes"] = (stores, classes)
    return got


def _scope(project: PyProject, fn) -> tuple:
    """(parameters, global names, name -> values, nonlocal names) of one function."""
    cache = project.__dict__.setdefault("_dynamo_functions", {})
    got = cache.get(id(fn))
    if got is None:
        got = cache[id(fn)] = (
            _params(fn), {x for n in _own(fn) if isinstance(n, ast.Global) for x in n.names}, _stores(_own(fn)),
            {x for n in ast.walk(fn) if isinstance(n, ast.Nonlocal) for x in n.names})
    return got


def _family(project: PyProject, cls: ast.ClassDef) -> list:
    """`cls`, its bases and its subclasses, matched by name."""
    _stores_, classes = _everywhere(project)

    def bases(node):
        return {aws_clients._dotted(b).rpartition(".")[2] for b in node.bases}

    up, todo = {}, [cls]
    while todo:
        node = todo.pop()
        if id(node) not in up:
            up[id(node)] = node
            todo += [c for b in bases(node) for _m, c in classes.get(b, ())]
    below: dict = {}
    for rows in classes.values():
        for _m, c in rows:
            for b in bases(c):
                below.setdefault(b, []).append(c)
    todo = [cls]
    seen: set = set()
    while todo:
        node = todo.pop()
        if id(node) not in seen:
            seen.add(id(node))
            up[id(node)] = node
            todo += below.get(node.name, [])
    return list(up.values())


def _module_scope(project: PyProject, module: str) -> Symbol:
    return Symbol(module, "<module>", "class", project.module(module).pf.tree)


def _module_bound(project: PyProject, module: str, name: str, depth: int) -> Optional[tuple]:
    _chains, top, shaky = _facts(project, module)
    stores, _classes = _everywhere(project)
    if name in shaky or any(on not in ("self", "cls") for _m, on, _n, _v in stores.get(name, ())):
        return None
    values = top.get(name)
    if values and values[0] is not None:
        return values[0], _module_scope(project, module)
    other = project.resolve(module, name)
    if depth < 4 and other is not None and other.kind == "assign" and other.module != module:
        return _module_bound(project, other.module, other.qualname, depth + 1)
    return None


def _attribute_bound(project: PyProject, sym: Symbol, cls: ast.ClassDef, attr: str) -> Optional[tuple]:
    """`self.attr`: the one binding in the whole class family."""
    stores, _classes = _everywhere(project)
    family = _family(project, cls)
    members = {id(x) for c in family for x in ast.walk(c)}
    found = []
    for module, on, node, value in stores.get(attr, []) + stores.get("", []):
        if on not in ("self", "cls"):
            return None  # written from outside, to an object that may be one of these
        if id(node) in members:
            found.append((module, node, value))
    for c in family:
        for value in _stores(_own(c)).get(attr, []):
            found.append((sym.module, c, value))
    if len(found) != 1 or found[0][2] is None:
        return None
    module, node, value = found[0]
    for c in family:
        for method in c.body:
            if isinstance(method, _FUNC) and any(x is node for x in ast.walk(method)):
                return value, Symbol(module, f"{c.name}.{method.name}", "method", method)
    return value, _module_scope(project, module)


def bound(project: PyProject, sym: Symbol, node, depth: int = 0) -> Optional[tuple]:
    """(the value, the scope it is written in) when the name or attribute `node` has that one value
    on every path; None otherwise. A parameter has none."""
    if project.module(sym.module) is None:
        return None
    if isinstance(node, ast.Name):
        chains, _top, _shaky = _facts(project, sym.module)
        for fn in reversed(chains.get(id(sym.node), [])):
            params, declared_global, stores, declared_nonlocal = _scope(project, fn)
            if node.id in params:
                return None
            if node.id in declared_global:
                break
            values = stores.get(node.id)
            if values is None:
                continue
            if len(values) != 1 or values[0] is None or node.id in declared_nonlocal:
                return None
            return values[0], Symbol(sym.module, sym.qualname, "function", fn)
        return _module_bound(project, sym.module, node.id, depth)
    if not isinstance(node, ast.Attribute):
        return None
    if isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
        cls = enclosing_class(project, sym)
        if cls is None:
            return None
        cache = project.__dict__.setdefault("_dynamo_members", {})
        key = (id(cls.node), node.attr)
        if key not in cache:
            cache[key] = _attribute_bound(project, sym, cls.node, node.attr)
        return cache[key]
    name = aws_clients._dotted(node)
    other = project.resolve(sym.module, name) if name else None
    if other is None or other.kind != "assign" or "." in other.qualname:
        return None
    return _module_bound(project, other.module, other.qualname, depth)


def literal(project: PyProject, sym: Symbol, node, depth: int = 0) -> Optional[str]:
    """The string `node` is on every path, or None."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    got = bound(project, sym, node) if depth < 4 and node is not None else None
    return None if got is None else literal(project, got[1], got[0], depth + 1)


# -- Python --------------------------------------------------------------------------


def _const(project: PyProject, sym: Symbol, node, depth: int = 0):
    """`node` as a plain value."""
    if depth > 5:
        return _UNREAD
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_const(project, sym, e, depth + 1) for e in node.elts]
    if isinstance(node, ast.Dict):
        if not all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys):
            return _UNREAD
        return {k.value: _const(project, sym, v, depth + 1) for k, v in zip(node.keys, node.values)}
    got = bound(project, sym, node)
    return _UNREAD if got is None else _const(project, got[1], got[0], depth + 1)


def _unconditional(chain: list) -> bool:
    """`chain` runs from the module down to a call: no branch, loop or handler on the way, and no
    way out of the function before it."""
    if any(isinstance(n, _BRANCHES) for n in chain):
        return False
    call = chain[-1]
    return not any(isinstance(n, (ast.Return, ast.Raise)) and n.lineno < call.lineno
                   for fn in chain if isinstance(fn, _FUNC) for n in _own(fn))


def _create_table(project: PyProject, module: str, chain: list, declared: _Declared) -> None:
    node = chain[-1]
    kw = {k.arg: k.value for k in node.keywords}
    if not (kw.keys() & {"TableName", "KeySchema"} or None in kw and not node.args):
        return  # another library's `create_table`
    functions = [n for n in chain if isinstance(n, _FUNC)]
    sym = Symbol(module, functions[-1].name, "function", functions[-1]) if functions \
        else _module_scope(project, module)
    values = {k: _const(project, sym, v) for k, v in kw.items() if k}
    spread = None in kw
    name = None if spread else _literal(literal(project, sym, kw.get("TableName")))
    declared.table(_Table(name or _UNREAD, None if spread else _schema(values.get("KeySchema")),
                          _indexes(values), _unconditional(chain)))


def _python(project: PyProject, declared: _Declared) -> None:
    for name, mod in project.modules.items():
        if mod.is_test:
            continue
        todo = [[mod.pf.tree]]
        while todo:
            chain = todo.pop()
            node = chain[-1]
            todo += [[*chain, c] for c in ast.iter_child_nodes(node)]
            if isinstance(node, ast.AugAssign) \
                    and project.qualify(name, aws_clients._dotted(node.target)) == "os.environ":
                declared.unreadable = True
            if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load) \
                    and project.qualify(name, aws_clients._dotted(node.value)) == "os.environ":
                _written_variable(declared, node.slice)
            if not isinstance(node, ast.Call):
                continue
            called = project.qualify(name, aws_clients._dotted(node.func))
            if called in ("os.environ.setdefault", "os.putenv"):
                _written_variable(declared, node.args[0] if node.args else None)
            elif called == "os.environ.update":
                declared.unreadable = True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "create_table":
                _create_table(project, name, chain, declared)


def _written_variable(declared: _Declared, key) -> None:
    if isinstance(key, ast.Constant) and isinstance(key.value, str):
        declared.variable(key.value, None)
    else:
        declared.unreadable = True


def _declared(project: PyProject) -> _Declared:
    got = project.__dict__.get(_CACHE)
    if got is None:
        got = _Declared()
        _templates(project, got)
        _terraform(project, got)
        _python(project, got)
        project.__dict__[_CACHE] = got
    return got


# -- the table a call reaches --------------------------------------------------------


def _name_ref(project: PyProject, sym: Symbol, node, depth: int = 0) -> Optional[tuple]:
    """("name", literal) or ("env", variable) for a table name expression."""
    if depth > 4 or node is None:
        return None
    if isinstance(node, ast.Constant):
        return ("name", node.value) if isinstance(node.value, str) and node.value else None
    if isinstance(node, ast.Subscript):
        if project.qualify(sym.module, aws_clients._dotted(node.value)) == "os.environ" \
                and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            return "env", node.slice.value
        return None
    if isinstance(node, ast.Call):
        # With a default, a function without the variable reaches the default table.
        if project.qualify(sym.module, aws_clients._dotted(node.func)) in ("os.environ.get", "os.getenv") \
                and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Constant):
            return "env", node.args[0].value
        return None
    got = bound(project, sym, node)
    return None if got is None else _name_ref(project, got[1], got[0], depth + 1)


def _table_ref(project: PyProject, sym: Symbol, node, depth: int = 0) -> Optional[tuple]:
    """The name reference of a `Table(...)` resource expression."""
    if depth > 4 or node is None:
        return None
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "Table" \
                and aws_clients.service_of(project, sym, func.value) == "resource:dynamodb":
            name = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "name"), None)
            return _name_ref(project, sym, name)
        return None
    got = bound(project, sym, node)
    return None if got is None else _table_ref(project, got[1], got[0], depth + 1)


def schema_for(project: PyProject, sym: Symbol, call: ast.Call) -> Optional[tuple]:
    """(partition key, sort key or None) of the table or index `call` reaches, or None when the
    project does not prove it."""
    cache = project.__dict__.setdefault("_dynamo_schemas", {})
    key = (sym.module, id(sym.node), id(call))
    if key not in cache:
        cache[key] = _schema_for(project, sym, call)
    return cache[key]


def _schema_for(project: PyProject, sym: Symbol, call: ast.Call) -> Optional[tuple]:
    if not isinstance(call.func, ast.Attribute):
        return None
    kw = {k.arg: k.value for k in call.keywords}
    if None in kw:
        return None
    if "TableName" in kw:
        if aws_clients.service_of(project, sym, call.func.value) != "dynamodb":
            return None
        ref = _name_ref(project, sym, kw["TableName"])
    else:
        ref = _table_ref(project, sym, call.func.value)
    index = kw.get("IndexName")
    if ref is None or index is not None and not (isinstance(index, ast.Constant) and isinstance(index.value, str)):
        return None
    declared = _declared(project)
    values: list = [ref[1]]
    if ref[0] == "env":
        word = re.compile(rf"(?<![\w-]){re.escape(str(ref[1]))}(?![\w-])")
        if declared.unreadable or any(word.search(text) for text in declared.module_text):
            return None
        values = declared.variables.get(ref[1], [])
    found: set = set()
    for value in values:
        tables = [value] if isinstance(value, _Table) else declared.named.get(value, []) if value else []
        if len(tables) != 1 or not declared.only(tables[0]):
            return None
        found.add(tables[0].schema if index is None else tables[0].indexes.get(index.value))
    return found.pop() if len(found) == 1 else None
