"""Which attribute is the partition key of the DynamoDB table a call reaches, as the project declares it.

Read from Terraform (checks/tf_graph.py), SAM, CloudFormation and serverless files, and boto3
`create_table`. A schema answers for a call only when the table is proven to be the one declared: the
same literal name, or an environment variable that every definition in the project sets to tables of
one schema. Everything else is unknown (None), and the caller then judges without a schema.

Nothing is executed. Test files are not read, so a test's own table cannot speak for the real one.
The YAML reader knows the block and flow forms a template uses; anchors, merges and functions other
than `Ref` are unreadable.
"""
from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Optional

from checks.py import aws_clients, env
from checks.py.localpath import in_root, root_spellings
from checks.py.project import PyProject, Symbol
from core.fsutil import iter_files, read_text_safe

_CACHE = "_dynamo_declarations"
_SUFFIXES = (".yml", ".yaml", ".json", ".template")
_MAX_BYTES = 2_000_000
_MAX_DEPTH = 40
_TABLES = ("AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable")
_SIMPLE = "AWS::Serverless::SimpleTable"
_FUNCTIONS = ("AWS::Serverless::Function", "AWS::Lambda::Function")
_UNREAD = object()                       # a value that is there and cannot be read
_TF_TABLE = re.compile(r"\$\{\s*aws_dynamodb_table\.([\w-]+)\.(?:name|id)\s*\}")


class _Table:
    def __init__(self, name: Optional[str], schema, indexes: dict):
        self.name, self.schema, self.indexes = name, schema, indexes


class _Declared:
    def __init__(self):
        self.named: dict = {}            # literal table name -> [_Table]
        self.variables: dict = {}        # environment variable -> [_Table, a literal name, or None]
        self.unreadable = False          # some definition could set any variable
        self.module_text: list = []      # arguments of Terraform modules, which may set variables

    def table(self, table: _Table) -> _Table:
        if table.name:
            self.named.setdefault(table.name, []).append(table)
        return table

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
_FLOW_TOKEN = re.compile(r""""(?:[^"\\]|\\.)*"|'[^']*'|[{}\[\],]|:(?=\s)|(?:[^{}\[\],:'"\s]|:(?!\s))+""")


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
    return out


def _template(doc, serverless: bool, declared: _Declared) -> None:
    if not isinstance(doc, dict):
        return
    tables: dict = {}
    functions = []
    for logical, resource in _resources(doc).items():
        kind = _get(resource, "Type")
        props = _get(resource, "Properties")
        if kind in _FUNCTIONS:
            functions.append(_get(props, "Environment"))
            continue
        if kind not in _TABLES and kind != _SIMPLE:
            continue
        props = props if isinstance(props, dict) else {}
        if kind == _SIMPLE:
            key = _get(props, "PrimaryKey", "Name")
            schema = ("id", None) if key is None else (key, None) if isinstance(key, str) else None
        else:
            schema = _schema(props.get("KeySchema"))
        tables[logical] = declared.table(_Table(_literal(props.get("TableName")), schema, _indexes(props)))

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
        tables[(b.file.parent, b.labels[1])] = declared.table(
            _Table(_tf_string(b, "name"), _tf_schema(b, hash_key), indexes))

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
        declared.module_text += [a.value for a in b.attrs.values()]
        declared.module_text += [a.raw for a in b.attrs.values() if a.raw]


# -- Python --------------------------------------------------------------------------


def _const(project: PyProject, module: str, node, depth: int = 0):
    """`node` as a plain value, following names bound once at module level."""
    if depth > 5:
        return _UNREAD
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_const(project, module, e, depth + 1) for e in node.elts]
    if isinstance(node, ast.Dict):
        if not all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys):
            return _UNREAD
        return {k.value: _const(project, module, v, depth + 1) for k, v in zip(node.keys, node.values)}
    if isinstance(node, ast.Name):
        sym = project.resolve(module, node.id)
        if sym is not None and sym.kind == "assign" and getattr(sym.node, "value", None) is not None:
            return _const(project, sym.module, sym.node.value, depth + 1)
    return _UNREAD


def _python(project: PyProject, declared: _Declared) -> None:
    for name, mod in project.modules.items():
        if mod.is_test:
            continue
        for node in ast.walk(mod.pf.tree):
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
                kw = {k.arg: _const(project, name, k.value) for k in node.keywords if k.arg}
                table = _literal(kw.get("TableName"))
                if table:
                    declared.table(_Table(table, _schema(kw.get("KeySchema")), _indexes(kw)))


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


def _bound_values(project: PyProject, sym: Symbol, name: str) -> tuple:
    """(values, scope) for every binding of `name` seen from `sym`, through one import."""
    values, scope = aws_clients._bindings(project, sym, name)
    if not values:
        other = project.resolve(sym.module, name)
        if other is not None and other.kind == "assign" and other.module != sym.module:
            scope = Symbol(other.module, "<module>", "class", project.module(other.module).pf.tree)
            values, scope = aws_clients._bindings(project, scope, other.qualname)
    return values, scope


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
    name = aws_clients._dotted(node)
    if not name:
        return None
    values, scope = _bound_values(project, sym, name)
    got = {None if v is None else _name_ref(project, scope, v, depth + 1) for v in values}
    return got.pop() if len(got) == 1 else None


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
    name = aws_clients._dotted(node)
    if not name:
        return None
    values, scope = _bound_values(project, sym, name)
    got = {None if v is None else _table_ref(project, scope, v, depth + 1) for v in values}
    return got.pop() if len(got) == 1 else None


def schema_for(project: PyProject, sym: Symbol, call: ast.Call) -> Optional[tuple]:
    """(partition key, sort key or None) of the table or index `call` reaches, or None when the
    project does not prove it."""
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
        if not tables:
            return None
        found.update(t.schema if index is None else t.indexes.get(index.value) for t in tables)
    return found.pop() if len(found) == 1 else None
