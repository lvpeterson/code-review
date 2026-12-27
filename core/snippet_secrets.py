"""Which lines of a Python file the HTML report must not quote, because they may hold a secret that is in a URL.

A setup.py names package indexes and download locations, where the user part, the path or the query is often a token.
Its lines are shown only when the file can be read and nothing on them is part of such a URL: a URL with more than a
scheme and a host, a piece of a URL, or a value that goes into one, followed through the names of the file. A
statement with no string or number in it holds nothing to hide, so only its lines with a comment are hidden.
Anything that cannot be told is hidden. In any other Python file only a URL with credentials is looked for.

Nothing is executed or imported, and every pass is linear in the file.
"""
from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings

MAX_CHARS = 2 * 1024 * 1024

_WORDS = re.compile(r"""[\s'"]+""")
_PLAIN_URL = re.compile(r"""://(?:localhost|[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,20})(?::[0-9]{1,5})?/?"""
                        r"""(?=['"),;>\]}.]{0,5}(?:\s|$))""")
# a host and a path with no scheme, or with one that another piece of the text holds
_BARE_URL = re.compile(
    r"(?<![\w.-])(?:(?:[A-Za-z0-9-]{1,63}\.){1,20}[A-Za-z]{2,63}(?::[0-9]{1,5})?"
    r"|(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{1,5})?"
    r"|localhost(?::[0-9]{1,5})?"
    r"|[A-Za-z][\w.-]{0,62}:[0-9]{2,5})/.")
_NETWORK_PATH = re.compile(r"(?<![:/\w])//[^\s/]")
_HOST_THEN = re.compile(r"[A-Za-z0-9.-]{1,253}[/?#:]")
_SCHEME_END = re.compile(r"(?i)\b(?:https?|ftps?|sftp|ssh|git|svn|s3)(?:\+[a-z]{1,10})?:/{0,2}\Z")
_PLACEHOLDER = re.compile(r"\$\{?([A-Za-z_]\w{0,100})|\{([A-Za-z_]\w{0,100})|%\(([A-Za-z_]\w{0,100})\)")
_SETS_VARIABLE = frozenset({"setdefault", "setenv", "putenv"})         # (name, value)
_TAKES_VARIABLES = frozenset({"dict", "update"})                       # name=value
# a quoted piece that ends inside the host or user part of a URL, and is joined to the next
_CUT_URL = re.compile(r"""://[^/?#\s'"]{0,300}['"]\s*(?:\+|[rRbBuUfF]{0,2}['"])""")
_NAMESPACES = frozenset({"locals", "globals", "vars", "eval"})
_NAMESPACE_WORDS = frozenset({"__dict__", "modules"})
_URL_BUILDERS = frozenset({"urljoin", "urlunparse", "urlunsplit"})     # make a URL from parts that hold no "://"
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _holds_url(text: str) -> bool:
    """Whether the text holds anything of a URL beyond a scheme and a host, or a piece of one."""
    at = text.find("://")
    while at >= 0:
        if not _PLAIN_URL.match(text, at):
            return True
        at = text.find("://", at + 3)
    if _BARE_URL.search(text) or _NETWORK_PATH.search(text) or _SCHEME_END.search(text):
        return True
    for word in _WORDS.split(text):
        user, mark, host = word.rpartition("@")
        if mark and (":" in user or _HOST_THEN.match(host) or not user and "." in host):
            return True
    return False


def has_credentials(line: str) -> bool:
    """Whether the line holds a URL with a user name or password, whole or split before its "@"."""
    last_at, first_url = line.rfind("@"), line.find("://")
    cut = _CUT_URL.search(line)
    if cut and last_at >= cut.end() - 1:
        return True
    for word in line.split():
        at = word.find("://")
        if at < 0:
            continue
        rest = word[at + 3:]
        user, mark, _ = rest.rpartition("@")
        if mark and (":" in user or not any(c in user for c in "/?#")):
            return True
        authority = re.split("[/?#]", rest, maxsplit=1)[0]
        if "@" in authority:
            return True                                    # a token, in a URL with another "@" after the host
        port = authority.rpartition(":")[2].rstrip("'\"),")
        if ":" in authority and not port.isdigit() and last_at > first_url:
            return True                                    # a password with a space, or one in another piece
    return False


class _Unit:
    """A piece of the file that is shown or hidden as a whole: a simple statement, the header of a compound one, or one
    argument or item of ``setup(...)``."""

    def __init__(self, nodes: list, owner: str, name: str = "", returns: bool = False):
        self.owner, self.returns = owner, returns
        self.function: set = set()
        self.klass: set = set()
        self.first, self.last = 0, 0
        self.loads: set = set()
        self.mentions: set = set()
        self.binds: set = set()
        self.receivers: set = set()
        self.params: set = set()
        self.namespace = False
        self.literal = False              # holds a string, bytes or number
        builder = False
        strings = []
        if name:
            self.binds.add(name)
            self.mentions.add(name)
        for root in nodes:
            for node in ast.walk(root):
                line = getattr(node, "lineno", None)
                if line is not None:
                    self.first = min(self.first or line, line)
                    self.last = max(self.last, node.end_lineno or line)
                if isinstance(node, ast.Constant) and type(node.value) in (int, float, complex, str, bytes):
                    self.literal = True
                if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                    value = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
                    strings.append((node.lineno, node.col_offset, value))
                elif isinstance(node, (ast.Name, ast.Attribute)):
                    word = node.id if isinstance(node, ast.Name) else node.attr
                    self.mentions.add(word)
                    self.namespace = self.namespace or word in _NAMESPACE_WORDS
                    (self.loads if isinstance(node.ctx, ast.Load) else self.binds).add(word)
                elif isinstance(node, ast.AugAssign):      # ``url += x`` reads the name it writes
                    target = node.target
                    if isinstance(target, (ast.Name, ast.Attribute)):
                        self.loads.add(target.id if isinstance(target, ast.Name) else target.attr)
                elif isinstance(node, ast.Dict):
                    self._variables(k.value for k in node.keys if isinstance(k, ast.Constant))
                elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store):
                    if isinstance(node.slice, ast.Constant):
                        self._variables([node.slice.value])
                    base = node.value
                    if isinstance(base, (ast.Name, ast.Attribute)):
                        self.binds.add(base.id if isinstance(base, ast.Name) else base.attr)
                elif isinstance(node, ast.arg):
                    self.params.add(node.arg)
                    self.binds.add(node.arg)
                    self.mentions.add(node.arg)
                elif isinstance(node, ast.Call):
                    func = node.func
                    called = getattr(func, "id", "") or getattr(func, "attr", "")
                    builder = builder or called in _URL_BUILDERS
                    if called in _SETS_VARIABLE and node.args and isinstance(node.args[0], ast.Constant):
                        self._variables([node.args[0].value])
                    elif called in _TAKES_VARIABLES:
                        self._variables(k.arg for k in node.keywords)
                    if isinstance(func, ast.Name) and func.id in _NAMESPACES:
                        self.namespace = True
                    elif isinstance(func, ast.Attribute):
                        base = func.value
                        if isinstance(base, (ast.Name, ast.Attribute)):
                            self.receivers.add(base.id if isinstance(base, ast.Name) else base.attr)
        self.strings = [value for _, _, value in sorted(strings, key=lambda s: s[:2])]
        for value in self.strings:
            for found in _PLACEHOLDER.finditer(value):
                names = [found[1], "$" + found[1]] if found[1] else [found[2] or found[3]]
                self.loads.update(names)
                self.mentions.update(names)
        self.material = any(map(_holds_url, self.strings)) or _holds_url("".join(self.strings))
        self.url = builder or self.material or any("://" in value for value in self.strings)
        self.plain = _plain(nodes)
        # another name for the same value: a literal or container of names, or ``g = obj.method``
        self.alias = self.plain or len(nodes) == 1 and isinstance(nodes[0], ast.Assign) \
            and isinstance(nodes[0].value, ast.Attribute)

    def _variables(self, names) -> None:
        """Names that a shell string may read as ``$name``, kept apart from those of the file."""
        for name in names:
            if isinstance(name, str) and name.isidentifier():
                self.binds.add("$" + name)
                self.mentions.add("$" + name)


def _plain(nodes: list) -> bool:
    """Only literals, names and containers of them: nothing that could join a value to a URL."""
    todo = list(nodes)
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.Constant, ast.Name)):
            continue
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            todo += node.elts
        elif isinstance(node, ast.Dict):
            todo += [n for n in (*node.keys, *node.values) if n is not None]
        elif isinstance(node, ast.Assign):
            todo += [*node.targets, node.value]
        elif isinstance(node, ast.AnnAssign):
            todo += [n for n in (node.target, node.value) if n is not None]
        elif isinstance(node, (ast.Expr, ast.Return)):
            if node.value is not None:
                todo.append(node.value)
        else:
            return False
    return True


def _setup_parts(call: ast.Call):
    for value in [*call.args, *(k.value for k in call.keywords)]:
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            yield from ([item] for item in value.elts)
        elif isinstance(value, ast.Dict):
            yield from ([n for n in pair if n is not None] for pair in zip(value.keys, value.values))
        else:
            yield [value]


def _units(tree: ast.Module):
    todo = [(statement, "") for statement in tree.body]
    while todo:
        node, owner = todo.pop()
        if isinstance(node, ast.excepthandler):
            if node.type is not None:
                yield _Unit([node.type], owner)
            todo += [(s, owner) for s in node.body]
        elif isinstance(node, _FUNCTIONS):
            unit = _Unit([*node.decorator_list, node.args], owner, node.name)
            unit.function.add(node.name)
            yield unit
            todo += [(s, node.name) for s in node.body]
        elif isinstance(node, ast.ClassDef):
            unit = _Unit([*node.decorator_list, *node.bases, *node.keywords], owner, node.name)
            unit.klass.add(node.name)
            yield unit
            todo += [(s, owner) for s in node.body]
        elif isinstance(node, (ast.If, ast.While)):
            yield _Unit([node.test], owner)
            todo += [(s, owner) for s in (*node.body, *node.orelse)]
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            yield _Unit([node.target, node.iter], owner)
            todo += [(s, owner) for s in (*node.body, *node.orelse)]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            yield _Unit(node.items, owner)
            todo += [(s, owner) for s in node.body]
        elif type(node).__name__ in ("Try", "TryStar"):
            todo += [(s, owner) for s in (*node.body, *node.handlers, *node.orelse, *node.finalbody)]
        else:
            value = getattr(node, "value", None)
            if isinstance(node, ast.Expr) and isinstance(value, ast.Call) and (
                    getattr(value.func, "id", "") == "setup" or getattr(value.func, "attr", "") == "setup"):
                for part in _setup_parts(value):
                    yield _Unit(part, owner)
            else:
                returns = isinstance(node, ast.Return) or isinstance(value, (ast.Yield, ast.YieldFrom))
                yield _Unit([node], owner, returns=returns)


def _hidden_units(units: list) -> set:
    bound: set = set()
    loading: dict = {}                    # name -> units that read it
    mentioning: dict = {}                 # name -> units that hold it at all
    returning: dict = {}                  # function -> its return and yield units
    parameter_of: dict = {}               # parameter -> units that have it
    functions: set = set()
    classes: set = set()
    for i, unit in enumerate(units):
        bound |= unit.binds
        for name in unit.loads:
            loading.setdefault(name, []).append(i)
        for name in unit.mentions:
            mentioning.setdefault(name, []).append(i)
        functions |= unit.function
        classes |= unit.klass
        if unit.returns and unit.owner:
            returning.setdefault(unit.owner, []).append(i)
        for name in unit.params:
            parameter_of.setdefault(name, []).append(i)

    # which units work with a URL: those that hold one, and those that read a name that holds one
    url = {i for i, unit in enumerate(units) if unit.url}
    todo, held = list(url), set()
    while todo:
        unit = units[todo.pop()]
        names = unit.binds | unit.receivers | ({unit.owner} if unit.returns else set())
        for name in (names & bound) - held:
            held.add(name)
            for i in loading.get(name, ()):
                if i not in url:
                    url.add(i)
                    todo.append(i)

    # what is hidden, and every value that goes into it
    hidden = {i for i in url if units[i].material or not units[i].plain}
    todo, tainted = list(hidden), set()

    def hide(i: int) -> None:
        if i not in hidden:
            hidden.add(i)
            todo.append(i)

    # the binds of a unit are followed once, whatever number of names lead to it
    everything, passed, filled = False, set(), set()
    while todo:
        unit = units[todo.pop()]
        if unit.namespace and not everything:              # any name may be read through it
            everything = True
            for i, other in enumerate(units):
                if other.strings:
                    hide(i)
        names = list((unit.loads & bound) - tainted)
        while names:
            name = names.pop()
            if name in tainted:
                continue
            tainted.add(name)
            for i in (*mentioning.get(name, ()), *returning.get(name, ())):
                hide(i)
                other = units[i]
                if i not in passed and name in other.loads and (other.alias or name in functions):
                    passed.add(i)
                    names += other.binds & bound
            for i in parameter_of.get(name, ()):            # what else the function with this parameter binds
                if i not in filled:
                    filled.add(i)
                    names += units[i].binds - units[i].params
            if name in ("__init__", "__new__"):            # called by the name of the class
                names += classes
    return hidden


def setup_py_hidden(text: str) -> set | None:
    """The numbers of the lines of a setup.py that are not shown, or None for all of them."""
    text = text.removeprefix("\ufeff")
    if len(text) > MAX_CHARS:
        return None
    try:
        with warnings.catch_warnings():                    # Python's own warnings quote the source line
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
            lines: set = set()
            written: set = set()                           # lines with a comment or a literal
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                kind = tokenize.tok_name[token.type]
                if kind == "COMMENT" or kind == "NUMBER" or "STRING" in kind:
                    written.update(range(token.start[0], token.end[0] + 1))
                    if kind == "COMMENT" and _holds_url(token.string):
                        lines.add(token.start[0])
        units = list(_units(tree))
        for i in _hidden_units(units):
            span = range(units[i].first, units[i].last + 1)
            lines.update(span if units[i].literal else written.intersection(span))
    except (SyntaxError, ValueError, RecursionError, MemoryError, tokenize.TokenError):
        return None
    return lines
