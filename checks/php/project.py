"""The PHP files of a project, their functions and classes, and what a name or a call stands for.

A wrong answer here is a wrong security verdict later, so whatever is not certain is "unresolved". The answers, as
`Target.kind`:

- "project": `func` runs, and nothing else can.
- "builtin": the code is not the project's, and `name` (lower case) and `cls` say exactly what it is. It has a meaning
  only when a table knows it.
- "closure": `func`, an anonymous function held in a variable.
- "partial": `f(...)` or `f(?, 1)`, which calls nothing now; `func`, `name` and `cls` say what it would call.
- "unresolved": `name` and `cls` are what is written or reached, `candidates` what of the project it might run. Neither
  proves anything safe; a dangerous call is still to be looked for under them.
"""
from __future__ import annotations

import os
import re
import time
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from pygments.lexers._php_builtins import MODULES
from tree_sitter import Node

from checks.php import files
from checks.php.failed import Failed
from checks.php.parse import Span, Tree, _not_parsed, _preorder, node_text, parse
from core.fsutil import _SKIP_DIRS, is_link, walk

SCAN_SECONDS = 240.0    # for reading a whole project; what is not reached is unread

_CALLS = frozenset({"function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
                    "scoped_call_expression", "object_creation_expression"})
_INCLUDES = frozenset({"include_expression", "include_once_expression", "require_expression",
                       "require_once_expression"})
_FUNCTIONS = frozenset({"function_definition", "method_declaration", "anonymous_function", "arrow_function",
                        "property_hook"})
_CLASSES = {"class_declaration": "class", "interface_declaration": "interface", "trait_declaration": "trait",
            "enum_declaration": "enum", "anonymous_class": "class"}
_NAMES = frozenset({"name", "qualified_name", "relative_name"})
# A definition below nothing but these exists as soon as its file is loaded.
_PLAIN_BLOCKS = frozenset({"program", "namespace_definition", "compound_statement", "declare_statement"})
_STRAIGHT = _PLAIN_BLOCKS | _FUNCTIONS | {"expression_statement", "assignment_expression"}
_LOOPS = frozenset({"for_statement", "foreach_statement", "while_statement", "do_statement"})
_RESERVED = frozenset({"isset", "empty", "eval", "exit", "die", "unset", "list", "array"})
_PRIMITIVES = frozenset({"int", "float", "bool", "string", "array", "object", "mixed", "callable", "iterable", "void",
                         "null", "false", "true", "never"})
_SUPERGLOBALS = frozenset({"GLOBALS", "_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SERVER", "_ENV",
                           "_SESSION"})
_BINDERS = frozenset({"bind", "bindif", "singleton", "singletonif", "scoped", "scopedif", "instance", "extend",
                      "alias", "needs"})
_APP_LIKE = re.compile(r"(\$this->|\$)(app|container)|app\(\)|\\?(App|Container::getInstance\(\))|\$services")
_AMBIGUOUS = object()
_CANDIDATES = 50        # of a method name, for an object whose class is not known

# PHP's own functions, of any version: a project helper of one of these names may never run. Too many is harmless (the
# helper stays unresolved), too few is not. Pygments has the manual's list; added are what is newer than it or gone.
_BUILTINS = frozenset(name.lower() for names in MODULES.values() for name in names) | frozenset("""
    array_all array_any array_find array_find_key array_first array_last bcceil bcdivmod bcfloor bcround
    call_user_method call_user_method_array define_syslog_variables dl ereg ereg_replace eregi eregi_replace fpow
    get_error_handler get_exception_handler http_clear_last_response_headers http_get_last_response_headers
    import_request_variables ini_parse_quantity json_validate magic_quotes_runtime memory_reset_peak_usage
    openssl_cipher_key_length request_parse_body session_is_registered session_register session_unregister
    set_magic_quotes_runtime set_socket_blocking split spliti sql_regcase str_decrement str_increment""".split())
_BUILTIN_PREFIXES = ("bc", "curl_", "fbird_", "grapheme_", "ibase_", "ldap_", "mb_", "mcrypt_", "msql_", "mssql_",
                     "mysql_", "mysqli_", "openssl_", "pcntl_", "pg_", "posix_", "sodium_", "sybase_")

# Builtins that run a callback and do not rebind it: a closure given straight to one of them keeps its `$this`.
# By name, where the callback is: elsewhere the closure may be handed on.
_CALLERS = {"array_map": 0, "call_user_func": 0, "call_user_func_array": 0, "array_filter": 1, "array_reduce": 1,
            "array_walk": 1, "array_walk_recursive": 1, "usort": 1, "uasort": 1, "uksort": 1,
            "preg_replace_callback": 1, "iterator_apply": 1, "array_find": 1, "array_find_key": 1, "array_any": 1,
            "array_all": 1}
_CLOSURES = frozenset({"anonymous_function", "arrow_function"})
_MEMBERS = frozenset({"member_access_expression", "nullsafe_member_access_expression"})
# The first argument of `->call()` when it is not `Closure::call`, which takes an object there.
_NOT_AN_OBJECT = frozenset({"string", "encapsed_string", "integer", "float", "boolean", "null",
                            "array_creation_expression", "class_constant_access_expression"})

_TEXT_FUNCTION = re.compile(r"\bfunction\s+(?:&\s*)?([^\W\d]\w*)\s*\(", re.I)
_TEXT_CLASS = re.compile(r"\b(?:class|interface|trait|enum)\s+(?!extends\b|implements\b)([^\W\d]\w*)", re.I)
_TEXT_PARENTS = re.compile(r"\b(?:extends|implements)\s+([\\\w]+(?:\s*,\s*[\\\w]+)*)", re.I)
_TEXT_NAMESPACE = re.compile(r"\bnamespace\s+([\\\w]+)\s*[;{]", re.I)
_TEXT_DEFINE = re.compile(r"\bdefine\s*\(\s*[\"'](\w+)[\"']", re.I)
_TOKEN = re.compile(r"[\w\\]+")


@dataclass
class Context:
    """The namespace and the `use` lines a piece of code is under. Keys are lower case, but not for constants."""
    namespace: str = ""
    classes: dict[str, str] = field(default_factory=dict)
    functions: dict[str, str] = field(default_factory=dict)
    consts: dict[str, str] = field(default_factory=dict)


@dataclass
class Param:
    name: str                   # without "$"
    type: str | None            # a class name or a primitive; None when absent or more than one class
    by_ref: bool = False
    variadic: bool = False
    default: Node | None = None
    promoted: bool = False
    visibility: str = "public"      # of the property a promoted parameter makes


@dataclass(eq=False)
class Func:
    name: str                   # "{closure}" and "{top}" have no other
    cls: Cls | None             # for a closure, the class of the code around it
    params: list[Param]
    node: Node
    file: str
    unread: bool = False
    ctx: Context = field(default_factory=Context)
    outer: Func | None = None
    static: bool = False
    visibility: str = "public"
    abstract: bool = False
    conditional: bool = False
    uses: tuple[str, ...] = ()      # the variables an anonymous function takes by value
    guarded: bool = False       # defined only when function_exists says its name is free

    @property
    def closure(self) -> bool:
        return self.node.type in ("anonymous_function", "arrow_function")

    @property
    def qualname(self) -> str:
        if self.node.type == "program" or self.closure:
            return self.name
        if self.cls is not None:
            return f"{self.cls.name}::{self.name}"
        return _join(self.ctx.namespace, self.name)


@dataclass
class Prop:
    type: str | None
    visibility: str = "public"
    static: bool = False
    default: Node | None = None


@dataclass(eq=False)
class Cls:
    name: str                   # with its namespace
    parent: str | None
    interfaces: list[str]
    traits: list[str]
    methods: dict[str, Func]    # the ones written in it, by lower case name
    props: dict[str, Prop]
    node: Node
    file: str
    kind: str = "class"         # "interface", "trait", "enum"
    abstract: bool = False
    unread: bool = False
    conditional: bool = False
    incomplete: bool = False    # a method may have been lost by the parser
    adaptations: list[tuple] = field(default_factory=list)  # of traits: ("insteadof"/"as", trait, method, ...)

    @property
    def concrete(self) -> bool:
        return self.kind in ("class", "enum") and not self.abstract


@dataclass
class PhpFile:
    path: Path
    rel: str                    # from the root, with "/"
    tree: Tree
    top: Func                   # the code outside every function
    funcs: list[Func] = field(default_factory=list)     # `top` first, then in source order
    starts: list[int] = field(default_factory=list)
    blocks: list[tuple[int, Context]] = field(default_factory=list)     # (start byte, context) of each namespace


@dataclass(frozen=True)
class Target:
    kind: str
    name: str = ""
    cls: str | None = None
    func: Func | None = None
    candidates: tuple = ()
    why: str = ""
    cut: bool = False       # there are more candidates than are listed


class Budget:
    def __init__(self, seconds: float):
        self.end = time.monotonic() + seconds
        self.ended = False      # it was asked for more, and had none left

    def left(self) -> float:
        return max(0.0, self.end - time.monotonic())

    def spent(self) -> bool:
        self.ended = self.ended or time.monotonic() >= self.end
        return self.ended


@dataclass(frozen=True)
class _Type:
    cls: str | None
    exact: bool = False         # not a subclass of it
    injected: bool = False      # handed in, so a container may have chosen it
    closure: Func | None = None


@dataclass
class _Vars:
    """What one function does to its variables."""
    writes: dict[str, list] = field(default_factory=dict)       # name -> [(start byte, _Type or None, conditional)]
    spoiled: set[str] = field(default_factory=set)
    all_spoiled: bool = False
    includes: list = field(default_factory=list)                # [(end byte, in a loop)]
    declared_global: set[str] = field(default_factory=set)
    tested: set[str] = field(default_factory=set)       # asked whether they are set
    params: dict[str, Param] = field(default_factory=dict)
    uses: set[str] = field(default_factory=set)
    contained: set[int] = field(default_factory=set)    # start bytes of closures that cannot be rebound
    # over all includes, so that asking about a variable costs the same however many there are
    last_include: int = -1
    include_in_loop: bool = False


def _join(namespace: str, name: str) -> str:
    return f"{namespace}\\{name}" if namespace and name else namespace or name


def _short(name: str) -> str:
    return name.rpartition("\\")[2].lower()


def _space(name: str) -> str:
    return name.rpartition("\\")[0].lower()


def _written(tree: Tree, node: Node) -> str:
    """A name as written, without the white space PHP allows in it."""
    return "".join(node_text(tree, node).split())


def _child(node: Node, *kinds: str) -> Node | None:
    return next((c for c in node.named_children if c.type in kinds), None)


def _bare(node: Node | None) -> Node | None:
    """The expression inside any parentheses."""
    while node is not None and node.type == "parenthesized_expression":
        node = next((c for c in node.named_children if c.type != "comment"), None)
    return node


def _variable(tree: Tree, node: Node | None) -> str | None:
    if node is None or node.type != "variable_name":
        return None
    return node_text(tree, node).lstrip("$")


def _variables(tree: Tree, node: Node):
    for n, _ in _preorder(node):
        if n.type == "variable_name":
            yield node_text(tree, n).lstrip("$")


def _literal(tree: Tree, node: Node | None) -> str | None:
    """The text of a string without anything to work out, or None."""
    node = _bare(node)
    if node is None or node.type not in ("string", "encapsed_string"):
        return None
    out = []
    for child in node.named_children:
        text = node_text(tree, child)
        if child.type == "string_content":
            out.append(text)
        elif child.type == "escape_sequence" and text in ("\\'", '\\"', "\\$"):
            out.append(text[1])
        else:
            return None
    return "".join(out)


def _arguments(node: Node) -> list[Node]:
    found = node.child_by_field_name("arguments") or _child(node, "arguments")
    if found is None:
        return []
    return [c for c in found.named_children if c.type != "comment"]


def _value(argument: Node) -> Node | None:
    """What an argument passes, after its name if it has one."""
    parts = [c for c in argument.named_children if c.type not in ("comment", "reference_modifier")]
    return parts[-1] if parts else None


class Project:
    def __init__(self, root: Path):
        self.root = root
        self.clocks: list[Budget] = []
        self.budget = self.clock(SCAN_SECONDS)
        self.function_clock = False     # the clock ended the walk of a function
        self.bundled: set[str] = set()  # files that are most likely a library's, see checks.php.order
        self.short: list[str] = []      # the app's own files whose values were not all followed
        self.found = files.collect(root)
        self.files: dict[str, PhpFile] = {}
        self.functions: dict[str, list[Func]] = {}      # by lower case name with its namespace
        self.classes: dict[str, list[Cls]] = {}
        self.funcs: list[Func] = []                     # every function, method, closure and top level
        self.unread: list[tuple[str, Span]] = []
        self.not_read: list[tuple[Path, str]] = []      # for checks.php.coverage.notes
        self._doubtful_functions: set[str] = set()      # short lower case names, defined where nothing was read
        self._doubtful_classes: set[str] = set()
        self._doubtful_consts: set[str] = set()
        self._subclassed: set[str] = set()              # may have a subclass that was not read
        self._hidden: set[str] = set()                  # namespaces of files cut short
        self._children: dict[str, list[str]] = {}
        self._byref: dict[str, int] = {}                # function name -> first parameter taken by reference
        self._constants: dict[str, list] = {}           # name -> [(node or None, file)]
        self._dynamic_define = False
        self._bound: dict[str, set] = {}                # lower case class -> what it is bound to (None: unknown)
        self.failed = Failed()      # what an error of the scanner cost
        self._bound_all = False
        self._mentioned: set[str] = set()               # in the services files
        self._rebinds = False
        self._include_path = False      # the project changes it
        self._writes_private = False    # the project can write private properties from outside their class
        self._partial = False           # something was not read: it may bind, write or define anything
        self._global_writes: set[str] = set()
        self._globals_dynamic = False
        self._vars: dict[Func, _Vars] = {}
        self._contexts: dict[Cls, Context] = {}         # where each class is written
        self._anonymous: dict[tuple, Cls] = {}          # (file, start byte) -> the class without a name
        self._flat: dict[Cls, tuple] = {}
        self._found: dict[tuple, tuple] = {}        # (class, method) -> what `_find` answers
        self._candidates_of: dict[tuple, tuple] = {}
        self._families: dict[str, dict] = {}
        self._reached: dict[tuple, object] = {}         # (class, method) -> what subclasses give, or why not
        self._targets: set[str] = set()                 # files an include may be said to read
        self._suffixes: dict[str, list[str]] = {}       # file name -> every file with it, PHP or not
        self._var_types: dict[tuple, _Type | None] = {}
        self._written_props: dict[Cls, dict] = {}
        self._old: dict[tuple, tuple] = {}              # (class, exact) -> its old-style constructors
        self._methods: dict[str, tuple] | None = None   # by lower case name, of every class and trait
        self._constant_values: dict[str, str | None] = {}
        self._folders: set[str] = {""}

    def clock(self, seconds: float) -> Budget:
        """A time limit for a part of the scan."""
        self.clocks.append(Budget(seconds))
        return self.clocks[-1]

    @property
    def clocked(self) -> bool:
        """Whether a time limit ended some part, so that another run may find more or less."""
        return self.function_clock or any(c.ended for c in self.clocks)

    # ---------------------------------------------------------------- reading

    def _read_all(self) -> None:
        linked: dict[str, bool] = {}
        for path in self.found.sources:
            rel = path.relative_to(self.root).as_posix()
            through_link = self._through_link(rel, linked)
            if not through_link:
                parts = rel.split("/")[:-1]
                self._folders.update("/".join(parts[:i + 1]) for i in range(len(parts)))
            if self.budget.spent():
                why = "the time for reading the project was spent"
                text = files.read(path)[0]
                self.not_read.append((path, why))
                self.unread.append((rel, Span(1, text.count("\n") + 1, why, None)))
                self._doubt(text, Counter(), Counter(), Counter())
                self._partial = True
                continue
            text, why = files.read(path)
            if why:
                self.not_read.append((path, why))
                self._hidden.update({n.lstrip("\\").lower() for n in _TEXT_NAMESPACE.findall(text)} or {""})
                self._partial = True
            self._scan(path, rel, text)
            if not through_link:
                self._targets.add(rel)
        for group in self.classes.values():
            for cls in group:
                for rule in cls.adaptations:
                    if rule[0] == "as" and rule[3] and rule[2] in self._byref:
                        self._byref[rule[3]] = self._byref[rule[2]]
        self._walk_others()
        for file in self.files.values():    # by text: both can be reached through a variable or a callback
            self._include_path = self._include_path or _SETS_INCLUDE_PATH.search(file.tree.text) is not None
            self._writes_private = self._writes_private or _WRITES_PRIVATE.search(file.tree.text) is not None
            self._rebinds = self._rebinds or self._binds_by_text(file.tree.text)
        if self._partial:
            self._bound_all = self._globals_dynamic = self._dynamic_define = True
            self._rebinds = self._include_path = self._writes_private = True
        self._globals_written()

    def _binds_by_text(self, text: bytes) -> bool:
        """Whether a closure may get another `$this` through a callable or a computed method."""
        if _BINDS_BY_TEXT.search(text):
            return True
        if _BINDS_TO.search(text) and not any("bindto" in c.methods for group in self.classes.values() for c in group):
            return True
        called = {a or b for a, b in _BY_NAME_ON.findall(text)}
        return bool(called) and not called.isdisjoint(a or b for a, b in _CLOSURE_VARIABLE.findall(text))

    def _through_link(self, rel: str, linked: dict[str, bool]) -> bool:
        path = ""
        for part in rel.split("/"):
            path = f"{path}/{part}" if path else part
            if path not in linked:
                try:
                    linked[path] = is_link(os.lstat(self.root / path))
                except OSError:
                    linked[path] = True
            if linked[path]:
                return True
        return False

    def _walk_others(self) -> None:
        """The names of all files, for includes, and what the services files mention."""
        for folder, dirs, names in walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS - files._MAYBE_OWN)
            below = Path(folder).relative_to(self.root).parts
            for name in names:
                self._suffixes.setdefault(name, []).append("/".join((*below, name)))
            if any(part in _SKIP_DIRS for part in below):
                continue
            configured = "config" in below
            for name in names:
                lower = name.lower()
                if lower.endswith((".yaml", ".yml", ".xml")) and (configured or lower.startswith("services")):
                    path = Path(folder) / name
                    if path.is_file():
                        self._mentioned.update(t.strip("\\").lower() for t in _TOKEN.findall(files.read(path)[0])
                                               if not t.endswith("\\"))

    def _doubt(self, text: str, functions: Counter, classes: Counter, consts: Counter) -> bool:
        """Names that the text defines more often than the tree does. True when a function was lost."""
        lost = Counter(n.lower() for n in _TEXT_FUNCTION.findall(text)) - functions
        self._doubtful_functions.update(lost)
        lost_classes = Counter(n.lower() for n in _TEXT_CLASS.findall(text)) - classes
        self._doubtful_classes.update(lost_classes)
        if lost_classes:
            for names in _TEXT_PARENTS.findall(text):
                self._subclassed.update(_short(n.strip()) for n in names.split(","))
        self._doubtful_consts.update(Counter(_TEXT_DEFINE.findall(text)) - consts)
        return bool(lost)

    def _scan(self, path: Path, rel: str, text: str) -> None:
        step, known = "reading a PHP file", len(self.funcs)
        nothing = _not_parsed(text.encode("utf-8", errors="replace"), "the scanner failed on it")
        try:
            tree = parse(text)
        except Exception as ex:
            self.failed.add(step, rel, ex, deep=True)
            tree = nothing
        try:
            self._name_file(path, rel, text, tree)
        except Exception as ex:
            self.failed.add(step, rel, ex, deep=True)
            for func in self.funcs[known:]:     # their places mean nothing in the empty tree
                func.unread = True
            self.unread = [u for u in self.unread if u[0] != rel]
            self._name_file(path, rel, text, nothing)

    def _name_file(self, path: Path, rel: str, text: str, tree: Tree) -> None:
        """Takes in what a file defines."""
        if tree._from == -1:        # not parsed at all
            self._partial = True
        self.unread += [(rel, span) for span in tree.unread]
        unsure = any(span.owner is None for span in tree.unread)    # the top level of this file
        ctx = Context()
        top = Func("{top}", None, [], tree.root, rel, unsure, ctx)
        file = PhpFile(path, rel, tree, top, [top], [0])
        self.files[rel] = file
        self.funcs.append(top)
        services = path.name.lower().startswith("services")
        functions, classes, consts = Counter(), Counter(), Counter()
        own_classes: list[Cls] = []
        kinds: list[str] = []           # of the current node and everything around it
        blocked: list[bool] = []        # whether something around a node may keep it from running
        in_function: list[tuple[int, Func]] = []
        in_class: list[tuple[int, Cls]] = []
        in_namespace: list[tuple[int, Context]] = []
        nodes: list[Node] = []          # the current node and everything around it
        for node, depth in _preorder(tree.root):
            del kinds[depth:], blocked[depth:], nodes[depth:]
            conditional = bool(depth) and (blocked[-1] or kinds[-1] not in _PLAIN_BLOCKS)
            kind = node.type
            kinds.append(kind)
            blocked.append(conditional)
            nodes.append(node)
            while in_function and in_function[-1][0] >= depth:
                in_function.pop()
            while in_class and in_class[-1][0] >= depth:
                in_class.pop()
            while in_namespace and in_namespace[-1][0] >= depth:
                ctx = in_namespace.pop()[1]
            if not node.is_named:
                continue
            if kind == "namespace_definition":
                name = node.child_by_field_name("name")
                if node.child_by_field_name("body") is not None:
                    in_namespace.append((depth, ctx))
                ctx = Context(_written(tree, name) if name is not None else "")
                if not file.blocks:
                    top.ctx = ctx
                file.blocks.append((node.start_byte, ctx))
            elif kind == "namespace_use_declaration":
                self._use(tree, node, ctx)
            elif kind in _CLASSES:
                cls = self._class(tree, node, ctx, rel, conditional)
                cls.unread = unsure or tree.is_unread(node)
                if kind != "anonymous_class":
                    classes[_short(cls.name)] += 1
                else:
                    self._anonymous[(rel, node.start_byte)] = cls
                self._contexts[cls] = ctx
                self.classes.setdefault(cls.name.lower(), []).append(cls)
                own_classes.append(cls)
                for parent in [cls.parent, *cls.interfaces]:
                    if parent:
                        self._children.setdefault(parent.lower(), []).append(cls.name)
                in_class.append((depth, cls))
            elif kind in _FUNCTIONS:
                outer = in_function[-1][1] if in_function else top
                func = self._function(tree, node, ctx, rel, outer,
                                      in_class[-1] if in_class else None, in_function[-1] if in_function else None)
                func.unread = unsure or tree.is_unread(node)
                func.conditional = conditional
                if conditional and kind == "function_definition" and self._guards(tree, nodes, blocked, ctx, func):
                    func.conditional, func.guarded = False, True
                if kind in ("function_definition", "method_declaration"):
                    functions[func.name.lower()] += 1
                if kind == "function_definition":
                    self.functions.setdefault(_join(ctx.namespace, func.name).lower(), []).append(func)
                elif kind == "method_declaration" and in_class:
                    cls = in_class[-1][1]
                    cls.methods[func.name.lower()] = func
                    self._promoted(func, cls)
                for i, param in enumerate(func.params):
                    if param.by_ref:
                        key = func.name.lower()
                        self._byref[key] = min(i, self._byref.get(key, i))
                        break
                self.funcs.append(func)
                file.funcs.append(func)
                file.starts.append(node.start_byte)
                in_function.append((depth, func))
            elif kind == "property_declaration" and in_class:
                self._property(tree, node, in_class[-1][1])
            elif kind == "const_declaration" and not in_class:
                for element in node.named_children:
                    name = _child(element, "name")
                    if name is not None:
                        key = _join(ctx.namespace, node_text(tree, name))
                        self._constants.setdefault(key, []).append((None, rel))
            elif kind in _CALLS:
                self._note_call(tree, node, ctx, rel, services, consts)
            elif kind == "attribute" and in_class and not in_function:
                name = _child(node, *_NAMES)
                if name is not None and _short(_written(tree, name)) == "bind":
                    self._bound.setdefault(in_class[-1][1].name.lower(), set()).add(None)
            elif kind in ("assignment_expression", "reference_assignment_expression",
                          "augmented_assignment_expression"):
                self._note_globals(tree, node.child_by_field_name("left"))
        if tree.unread and self._doubt(text, functions, classes, consts):
            for cls in own_classes:
                cls.incomplete = True

    def _guards(self, tree: Tree, nodes: list[Node], blocked: list[bool], ctx: Context, func: Func) -> bool:
        """Whether all that keeps the function (the last of `nodes`) from being defined is
        `if (!function_exists(<its name>))`."""
        at = len(nodes) - 2
        if at >= 1 and nodes[at].type in ("compound_statement", "colon_block"):
            at -= 1
        if at < 0 or nodes[at].type != "if_statement" or blocked[at]:
            return False
        if nodes[at].child_by_field_name("body") != nodes[at + 1]:
            return False
        test = _bare(nodes[at].child_by_field_name("condition"))
        call = None
        if test is not None and test.type == "unary_op_expression" and test.children[0].type == "!":
            call = _bare(test.named_children[-1])
        elif test is not None and test.type == "binary_expression":
            operator = test.child_by_field_name("operator")
            sides = [_bare(test.child_by_field_name(side)) for side in ("left", "right")]
            if operator is not None and operator.type in ("===", "==") and None not in sides:
                if node_text(tree, sides[0]).lower() == "false":
                    sides.reverse()
                if node_text(tree, sides[1]).lower() == "false":
                    call = sides[0]
        if call is None or call.type != "function_call_expression":
            return False
        function = call.child_by_field_name("function")
        args = [_value(a) for a in _arguments(call) if a.type == "argument"]
        if (function is None or function.type not in _NAMES or len(args) != 1
                or _short(_written(tree, function)) != "function_exists"):
            return False
        asked = self._guarded_name(tree, args[0], ctx)
        return asked is not None and asked.lower() in (func.name.lower(), _join(ctx.namespace, func.name).lower())

    def _guarded_name(self, tree: Tree, node: Node | None, ctx: Context) -> str | None:
        """The string given to function_exists: a literal, or `__NAMESPACE__ . '\\name'`."""
        node = _bare(node)
        start = ""
        if node is not None and node.type == "binary_expression":
            left = _bare(node.child_by_field_name("left"))
            if left is None or node_text(tree, left) != "__NAMESPACE__":
                return None
            start, node = ctx.namespace, _bare(node.child_by_field_name("right"))
        text = _literal(tree, node)
        return None if text is None else (start + text.replace("\\\\", "\\")).lstrip("\\")

    def _use(self, tree: Tree, node: Node, ctx: Context) -> None:
        def table(n: Node, default: dict) -> dict:
            words = {c.type for c in n.children if not c.is_named}
            return ctx.functions if "function" in words else ctx.consts if "const" in words else default

        kind = table(node, ctx.classes)
        group = node.child_by_field_name("body") or _child(node, "namespace_use_group")
        prefix = _child(node, "namespace_name")
        start = _written(tree, prefix) if group is not None and prefix is not None else ""
        for clause in (group if group is not None else node).named_children:
            if clause.type != "namespace_use_clause":
                continue
            names = [c for c in clause.named_children if c.type in _NAMES]
            if not names:
                continue
            full = _join(start, _written(tree, names[0]).lstrip("\\"))
            alias = clause.child_by_field_name("alias")
            short = node_text(tree, alias) if alias is not None else full.rpartition("\\")[2]
            into = table(clause, kind)
            into[short if into is ctx.consts else short.lower()] = full

    def _class_name(self, written: str, ctx: Context) -> str:
        if written.startswith("\\"):
            return written[1:]
        head, sep, rest = written.partition("\\")
        if sep and head.lower() == "namespace":
            return _join(ctx.namespace, rest)
        return _join(ctx.classes.get(head.lower()) or _join(ctx.namespace, head), rest)

    def _class(self, tree: Tree, node: Node, ctx: Context, rel: str, conditional: bool) -> Cls:
        written = node.child_by_field_name("name")
        name = (_join(ctx.namespace, node_text(tree, written)) if written is not None
                else f"class@{rel}:{node.start_point[0] + 1}:{node.start_byte}")
        kind = _CLASSES[node.type]
        cls = Cls(name, None, [], [], {}, {}, node, rel, kind,
                  conditional=conditional and node.type != "anonymous_class")
        for child in node.named_children:
            if child.type in ("base_clause", "class_interface_clause"):
                names = [self._class_name(_written(tree, c), ctx) for c in child.named_children if c.type in _NAMES]
                if child.type == "base_clause" and kind != "interface" and names:
                    cls.parent = names[0]
                else:
                    cls.interfaces += names
            elif child.type == "abstract_modifier":
                cls.abstract = True
        body = node.child_by_field_name("body")
        for child in body.named_children if body is not None else ():
            if child.type != "use_declaration":
                continue
            cls.traits += [self._class_name(_written(tree, c), ctx) for c in child.named_children
                           if c.type in _NAMES]
            rules = _child(child, "use_list")
            for rule in rules.named_children if rules is not None else ():
                self._adaptation(tree, rule, ctx, cls)
        return cls

    def _adaptation(self, tree: Tree, rule: Node, ctx: Context, cls: Cls) -> None:
        parts = [c for c in rule.named_children if c.type != "comment"]
        if not parts:
            return
        first, trait = parts[0], None
        if first.type == "class_constant_access_expression":
            trait = self._class_name(_written(tree, first.named_children[0]), ctx).lower()
            method = node_text(tree, first.named_children[-1]).lower()
        else:
            method = node_text(tree, first).lower()
        if rule.type == "use_instead_of_clause":
            losers = {self._class_name(_written(tree, c), ctx).lower() for c in parts[1:]}
            cls.adaptations.append(("insteadof", trait, method, losers))
        elif rule.type == "use_as_clause":
            visibility = alias = None
            for part in parts[1:]:
                if part.type == "visibility_modifier":
                    visibility = node_text(tree, part).lower()
                elif part.type == "name":
                    alias = node_text(tree, part).lower()
            cls.adaptations.append(("as", trait, method, alias, visibility))

    def _function(self, tree: Tree, node: Node, ctx: Context, rel: str, outer: Func, in_class, in_function) -> Func:
        closure = node.type in ("anonymous_function", "arrow_function")
        name = node.child_by_field_name("name")
        name = "{closure}" if closure else node_text(tree, name) if name is not None else "{hook}"
        cls = None
        if closure:
            # the class of the code around it, unless an anonymous class is closer than that code
            cls = in_class[1] if in_class and (not in_function or in_class[0] > in_function[0]) else outer.cls
        elif node.type != "function_definition" and in_class:
            cls = in_class[1]
        func = Func(name, cls, [], node, rel, ctx=ctx, outer=outer)
        for child in node.named_children:
            if child.type == "static_modifier":
                func.static = True
            elif child.type == "abstract_modifier":
                func.abstract = True
            elif child.type == "visibility_modifier":
                func.visibility = node_text(tree, child).split("(")[0].lower()
            elif child.type == "anonymous_function_use_clause":
                func.uses = tuple(_variable(tree, c) for c in child.named_children if c.type == "variable_name")
        if closure and not func.static:
            func.static = outer.static
        if node.type == "method_declaration" and cls is not None and cls.kind == "interface":
            func.abstract = True
        params = node.child_by_field_name("parameters")
        for param in params.named_children if params is not None else ():
            variable = param.child_by_field_name("name")
            if variable is None:
                continue
            by_ref = variable.type == "by_ref" or _child(param, "reference_modifier") is not None
            visibility = param.child_by_field_name("visibility")
            visibility = node_text(tree, visibility).split("(")[0].lower() if visibility is not None else "public"
            if visibility not in ("private", "protected"):
                visibility = "public"       # also a lone `readonly`, which the grammar was given as `public`
            variable_names = list(_variables(tree, variable))
            if variable_names:
                func.params.append(Param(variable_names[0],
                                         self._type(tree, param.child_by_field_name("type"), ctx, cls), by_ref,
                                         param.type == "variadic_parameter",
                                         param.child_by_field_name("default_value"),
                                         param.type == "property_promotion_parameter", visibility))
        return func

    def _type(self, tree: Tree, node: Node | None, ctx: Context, cls: Cls | None) -> str | None:
        if node is None:
            return None
        if node.type == "optional_type":
            node = node.named_children[-1]
        parts = node.named_children if node.type == "union_type" else [node]
        parts = [p for p in parts if node_text(tree, p).lower() not in ("null", "false")]
        if len(parts) != 1 or parts[0].type not in ("named_type", "primitive_type"):
            return None
        written = _written(tree, parts[0])
        lower = written.lower()
        if lower in _PRIMITIVES:
            return lower
        if lower in ("self", "static", "parent"):
            if cls is None or cls.kind == "trait":
                return None
            return cls.parent if lower == "parent" else cls.name
        return self._class_name(written, ctx)

    def _promoted(self, func: Func, cls: Cls) -> None:
        if func.name.lower() == "__construct":
            for param in func.params:
                if param.promoted:
                    cls.props[param.name] = Prop(param.type, param.visibility)

    def _property(self, tree: Tree, node: Node, cls: Cls) -> None:
        visibility, static = "public", False
        for child in node.named_children:
            if child.type == "visibility_modifier":
                visibility = node_text(tree, child).split("(")[0].lower()
            elif child.type == "static_modifier":
                static = True
        ctx = self._contexts[cls]
        declared = self._type(tree, node.child_by_field_name("type"), ctx, cls)
        for element in node.named_children:
            if element.type != "property_element":
                continue
            name = _variable(tree, element.child_by_field_name("name"))
            default = element.child_by_field_name("default_value")
            if name is None:
                continue
            cls.props[name] = Prop(declared, visibility, static, default)
            if name in ("bindings", "singletons") and default is not None:
                for item in default.named_children:
                    values = item.named_children
                    key = self._class_constant(tree, values[0], ctx) if len(values) == 2 else None
                    if key:
                        concrete = self._class_constant(tree, values[1], ctx)
                        self._bound.setdefault(key.lower(), set()).add(concrete and concrete.lower())

    def _class_constant(self, tree: Tree, node: Node | None, ctx: Context) -> str | None:
        """The class that `X::class` or a string names."""
        node = _bare(node)
        if node is None:
            return None
        if node.type == "class_constant_access_expression":
            parts = node.named_children
            if len(parts) == 2 and parts[0].type in _NAMES and node_text(tree, parts[1]).lower() == "class":
                return self._class_name(_written(tree, parts[0]), ctx)
            return None
        text = _literal(tree, node)
        return text.replace("\\\\", "\\").lstrip("\\") if text else None

    def _note_call(self, tree: Tree, node: Node, ctx: Context, rel: str, services: bool, consts: Counter) -> None:
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            if function is None or function.type not in _NAMES:
                return
            name = _short(_written(tree, function))
            args = [_value(a) for a in _arguments(node) if a.type == "argument"]
            if name == "define" and args:
                constant = _literal(tree, args[0])
                if constant is None:
                    self._dynamic_define = True
                elif len(args) > 1:
                    consts[constant] += 1
                    self._constants.setdefault(constant.lstrip("\\"), []).append((args[1], rel))
            elif name == "class_alias":
                for arg in args[:2]:
                    alias = self._class_constant(tree, arg, ctx)
                    if alias:
                        self._doubtful_classes.add(_short(alias))
            return
        written = node.child_by_field_name("name")
        if written is None or written.type != "name":
            return
        method = node_text(tree, written).lower()
        if method in ("bindto", "macro", "mixin") or method == "call" and self._calls_closure(tree, node):
            self._rebinds = True
        if method == "bind" and node.type == "scoped_call_expression":
            scope = node.child_by_field_name("scope")
            named = scope is not None and scope.type in _NAMES
            if not named or _short(self._class_name(_written(tree, scope), ctx) or "closure").lower() == "closure":
                self._rebinds = True    # Closure::bind, also through an alias or a variable
        if method not in _BINDERS and not (services and method == "set"):
            return
        holder = node.child_by_field_name("object") or node.child_by_field_name("scope")
        # not copied when long: every link of a chain holds all the links before it
        short = holder is not None and holder.end_byte - holder.start_byte <= 80
        receiver = _written(tree, holder) if short else ""
        if method == "bind" and _short(receiver) == "closure":
            self._rebinds = True
        args = [_value(a) for a in _arguments(node) if a.type == "argument"]
        if not args:
            return
        abstract = self._class_constant(tree, args[0], ctx)
        app_like = _APP_LIKE.fullmatch(receiver) is not None
        if abstract is None:
            if app_like and _short(receiver) != "closure":
                self._bound_all = True
            return
        concrete = self._class_constant(tree, args[1], ctx) if len(args) > 1 and method != "alias" else None
        self._bound.setdefault(abstract.lower(), set()).add(concrete and concrete.lower())
        if method == "alias" and len(args) > 1:
            other = self._class_constant(tree, args[1], ctx)
            if other:
                self._bound.setdefault(other.lower(), set()).add(None)

    def _calls_closure(self, tree: Tree, node: Node) -> bool:
        """Whether `->call(...)` may be `Closure::call`, which gives a closure another `$this`."""
        args = [_value(a) for a in _arguments(node) if a.type == "argument"]
        first = _bare(args[0]) if args else None
        return (first is not None and first.type not in _NOT_AN_OBJECT
                and _variable(tree, _bare(node.child_by_field_name("object"))) != "this")

    def _note_globals(self, tree: Tree, left: Node | None) -> None:
        keys = []
        while left is not None and left.type == "subscript_expression":
            parts = left.named_children
            keys.append(parts[1] if len(parts) > 1 else None)
            left = parts[0] if parts else None
        if _variable(tree, left) != "GLOBALS":
            return
        key = _literal(tree, keys[-1]) if keys else None
        if key is None:
            self._globals_dynamic = True
        else:
            self._global_writes.add(key)

    def _globals_written(self) -> None:
        """The variables of the top level that some function changes through `global`."""
        written: set[str] = set()
        for file in self.files.values():
            if "global" not in file.tree.text.decode("utf-8", errors="replace").lower():
                continue
            for func in file.funcs[1:]:
                found = self._variables_of(func)
                if found.declared_global:
                    # a file that is included here sees the globals, and may change them
                    changed = found.declared_global if found.all_spoiled or found.includes else (
                        found.declared_global & (found.writes.keys() | found.spoiled))
                    written |= changed
        self._global_writes |= written

    # ---------------------------------------------------------------- variables

    def _variables_of(self, func: Func) -> _Vars:
        found = self._vars.get(func)
        if found is None:
            found = self._vars[func] = self._follow(func)
        return found

    def _follow(self, func: Func) -> _Vars:
        tree = self.files[func.file].tree
        out = _Vars(params={p.name: p for p in reversed(func.params)}, uses=set(func.uses))
        blocked: list[tuple[bool, bool]] = []       # (may not run, inside a loop)
        kinds: list[str] = []

        def write(node: Node | None, start: int, kind: _Type | None, conditional: bool) -> None:
            name = _variable(tree, node)
            if name is not None:
                out.writes.setdefault(name, []).append((start, kind, conditional))

        def spoil(node: Node | None) -> None:
            while node is not None and node.type in ("subscript_expression", "by_ref"):
                node = node.named_children[0] if node.named_children else None
            name = _variable(tree, node)
            if name is not None:
                out.spoiled.add(name)

        cursor, depth = func.node.walk(), 0
        while True:
            node = cursor.node
            kind = node.type
            del blocked[depth:], kinds[depth:]
            may_not, looping = blocked[-1] if blocked else (False, False)
            if depth:
                may_not = may_not or kinds[-1] not in _STRAIGHT
                looping = looping or kinds[-1] in _LOOPS
            blocked.append((may_not, looping))
            kinds.append(kind)
            descend = True
            if depth and kind in _FUNCTIONS and node.is_named:
                descend = False
                uses = _child(node, "anonymous_function_use_clause")
                for child in uses.named_children if uses is not None else ():
                    if child.type == "by_ref":
                        out.spoiled.update(_variables(tree, child))
            elif kind == "assignment_expression":
                left = node.child_by_field_name("left")
                if left is not None and left.type in ("list_literal", "array_creation_expression"):
                    out.spoiled.update(_variables(tree, left))
                elif left is not None and left.type == "variable_name":
                    write(left, node.start_byte, self._made(tree, node.child_by_field_name("right"), func), may_not)
            elif kind == "augmented_assignment_expression":
                operator = node.child_by_field_name("operator")
                made = None
                if operator is not None and operator.type == "??=":
                    made = self._made(tree, node.child_by_field_name("right"), func)
                write(node.child_by_field_name("left"), node.start_byte, made, True)
                out.tested.add(_variable(tree, node.child_by_field_name("left")))
            elif kind == "reference_assignment_expression":
                spoil(node.child_by_field_name("left"))
                spoil(node.child_by_field_name("right"))
            elif kind == "update_expression":
                for child in node.named_children:
                    spoil(child)
            elif kind == "by_ref":
                out.spoiled.update(_variables(tree, node))
            elif kind == "foreach_statement":
                body = node.child_by_field_name("body")
                parts = [c for c in node.named_children if c.type != "comment"]
                for part in parts[1:]:
                    if body is None or part.start_byte != body.start_byte:
                        out.spoiled.update(_variables(tree, part))
            elif kind == "global_declaration":
                out.declared_global.update(_variables(tree, node))
            elif kind == "function_static_declaration":
                out.spoiled.update(_variables(tree, node))
            elif kind == "catch_clause":
                spoil(node.child_by_field_name("name"))
            elif kind in ("dynamic_variable_name", "goto_statement"):
                out.all_spoiled = True
            elif kind == "unary_op_expression" and node.children[0].type == "!":
                out.tested.add(_variable(tree, _bare(node.named_children[-1])))
            elif kind in _INCLUDES:
                out.includes.append((node.end_byte, looping))
                out.last_include = max(out.last_include, node.end_byte)
                out.include_in_loop |= looping
            elif kind in _CALLS:
                self._note_passed(tree, node, func, out)
                self._note_contained(tree, node, func, out)
            if descend and cursor.goto_first_child():
                depth += 1
                continue
            while depth and not cursor.goto_next_sibling():
                cursor.goto_parent()
                depth -= 1
            if not depth:
                return out

    def _note_contained(self, tree: Tree, node: Node, func: Func, out: _Vars) -> None:
        """Closures that are run here and go nowhere else."""
        if node.type != "function_call_expression":
            return
        function = node.child_by_field_name("function")
        if function is None:
            return
        if function.type in _NAMES:
            at = _CALLERS.get(_short(_written(tree, function)))
            args = _arguments(node)
            if (at is None or len(args) <= at or any(a.child_by_field_name("name") is not None for a in args)
                    or self._named(tree, function, func).kind != "builtin"):
                return
            found = [_bare(_value(args[at]))]
        else:
            found = [_bare(function)]
        out.contained.update(n.start_byte for n in found if n is not None and n.type in _CLOSURES)

    def _rebound(self, scope: Func) -> bool:
        """Whether the code may run with another `$this` than that of the class it is written in."""
        if not self._rebinds:
            return False
        while scope.closure:
            if scope.node.start_byte not in self._variables_of(scope.outer).contained:
                return True
            scope = scope.outer
        return False

    def _made(self, tree: Tree, node: Node | None, func: Func) -> _Type | None:
        """The type of an expression that itself creates what it gives: `new`, `app(X::class)`, a closure."""
        node = _bare(node)
        if node is None:
            return None
        if node.type in ("anonymous_function", "arrow_function"):
            found = self._scope_in(self.files[func.file], node)
            return _Type(None, closure=found) if found.node.start_byte == node.start_byte else None
        if node.type == "object_creation_expression":
            return self._new_type(tree, node, func)
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            args = _arguments(node)
            if (function is None or function.type not in _NAMES or len(args) != 1
                    or _short(_written(tree, function)) != "app"):
                return None
            value = _value(args[0])
            if value is None or value.type != "class_constant_access_expression":
                return None
            if self._named(tree, function, func).kind != "builtin":
                return None
            cls = self._class_constant(tree, value, self._context(func, node))
            return _Type(cls, injected=True) if cls else None
        return None

    def _new_type(self, tree: Tree, node: Node, func: Func) -> _Type | None:
        what = next((c for c in node.named_children if c.type not in ("comment", "arguments", "attribute_list")), None)
        if what is None:
            return None
        if what.type == "anonymous_class":
            found = self._anonymous.get((func.file, what.start_byte))
            return _Type(found.name, exact=True) if found else None
        if what.type not in _NAMES:
            return None
        written = _written(tree, what)
        lower = written.lower()
        if lower in ("self", "static", "parent"):
            cls = func.cls
            if cls is None or cls.kind == "trait":
                return None
            name = cls.parent if lower == "parent" else cls.name
            return _Type(name, exact=lower != "static") if name else None
        return _Type(self._class_name(written, self._context(func, node)), exact=True)

    def _note_passed(self, tree: Tree, node: Node, func: Func, out: _Vars) -> None:
        """Variables that a call may replace, because it takes them by reference."""
        args = _arguments(node)
        function = node.child_by_field_name("function")
        if function is not None and function.type == "name" and node_text(tree, function).lower() in ("isset", "empty"):
            for argument in args:
                out.tested.update(_variables(tree, argument))
            return
        name = self._called(tree, node, func)
        if name in ("extract", "eval", "import_request_variables") or (
                name in ("parse_str", "mb_parse_str") and len(args) == 1):
            out.all_spoiled = True
            return
        for value in self._by_ref_values(name, args):
            if value.type == "variable_name":
                out.spoiled.add(_variable(tree, value))

    def _by_ref_values(self, name: str | None, args: list[Node]):
        """What is passed where the function or method of this name, if unknown any, may take it by reference."""
        first = self._byref.get(name) if name is not None else (0 if self._byref else None)
        if self._partial:
            first = 0       # a file that was not read may declare any of them so
        if first is None:
            return
        for i, argument in enumerate(args):
            if i >= first or argument.child_by_field_name("name") is not None:
                value = _value(argument)
                if value is not None:
                    yield value

    def _taken_by_ref(self, tree: Tree, node: Node, func: Func):
        return self._by_ref_values(self._called(tree, node, func), _arguments(node))

    def _called(self, tree: Tree, node: Node, func: Func) -> str | None:
        """The lower case name of what a call calls, as far as it is written."""
        if node.type == "object_creation_expression":
            return "__construct"
        written = node.child_by_field_name("name") or node.child_by_field_name("function")
        if written is None or written.type not in _NAMES:
            return None
        ctx = self._context(func, node)
        return _short(ctx.functions.get(_written(tree, written).lower(), _written(tree, written)))

    def _variable_type(self, func: Func, name: str) -> _Type | None:
        key = (func, name)
        if key not in self._var_types:
            self._var_types[key] = self._work_out(func, name)
        return self._var_types[key]

    def _work_out(self, func: Func, name: str) -> _Type | None:
        while func is not None:
            found = self._variables_of(func)
            if found.all_spoiled or name in found.spoiled or name in found.declared_global or name in _SUPERGLOBALS:
                return None
            writes = found.writes.get(name, [])
            top = func.node.type == "program"
            if top and (self._globals_dynamic or name in self._global_writes):
                return None
            param = found.params.get(name)
            if param is not None:
                if writes or found.includes or param.by_ref or param.variadic or param.type is None \
                        or param.type in _PRIMITIVES:
                    return None
                return _Type(param.type, injected=True)
            if writes:
                if func.closure and name in found.uses:
                    return None
                first = min(w[0] for w in writes)
                sometimes = any(w[2] for w in writes)
                if top and name in found.tested and all(w[2] for w in writes):
                    return None     # a file that includes this one may have set it
                if found.includes and (sometimes or found.include_in_loop or found.last_include > first):
                    return None
                kinds = {w[1] for w in writes}
                return kinds.pop() if len(kinds) == 1 else None
            if found.includes or not func.closure:
                return None
            if func.node.type == "anonymous_function" and name not in found.uses:
                return None
            func = func.outer
        return None

    # ---------------------------------------------------------------- classes

    def _certain(self, cls: Cls) -> bool:
        if cls.unread or cls.conditional or len(self.classes[cls.name.lower()]) != 1:
            return False
        return _short(cls.name) not in self._doubtful_classes and _space(cls.name) not in self._hidden

    def cls(self, name: str) -> Cls | None:
        """The class of this name, when there is exactly one and it can be trusted."""
        group = self.classes.get(name.lower())
        return group[0] if group and self._certain(group[0]) else None

    def function(self, name: str) -> Func | None:
        """The function of this name, when exactly one definition has it."""
        group = self.functions.get(name.lower())
        return group[0] if group and len(group) == 1 else None

    def is_php_function(self, name: str) -> bool:
        """Whether PHP itself has a function of this (lower case) name."""
        return name in _BUILTINS or name.startswith(_BUILTIN_PREFIXES)

    def _external(self, name: str) -> bool:
        """Whether a class is certainly not the project's."""
        return (name.lower() not in self.classes and _short(name) not in self._doubtful_classes
                and _space(name) not in self._hidden)

    def _family(self, name: str) -> dict[str, None]:
        """Every class that extends or implements this one, directly or not (lower case)."""
        key = name.lower()
        found = self._families.get(key)
        if found is None:
            found, todo = {}, [key]
            while todo:
                for child in self._children.get(todo.pop(), ()):
                    child = child.lower()
                    if child != key and child not in found:
                        found[child] = None
                        todo.append(child)
            self._families[key] = found
        return found

    def _is_a(self, cls: Cls, ancestor: Cls) -> bool:
        return cls is ancestor or cls.name.lower() in self._family(ancestor.name)

    def _flattened(self, cls: Cls, depth: int = 0) -> tuple[dict, bool]:
        """(the methods that traits give a class: name -> (Func, visibility), whether a trait is unknown)."""
        done = self._flat.get(cls)
        if done is not None:
            return done
        self._flat[cls] = ({}, True)        # a trait that uses itself
        given: dict[str, dict] = {}
        unknown = False
        for name in cls.traits:
            trait = self.cls(name)
            if trait is None or trait.kind != "trait" or depth > 20:
                unknown = True
                continue
            inner, lost = self._flattened(trait, depth + 1)
            unknown |= lost
            given[name.lower()] = {**inner, **{n: (f, f.visibility) for n, f in trait.methods.items()}}
        removed: dict[str, set] = {}
        for rule in cls.adaptations:
            if rule[0] == "insteadof":
                for loser in rule[3]:
                    removed.setdefault(loser, set()).add(rule[2])
        out: dict = {}
        for trait, methods in given.items():
            for name, entry in methods.items():
                if name in removed.get(trait, ()):
                    continue
                old = out.get(name)
                if old is None or old is not _AMBIGUOUS and old[0].abstract:
                    out[name] = entry
                elif old is not _AMBIGUOUS and old[0] is not entry[0] and not entry[0].abstract:
                    out[name] = _AMBIGUOUS
        for rule in cls.adaptations:
            if rule[0] != "as":
                continue
            _, trait, method, alias, visibility = rule
            sources = [given[trait]] if trait in given else [] if trait else list(given.values())
            entries = [m[method] for m in sources if method in m]
            name = alias or method
            if not entries or len({e[0] for e in entries}) != 1:
                out[name] = _AMBIGUOUS
            elif alias or out.get(name) is not _AMBIGUOUS:
                out[name] = (entries[0][0], visibility or entries[0][1])
        self._flat[cls] = out, unknown
        return out, unknown

    def _find(self, cls: Cls, name: str) -> tuple:
        """(what, value): ("found", (Func, visibility, class it is in)), ("none", None), ("outside", the class that
        is not the project's) or ("unsure", None)."""
        # the answer holds for every class that was passed on the way up, so a long line is walked once
        seen: dict[Cls, None] = {}
        answer = None
        while answer is None and cls not in seen:
            answer = self._found.get((cls, name))
            if answer is not None:
                break
            seen[cls] = None
            own = cls.methods.get(name)
            if own is not None:
                answer = "found", (own, own.visibility, cls)
                break
            given, unknown = self._flattened(cls)
            entry = given.get(name)
            if entry is _AMBIGUOUS:
                break
            if entry is not None:
                answer = "found", (*entry, cls)
            elif unknown or cls.incomplete:
                break
            elif cls.parent is None:
                answer = "none", None
            else:
                parent = self.cls(cls.parent)
                if parent is None:
                    answer = ("outside", cls.parent) if self._external(cls.parent) else ("unsure", None)
                else:
                    cls = parent
        answer = answer or ("unsure", None)
        for passed in seen:
            self._found[(passed, name)] = answer
        return answer

    def _allowed(self, visibility: str, owner: Cls, scope: Func) -> bool:
        if visibility == "public":
            return True
        if scope.cls is None:
            return False
        if visibility == "private":
            return scope.cls is owner
        return self._is_a(scope.cls, owner) or self._is_a(owner, scope.cls)

    def _candidates(self, names: list[str], method: str) -> tuple:
        found: dict[Func, None] = {}
        for name in names[:50]:
            for cls in self.classes.get(name, ())[:5]:
                what, value = self._find(cls, method)
                if what == "found" and not value[0].abstract:
                    found[value[0]] = None
        return tuple(found)

    def _replaced(self, asked: Cls, classes: tuple) -> bool:
        """Whether a binding may hand out something else than what the project's classes say."""
        if self._bound_all:
            return True
        key = asked.name.lower()
        if not asked.concrete and key in self._mentioned:       # services files name ordinary classes too
            return True
        allowed = {c.name.lower() for c in classes} if len(classes) == 1 else set()
        return bool(self._bound.get(key, set()) - allowed)

    def _reach(self, cls: Cls, method: str, exact: bool):
        """(what, value, the classes an object may be) as `_find` answers for all of them alike, or why not."""
        if exact:
            classes = [cls]
        else:
            family = self._family(cls.name)
            if self._partial or _short(cls.name) in self._subclassed or any(_short(f) in self._subclassed for f in family):
                return "a subclass may not have been read"
            members = [self.cls(f) for f in family]
            if None in members:
                return "a subclass is not certain"
            classes = [c for c in [cls, *members] if c.concrete]
            if not classes:
                return "no class implements it"
        results = {self._find(c, method) for c in classes}
        if len(results) != 1:
            return "subclasses or implementations differ"
        return (*results.pop(), tuple(classes))

    def _dispatch(self, kind: _Type, method: str, scope: Func, instance: bool = False) -> Target:
        """The method that runs for an object or a class of this type."""
        name = kind.cls

        def unresolved(why: str, cls: str = name) -> Target:
            key = (name.lower(), method)
            if key not in self._candidates_of:
                self._candidates_of[key] = self._candidates([name.lower(), *self._family(name)], method)
            return Target("unresolved", method, cls, candidates=self._candidates_of[key], why=why)

        cls = self.cls(name)
        if method == "__construct" and cls is not None:
            old = self._old_constructors(cls, kind.exact)
            if old:
                return Target("unresolved", method, name, candidates=old, why="a constructor only before PHP 8")
        here = scope.cls if scope.cls is not None and self._certain(scope.cls) and scope.cls.kind != "trait" else None
        if instance and cls is not None and here is not None and self._is_a(cls, here):
            # for an object, a private method of the calling class wins over whatever a subclass has
            own = here.methods.get(method)
            entry = (own, own.visibility) if own else self._flattened(here)[0].get(method)
            if entry and entry is not _AMBIGUOUS and entry[1] == "private" and not entry[0].unread:
                return Target("project", method, here.name, entry[0])
        if cls is None:
            if not self._external(name):
                return unresolved("the class is defined more than once, or not for certain")
            if not kind.exact and (self._family(name) or _short(name) in self._subclassed):
                return unresolved("a class of the project extends it")
            return Target("builtin", method, name)
        if cls.kind == "trait":
            return unresolved("a trait")
        key = (cls, method, kind.exact)
        reached = self._reached.get(key)
        if reached is None:
            reached = self._reached[key] = self._reach(cls, method, kind.exact)
        if isinstance(reached, str):
            return unresolved(reached)
        what, value, classes = reached
        if what == "outside":
            return unresolved("inherited from a class that was not read", value)
        if what != "found":
            return unresolved("no such method" if what == "none" else "the method is not certain")
        func, visibility, owner = value
        if kind.injected and self._replaced(cls, classes):
            return unresolved("a container may give another class")
        if func.abstract or func.unread:
            return unresolved("the method has no code that was read")
        if not self._allowed(visibility, owner, scope):
            return unresolved("the method cannot be called from here")
        return Target("project", method, name, func)

    def _old_constructors(self, cls: Cls, exact: bool) -> tuple:
        """The methods named like their class that PHP before 8 would construct with and PHP 8 would not, followed
        by the `__construct` that PHP 8 runs instead, if the project has it. Empty when there is none."""
        done = self._old.get((cls, exact))
        if done is not None:
            return done
        classes = [cls]
        if not exact:
            classes += [c for c in map(self.cls, self._family(cls.name)) if c is not None]
        old: dict[Func, None] = {}
        modern: dict[Func, None] = {}
        seen = set()
        for current in classes:
            while current is not None and current not in seen:
                seen.add(current)
                given = self._flattened(current)[0].get("__construct")
                own = current.methods.get("__construct") or (given[0] if isinstance(given, tuple) else None)
                if own is not None:
                    modern[own] = None
                    break
                named = current.methods.get(_short(current.name))
                if named is not None and "\\" not in current.name and current.kind == "class":
                    old[named] = None
                current = self.cls(current.parent) if current.parent else None
        found = self._old[(cls, exact)] = (*old, *modern) if old else ()
        return found

    def _by_name(self, method: str, why: str) -> Target:
        """A call on an object or class that is not known: any method of the name may run."""
        if self._methods is None:
            table: dict[str, dict] = {}
            for group in self.classes.values():
                for cls in group:
                    for name, func in cls.methods.items():
                        if not func.abstract:
                            table.setdefault(name, {})[func] = None
            for group in self.classes.values():
                for cls in group:
                    for rule in cls.adaptations:
                        if rule[0] == "as" and rule[3]:
                            table.setdefault(rule[3], {}).update(table.get(rule[2], {}))
            self._methods = {name: tuple(found) for name, found in table.items()}
        found = self._methods.get(method, ())
        cut = len(found) > _CANDIDATES
        if cut:
            why = f"{why}; only {_CANDIDATES} of the methods of this name are listed"
        return Target("unresolved", method, candidates=found[:_CANDIDATES], why=why, cut=cut)

    # ---------------------------------------------------------------- calls

    def _scope_in(self, file: PhpFile, node: Node) -> Func:
        func = file.funcs[max(0, bisect_right(file.starts, node.start_byte) - 1)]
        while func is not file.top and not (func.node.start_byte <= node.start_byte
                                            and node.end_byte <= func.node.end_byte):
            func = func.outer
        return func

    def scope_at(self, file: str | PhpFile, node: Node) -> Func:
        """The function a node is in; the file's `top` when it is in none."""
        return self._scope_in(file if isinstance(file, PhpFile) else self.files[file], node)

    def _context(self, scope: Func, node: Node) -> Context:
        """Code outside every function is under the namespace block it is in, which `top.ctx` cannot say."""
        if scope.node.type != "program":
            return scope.ctx
        blocks = self.files[scope.file].blocks
        at = bisect_right(blocks, node.start_byte, key=lambda b: b[0])
        return blocks[at - 1][1] if at else scope.ctx

    def resolve_name(self, name: str, scope: Func, kind: str) -> str:
        """The full name, without a leading backslash, that `name` stands for. kind: "class", "function", "const".
        A function or constant that the namespace does not have is the global one. For `top`, the file's first
        namespace counts."""
        return self._full(name, scope, scope.ctx, kind)

    def _full(self, name: str, scope: Func, ctx: Context, kind: str) -> str:
        if kind == "class":
            if name.lower() in ("self", "static", "parent"):
                if scope.cls is None or scope.cls.kind == "trait":     # in a trait, the class that uses it
                    return name
                return (scope.cls.parent or name) if name.lower() == "parent" else scope.cls.name
            return self._class_name(name, ctx)
        if "\\" in name:
            return self._class_name(name, ctx)
        imported = ctx.functions.get(name.lower()) if kind == "function" else ctx.consts.get(name)
        if imported:
            return imported
        own = _join(ctx.namespace, name)
        defined = own.lower() in self.functions if kind == "function" else own in self._constants
        return own if ctx.namespace and defined else name

    def _named(self, tree: Tree, node: Node, scope: Func) -> Target:
        """A call of a function by its name."""
        written = _written(tree, node)
        lower = written.lower()
        if lower in _RESERVED:
            return Target("builtin", lower)
        ctx = self._context(scope, node)
        full = self._full(written, scope, ctx, "function")
        short = _short(full)
        if ("\\" not in written and "\\" not in full and lower not in ctx.functions and ctx.namespace
                and (ctx.namespace.lower() in self._hidden or short in self._doubtful_functions)):
            return Target("unresolved", short, why="the namespace may have its own")
        group = self.functions.get(full.lower())
        if group:
            func = group[0]
            if (len(group) == 1 and not func.conditional and not func.unread
                    and short not in self._doubtful_functions and _space(full) not in self._hidden
                    and not (func.guarded and self._may_exist(func))):
                return Target("project", func.name.lower(), func=func)
            return Target("unresolved", full.lower(), candidates=tuple(group), why="not one certain definition")
        if "\\" in full:
            return Target("unresolved", full.lower(), why="not defined in the project")
        if short in self._doubtful_functions:
            return Target("unresolved", short, why="defined where nothing was read")
        return Target("builtin", short)

    def _may_exist(self, func: Func) -> bool:
        """Whether PHP may already have a function of this name, so that a guarded definition never runs."""
        name = func.name.lower()
        if name in _BUILTINS or name.startswith(_BUILTIN_PREFIXES):
            return True
        return bool(func.ctx.namespace) and name in self.functions    # function_exists('name') asks for the global one

    def _type_of(self, tree: Tree, node: Node | None, scope: Func) -> _Type | None:
        node = _bare(node)
        if node is None:
            return None
        if node.type == "variable_name":
            if _variable(tree, node) != "this":
                return self._variable_type(scope, _variable(tree, node))
            if scope.cls is None or scope.static or scope.cls.kind == "trait" or self._rebound(scope):
                return None
            return _Type(scope.cls.name)
        if node.type in ("member_access_expression", "nullsafe_member_access_expression"):
            holder, name = _bare(node.child_by_field_name("object")), node.child_by_field_name("name")
            if _variable(tree, holder) != "this" or name is None or name.type != "name":
                return None
            if self._type_of(tree, holder, scope) is None:
                return None
            prop = self._prop(scope.cls, node_text(tree, name))
            if prop is not None and prop.type is None and prop.visibility == "private" and not prop.static \
                    and scope.cls.props.get(node_text(tree, name)) is prop:
                return self._written_type(scope.cls, node_text(tree, name))
            if prop is None or prop.static or prop.type is None or prop.type in _PRIMITIVES:
                return None
            return _Type(prop.type, injected=True)
        return self._made(tree, node, scope)

    def _prop(self, cls: Cls, name: str) -> Prop | None:
        """A declared property as the code of `cls` sees it."""
        seen, own = set(), True
        while cls is not None and cls not in seen:
            seen.add(cls)
            prop = cls.props.get(name)
            if prop is None:
                for trait in cls.traits:
                    found = self.cls(trait)
                    prop = prop or (found.props.get(name) if found else None)
            if prop is not None:
                return prop if own or prop.visibility != "private" else None
            cls, own = self.cls(cls.parent) if cls.parent else None, False
        return None

    def _written_type(self, cls: Cls, name: str) -> _Type | None:
        """The type of a private property without one, when all that the class writes to it is `new X` of one class."""
        found = self._written_props.get(cls)
        if found is None:
            found = self._written_props[cls] = self._follow_props(cls)
        return found.get(name)

    def _follow_props(self, cls: Cls) -> dict[str, _Type]:
        if cls.traits or cls.unread or cls.incomplete or self._rebinds or self._writes_private or any(f.unread for f in cls.methods.values()):
            return {}
        file = self.files[cls.file]
        tree = file.tree
        writes: dict[str, set] = {}     # None among the types: something else is written
        dynamic = False

        def member(node: Node | None) -> str | None:
            """The property that a write to this expression changes; "" when its name is computed."""
            while node is not None and node.type in ("subscript_expression", "by_ref"):
                node = node.named_children[0] if node.named_children else None
            node = _bare(node)
            if node is None or node.type not in _MEMBERS:
                return None
            name = node.child_by_field_name("name")
            return node_text(tree, name) if name is not None and name.type == "name" else ""

        def write(node: Node | None, kind: _Type | None = None) -> None:
            nonlocal dynamic
            name = member(node)
            if name == "":
                dynamic = True
            elif name is not None:
                direct = _bare(node).type in _MEMBERS
                writes.setdefault(name, set()).add(kind if direct else None)

        def spoil(node: Node) -> None:
            for part, _ in _preorder(node):
                if part.type in _MEMBERS:
                    write(part)

        def made(node: Node | None, at: Node) -> _Type | None:
            node = _bare(node)
            if node is None or node.type != "object_creation_expression":
                return None
            return self._new_type(tree, node, self._scope_in(file, at))

        for node, _ in _preorder(cls.node):
            kind = node.type
            if kind == "assignment_expression":
                left = node.child_by_field_name("left")
                if left is not None and left.type in ("list_literal", "array_creation_expression"):
                    spoil(left)
                else:
                    write(left, made(node.child_by_field_name("right"), node))
            elif kind == "augmented_assignment_expression":
                operator = node.child_by_field_name("operator")
                missing = operator is not None and operator.type == "??="
                write(node.child_by_field_name("left"),
                      made(node.child_by_field_name("right"), node) if missing else None)
            elif kind == "reference_assignment_expression":
                write(node.child_by_field_name("left"))
                write(node.child_by_field_name("right"))
            elif kind in ("update_expression", "unset_statement"):
                for child in node.named_children:
                    write(child)
            elif kind == "by_ref":
                spoil(node)
            elif kind == "foreach_statement":
                body = node.child_by_field_name("body")
                parts = [c for c in node.named_children if c.type != "comment"]
                parts = [p for p in parts if body is None or p.start_byte != body.start_byte]
                for part in parts[1:]:
                    spoil(part)
                if parts and _variable(tree, _bare(parts[0])) == "this" \
                        and any(n.type == "by_ref" for p in parts[1:] for n, _ in _preorder(p)):
                    dynamic = True
            elif kind in _INCLUDES or kind == "function_call_expression" \
                    and self._called(tree, node, self._scope_in(file, node)) == "eval":
                return {}       # code from elsewhere, with `$this`
            elif kind == "property_promotion_parameter":
                for name in _variables(tree, node.child_by_field_name("name")):
                    writes.setdefault(name, set()).add(None)
            elif kind in _FUNCTIONS and _child(node, "reference_modifier") is not None:
                spoil(node)     # what it returns can be written by the caller
            if kind in _CALLS:
                for value in self._taken_by_ref(tree, node, self._scope_in(file, node)):
                    write(value)
        if dynamic:
            return {}
        out = {}
        for name, prop in cls.props.items():
            kinds = writes.get(name, set())
            default = prop.default
            if len(kinds) == 1 and None not in kinds and (default is None or node_text(tree, default).lower() == "null"):
                out[name] = next(iter(kinds))
        return out

    def resolve_call(self, node: Node, scope: Func) -> Target:
        """What a call runs. `scope` is the function the call is in (see `scope_at`)."""
        tree = self.files[scope.file].tree
        arguments = node.child_by_field_name("arguments") or _child(node, "arguments")
        partial = arguments is not None and any(
            c.type == "variadic_placeholder" or c.type == "argument_placeholder"
            or c.type == "argument" and _child(c, "argument_placeholder") is not None
            for c in arguments.named_children)
        target = self._resolve(tree, node, scope)
        if tree.is_unread(node):
            candidates = (target.func,) if target.func else target.candidates
            return Target("unresolved", target.name, target.cls, candidates=candidates,
                          why="the call is in code that was not read", cut=target.cut)
        if partial:
            return Target("partial", target.name, target.cls, target.func, target.candidates, target.why, target.cut)
        return target

    def _resolve(self, tree: Tree, node: Node, scope: Func) -> Target:
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type in _NAMES:
                return self._named(tree, function, scope)
            function = _bare(function)
            if function is not None and function.type in ("variable_name", "anonymous_function", "arrow_function"):
                kind = self._type_of(tree, function, scope)
                if kind is not None and kind.closure is not None and not kind.closure.unread:
                    return Target("closure", "{closure}", func=kind.closure)
            return Target("unresolved", why="the function is computed")
        if node.type == "object_creation_expression":
            return self._construction(tree, node, scope)
        written = node.child_by_field_name("name")
        if written is None or written.type != "name":
            return Target("unresolved", why="the method name is computed")
        method = node_text(tree, written).lower()
        if node.type == "scoped_call_expression":
            return self._static_call(tree, node.child_by_field_name("scope"), method, scope)
        kind = self._type_of(tree, node.child_by_field_name("object"), scope)
        if kind is None or kind.cls is None:
            return self._by_name(method, "the class of the object is not known")
        return self._dispatch(kind, method, scope, instance=True)

    def _static_call(self, tree: Tree, holder: Node | None, method: str, scope: Func) -> Target:
        if holder is None:
            return Target("unresolved", method)
        if holder.type not in _NAMES and holder.type != "relative_scope":
            kind = self._type_of(tree, holder, scope)
            if kind is None or kind.cls is None:
                return self._by_name(method, "the class is computed")
            return self._dispatch(kind, method, scope)
        written = _written(tree, holder)
        lower = written.lower()
        if lower not in ("self", "static", "parent"):
            name = self._class_name(written, self._context(scope, holder))
            return self._dispatch(_Type(name, exact=True), method, scope)
        cls = scope.cls
        if cls is None or cls.kind == "trait" or self._rebound(scope):
            return self._by_name(method, f"{lower} is not one class here")
        if lower == "static":
            return self._dispatch(_Type(cls.name), method, scope)
        name = cls.name if lower == "self" else cls.parent
        if name is None:
            return Target("unresolved", method)
        if lower == "parent" and self.cls(name) is None:
            return Target("unresolved", method, name, why="the parent class was not read")
        return self._dispatch(_Type(name, exact=True), method, scope)

    def _construction(self, tree: Tree, node: Node, scope: Func) -> Target:
        kind = self._new_type(tree, node, scope)
        if kind is None:
            return Target("unresolved", "__construct", why="the class is computed")
        cls = self.cls(kind.cls)
        if cls is None:
            if self._external(kind.cls):
                return Target("builtin", "__construct", kind.cls)
            return Target("unresolved", "__construct", kind.cls, why="not one certain class")
        if not kind.exact and self._family(cls.name):
            return self._dispatch(kind, "__construct", scope)
        if self._find(cls, "__construct")[0] == "none" and not self._old_constructors(cls, True):
            return Target("builtin", "__construct", cls.name)
        return self._dispatch(_Type(cls.name, exact=True), "__construct", scope)

    # ---------------------------------------------------------------- includes

    def include_target(self, node: Node, file: str | PhpFile) -> str | None:
        """The project file that an include (or its argument) reads, or None when that is not certain."""
        file = file if isinstance(file, PhpFile) else self.files[file]
        if node.type in _INCLUDES:
            node = next((c for c in node.named_children if c.type != "comment"), None)
        if node is None or file.tree.is_unread(node):
            return None
        path = self._path(node, file)
        if not path or "://" in path or "\\" in path or "\0" in path[1:]:
            return None
        if path[0] == "\0":
            return self._anchored(path[1:])
        if path[0] == "/" or path[1:2] == ":":
            return None
        return self._relative(path, file.rel)

    def _path(self, node: Node, file: PhpFile) -> str | None:
        """The path an expression gives; one that starts at the project root begins with "\\0"."""
        pending: dict[str, None] = {}   # the constants being worked out; those left over have no value
        found = self._evaluate(node, file, pending)
        self._constant_values.update(pending)
        return found

    def _evaluate(self, node: Node, file: PhpFile, pending: dict) -> str | None:
        todo: list = [(node, file)]
        done: list[str] = []
        for _ in range(20_000):
            if not todo:
                return done[0] if len(done) == 1 else None
            node, file = todo.pop()
            if node == "constant":
                self._constant_values[file] = done[-1]      # for this step, the name
                del pending[file]
                continue
            if node == ".":
                right, left = done.pop(), done.pop()
                if right.startswith("\0") and left or len(left) + len(right) > 4000:
                    return None
                done.append(left + right)
                continue
            if node == "dirname":
                value = done.pop()
                parts = value.rstrip("/").split("/")
                levels = file        # for this step, the number of levels
                if parts[0] != "\0" or len(parts) <= levels:
                    return None
                done.append("/".join(parts[:-levels]))
                continue
            tree = file.tree
            node = _bare(node)
            if node is None:
                return None
            here = file.rel.rpartition("/")[0]
            if node.type in ("string", "encapsed_string"):
                value = _literal(tree, node)
                if value is None or "\0" in value:
                    return None
                done.append(value)
            elif node.type == "binary_expression":
                operator = node.child_by_field_name("operator")
                if operator is None or operator.type != ".":
                    return None
                todo += [(".", None), (node.child_by_field_name("right"), file),
                         (node.child_by_field_name("left"), file)]
            elif node.type == "function_call_expression":
                function = node.child_by_field_name("function")
                args = [_value(a) for a in _arguments(node) if a.type == "argument"]
                if (function is None or function.type not in _NAMES or not 1 <= len(args) <= 2
                        or _written(tree, function).lstrip("\\").lower() != "dirname"
                        or "dirname" in self._doubtful_functions
                        or _join(self._context(self.scope_at(file, node), node).namespace,
                                 "dirname").lower() in self.functions):
                    return None
                levels = 1
                if len(args) == 2:
                    text = node_text(tree, args[1])
                    if args[1].type != "integer" or not text.isdigit() or not 0 < int(text) < 100:
                        return None
                    levels = int(text)
                todo += [("dirname", levels), (args[0], file)]
            elif node.type in _NAMES:
                written = _written(tree, node)
                if written == "__DIR__":
                    done.append(f"\0/{here}" if here else "\0")
                elif written == "__FILE__":
                    done.append(f"\0/{file.rel}")
                elif written == "DIRECTORY_SEPARATOR":
                    done.append("/")
                else:
                    ctx = self._context(self.scope_at(file, node), node)
                    name = written.lstrip("\\")
                    found = self._constants.get(name, [])
                    if (self._dynamic_define or len(found) != 1 or found[0][0] is None or name in ctx.consts
                            or name in self._doubtful_consts
                            or ctx.namespace and _join(ctx.namespace, name) in self._constants):
                        return None
                    value, rel = found[0]
                    if name in self._constant_values:
                        known = self._constant_values[name]
                        if known is None:
                            return None
                        done.append(known)
                        continue
                    if name in pending or self.files[rel].tree.is_unread(value):
                        return None
                    pending[name] = None
                    todo += [("constant", name), (value, self.files[rel])]
            else:
                return None
        return None

    def _anchored(self, path: str) -> str | None:
        if path and not path.startswith("/"):
            return None
        parts: list[str] = []
        for part in path.split("/"):
            if part == "..":
                if not parts or "/".join(parts) not in self._folders:
                    return None
                parts.pop()
            elif part not in ("", "."):
                parts.append(part)
        found = "/".join(parts)
        return found if found in self._targets and not path.endswith("/") else None

    def _relative(self, path: str, includer: str) -> str | None:
        """PHP looks in include_path, the folder of the script that was asked for, then the file's own folder."""
        parts = [p for p in path.split("/") if p not in ("", ".")]
        ups = 0
        while ups < len(parts) and parts[ups] == "..":
            ups += 1
        parts = parts[ups:]
        if not parts or ".." in parts or path.endswith("/"):
            return None
        rest = "/".join(parts)
        same = [r for r in self._suffixes.get(parts[-1], ()) if r == rest or r.endswith("/" + rest)]
        if len(same) != 1 or same[0] not in self._targets:
            return None
        folders = includer.split("/")[:-1]
        if self._include_path and not ups and not path.startswith("./"):
            return None     # include_path is searched first, and its folders may be outside the project
        for depth in range(len(folders), -1, -1):
            start = folders[:depth]
            if ups <= len(start) and "/".join(start[:len(start) - ups] + parts) == same[0]:
                return same[0]
        return None


_SETS_INCLUDE_PATH = re.compile(rb"(?<!get_)include_path", re.I)
_WRITES_PRIVATE = re.compile(rb"unserialize|\bReflection[A-Z]\w*", re.I)
# `Closure::bind` written as a callable, or called through reflection
_BINDS_BY_TEXT = re.compile(
    rb"""["']\\{0,2}Closure::bind["']|(?:\bClosure::class|["']\\{0,2}Closure["'])\s*,\s*["']bind["']"""
    rb"""|\bReflection[A-Z]\w*\s*\(\s*["']?\\{0,2}Closure\b""", re.I)
# `[$f, 'bindTo']`, where the project has no method of that name
_BINDS_TO = re.compile(rb"""\[\s*\$(?!this\b)\w+\s*,\s*["']bindTo["']\s*\]""", re.I)
# `$f->$m()` and `[$f, 'call']` rebind when `$f` holds a closure; here, when the file gives it one
_BY_NAME_ON = re.compile(rb"""(\$\w+)\s*->\s*[${]|\[\s*(\$\w+)\s*,\s*["']call["']""", re.I)
_CLOSURE_VARIABLE = re.compile(rb"""(\$\w+)\s*=\s*(?:static\s+)?(?:function|fn)\b|\bClosure\s+(\$\w+)""", re.I)

_LAST: list = []        # the root object of the last project, and the project


def build(root: Path) -> Project:
    """The model of the PHP below `root`. Asking again with the same object gives the same model."""
    if _LAST and _LAST[0] is root:
        return _LAST[1]
    _LAST.clear()
    project = Project(root)
    project._read_all()
    _LAST.extend((root, project))
    return project
