"""Which PHP files of a project are pages that a browser reaches, and which are only included or only define things
(design: "Routes", plain pages)."""
from __future__ import annotations

import re
from typing import NamedTuple

from checks.php.parse import _preorder, node_text
from checks.php.project import _CLASSES, _INCLUDES, PhpFile, Project, _arguments, _bare, _literal, _value

WEB_ROOTS = ("public", "web", "htdocs", "public_html", "www")
_EXTENSIONS = re.compile(r"\.(?:php[3-8]?|phtml)$", re.I)
_REQUEST = frozenset({"_GET", "_POST", "_REQUEST", "_FILES", "HTTP_GET_VARS", "HTTP_POST_VARS"})
_GLOBALS_READ = _REQUEST | {"_COOKIE", "_SERVER", "_SESSION", "_ENV"}
_PRINTS = frozenset({"printf", "vprintf", "print_r", "var_dump", "readfile", "fpassthru", "phpinfo"})
# boots Laravel or Symfony: the routes are the framework's, the file is no page
_FRONT = re.compile(rb"bootstrap/app\.php|autoload_runtime\.php|Illuminate\\(?:Contracts\\)?(?:Http|Foundation)"
                    rb"|Symfony\\Component\\HttpKernel|\bApp\\Kernel\b|\bnew\s+\\?AppKernel\b")
_FRONT_FILES = frozenset({"index.php", "app.php"})
_SETTINGS = frozenset({"getenv", "dirname", "define", "array"})
# functions that only compute, which a `define` of settings may call
_COMPUTES = _SETTINGS | frozenset({"realpath", "rtrim", "trim", "ltrim", "str_replace", "basename", "strtolower",
                                   "sprintf", "explode", "intval", "constant", "defined"})
_DEFINITIONS = frozenset({"function_definition", "namespace_use_declaration", "const_declaration", "comment",
                          "php_tag", "empty_statement", "declare_statement", *_CLASSES})


# constants that PHP has by itself: a guard that asks for one stops no one
_OF_PHP = re.compile(r"(?:PHP|E|M|INI|PREG|JSON|SORT|LC|FILTER|INPUT|ENT|PATHINFO|UPLOAD_ERR|SEEK|DATE|CURL|OPENSSL"
                     r"|MYSQLI?|SQL)_.*|true|false|null|DIRECTORY_SEPARATOR|PATH_SEPARATOR|SID|__.*", re.I)
# what a value that is known without running anything is made of
_CONSTANT = frozenset({"integer", "float", "boolean", "null", "string", "string_content", "escape_sequence",
                       "encapsed_string", "nowdoc", "nowdoc_body", "nowdoc_string", "heredoc_start", "heredoc_end",
                       "name", "qualified_name", "namespace_name", "relative_name", "array_creation_expression",
                       "array_element_initializer", "parenthesized_expression", "unary_op_expression",
                       "binary_expression", "comment"})


class Page(NamedTuple):
    file: str           # from the project root
    path: str           # the address, from the web root when the file is below one
    methods: tuple


_DEPTH = ""         # no file has this name: how many includes deep the question is
_OWN = "?"          # nor this one: whether the project has a `defined` of its own


def pages(project: Project) -> list[Page]:
    return _pages(project)[0]


def not_served(project: Project) -> list[str]:
    """The files that would be pages, but that lie in a Laravel or Symfony application outside its web root."""
    return _pages(project)[1]


def _served(project: Project) -> dict[str, str]:
    """The folder of each application of a framework -> its web root, where the file that boots the framework is."""
    out: dict[str, str] = {}
    for rel in framework_files(project):
        parts = rel.split("/")
        if len(parts) > 1 and parts[-2].lower() in WEB_ROOTS and parts[-1].lower() in _FRONT_FILES:
            out["".join(p + "/" for p in parts[:-2])] = "/".join(parts[:-1]) + "/"
    return out


def _pages(project: Project) -> tuple[list[Page], list[str]]:
    known = getattr(project, "_page_files", None)
    if known is None:
        known = project._page_files = _find(project)
    return known


def _find(project: Project) -> tuple[list[Page], list[str]]:
    included = _included(project)
    served = _served(project)
    hidden = []
    known: dict = {}        # a file -> whether it only defines things
    out = []
    for rel, file in sorted(project.files.items()):
        if not _EXTENSIONS.search(rel) or rel.lower().endswith(".blade.php"):
            continue
        text = file.tree.text
        if text.startswith(b"#!") or _FRONT.search(text):
            continue
        parts = rel.split("/")
        root = next((i for i, part in enumerate(parts[:-1]) if part.lower() in WEB_ROOTS), None)
        # below a web root an include is something done, whatever it reads
        read, prints, defines = _top(project, file, known if root is None else None)
        if defines or root is None and rel in included and not read & _REQUEST:
            continue
        app = max((a for a in served if rel.startswith(a)), key=len, default=None)
        # one that reads the request itself was written to be opened, wherever it lies
        if app is not None and not rel.startswith(served[app]) and root is None and not read & _REQUEST:
            hidden.append(rel)
            continue
        address = "/" + "/".join(parts if root is None else parts[root + 1:])
        methods = ("GET", "POST") if re.search(rb"\$(?:_POST|_REQUEST|_FILES|HTTP_POST_VARS)\b", text) else ("GET",)
        out.append(Page(rel, address, methods))
    return out, hidden


def framework_files(project: Project) -> list[str]:
    """The files that boot Laravel or Symfony, which are not judged as pages."""
    return [rel for rel, file in sorted(project.files.items())
            if _EXTENSIONS.search(rel) and _FRONT.search(file.tree.text)]


def _included(project: Project) -> set[str]:
    """The files that some include certainly reads."""
    out = set()
    for file in project.files.values():
        lower = file.tree.text.lower()
        if b"include" not in lower and b"require" not in lower:
            continue
        for node, _ in _preorder(file.tree.root):
            if node.type in _INCLUDES:
                target = project.include_target(node, file)
                if target is not None and target != file.rel:
                    out.add(target)
    return out


def _top(project: Project, file: PhpFile, known: dict | None) -> tuple[set, bool, bool]:
    """(the superglobals the code outside every function reads, whether it prints, whether it only defines things)."""
    tree = file.tree
    read: set = set()
    prints, defines = False, True
    declares = False        # a function or class of its own
    includes: list = []     # its `require` statements
    skip = 0
    path: list = []         # the node and all around it; asking the tree for a parent is slow in wide code
    for node, depth in _preorder(tree.root):
        del path[depth:]
        path.append(node)
        if node.start_byte < skip or not node.is_named:
            continue
        kind = node.type
        if kind in _DEFINITIONS and kind != "declare_statement" or kind in ("anonymous_function", "arrow_function"):
            declares = declares or kind == "function_definition" or kind in _CLASSES
            skip = node.end_byte
            continue
        if kind == "variable_name":
            name = node_text(tree, node)[1:]
            if name in _GLOBALS_READ:
                read.add(name)
        elif kind in ("echo_statement", "print_intrinsic") or kind == "php_tag" and node_text(tree, node) == "<?=" \
                or kind == "text" and node_text(tree, node).strip("﻿ \t\r\n"):
            prints = True
        elif kind == "function_call_expression":
            function = node.child_by_field_name("function")
            name = node_text(tree, function).lstrip("\\").lower() if function is not None else ""
            prints = prints or name in _PRINTS
        if defines and depth and path[-2].type in ("program", "compound_statement") \
                and not _only_defines(tree, node):
            inner = node.named_children[0] if node.type == "expression_statement" and node.named_children else None
            if inner is not None and inner.type in _INCLUDES:
                includes.append(inner)
            else:
                defines = False
    defines = defines and not read and not prints
    if defines and includes and not declares:
        defines = known is not None and all(_library(project, file, node, known) for node in includes)
    return read, prints, defines


def _library(project: Project, file: PhpFile, node, known: dict) -> bool:
    """Whether what an include reads only defines things, so reading it does nothing."""
    if "vendor" in node_text(file.tree, node).replace("\\", "/").split("/"):
        return True
    target = project.include_target(node, file)
    if target not in project.files:
        return False
    if target not in known:
        depth = known.get(_DEPTH, 0)
        if len(known) > 2000 or depth >= 50:
            return False
        known[target] = True        # files that include each other
        known[_DEPTH] = depth + 1
        known[target] = _top(project, project.files[target], known)[2]
        known[_DEPTH] = depth
    return known[target]


def _only_defines(tree, node) -> bool:
    """Whether a statement of the top level only says what something is."""
    kind = node.type
    if kind in _DEFINITIONS or kind in ("namespace_definition", "compound_statement", "text_interpolation"):
        return True
    inner = node.named_children[0] if node.named_children else None
    if kind == "text":
        return not node_text(tree, node).strip("﻿ \t\r\n")
    if kind == "return_statement":
        # `return ['key' => getenv('KEY')];` is a file of settings
        return inner is None or not _calls(inner, _SETTINGS, tree)
    if kind != "expression_statement" or inner is None:
        return False
    if inner.type == "function_call_expression":
        function = inner.child_by_field_name("function")
        return function is not None and node_text(tree, function).lstrip("\\").lower() == "define" \
            and not _calls(inner.child_by_field_name("arguments"), _COMPUTES, tree)
    return inner.type == "assignment_expression" and not _calls(inner)


def _calls(node, harmless=frozenset(), tree=None) -> bool:
    for part, _ in _preorder(node):
        if part.type.endswith("call_expression"):
            function = part.child_by_field_name("function")
            if tree is None or function is None or node_text(tree, function).lower() not in harmless:
                return True
        elif part.type in ("object_creation_expression", "shell_command_expression") or part.type in _INCLUDES:
            return True
    return False


def inert(project: Project, file: PhpFile, known: dict, depth: int = 0) -> bool:
    """Whether opening a file directly certainly does nothing: every statement up to the end, or up to where it leaves,
    only says what something is."""
    if file.rel not in known:
        known[file.rel] = False     # files that include each other
        known[file.rel] = depth <= 8 and not file.tree.unread and _does_nothing(project, file, known, depth)
    return known[file.rel]


def _does_nothing(project: Project, file: PhpFile, known: dict, depth: int) -> bool:
    tree = file.tree
    included = False        # what was read before may have defined the constant, or the parent of a class
    todo = list(reversed(tree.root.children))
    while todo:
        node = todo.pop()
        kind = node.type
        if not node.is_named or kind in _DEFINITIONS and kind not in ("const_declaration", "declare_statement") \
                and kind != "php_tag":
            continue
        if kind == "php_tag":
            if node_text(tree, node) == "<?=":
                return False
        elif kind == "text":
            if node_text(tree, node).strip("\ufeff \t\r\n"):
                return False
        elif kind in ("text_interpolation", "compound_statement"):
            todo += reversed(node.children)
        elif kind == "namespace_definition":
            body = node.child_by_field_name("body")
            todo += reversed(body.children) if body is not None else []
        elif kind == "declare_statement":
            if any(c.type not in ("declare_directive", "comment") for c in node.named_children):
                return False
        elif kind == "const_declaration":
            if not all(_constant(tree, _inside(e)[-1]) for e in _inside(node) if e.type == "const_element"):
                return False
        elif kind == "if_statement":
            # `if (!defined('APP')) exit;`: what follows never runs for who asks for this file
            return not included and _guard(project, file, node, known)
        elif kind == "return_statement":
            value = _bare(_inside(node)[0]) if _inside(node) else None
            return value is None or _constant(tree, value) or not included and _only_a_class(file, value)
        elif kind == "expression_statement" and _inside(node):
            inner = _bare(_inside(node)[0])
            if inner is None:
                return False
            if inner.type in _INCLUDES:
                target = project.include_target(inner, file)
                if target not in project.files or not inert(project, project.files[target], known, depth + 1):
                    return False
                included = True
            elif inner.type == "binary_expression" and _operator(tree, inner) in ("||", "or"):
                left = inner.child_by_field_name("left")
                right = inner.child_by_field_name("right")
                return not included and _defined(project, file, left, known) and _leaves(tree, right)
            elif not _defines(tree, inner):
                return False
        else:
            return False
    return True


def _inside(node) -> list:
    return [c for c in node.named_children if c.type != "comment"]


def _operator(tree, node) -> str:
    found = node.child_by_field_name("operator")
    return node_text(tree, found).lower() if found is not None else ""


def _constant(tree, node) -> bool:
    skip = 0
    for part, _ in _preorder(node):
        if part.start_byte < skip or not part.is_named:
            continue
        if part.type == "class_constant_access_expression" and node_text(tree, part).lower().endswith("::class"):
            skip = part.end_byte        # the name of a class, which loads nothing
        elif part.type not in _CONSTANT:
            return False
    return True


def _defines(tree, node) -> bool:
    """`define('NAME', 'a constant')`."""
    if node.type != "function_call_expression":
        return False
    function = node.child_by_field_name("function")
    if function is None or node_text(tree, function).lstrip("\\").lower() != "define":
        return False
    values = [_value(a) for a in _arguments(node) if a.type == "argument"]
    return len(values) == 2 and _literal(tree, values[0]) is not None and _constant(tree, values[1])


def _defined(project: Project, file: PhpFile, node, known: dict) -> bool:
    """`defined('APP')`, of a constant that neither PHP nor this file defines."""
    node = _bare(node)
    tree = file.tree
    if node is None or node.type != "function_call_expression":
        return False
    function = node.child_by_field_name("function")
    if function is None or node_text(tree, function).lstrip("\\").lower() != "defined":
        return False
    values = [_value(a) for a in _arguments(node) if a.type == "argument"]
    name = _literal(tree, values[0]) if len(values) == 1 else None
    if not name or _OF_PHP.fullmatch(name.lstrip("\\")):
        return False
    short = re.escape(name.rpartition("\\")[2].encode())
    if re.search(rb"\bdefine\s*\(\s*['\"]\\*" + short + rb"['\"]", tree.text) \
            or re.search(rb"\bconst\b", tree.text) and re.search(rb"\b" + short + rb"\s*=(?!=)", tree.text):
        return False
    if _OWN not in known:       # in a namespace, a function of the project could be meant
        known[_OWN] = any(b"function defined" in f.tree.text.lower() for f in project.files.values())
    return not known[_OWN]


def _leaves(tree, node) -> bool:
    """`die`, `exit('words')`, and nothing that has something to work out."""
    node = _bare(node)
    if node is None:
        return False
    if node.type == "name":
        return node_text(tree, node).lower() in ("die", "exit")
    if node.type == "exit_statement":
        return all(_constant(tree, c) for c in _inside(node))
    if node.type != "function_call_expression":
        return False
    function = node.child_by_field_name("function")
    return function is not None and node_text(tree, function).lower() in ("die", "exit") \
        and all(_constant(tree, _value(a)) for a in _arguments(node) if a.type == "argument")


def _guard(project: Project, file: PhpFile, node, known: dict) -> bool:
    """`if (!defined('APP')) exit;`, with nothing else in the branch and no other branch."""
    tree = file.tree
    condition = _bare(node.child_by_field_name("condition"))
    body = node.child_by_field_name("body")
    if node.children_by_field_name("alternative") or body is None or condition is None \
            or condition.type != "unary_op_expression" or condition.children[0].type != "!" \
            or not _defined(project, file, condition.named_children[-1], known):
        return False
    if body.type in ("compound_statement", "colon_block"):
        inside = _inside(body)
        if len(inside) != 1:
            return False
        body = inside[0]
    if body.type == "return_statement":
        return all(_constant(tree, c) for c in _inside(body))
    if body.type == "expression_statement" and _inside(body):
        return _leaves(tree, _inside(body)[0])
    return _leaves(tree, body)


def _only_a_class(file: PhpFile, node) -> bool:
    """`return new class extends Migration {...};` with nothing that runs when it is made."""
    tree = file.tree
    if node.type != "object_creation_expression":
        return False
    made = _inside(node)
    if len(made) != 1 or made[0].type != "anonymous_class":
        return False
    declared = {name.lower() for name in re.findall(rb"\b[Cc][Ll][Aa][Ss][Ss]\s+(\w+)", tree.text)}
    for part, _ in _preorder(made[0]):
        if part.type == "arguments" and part.parent == made[0] and _inside(part) or part.type == "use_declaration":
            return False
        if part.type == "method_declaration":
            name = part.child_by_field_name("name")
            if name is not None and node_text(tree, name).lower() in ("__construct", "__destruct"):
                return False
        if part.type in ("base_clause", "class_interface_clause"):
            # a parent of this file could have a constructor
            if any(node_text(tree, c).rpartition("\\")[2].lower().encode() in declared for c in _inside(part)):
                return False
    return True
