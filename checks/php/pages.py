"""Which PHP files of a project are pages that a browser reaches, and which are only included or only define things
(design: "Routes", plain pages)."""
from __future__ import annotations

import re
from typing import NamedTuple

from checks.php.parse import _preorder, node_text
from checks.php.project import (_CLASSES, _INCLUDES, _NAMES, _RESERVED, PhpFile,
                                Project, _bare, _short, _written)

WEB_ROOTS = ("public", "web", "htdocs", "public_html", "www")
_EXTENSIONS = re.compile(r"\.(?:php[3-8]?|phtml)$", re.I)
_REQUEST = frozenset({"_GET", "_POST", "_REQUEST", "_FILES", "HTTP_GET_VARS", "HTTP_POST_VARS"})
_GLOBALS_READ = _REQUEST | {"_COOKIE", "_SERVER", "_SESSION", "_ENV"}
_PRINTS = frozenset({"printf", "vprintf", "print_r", "var_dump", "readfile", "fpassthru", "phpinfo"})
# boots Laravel or Symfony: the routes are the framework's, the file is no page
_FRONT = re.compile(rb"bootstrap/app\.php|autoload_runtime\.php|Illuminate\\(?:Contracts\\)?(?:Http|Foundation)"
                    rb"|Symfony\\Component\\HttpKernel|\bApp\\Kernel\b|\bnew\s+\\?AppKernel\b")
# the same, as the file of an include and as a name in the code
_BOOT_FILE = re.compile(r"bootstrap/app\.php|autoload_runtime\.php")
_BOOT_NAME = re.compile(r"Illuminate\\(?:Contracts\\)?(?:Http|Foundation)|Symfony\\Component\\HttpKernel"
                        r"|\bApp\\Kernel\b")
# reads what the client sent, wherever in the file it stands
_ASKS = re.compile(rb"\$(?:_GET|_POST|_REQUEST|_FILES|_COOKIE|_SERVER|HTTP_GET_VARS|HTTP_POST_VARS"
                   rb"|HTTP_RAW_POST_DATA)\b"
                   rb"|php://(?:input|stdin)"
                   rb"|(?i:\b(?:filter_input(?:_array)?|filter_has_var|getallheaders|apache_request_headers)\s*\()")
_FRONT_FILES = frozenset({"index.php", "app.php"})
_SETTINGS = frozenset({"getenv", "dirname", "define", "array"})
# functions that only compute, which a `define` of settings may call
_COMPUTES = _SETTINGS | frozenset({"realpath", "rtrim", "trim", "ltrim", "str_replace", "basename", "strtolower",
                                   "sprintf", "explode", "intval", "constant", "defined"})
# the framework's own functions in files of settings; one that is not here may do anything
_OF_SETTINGS = _COMPUTES | frozenset({"env", "base_path", "app_path", "config_path", "database_path", "public_path",
                                      "resource_path", "storage_path", "lang_path"})
_DEFINITIONS = frozenset({"function_definition", "namespace_use_declaration", "const_declaration", "comment",
                          "php_tag", "empty_statement", "declare_statement", *_CLASSES})
# what a value that is known without running anything is made of
_CONSTANT = frozenset({"integer", "float", "boolean", "null", "string", "string_content", "escape_sequence",
                       "encapsed_string", "nowdoc", "nowdoc_body", "nowdoc_string", "heredoc_start", "heredoc_end",
                       "name", "qualified_name", "namespace_name", "relative_name", "array_creation_expression",
                       "array_element_initializer", "parenthesized_expression", "unary_op_expression",
                       "binary_expression", "comment"})
# what else a returned array of settings may be made of
_WORKED_OUT = frozenset({"arguments", "argument", "class_constant_access_expression", "cast_expression", "cast_type",
                         "conditional_expression"})


class Page(NamedTuple):
    file: str           # from the project root
    path: str           # the address, from the web root when the file is below one
    methods: tuple


_DEPTH = ""         # no file has this name: how many includes deep the question is


def pages(project: Project) -> list[Page]:
    return _pages(project)[0]


def not_served(project: Project) -> dict[str, list[str]]:
    """The front file of a Laravel or Symfony application -> the pages outside its web root that look like settings or
    definitions. They stay in the list; only their findings about the login are put together. Empty when the pages could
    not be found: then every file has a finding of its own."""
    known = getattr(project, "_page_files", None)
    return known[1] if known else {}


def _served(project: Project, boots: list[str]) -> dict[str, str]:
    """The folder of each application of a framework -> the file in its web root that boots the framework."""
    out: dict[str, str] = {}
    for rel in boots:
        parts = rel.split("/")
        if len(parts) > 1 and parts[-2].lower() in WEB_ROOTS and parts[-1].lower() in _FRONT_FILES:
            app = "".join(p + "/" for p in parts[:-2])
            if not any(app + name in boots for name in _FRONT_FILES):   # else the project folder may be served
                out[app] = rel
    return out


def _pages(project: Project) -> tuple[list[Page], dict[str, list[str]]]:
    known = getattr(project, "_page_files", None)
    if known is None:
        known = project._page_files = _find(project)
    return known


def _find(project: Project) -> tuple[list[Page], dict[str, list[str]]]:
    included = _included(project)
    boots = framework_files(project)
    served = _served(project, boots)
    booting = set(boots)
    hidden: dict[str, list[str]] = {}
    known: dict = {}        # a file -> whether it only defines things
    facts: dict = {}
    out = []
    for rel, file in sorted(project.files.items()):
        if not _EXTENSIONS.search(rel) or rel.lower().endswith(".blade.php"):
            continue
        text = file.tree.text
        if text.startswith(b"#!") or rel in booting:
            continue
        parts = rel.split("/")
        root = next((i for i, part in enumerate(parts[:-1]) if part.lower() in WEB_ROOTS), None)
        # below a web root an include is something done, whatever it reads
        read, prints, defines = _top(project, file, known if root is None else None)
        if defines or root is None and rel in included and not read & _REQUEST:
            continue
        app = max((a for a in served if rel.startswith(a)), key=len, default=None)
        # what the server hands out is not known, so the file stays a page
        if app is not None and root is None and not _another(project, app, parts) \
                and _harmless(project, file, facts):
            hidden.setdefault(served[app], []).append(rel)
        address = "/" + "/".join(parts if root is None else parts[root + 1:])
        methods = ("GET", "POST") if re.search(rb"\$(?:_POST|_REQUEST|_FILES|HTTP_POST_VARS)\b", text) else ("GET",)
        out.append(Page(rel, address, methods))
    return out, hidden


def _another(project: Project, app: str, parts: list[str]) -> bool:
    """Whether a folder between an application and a file has a start page, so is something of its own."""
    start = app.count("/")
    return any("/".join(parts[:i]) + "/index.php" in project.files for i in range(start + 1, len(parts)))


def _harmless(project: Project, file: PhpFile, facts: dict) -> bool:
    """Whether a file only says what things are and returns settings or a class, so asking for it can do nothing."""
    tree = file.tree
    if tree.unread or b"|>" in tree.text or _ASKS.search(tree.text):    # `|>` calls what stands behind it (PHP 8.5)
        return False
    returned = 0
    for node in _statements(tree):
        if node.type == "const_declaration" and _constants(tree, node):
            continue
        if node.type != "return_statement" or returned or not _inside(node):
            return False
        returned += 1
        value = _bare(_inside(node)[0])
        if value is None or not (_only_a_class(file, value) or value.type == "array_creation_expression"
                                 and _runs_nothing(project, file, value, facts)):
            return False
    return returned == 1


def _runs_nothing(project: Project, file: PhpFile, value, facts: dict) -> bool:
    """Whether working out a value calls only what computes, or what is not there without a framework."""
    tree = file.tree
    skip = 0
    for part, _ in _preorder(value):
        if part.start_byte < skip or not part.is_named:
            continue
        if part.type in ("anonymous_function", "arrow_function"):
            skip = part.end_byte
        elif part.type == "function_call_expression":
            function = part.child_by_field_name("function")
            if function is None or function.type not in _NAMES:
                return False
            name = _written(tree, function).lstrip("\\").lower()
            if "\\" in name or name in _RESERVED or not _real(project, file, part, name, facts):
                return False
            if name not in _OF_SETTINGS:
                return False
        elif part.type not in _CONSTANT and part.type not in _WORKED_OUT:
            return False
    return True


def _real(project: Project, file: PhpFile, call, name: str, facts: dict) -> bool:
    """Whether a call of a name cannot mean a function of the project, or one imported under that name."""
    if "functions" not in facts:
        facts["functions"] = {_short(f) for f in project.functions} | project._doubtful_functions
    if name in facts["functions"]:
        return False
    written = _written(file.tree, call.child_by_field_name("function"))
    return written.startswith("\\") or name not in project._context(project.scope_at(file, call), call).functions


def framework_files(project: Project) -> list[str]:
    """The files that boot Laravel or Symfony, which are not judged as pages."""
    return [rel for rel, file in sorted(project.files.items()) if _EXTENSIONS.search(rel) and _boots(file)]


def _boots(file: PhpFile) -> bool:
    """Whether the code itself boots the framework: what a comment or a text only names counts for nothing."""
    tree = file.tree
    if not _FRONT.search(tree.text):
        return False
    included = 0        # where the include that is being looked at ends
    for node, _ in _preorder(tree.root):
        if node.type in _INCLUDES:
            included = max(included, node.end_byte)
        elif node.type == "string_content" and node.start_byte < included:
            if _BOOT_FILE.search(node_text(tree, node)):
                return True
        elif node.type in ("qualified_name", "namespace_name"):
            if _BOOT_NAME.search(node_text(tree, node)):
                return True
        elif node.type == "object_creation_expression":
            made = next((c for c in node.named_children if c.type in _NAMES), None)
            if made is not None and _short(_written(tree, made)) == "appkernel":
                return True
    return False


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


def _statements(tree):
    """The statements of the top level that may do something: not the definitions, and not the `<?php` around them."""
    todo = list(reversed(tree.root.children))
    while todo:
        node = todo.pop()
        kind = node.type
        if not node.is_named or kind in _DEFINITIONS and kind not in ("const_declaration", "declare_statement",
                                                                      "php_tag"):
            continue
        if kind == "php_tag" and node_text(tree, node) != "<?=" \
                or kind == "text" and not node_text(tree, node).strip("\ufeff \t\r\n") \
                or kind == "declare_statement" \
                and all(c.type in ("declare_directive", "comment") for c in node.named_children):
            continue
        if kind in ("text_interpolation", "compound_statement"):
            todo += reversed(node.children)
        elif kind == "namespace_definition":
            body = node.child_by_field_name("body")
            todo += reversed(body.children) if body is not None else []
        else:
            yield node


def _constants(tree, node) -> bool:
    return all(_constant(tree, _inside(e)[-1]) for e in _inside(node) if e.type == "const_element")


def _inside(node) -> list:
    return [c for c in node.named_children if c.type != "comment"]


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


def _only_a_class(file: PhpFile, node) -> bool:
    """`return new class extends Migration {...};` with nothing that runs when it is made."""
    tree = file.tree
    if node.type != "object_creation_expression":
        return False
    made = _inside(node)
    if len(made) != 1 or made[0].type != "anonymous_class":
        return False
    parent = False
    for part, _ in _preorder(made[0]):
        if part.type == "arguments" and part.parent == made[0] and _inside(part) or part.type == "use_declaration":
            return False
        if part.type == "method_declaration":
            name = part.child_by_field_name("name")
            if name is not None and node_text(tree, name).lower() in ("__construct", "__destruct"):
                return False
        parent = parent or part.type == "base_clause"
    # a parent of this file could have a constructor, under its name or another
    return not parent or not any(part.type == "class_declaration" for part, _ in _preorder(tree.root))
