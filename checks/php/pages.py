"""Which PHP files of a project are pages that a browser reaches, and which are only included or only define things
(design: "Routes", plain pages)."""
from __future__ import annotations

import re
from typing import NamedTuple

from checks.php.parse import _preorder, node_text
from checks.php.project import _CLASSES, _INCLUDES, PhpFile, Project

WEB_ROOTS = ("public", "web", "htdocs", "public_html", "www")
_EXTENSIONS = re.compile(r"\.(?:php[3-8]?|phtml)$", re.I)
_REQUEST = frozenset({"_GET", "_POST", "_REQUEST", "_FILES", "HTTP_GET_VARS", "HTTP_POST_VARS"})
_GLOBALS_READ = _REQUEST | {"_COOKIE", "_SERVER", "_SESSION", "_ENV"}
_PRINTS = frozenset({"printf", "vprintf", "print_r", "var_dump", "readfile", "fpassthru", "phpinfo"})
# boots Laravel or Symfony: the routes are the framework's, the file is no page
_FRONT = re.compile(rb"bootstrap/app\.php|autoload_runtime\.php|Illuminate\\(?:Contracts\\)?(?:Http|Foundation)"
                    rb"|Symfony\\Component\\HttpKernel|\bApp\\Kernel\b|\bnew\s+\\?AppKernel\b")
_DEFINITIONS = frozenset({"function_definition", "namespace_use_declaration", "const_declaration", "comment",
                          "php_tag", "empty_statement", "declare_statement", *_CLASSES})


class Page(NamedTuple):
    file: str           # from the project root
    path: str           # the address, from the web root when the file is below one
    methods: tuple


def pages(project: Project) -> list[Page]:
    included = _included(project)
    out = []
    for rel, file in sorted(project.files.items()):
        if not _EXTENSIONS.search(rel) or rel.lower().endswith(".blade.php"):
            continue
        text = file.tree.text
        if text.startswith(b"#!") or _FRONT.search(text):
            continue
        parts = rel.split("/")
        root = next((i for i, part in enumerate(parts[:-1]) if part.lower() in WEB_ROOTS), None)
        read, prints, defines = _top(file)
        if defines:
            continue
        if root is None:
            if not (read or prints) or rel in included and not read & _REQUEST:
                continue
        address = "/" + "/".join(parts if root is None else parts[root + 1:])
        methods = ("GET", "POST") if re.search(rb"\$(?:_POST|_REQUEST|_FILES|HTTP_POST_VARS)\b", text) else ("GET",)
        out.append(Page(rel, address, methods))
    return out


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


def _top(file: PhpFile) -> tuple[set, bool, bool]:
    """(the superglobals the code outside every function reads, whether it prints, whether it only defines things)."""
    tree = file.tree
    read: set = set()
    prints, defines = False, True
    skip = 0
    path: list = []         # the node and all around it; asking the tree for a parent is slow in wide code
    for node, depth in _preorder(tree.root):
        del path[depth:]
        path.append(node)
        if node.start_byte < skip or not node.is_named:
            continue
        kind = node.type
        if kind in _DEFINITIONS and kind != "declare_statement" or kind in ("anonymous_function", "arrow_function"):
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
            defines = False
    return read, prints, defines and not read and not prints


def _only_defines(tree, node) -> bool:
    """Whether a statement of the top level only says what something is."""
    kind = node.type
    if kind in _DEFINITIONS or kind in ("namespace_definition", "compound_statement", "text_interpolation"):
        return True
    inner = node.named_children[0] if node.named_children else None
    if kind == "text":
        return not node_text(tree, node).strip("﻿ \t\r\n")
    if kind == "return_statement":
        return inner is None or not _calls(inner)
    if kind != "expression_statement" or inner is None:
        return False
    if inner.type == "function_call_expression":
        function = inner.child_by_field_name("function")
        return function is not None and node_text(tree, function).lstrip("\\").lower() == "define"
    return inner.type == "assignment_expression" and not _calls(inner)


def _calls(node) -> bool:
    return any(n.type.endswith("call_expression") or n.type == "object_creation_expression" or n.type in _INCLUDES
               for n, _ in _preorder(node))
