"""Keeps the list of pages whole when something fails: a file that was not read stays in it, and when the pages cannot
be judged, or their routes made, every PHP file is listed as unknown."""
from __future__ import annotations

import re

from checks.php.pages import _EXTENSIONS, _FRONT, WEB_ROOTS, Page
from checks.php.parse import _preorder, node_text
from checks.php.project import _CLASSES, _INCLUDES, PhpFile, Project
from core.models import Route

NOT_JUDGED = "the pages could not be judged"
_FILE_NAME = re.compile(r"[\w.-]+\.\w+")
_APART = frozenset({"function_definition", "anonymous_function", "arrow_function", *_CLASSES})
_METHODS = re.compile(rb"\$(?:_POST|_REQUEST|_FILES|HTTP_POST_VARS)\b")


def _page(rel: str, file: PhpFile) -> Page | None:
    """The file as a page, going by its name and text alone; None for one that is no page whatever it holds."""
    text = file.tree.text
    if not _EXTENSIONS.search(rel) or rel.lower().endswith(".blade.php") or text.startswith(b"#!") \
            or _FRONT.search(text):
        return None
    parts = rel.split("/")
    root = next((i for i, part in enumerate(parts[:-1]) if part.lower() in WEB_ROOTS), None)
    address = "/" + "/".join(parts if root is None else parts[root + 1:])
    return Page(rel, address, ("GET", "POST") if _METHODS.search(text) else ("GET",))


def every(project: Project) -> list[Page]:
    """Every file that could be a page."""
    return [page for rel, file in sorted(project.files.items()) if (page := _page(rel, file))]


def _includes(file: PhpFile):
    """The includes that run when the file is opened, as far as the code outside functions tells."""
    skip = 0
    for node, _ in _preorder(file.tree.root):
        if node.start_byte < skip:
            continue
        if node.type in _APART:
            skip = node.end_byte
        elif node.type in _INCLUDES:
            yield node


def listed(project: Project, judged_as_pages: list[Page]) -> tuple[list[Page], dict]:
    """(the pages, {a file that was not read: why}). Nothing is known of what such a file does, so it is not left out
    as one that only defines things, and neither is a file that includes it when it is opened."""
    found = {page.file: page for page in judged_as_pages}
    lost = {rel: f"this file was not read: {file.tree.unread[0].why}"
            for rel, file in project.files.items() if file.tree._from == -1}
    if lost:
        includers: dict = {}        # a file -> the files that include it outside all functions
        unclear: dict = {}          # the same by the last name of the path, where the folder is not known
        for rel, file in project.files.items():
            for node in _includes(file):
                target = project.include_target(node, file)
                if target in project.files:
                    includers.setdefault(target, []).append(rel)
                else:
                    for name in set(_FILE_NAME.findall(node_text(file.tree, node).lower())):
                        unclear.setdefault(name, []).append(rel)
        todo, seen = list(lost), set()
        while todo:
            rel = todo.pop()
            if rel not in seen:
                seen.add(rel)
                if rel not in found and (page := _page(rel, project.files[rel])):
                    found[rel] = page
                todo += includers.get(rel, ())
                todo += unclear.get(rel.rpartition("/")[2].lower(), ())
    return [found[rel] for rel in sorted(found)], lost


def bare(found: list) -> list[Route]:
    """The routes of pages of which nothing but the address can be said."""
    return [Route(path=page.path, methods=list(page.methods), handler_name=page.file.rpartition("/")[2],
                  file=page.file, line=1, auth_decorators=[],
                  meta={"auth": {"state": "unknown", "source": "none", "reasons": [NOT_JUDGED], "notes": []},
                        "auth_state": "unknown", "auth_unresolved": NOT_JUDGED}) for page in found]
