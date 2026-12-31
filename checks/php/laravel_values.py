"""Values that a Laravel set-up gives a name before it uses them: a local variable, a class constant, the path of a
route file that is put together. Only what is certain is read; in a path, a part that is not known stays open."""
from __future__ import annotations

from tree_sitter import Node

from checks.php.parse import _preorder, node_text

ANY = "\x01"        # a part of a path that is not known
_PATHS = 20         # the most paths that one expression is read as
_DEPTH = 8
_LIST_CALLS = frozenset({"middleware", "withoutmiddleware"})
_UNSAFE_CALLS = frozenset({"extract", "parse_str"})


def _index(project, file) -> tuple[dict, bool]:
    """(name -> every place the variable is written in the file, whether something may set variables unseen)."""
    done = project.__dict__.setdefault("_laravel_variables", {})
    if file.rel not in done:
        names: dict = {}
        unsafe = False
        for node, _ in _preorder(file.tree.root):
            if node.type == "variable_name":
                names.setdefault(node_text(file.tree, node).lstrip("$"), []).append(node)
            elif node.type in ("include_expression", "include_once_expression", "require_expression",
                               "require_once_expression", "dynamic_variable_name"):
                unsafe = True
            elif node.type == "function_call_expression":
                function = node.child_by_field_name("function")
                unsafe = unsafe or function is not None and function.type == "name" \
                    and node_text(file.tree, function).lower() in _UNSAFE_CALLS
        done[file.rel] = names, unsafe
    return done[file.rel]


def _assigned(node: Node) -> Node | None:
    """The assignment that has this variable on its left, or None."""
    parent = node.parent
    if parent is not None and parent.type == "assignment_expression" and parent.child_by_field_name("left") == node:
        return parent
    return None


def _listed_in_a_call(source, node: Node) -> bool:
    parent = node.parent
    if parent is None or parent.type != "argument":
        return False
    call = parent.parent.parent
    name = call.child_by_field_name("name") if call is not None else None
    return name is not None and source.text(name).lower() in _LIST_CALLS


def constant_variable(source, node: Node) -> Node | None:
    """What a variable surely holds where it is read: it is written once, as a statement of its own function, and
    every other use of it only takes its value."""
    name = source.text(node).lstrip("$")
    done = source.project.__dict__.setdefault("_laravel_constants", {})
    key = (source.rel, name)
    if key not in done:             # every use of the name is looked at once, however many read it
        done[key] = _only_assignment(source, name)
    found = done[key]
    if found is None or found.start_byte >= node.start_byte:
        return None
    wanted, scope = source.scope(found), source.scope(node)
    while scope is not None and scope.node != wanted.node:
        if scope.node.type != "arrow_function" \
                and (scope.node.type != "anonymous_function" or name not in [u.lstrip("$") for u in scope.uses]):
            return None
        scope = scope.outer
    return found.child_by_field_name("right") if scope is not None else None


def _only_assignment(source, name: str) -> Node | None:
    """The one statement that writes the variable, when every other use of it in the file only takes its value."""
    names, unsafe = _index(source.project, source.file)
    found = None
    for place in names.get(name, ()):
        assignment = _assigned(place)
        if assignment is not None and found is None:
            found = assignment
        elif place.parent is None or assignment is not None \
                or place.parent.type != "anonymous_function_use_clause" and not _listed_in_a_call(source, place) \
                and not (place.parent.type == "foreach_statement" and place.parent.named_children[0] == place):
            return None
    if unsafe or found is None or found.parent.type != "expression_statement":
        return None
    block = found.parent.parent
    if block.type != "program" and (block.type != "compound_statement" or block.parent.type not in
                                    ("function_definition", "method_declaration", "anonymous_function")):
        return None
    return found


def class_constant(source, node: Node) -> Node | None:
    """The value of `self::NAME` or `X::NAME`, for a constant that the named class declares itself."""
    parts = node.named_children
    if len(parts) != 2:
        return None
    name = source.class_name(parts[0])
    cls = source.project.cls(name) if name else None
    if cls is None or source.text(parts[0]).lower() == "static":
        return None
    wanted = source.text(parts[1])
    body = cls.node.child_by_field_name("body")
    for member in body.named_children if body is not None else ():
        if member.type != "const_declaration":
            continue
        for element in member.named_children:
            pair = element.named_children
            if element.type == "const_element" and len(pair) == 2 and node_text(source.project.files[cls.file].tree,
                                                                                pair[0]) == wanted:
                return pair[1] if cls.file == source.rel else None
    return None


def _local(source, node: Node) -> Node | None:
    """What a variable is given, when its function writes it exactly once."""
    name, scope = source.text(node).lstrip("$"), source.scope(node)
    places = [p for p in _index(source.project, source.file)[0].get(name, ())
              if p.parent is not None and p.parent.type in ("assignment_expression", "augmented_assignment_expression",
                                                            "reference_assignment_expression")
              and p.parent.child_by_field_name("left") == p and source.scope(p).node == scope.node]
    if len(places) != 1 or places[0].parent.type != "assignment_expression":
        return None
    return places[0].parent.child_by_field_name("right")


def patterns(source, node: Node | None, root: str, depth: int = 0) -> list[str]:
    """The paths an expression may give for a route file, with `ANY` for each unknown part. `root` is the folder of the
    application. Empty when nothing of it is known."""
    if node is None or depth > _DEPTH:
        return []
    while node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    text = source.string(node)
    if text is not None:
        return [text]
    if node.type == "variable_name":
        return patterns(source, _local(source, node), root, depth + 1)
    if node.type == "conditional_expression":
        sides = [node.child_by_field_name(f) for f in ("body", "alternative")]
        sides = [s for s in sides if s is not None and s.type != "null"]
        found = [patterns(source, s, root, depth + 1) for s in sides]
        return [p for group in found for p in group][:_PATHS] if found and all(found) else []
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or operator.type != ".":
            return []
        left = patterns(source, node.child_by_field_name("left"), root, depth + 1) or [ANY]
        right = patterns(source, node.child_by_field_name("right"), root, depth + 1) or [ANY]
        return [a + b for a in left for b in right][:_PATHS]
    if node.type == "encapsed_string":
        return ["".join(node_text(source.tree, c) if c.type == "string_content"
                        else source.string(c) or ANY for c in node.named_children)]
    if node.type != "function_call_expression":
        return []
    _, calls = source.chain(node)
    if len(calls) != 1 or not calls[0].args or calls[0].args[0] is None:
        return []
    name, args = calls[0].name, calls[0].args
    if name == "base_path" and len(args) == 1:
        return [root + p.lstrip("/") for p in patterns(source, args[0], root, depth + 1)]
    if name == "sprintf":
        template = source.string(args[0])
        parts = template.split("%s") if template is not None else []
        if len(parts) != len(args) or "%" in "".join(parts) or None in args:
            return []
        out = [parts[0]]
        for arg, after in zip(args[1:], parts[1:]):
            values = patterns(source, arg, root, depth + 1) or [ANY]
            out = [a + v + after for a in out for v in values][:_PATHS]
        return out
    return []
