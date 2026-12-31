"""Where a WordPress plugin or theme is entered: hooks, REST routes, admin pages, shortcodes and blocks, and the
function each of them runs. What cannot be read is listed as unknown or counted, never guessed."""
from __future__ import annotations

from typing import NamedTuple

from tree_sitter import Node

from checks.php.nodes import _children, _operator
from checks.php.parse import _preorder, node_text
from checks.php.project import (_CALLS, _NAMES, Func, _Type, _arguments, _bare, _literal, _value)
from checks.php import wordpress_tables as tables
from checks.php.wordpress_access import Code

AJAX, AJAX_OPEN, POST, POST_OPEN = "wp_ajax_", "wp_ajax_nopriv_", "admin_post_", "admin_post_nopriv_"
# hooks that run on every request of their kind, in whose handlers the request may be acted on
EARLY = ("admin_init", "init", "template_redirect", "wp_loaded", "parse_request", "shutdown", "plugins_loaded",
         "setup_theme", "after_setup_theme", "wp", "send_headers", "parse_query", "widgets_init")
# filters by which a REST request can be refused before its route is run
_REST_FILTERS = ("rest_authentication_errors", "rest_pre_dispatch", "rest_request_before_callbacks")
_HOOKS = (AJAX_OPEN, AJAX, POST_OPEN, POST)
_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_METHODS = {"readable": "GET", "creatable": "POST", "editable": "POST, PUT, PATCH", "deletable": "DELETE",
            "allmethods": ", ".join(_VERBS)}
# function -> where (capability, slug, callback) stand
_PAGES = {"add_menu_page": (2, 3, 4), "add_submenu_page": (3, 4, 5),
          **dict.fromkeys(("add_dashboard_page", "add_posts_page", "add_media_page", "add_pages_page",
                           "add_comments_page", "add_theme_page", "add_plugins_page", "add_users_page",
                           "add_management_page", "add_options_page", "add_links_page"), (2, 3, 4))}
_REGISTERS = frozenset({"add_action", "add_filter", "add_shortcode", "register_rest_route", "register_block_type",
                        "register_block_type_from_metadata", *_PAGES})
_WRAPPED = frozenset({"add_action", "add_filter", "add_shortcode"})
_INDIRECT = ("call_user_func", "call_user_func_array")
# calls that are given a hook name and register nothing
_NOT_REGISTERING = frozenset("""
    remove_action remove_filter remove_all_actions remove_all_filters has_action has_filter did_action doing_action
    doing_filter do_action do_action_ref_array function_exists is_callable""".split())
_NAMING = frozenset({"add_action", "add_shortcode", "register_rest_route"})     # as a string: a registration
_FUNCTION_KINDS = frozenset({"function_definition", "method_declaration", "anonymous_function", "arrow_function",
                             "class_declaration", "trait_declaration"})
_BLOCKS = frozenset({"program", "compound_statement", "colon_block", "case_statement", "default_statement"})


class Entry(NamedTuple):
    kind: str               # "ajax", "post", "rest", "menu", "shortcode", "block", "hook"
    path: str
    methods: tuple
    name: str               # the action, hook, tag or slug
    handler: Func | None
    lost: str               # why the handler is not known, or ""
    file: str               # of the registration
    line: int
    login: bool = False                     # WordPress itself lets only a logged-in user in
    capability: str | None = None           # of an admin page; "" when it is computed
    permission: Node | None = None          # of a REST endpoint; None when there is none
    scope: Func | None = None               # where it is registered
    note: str = ""
    guard: str = ""                         # why the registration may not be made on every site
    checked: str = ""                       # where the arguments of a REST endpoint may refuse a request


class Hooks:
    def __init__(self, code: Code, files: list):
        self.code, self.project = code, code.project
        self.entries: list[Entry] = []
        self.computed: list[str] = []       # places of hook names that are not known
        self.blocks: list[str] = []         # places of blocks whose render code is not named here
        self.sign = False                   # a call that only WordPress code makes
        self.unlisted: list[str] = []       # places of registrations through a wrapper or a name alone
        self.rest_filter = ""               # where a filter is that may refuse a REST request
        self._guards: dict = {}             # node id -> whether it runs only under a condition
        self._leaving: set | None = None    # the ids of the nodes of the file that hold a return or an exit
        self._left: dict = {}               # block id -> where the first statement that may leave it starts
        self._path: list = []
        for file in files:
            lower = file.tree.text.lower()
            if not any(word in lower for word in (b"add_", b"register_", b"wp_ajax_", b"admin_post_",
                                                  b"permission_callback")):
                continue
            self._guards, self._left, self._taken, path, self._leaving = {}, {}, set(), [], None
            for node, depth in _preorder(file.tree.root):
                del path[depth:]
                path.append(node)
                if node.type in _CALLS and node.type != "object_creation_expression":
                    self._path = path
                    self._call(file, node)
            self._names(file)

    def _take(self, node: Node | None) -> None:
        """The strings of a node are accounted for."""
        if node is not None:
            self._taken.update(n.id for n, _ in _preorder(node))

    def _names(self, file) -> None:
        """A hook name or the name of a registering function that no entry came from: it may be given to anything, so
        its place is said."""
        tree = file.tree
        listed = {e.name for e in self.entries}
        for node, _ in _preorder(file.tree.root):
            if node.type not in ("string", "encapsed_string"):
                continue
            text = node_text(tree, node)[1:-1].lower()
            if text in _REST_FILTERS and not self.code.only_in_tests(self.project.scope_at(file, node)):
                self.rest_filter = self.rest_filter or f"{file.rel}:{node.start_point[0] + 1}"
            if node.id in self._taken:
                continue
            if not (text.startswith((AJAX, POST)) or text in _NAMING or text == "permission_callback"):
                continue
            parent = node.parent
            if parent is not None and parent.type == "const_element" and text in listed:
                continue
            if text == "permission_callback" and not (
                    parent is not None and parent.type == "array_element_initializer"
                    and parent.named_children[0].id == node.id):
                continue
            holder = parent.parent.parent if parent is not None and parent.type == "argument" else None
            if holder is not None and holder.type in _CALLS:
                called = holder.child_by_field_name("function") or holder.child_by_field_name("name")
                if called is not None and node_text(tree, called).lstrip("\\").lower() in _NOT_REGISTERING:
                    continue
            if not self.code.only_in_tests(self.project.scope_at(file, node)):
                self.unlisted.append(f"{file.rel}:{node.start_point[0] + 1}")

    def _call(self, file, node: Node) -> None:
        tree = file.tree
        written = node.child_by_field_name("function" if node.type == "function_call_expression" else "name")
        if written is None or written.type not in _NAMES:
            return
        name = node_text(tree, written).lstrip("\\").lower().rpartition("\\")[2]
        arguments = _arguments(node)
        if not arguments:
            return
        scope = self.project.scope_at(file, node)
        function = node.type == "function_call_expression"
        if function:        # `use function add_action as on;`
            imported = self.project._context(scope, node).functions.get(name)
            alias = imported.rpartition("\\")[2].lower() if imported else ""
            name = alias if alias in _REGISTERS else name
        first = tree.text[arguments[0].start_byte:arguments[0].end_byte].lower()
        if name not in _REGISTERS and name not in _INDIRECT \
                and b"wp_ajax_" not in first and b"admin_post_" not in first:
            return
        where = f"{file.rel}:{node.start_point[0] + 1}"
        plain = all(a.type == "argument" and a.child_by_field_name("name") is None for a in arguments)
        values = [_bare(_value(a)) if a.type == "argument" else None for a in arguments]
        plain = plain and not any(v is not None and v.type == "variadic_unpacking" for v in values)
        if name in _INDIRECT and function:
            called = _literal(tree, values[0]) if values and values[0] is not None else None
            called = called.lstrip("\\").lower() if called else ""
            if called not in _REGISTERS:
                return
            self._take(values[0])
            if name == "call_user_func_array":
                items = self.array(values[1], scope) if len(values) > 1 else None
                if items is None or set(items) != set(range(len(items))):
                    self.computed.append(where)
                    return
                values = [_bare(items[i]) for i in range(len(items))]
            else:
                values = values[1:]
            name = called
        if name in ("add_action", "add_filter") and values and values[0] is not None:
            self._rules(scope, values[0], where)
        found = self.code.call(node, scope) if function and name in _REGISTERS else ("method",)
        if function and node_text(tree, written).lstrip("\\").lower() != name:
            found = ("wp", name)        # the alias of an imported function
        # a name that the project does not define is WordPress's, also when the namespace might have its own
        real = found[0] == "wp" or found[0] == "unknown" and not self.project.functions.get(name)
        if name in _REGISTERS and real and function:
            self.sign = self.sign or name in ("add_action", "register_rest_route", "add_shortcode",
                                              "add_menu_page", "add_submenu_page")
            if not plain:
                self.computed.append(where)
            elif name in ("add_action", "add_filter"):
                self._hook(file, node, scope, values)
            elif name == "add_shortcode" and len(values) > 1:
                tag, whole = self.text(values[0], scope)
                self._add(file, node, scope, "shortcode", f"shortcode:[{tag if whole else '*'}]", ("GET",), tag,
                          values[1])
            elif name == "register_rest_route" and len(values) > 1:
                self._rest(file, node, scope, values)
            elif name in _PAGES:
                self._page(file, node, scope, values, _PAGES[name])
            elif name.startswith("register_block_type"):
                self._block(file, node, scope, values)
            return
        if name == "register_rest_route" and found[0] != "project":
            self.unlisted.append(where)
        self._wrapper(file, node, scope, name, values)

    def _rules(self, scope: Func, hook_node: Node, where: str) -> None:
        """A filter by which the project changes what `wp_die` does."""
        if self.code.only_in_tests(scope):
            return
        hook, whole = self.text(hook_node, scope)
        if hook.startswith("wp_die") and (not whole or hook.endswith("handler")):
            self.code.die_filter = self.code.die_filter or where

    def _wrapper(self, file, node: Node, scope: Func, name: str, values: list) -> None:
        """A loader class or another call that was not read: the hook name in its arguments says what is made here."""
        if name in _NOT_REGISTERING or self.code.only_in_tests(scope):
            return
        first = values[0] if values else None
        hook, whole = self.text(first, scope) if first is not None and first.type in (
            "string", "encapsed_string", "binary_expression") else ("", False)
        line = node.start_point[0] + 1
        prefix = next((p for p in _HOOKS if hook.startswith(p)), None)
        if prefix is not None:
            action = hook[len(prefix):] if whole else "*"
            kind, path, methods = "ajax" if prefix.startswith("wp_ajax") else "post", _address(prefix, action), \
                ("GET", "POST")
        elif name in _WRAPPED and whole and name == "add_shortcode":
            kind, path, methods = "shortcode", f"shortcode:[{hook}]", ("GET",)
        elif name in _WRAPPED and whole and hook in EARLY:
            kind, path, methods = "hook", f"hook:{hook}", ("GET", "POST")
        else:
            if name in ("add_action", "add_filter") and hook and whole and _may_be_applied(hook, whole):
                self.code.applied.append((hook, None))
            return
        self.unlisted.append(f"{file.rel}:{line}")
        self._take(first)
        self.entries.append(Entry(kind, path, methods, hook, None, f"registered through {name}(), which was not read",
                                  file.rel, line, scope=scope))

    def _hook(self, file, node: Node, scope: Func, values: list) -> None:
        if len(values) < 2 or values[0] is None:
            return
        hook, whole = self.text(values[0], scope)
        prefix = next((p for p in _HOOKS if hook.startswith(p)), None)
        self._take(values[0])
        if prefix is None and hook not in EARLY:
            self._applied(scope, hook, whole, values[1])
        if not whole:
            if prefix is not None:
                self._add(file, node, scope, "ajax" if prefix.startswith("wp_ajax") else "post",
                          _address(prefix, "*"), ("GET", "POST"), hook + "*", values[1], note="computed")
            elif any(p.startswith(hook) for p in (*_HOOKS, *EARLY)):
                self.computed.append(f"{file.rel}:{node.start_point[0] + 1}")
            return
        if hook in ("admin_post", "admin_post_nopriv"):     # without an action: each of them
            prefix, hook = hook + "_", hook + "_"
        if prefix is not None:
            kind = "ajax" if prefix.startswith("wp_ajax") else "post"
            self._add(file, node, scope, kind, _address(prefix, hook[len(prefix):]), ("GET", "POST"), hook, values[1],
                      login=prefix in (AJAX, POST))
        elif hook in EARLY:
            self._add(file, node, scope, "hook", f"hook:{hook}", ("GET", "POST"), hook, values[1])

    def _applied(self, scope: Func, hook: str, whole: bool, callback: Node | None) -> None:
        """A callback that a function of WordPress may run at once, as it applies the hook. A hook name of which
        nothing is written counts only with a callback that was found: else each loader class would."""
        if self.code.only_in_tests(scope) or not _may_be_applied(hook, whole):
            return
        func, lost = (None, "") if callback is None else self.callback(callback, scope)
        if func is None:
            if lost.startswith("__return_") or not hook and not whole:
                return
            name = _literal(self.project.files[scope.file].tree, callback) if callback is not None else None
            name = name.lstrip("\\").lower() if name else ""
            if name and not self.project.functions.get(name) and (
                    name in tables.SHAPES or name.startswith("sanitize_")
                    or self.project.is_php_function(name) and name not in tables.FROM_ANYWHERE):
                return
        self.code.applied.append((hook, func))

    def _add(self, file, node, scope, kind, path, methods, name, callback, **more) -> None:
        handler, lost = self.callback(callback, scope)
        if more.get("note") == "computed":
            lost, more["note"] = "the hook name is computed, so who can call it is not known", ""
        self.entries.append(Entry(kind, path, methods, name, handler, lost, file.rel, node.start_point[0] + 1,
                                  scope=scope, guard=self._guard(scope), **more))

    def _page(self, file, node, scope, values, places) -> None:
        capability, slug, callback = places
        if len(values) <= callback or values[callback] is None or _literal(file.tree, values[callback]) == "" \
                or values[callback].type == "null":
            return
        text = _literal(file.tree, values[capability])
        name, whole = self.text(values[slug], scope)
        self._add(file, node, scope, "menu", f"/wp-admin/admin.php?page={name if whole else '*'}", ("GET", "POST"),
                  name, values[callback], login=True, capability=text or "")

    def _block(self, file, node, scope, values) -> None:
        where = f"{file.rel}:{node.start_point[0] + 1}"
        items = self.array(values[1], scope) if len(values) > 1 else None
        if items is None or "render_callback" not in items:
            if len(values) > 1 and items is None or len(values) == 1:
                self.blocks.append(where)
            return
        name, whole = self.text(values[0], scope)
        self._add(file, node, scope, "block", f"block:{name if whole else '*'}", ("GET",), name,
                  items["render_callback"])

    def _rest(self, file, node, scope, values) -> None:
        parts = [self.text(v, scope) if v is not None else ("", False) for v in values[:2]]
        space, route = (text if whole else "{?}" for text, whole in parts)
        path = "/wp-json/" + "/".join(p for p in (space.strip("/"), route.strip("/")) if p)
        override = len(values) > 3 and values[3] is not None and node_text(file.tree, values[3]).lower() == "true"
        more = "it overrides an earlier route of the same name" if override else ""
        line = node.start_point[0] + 1

        guard = self._guard(scope)

        def unknown(why: str, at: int = line) -> None:
            self.entries.append(Entry("rest", path, _VERBS, route, None, why, file.rel, at, scope=scope, note=more,
                                      guard=guard))

        args = values[2] if len(values) > 2 else None
        if args is None or args.type != "array_creation_expression":
            unknown("the arguments of register_rest_route() are not written out here")
            return
        items = self.array(args, scope)
        if items is None:
            unknown("the arguments of register_rest_route() are not all written out")
            return
        if "callback" in items:
            endpoints = [args]
        else:       # several endpoints; the keys that are names are shared options
            endpoints = [value for key, value in items.items() if isinstance(key, int)]
        if not endpoints:
            unknown("no endpoint of register_rest_route() was found")
        for endpoint in endpoints:
            at = endpoint.start_point[0] + 1
            options = self.array(endpoint, scope) if endpoint.type == "array_creation_expression" else None
            if options is None:
                unknown("an endpoint that is not written out", at)
                continue
            methods = self.methods(options.get("methods"), scope) if "methods" in options else ("GET",)
            handler, lost = self.callback(options["callback"], scope) if "callback" in options \
                else (None, "the endpoint names no callback")
            self.entries.append(Entry("rest", path, methods, route, handler, lost, file.rel, at,
                                      permission=options.get("permission_callback"), scope=scope, note=more,
                                      guard=guard, checked=self._checked(scope, items, options)))
            self._taken.update(k.id for e in _children(endpoint) for k in _children(e)[:1])

    def _checked(self, scope: Func, *options: dict) -> str:
        """The place of `args` whose own callbacks may refuse a request, or that are not written out."""
        for args in (o["args"] for o in options if "args" in o):
            where = f"{scope.file}:{args.start_point[0] + 1}"
            specs = self.array(args, scope)
            if specs is None:
                return where
            for spec in specs.values():
                items = self.array(spec, scope)
                if items is None:
                    return where
                for key in ("validate_callback", "sanitize_callback"):
                    if key not in items:
                        continue
                    name = _literal(self.project.files[scope.file].tree, items[key])
                    if not name or "::" in name or self.project.functions.get(name.lstrip("\\").lower()):
                        return where
        return ""

    def methods(self, node: Node | None, scope: Func) -> tuple:
        """The verbs of an endpoint; all of them when what is written is not understood."""
        node = _bare(node)
        tree = self.project.files[scope.file].tree
        if node is None:
            return _VERBS
        if node.type == "array_creation_expression":
            found = [self.methods(_children(e)[-1], scope) if _children(e)[-1].type != node.type else _VERBS
                     for e in _children(node) if _children(e)]
            return tuple(v for v in _VERBS if any(v in f for f in found)) or _VERBS
        text = _literal(tree, node)
        if node.type == "class_constant_access_expression":
            holder, name = (node_text(tree, c) for c in (_children(node)[0], _children(node)[-1]))
            if holder.lstrip("\\").lower() == "wp_rest_server":
                text = _METHODS.get(name.lower())
        verbs = [v.strip().upper() for v in text.split(",")] if text else []
        if not verbs or any(v not in (*_VERBS, "HEAD", "OPTIONS") for v in verbs):
            return _VERBS
        return tuple(verbs)

    def array(self, node: Node | None, scope: Func) -> dict | None:
        """The elements of a written-out array by key, or None when a key or a part is not known."""
        node = _bare(node)
        if node is None or node.type != "array_creation_expression":
            return None
        tree = self.project.files[scope.file].tree
        out: dict = {}
        next_key = 0
        for element in _children(node):
            parts = _children(element)
            if any(p.type == "variadic_unpacking" for p in parts) or not parts:
                return None
            if len(parts) == 1:
                out[next_key] = parts[0]
                next_key += 1
                continue
            key = _literal(tree, parts[0])
            if key is None and parts[0].type == "integer" and node_text(tree, parts[0]).isdigit():
                key = node_text(tree, parts[0])
            if key is None:
                return None
            out[int(key) if key.isdigit() and len(key) < 10 else key] = parts[-1]
        return out

    # ------------------------------------------------------------ is it registered at all

    def _guard(self, scope: Func) -> str:
        """Why the call that is being read may run for some requests or users only, or "". A condition that only asks
        about the site or the look of the request is none."""
        path, at = self._path, len(self._path) - 1
        while at > 0 and path[at].id not in self._guards:
            at -= 1
        found = self._guards.get(path[at].id, "")
        for index in range(at, len(path) - 1):
            found = found or self._step(path[index], path[index + 1], scope)
            self._guards[path[index + 1].id] = found
        return found

    def _step(self, outer: Node, inner: Node, scope: Func) -> str:
        """Why `inner`, a child of `outer`, does not always run when `outer` does."""
        tree = self.project.files[scope.file].tree
        conditions = []
        if outer.type == "if_statement":
            condition = outer.child_by_field_name("condition")
            if condition is not None and inner.id != condition.id:
                conditions.append(condition)
            if inner.type == "else_if_clause":
                conditions.append(inner.child_by_field_name("condition"))
        elif outer.type == "conditional_expression" or outer.type == "match_expression" \
                or outer.type == "switch_statement":
            condition = outer.child_by_field_name("condition")
            if condition is not None and inner.id != condition.id:
                conditions.append(condition)
        elif outer.type == "binary_expression" and _operator(tree, outer) in ("&&", "||", "and", "or", "??"):
            left = outer.child_by_field_name("left")
            if left is not None and inner.id != left.id:
                conditions.append(left)
        elif outer.type in _BLOCKS:
            if outer.id not in self._left:
                self._left[outer.id] = next(
                    ((c.start_byte, c.start_point[0] + 1) for c in _children(outer) if self._may_leave(c, scope)), None)
            left = self._left[outer.id]
            if left is not None and left[0] < inner.start_byte:
                return f"it is added after a possible return ({scope.file}:{left[1]})"
        for condition in conditions:
            if not self.code.asks(condition, scope):
                return f"it is added only when a condition holds, which may be a check " \
                       f"({scope.file}:{condition.start_point[0] + 1})"
        return ""

    def _may_leave(self, statement: Node, scope: Func) -> bool:
        if statement.type == "if_statement":
            condition = statement.child_by_field_name("condition")
            if condition is not None and self.code.asks(condition, scope):
                return False
        if self._leaving is None:       # once for the file, from each return up
            tree, path, self._leaving = self.project.files[scope.file].tree, [], set()
            for node, depth in _preorder(tree.root):
                del path[depth:]
                path.append(node)
                if node.type in ("return_statement", "exit_statement") \
                        or node.type == "name" and node_text(tree, node).lower() in ("exit", "die"):
                    for part in reversed(path):
                        if part.type in _FUNCTION_KINDS or part.id in self._leaving:
                            break
                        self._leaving.add(part.id)
        return statement.id in self._leaving

    # ------------------------------------------------------------ names

    def text(self, node: Node | None, scope: Func) -> tuple[str, bool]:
        """(what a string is known to begin with, whether that is all of it)."""
        tree = self.project.files[scope.file].tree
        todo, out = [_bare(node)], []
        for _ in range(200):
            if not todo:
                return "".join(out), True
            part = todo.pop(0)
            if part is None:
                break
            if part.type == "binary_expression" and _operator(tree, part) == ".":
                todo[:0] = [_bare(part.child_by_field_name(s)) for s in ("left", "right")]
                continue
            if part.type in ("string", "encapsed_string"):
                pieces = [node_text(tree, c) for c in part.named_children
                          if c.type == "string_content" or c.type == "escape_sequence"
                          and node_text(tree, c) in ("\\\\", "\\'", '\\"', "\\$")]
                if len(pieces) == len(part.named_children):
                    # `'\\\\'` is one backslash; the parser gives it as an escape or inside the text
                    out.append("".join(pieces).replace("\\\\", "\\"))
                    continue
                first = part.named_children[0] if part.named_children else None
                if first is not None and first.type == "string_content":
                    out.append(node_text(tree, first))
                break
            if part.type == "name" and node_text(tree, part) == "__CLASS__" and scope.cls is not None:
                out.append(scope.cls.name)
            elif part.type == "name" and node_text(tree, part) == "__NAMESPACE__":
                out.append(scope.ctx.namespace)
            elif part.type == "class_constant_access_expression":
                value = self._constant(part, scope)
                if value is None:
                    break
                out.append(value)
            else:
                break
        return "".join(out), False

    def _constant(self, node: Node, scope: Func) -> str | None:
        """The text of `X::NAME` or `X::class`."""
        tree = self.project.files[scope.file].tree
        holder, name = _children(node)[0], node_text(tree, _children(node)[-1])
        written = node_text(tree, holder)
        if holder.type not in _NAMES and holder.type != "relative_scope":
            return None
        full = self.project.resolve_name(written, scope, "class")
        if name.lower() == "class":
            return full
        cls = self.project.cls(full)
        if cls is None or written.lower() == "static" and self.project._family(cls.name):
            return None
        owner = self.project.files[cls.file].tree
        body = cls.node.child_by_field_name("body")
        for child in _children(body) if body is not None else ():
            if child.type != "const_declaration":
                continue
            for element in _children(child):
                parts = _children(element)
                if element.type == "const_element" and len(parts) == 2 and node_text(owner, parts[0]) == name:
                    return _literal(owner, parts[1])
        return None

    def callback(self, node: Node | None, scope: Func) -> tuple[Func | None, str]:
        """(the function that a callable names, "") or (None, why it is not known)."""
        node = _bare(node)
        file = self.project.files[scope.file]
        tree = file.tree
        if node is None:
            return None, "no callback was read"
        lost = f"the callback {' '.join(node_text(tree, node).split())[:60]} was not found"
        func = None
        if node.type in ("anonymous_function", "arrow_function"):
            body = node.child_by_field_name("body")
            func = self.project.scope_at(file, body) if body is not None else None
        elif node.type in _CALLS:       # `f(...)`, `$this->m(...)`, `[C::class, 'm'](...)`
            called = _bare(node.child_by_field_name("function"))
            arguments = node.child_by_field_name("arguments")
            if called is not None and called.type == "array_creation_expression" and arguments is not None \
                    and [c.type for c in _children(arguments)] == ["variadic_placeholder"]:
                return self.callback(called, scope)
            target = self.project.resolve_call(node, scope)
            func = target.func if target.kind == "partial" else None
        elif node.type == "variable_name":
            kind = self.project._type_of(tree, node, scope)
            func = kind.closure if kind is not None else None
        elif node.type == "array_creation_expression":
            func = self._method(node, scope)
        else:
            name, whole = self.text(node, scope)
            name = name.lstrip("\\")
            if not whole or not name:
                return None, "the callback is computed"
            if "::" in name:
                cls, _, method = name.partition("::")
                func = self._dispatch(cls, method, scope, exact=True)
            else:
                func = self.project.function(name)
                if func is None and name.lower().startswith("__return_") and not self.project.functions.get(
                        name.lower()):
                    return None, name.lower()
        if func is None or func.abstract or func.file in self.code.core:
            return None, lost
        return func, ""

    def _method(self, node: Node, scope: Func) -> Func | None:
        tree = self.project.files[scope.file].tree
        parts = [_children(e)[-1] for e in _children(node) if _children(e)]
        if len(parts) != 2:
            return None
        parts = [_children(p)[-1] if p.type == "by_ref" else p for p in parts]
        holder, method = _bare(parts[0]), _literal(tree, parts[1])
        if holder is None or not method or "::" in method:
            return None
        text = node_text(tree, holder)
        if holder.type == "variable_name":
            kind = self.project._type_of(tree, holder, scope)
            if kind is None or kind.cls is None:
                return None
            target = self.project._dispatch(kind, method.lower(), scope, instance=True)
            return target.func if target.kind == "project" else None
        if holder.type == "object_creation_expression" and _children(holder):
            name = self.project.resolve_name(node_text(tree, _children(holder)[0]), scope, "class")
            return self._dispatch(name, method, scope, exact=True)
        if text in ("__CLASS__", "static::class", "self::class"):
            if scope.cls is None:
                return None
            return self._dispatch(scope.cls.name, method, scope, exact=text != "static::class")
        name, whole = self.text(holder, scope)
        return self._dispatch(name.lstrip("\\"), method, scope, exact=True) if whole and name else None

    def _dispatch(self, cls: str, method: str, scope: Func, exact: bool) -> Func | None:
        target = self.project._dispatch(_Type(cls, exact=exact), method.lower(), scope)
        return target.func if target.kind == "project" else None


def _may_be_applied(hook: str, whole: bool) -> bool:
    """Whether a function of WordPress may apply a hook of this name, or of a name that begins so."""
    if hook == "rest_api_init" or len(hook) > 200:
        return True
    if whole:
        return tables.HOOKS_APPLIED.fullmatch(hook) is not None
    return any(start.startswith(hook) or hook.startswith(start) for start in tables.HOOK_STARTS)


def _address(prefix: str, action: str) -> str:
    page = "admin-ajax.php" if prefix.startswith("wp_ajax") else "admin-post.php"
    return f"/wp-admin/{page}?action={action}"
