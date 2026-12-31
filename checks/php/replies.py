"""Who answered an outbound call. A reply is request data of its own kind; it is "for review" and not certain only
where an accept-list holds:

- the whole address is known to be the app's own (a constant, configuration, the environment, its database);
- the handle, client or stream context is a plain local variable, every use of which in the function is read here and
  is on a short list that cannot change who answers or how the certificate is checked;
- nothing in the project touches a certificate check in a form that is not surely "on".

Anything else (a proxy, another address, a copy, a helper, a closure, options that are not written out) stays certain.

`Replies` is a part of the walker of `flow.py`.
"""
from __future__ import annotations

import re
from bisect import bisect_right

from checks.php import tables
from checks.php.parse import _preorder, node_text
from checks.php.values import PLAIN, TAINTED, Value

# a certificate check is named: by its option, or by the short key "verify" where that is given a value
_CHECK = re.compile(r"""(?P<name>['"](?:verify_peer(?:_name)?|verify_host|allow_self_signed)['"]"""
                    r"""|CURLOPT_(?:PROXY_)?SSL_VERIFY[A-Z]*)"""
                    r"""|(?P<key>(?:['"]verify['"]|::\s*VERIFY\b)(?=\s*(?:=>|\]\s*=(?!=))))"""
                    r"""|(?P<off>withoutVerifying)""", re.I)
_SET = re.compile(r"\s*(?:\]\s*)?(?:=>|,|=(?![=>]))\s*(true|false|0|1|2)\s*(?=[,)\];]|\?>)", re.I)
_ON = frozenset({"true", "1", "2"})
# settings for every client or every plain fetch of the project
_CLIENT_DEFAULTS = re.compile(rb"Http\s*::\s*global|globalOptions|globalRequestMiddleware|globalMiddleware", re.I)
_CONTEXT_DEFAULTS = re.compile(rb"stream_context_set_default", re.I)
# a variable of the top of a file that functions can reach
_GLOBAL = re.compile(rb"\bglobal\s+(\$\w+(?:\s*,\s*\$\w+)*)", re.I)
_GLOBALS = re.compile(rb"\$GLOBALS\b(?:\s*\[\s*['\"](\w+)['\"]\s*\])?")

_HOST = re.compile(r"https?://[^/?#\s\\]+[/?#]", re.I)
_HEADER = re.compile(r"(?!host:)[A-Za-z0-9-]+:", re.I)
_HOST_HEADER = re.compile(r"\bhost\s*:", re.I)

# options that cannot change who answers or how the certificate is checked
_CURL_OPTIONS = frozenset("CURLOPT_" + name for name in (
    "RETURNTRANSFER TIMEOUT TIMEOUT_MS CONNECTTIMEOUT CONNECTTIMEOUT_MS NOSIGNAL FAILONERROR HTTPGET POST POSTFIELDS "
    "NOBODY HEADER USERAGENT REFERER COOKIE USERPWD HTTPAUTH ENCODING HTTP_VERSION IPRESOLVE FOLLOWLOCATION MAXREDIRS "
    "PROTOCOLS REDIR_PROTOCOLS FRESH_CONNECT FORBID_REUSE BINARYTRANSFER").split())
_CURL_READS = frozenset({"curl_exec", "curl_close", "curl_error", "curl_errno", "curl_getinfo", "is_resource"})
# of a Guzzle client or request; "verify" and "headers" are looked at
_CLIENT_OPTIONS = frozenset({"headers", "query", "form_params", "json", "body", "multipart", "timeout",
                             "connect_timeout", "read_timeout", "auth", "verify", "allow_redirects", "http_errors",
                             "version", "cookies", "debug", "decode_content", "synchronous"})
# methods of Laravel's pending request that keep the server
_CHAIN = frozenset({"withtoken", "withbasicauth", "withdigestauth", "withheaders", "withuseragent",
                    "withqueryparameters", "contenttype", "accept", "acceptjson", "asjson", "asform", "asmultipart",
                    "timeout", "connecttimeout", "retry", "throw", "attach"})
_REQUESTS = tables.HTTP_VERBS - {"baseurl"} | tables.HTTP_REQUESTS
_CONTEXT_OPTIONS = {"http": frozenset({"method", "header", "content", "timeout", "ignore_errors", "follow_location",
                                       "max_redirects", "protocol_version", "user_agent"}),
                    "ssl": frozenset({"verify_peer", "verify_peer_name", "allow_self_signed"})}
_CONTEXT_AT = {"file_get_contents": 2, "fopen": 3}
_LOOPS = frozenset({"for_statement", "foreach_statement", "while_statement", "do_statement"})
_SCOPES = frozenset({"function_definition", "method_declaration", "declaration_list"})
_INCLUDES = frozenset({"include_expression", "include_once_expression", "require_expression",
                       "require_once_expression"})
_UNFOLLOWED = frozenset({"goto_statement", "dynamic_variable_name"})
_BY_NAME = frozenset({"extract", "compact", "get_defined_vars", "eval"})
_TESTS = frozenset({"!", "==", "===", "!=", "!==", "<>", "&&", "||", "and", "or", "xor"})
_KINDS = frozenset({"curl", "client", "context"})


def _leaves(value: Value):
    todo = [value]
    while todo:
        current = todo.pop()
        if current.parts:
            todo.extend(current.parts)
        else:
            yield current


def is_own(value: Value) -> bool:
    """Whether the app itself chose this address. A value that was not followed may be anyone's, but not where the
    server is written out before it: then only the client's text counts against the address."""
    first = value.parts[0] if value.parts and not value.either else value
    hosted = bool(_HOST.match(first.const or ""))
    for leaf in _leaves(value):
        if leaf.const is None and leaf.state != PLAIN:
            if leaf.state == TAINTED:
                if not (leaf.source or "").startswith(tables.OWN_REPLY):
                    return False
            elif not hosted and not leaf.marks & {"record", "fetched", "setting"}:
                return False
    return True


def is_stored(value: Value) -> bool:
    """Whether a part of this address is what the app has stored, so that whoever can save it chooses."""
    return any(leaf.marks & {"record", "fetched", "stored"} or (leaf.source or "").startswith(tables.STORED_REPLY)
               for leaf in _leaves(value))


# ---------------------------------------------------------------------------- what is written

def _named(node) -> list:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _bare(node):
    while node is not None and node.type in ("parenthesized_expression", "error_suppression_expression"):
        node = next(iter(_named(node)), None)
    return node


class _Reader:
    """What the variables of one function are used for, as it is written."""

    def __init__(self, project, func):
        self.project, self.func = project, func
        self.tree = project.files[func.file].tree
        self.kinds: dict[str, set] = {}         # what each variable may still count as
        self.givers: dict[str, list] = {}       # where a curl handle gets an address, or a header to judge
        self.first_given: dict[str, int] = {}   # the first place where a curl handle gets an address
        self.assigned: dict[str, int] = {}      # the first assignment of each variable
        self.includes: list = []                # where files are included: they see and change what is set before
        self.loops: list = []                   # the outermost loops, in order
        self.open = True                        # nothing here that could change variables unseen
        self._arguments: dict = {}
        todo = [(func.node, None)]              # each with the way up: (parent, (its parent, ...))
        while todo:
            node, up = todo.pop()
            kind = node.type
            if node != func.node and kind in _SCOPES:
                continue
            if node != func.node and kind in ("anonymous_function", "arrow_function"):
                # its `use` list, or for an arrow function anything it names, takes the variable away
                inside = node if kind == "arrow_function" else next(
                    (c for c in node.named_children if c.type == "anonymous_function_use_clause"), None)
                for inner, _ in _preorder(inside) if inside is not None else ():
                    if inner.type == "variable_name":
                        self.kinds[self.text(inner)] = set()
                continue
            if kind in _INCLUDES:
                self.includes.append(node.start_byte)
            if kind in _UNFOLLOWED or kind == "function_call_expression" and self.called(node) in _BY_NAME:
                self.open = False
            elif kind in _LOOPS and (not self.loops or node.start_byte >= self.loops[-1][1]):
                self.loops.append((node.start_byte, node.end_byte))
            elif kind == "variable_name":
                name = self.text(node)
                self.kinds[name] = self.kinds.get(name, _KINDS) & self.use(node, name, up)
            todo.extend((child, (node, up)) for child in reversed(node.named_children))

    def text(self, node) -> str:
        return node_text(self.tree, node)

    def reach(self, node) -> int:
        """Up to where the code may have run when `node` runs: itself, or the end of the loop around it."""
        loop = bisect_right(self.loops, node.start_byte, key=lambda r: r[0]) - 1
        return max(node.start_byte, self.loops[loop][1] if loop >= 0 else 0)

    def called(self, node) -> str:
        """The name of a function call, as written; "" for a computed one."""
        function = node.child_by_field_name("function")
        if function is None or function.type not in ("name", "qualified_name"):
            return ""
        return self.text(function).lstrip("\\").lower()

    def arguments(self, node) -> list | None:
        """The values given to a call; None where one of them is named, spread or a reference."""
        key = node.start_byte, node.end_byte, node.type
        if key not in self._arguments:
            self._arguments[key] = self._read_arguments(node)
        return self._arguments[key]

    def _read_arguments(self, node) -> list | None:
        out = []
        for argument in _named(node.child_by_field_name("arguments")
                               or next((c for c in node.named_children if c.type == "arguments"), None)):
            inside = _named(argument)
            if argument.type != "argument" or len(inside) != 1 or argument.child_by_field_name("name") is not None \
                    or argument.child_by_field_name("reference_modifier") is not None \
                    or inside[0].type in ("variadic_unpacking", "by_ref"):
                return None
            out.append(inside[0])
        return out

    def use(self, node, name: str, up) -> frozenset:
        """What the variable may still count as after this one place."""
        parent, above = up if up is not None else (None, None)
        if parent is None:
            return frozenset()
        kind = parent.type
        if kind == "assignment_expression" and parent.child_by_field_name("left") == node:
            self.assigned.setdefault(name, node.start_byte)
            if above is None or above[0].type != "expression_statement":
                return frozenset()
            right = _bare(parent.child_by_field_name("right"))
            if right.type == "null" or self.text(right).lower() == "false":
                return _KINDS
            if right.type == "function_call_expression" and self.called(right) == "curl_init":
                arguments = self.arguments(right)
                if arguments is None:
                    return frozenset()
                if arguments:
                    self.give(name, right.start_byte, True)
                return frozenset({"curl"})
            if self.new_context(right):
                return frozenset({"context"})
            return frozenset({"client"}) if self.client_root(right) else frozenset()
        if kind == "argument" and above is not None and above[1] is not None:
            call = above[1][0]
            arguments = self.arguments(call) if call.type == "function_call_expression" else None
            at = next((i for i, a in enumerate(arguments[:4] if arguments else ()) if a == node), None)
            if at is None:
                return frozenset()
            function = self.called(call)
            if at == 0 and function in _CURL_READS:
                return frozenset({"curl"})
            if at == 0 and function in ("curl_setopt", "curl_setopt_array"):
                return frozenset({"curl"}) if self.options(name, call, function, arguments) else frozenset()
            return frozenset({"context"}) if _CONTEXT_AT.get(function) == at else frozenset()
        if kind == "member_call_expression" and parent.child_by_field_name("object") == node:
            after = above[0] if above is not None else None
            return frozenset({"client"}) if self.method(parent, True, after) else frozenset()
        if kind == "unset_statement" or kind in ("unary_op_expression", "binary_expression") and any(
                c.type.lower() in _TESTS for c in parent.children if not c.is_named):
            return _KINDS
        if kind == "parenthesized_expression" and above is not None and above[0].type in (
                "if_statement", "else_if_clause", "while_statement"):
            return _KINDS
        return frozenset()

    def give(self, name: str, start: int, gives: bool) -> None:
        """A call that the walker has to look at before this handle counts; `gives`: it sets an address."""
        self.givers.setdefault(name, []).append(start)
        if gives:
            self.first_given.setdefault(name, start)

    # ------------------------------------------------------------ curl

    def options(self, name: str, call, function: str, arguments: list) -> bool:
        if function == "curl_setopt":
            if len(arguments) != 3:
                return False
            entries = [(arguments[1], arguments[2])]
        else:
            if len(arguments) != 2 or arguments[1].type != "array_creation_expression":
                return False
            entries = [_named(e) for e in _named(arguments[1])]
        judged, gives = False, False
        for entry in entries:
            if len(entry) != 2:
                return False        # spread, or no key
            option, value = self.text(entry[0]).lstrip("\\"), _bare(entry[1])
            if option == "CURLOPT_URL":
                judged = gives = True
            elif option.startswith("CURLOPT_SSL_VERIFY"):
                if self.text(value).lower() not in _ON:
                    return False
            elif option == "CURLOPT_HTTPHEADER":
                if value.type != "array_creation_expression" or not self.headers(value):
                    return False
            elif option == "CURLOPT_CUSTOMREQUEST":
                if value.type not in ("string", "encapsed_string") or len(_named(value)) > 1:
                    return False
            elif option not in _CURL_OPTIONS:
                return False
        if judged:
            self.give(name, call.start_byte, gives)
        return True

    def headers(self, node) -> bool:
        """Whether every header that is written begins with a name, and none names the host."""
        if _HOST_HEADER.search(self.text(node)):
            return False
        lines = [node]
        if node.type == "array_creation_expression":
            lines = [_named(e)[-1] for e in _named(node) if _named(e)]
        for line in lines:
            line = _bare(line)
            while line is not None and line.type == "binary_expression":
                line = _bare(line.child_by_field_name("left"))
            if line is None or line.type not in ("string", "encapsed_string") \
                    or not _HEADER.match(self.text(line)[1:]):
                return False
        return True

    # ------------------------------------------------------------ clients

    def client_class(self, node, scope) -> str | None:
        """"laravel" or "guzzle" for the written name of a class of one of them."""
        if node is None or node.type not in ("name", "qualified_name"):
            return None
        written = self.project._class_name(self.text(node), self.project._context(scope, node))
        if self.project.cls(written) is not None:
            return None
        lower = written.lower()
        if lower in ("http", "illuminate\\support\\facades\\http"):
            return "laravel"
        return "guzzle" if lower == "guzzlehttp\\client" else None

    def client_root(self, node) -> str | None:
        """Of `new Client(...)` or `Http::withToken(...)->...`: the library, when nothing in it moves the server."""
        for _ in range(64):
            node = _bare(node)
            if node is None:
                return None
            if node.type == "object_creation_expression":
                what = next((c for c in _named(node) if c.type != "arguments"), None)
                arguments = self.arguments(node)
                if self.client_class(what, self.func) != "guzzle" or arguments is None or len(arguments) > 1 \
                        or arguments and not self.client_options(arguments[0]):
                    return None
                return "guzzle"
            if node.type == "scoped_call_expression":
                library = self.client_class(node.child_by_field_name("scope"), self.func)
                return library if library == "laravel" and self.chained(node) else None
            if node.type != "member_call_expression" or not self.chained(node):
                return None
            node = node.child_by_field_name("object")
        return None

    def chained(self, node) -> bool:
        written = node.child_by_field_name("name")
        arguments = self.arguments(node)
        if written is None or arguments is None:
            return False
        method = self.text(written).lower()
        if method not in _CHAIN:
            return False
        if any(inner.type in ("anonymous_function", "arrow_function") for a in arguments for inner, _ in _preorder(a)):
            return False
        if method == "withheaders":
            return len(arguments) == 1 and self.header_map(arguments[0])
        return method not in ("retry", "throw") or all(a.type == "integer" for a in arguments)

    def method(self, node, guzzle: bool, after=None) -> bool:
        """A method call on a client: a request with harmless options, or a harmless setting whose result stays."""
        written = node.child_by_field_name("name")
        arguments = self.arguments(node)
        if written is None or arguments is None:
            return False
        method = self.text(written).lower()
        if method not in _REQUESTS:        # `after` is what the result goes to
            return self.chained(node) and after is not None and (
                after.type == "expression_statement"
                or after.type == "member_call_expression" and after.child_by_field_name("object") == node)
        first = 2 if method in tables.HTTP_REQUESTS else 1
        if not guzzle and method != "send":
            return True         # what Laravel takes after the address is data
        return all(self.client_options(a) for a in arguments[first:])

    def client_options(self, node) -> bool:
        if node.type != "array_creation_expression":
            return False
        for entry in _named(node):
            parts = _named(entry)
            if len(parts) != 2 or parts[0].type not in ("string", "encapsed_string"):
                return False
            key = self.text(parts[0])[1:-1]
            if key not in _CLIENT_OPTIONS:
                return False
            if key == "verify" and self.text(parts[1]).lower() != "true":
                return False
            if key == "headers" and not self.header_map(parts[1]):
                return False
        return True

    def header_map(self, node) -> bool:
        """`['Accept' => ...]`: names written out, none of them the host."""
        if node.type != "array_creation_expression":
            return False
        return all(len(parts) == 2 and parts[0].type in ("string", "encapsed_string")
                   and self.text(parts[0])[1:-1].lower() != "host" for parts in map(_named, _named(node)))

    # ------------------------------------------------------------ stream contexts

    def new_context(self, node) -> bool:
        """`stream_context_create([...])` with options that are written out and harmless."""
        if node is None or node.type != "function_call_expression" or self.called(node) != "stream_context_create":
            return False
        arguments = self.arguments(node)
        if arguments is None or len(arguments) != 1 or arguments[0].type != "array_creation_expression":
            return False
        for wrapper in map(_named, _named(arguments[0])):
            if len(wrapper) != 2 or wrapper[1].type != "array_creation_expression":
                return False
            allowed = _CONTEXT_OPTIONS.get(self.text(wrapper[0])[1:-1])
            for parts in map(_named, _named(wrapper[1])):
                if allowed is None or len(parts) != 2 or parts[0].type not in ("string", "encapsed_string"):
                    return False
                key, value = self.text(parts[0])[1:-1], _bare(parts[1])
                if key not in allowed or key.startswith("verify") and self.text(value).lower() not in _ON \
                        or key == "allow_self_signed" and self.text(value).lower() not in ("false", "0") \
                        or key == "header" and not self.headers(value):
                    return False
        return True


def _unchecked(text: str) -> bool:
    """Whether a certificate check is named in a form that does not surely leave it on."""
    for found in _CHECK.finditer(text):
        if found.group("off"):
            return True
        given = _SET.match(text, found.end())
        on = ("false", "0") if "self_signed" in found.group(0).lower() else _ON
        if given is None or given.group(1).lower() not in on:
            return True
    return False


# ---------------------------------------------------------------------------- the walker's part

class Replies:
    """Methods of the walker."""

    def _asked(self, key: str, rule) -> bool:
        """Whether `rule` holds for the text of any file of the project; asked once."""
        cache = self.project._flow
        if key not in cache:
            cache[key] = any(rule(f.tree.text) for f in self.project.files.values())
        return cache[key]

    def unchecked_somewhere(self) -> bool:
        return self._asked("unchecked", lambda text: _unchecked(text.decode("utf-8", "replace")))

    def _reader(self) -> _Reader:
        cache = self.project._flow.setdefault("readers", {})
        if self.func not in cache:
            cache[self.func] = _Reader(self.project, self.func)
        return cache[self.func]

    def _reached_from_outside(self, name: str) -> bool:
        """Whether a function of the project can reach this variable of the top of a file."""
        cache = self.project._flow
        if "globals" not in cache:
            names: set = set()
            for file in self.project.files.values():
                for found in _GLOBAL.finditer(file.tree.text):
                    names.update(n.strip().decode("utf-8", "replace") for n in found.group(1).split(b","))
                for found in _GLOBALS.finditer(file.tree.text):
                    names.add("$" + found.group(1).decode() if found.group(1) else "*")
            cache["globals"] = names
        return self.func.node.type == "program" and bool(cache["globals"] & {name, "*"})

    def _plain_local(self, name: str, kind: str, node) -> _Reader | None:
        """The reader of the function, when the variable is its own and counts as `kind` where `node` uses it."""
        reader = self._reader()
        if not reader.open or kind not in reader.kinds.get(name, ()) or name not in reader.assigned \
                or self._reached_from_outside(name):
            return None
        after = bisect_right(reader.includes, reader.assigned[name])
        return None if after < len(reader.includes) and reader.includes[after] < reader.reach(node) else reader

    def handle_call(self, name: str, node, values: list, nodes: list) -> None:
        """`curl_init`, `curl_setopt` and `curl_setopt_array`: whether the address they give is the app's own."""
        handle, address = None, None
        if name == "curl_init":
            parent = node.parent
            if parent is not None and parent.type == "assignment_expression" and values:
                handle, address = parent.child_by_field_name("left"), values[0]
        elif name == "curl_setopt" and len(nodes) > 2:
            handle = nodes[0]
            if self.text(nodes[1]).lstrip("\\") == "CURLOPT_URL":
                address = values[2]
        elif name == "curl_setopt_array" and len(nodes) > 1:
            handle = nodes[0]
            address = dict(values[1].fields or ()).get("CURLOPT_URL")
        if handle is None or handle.type != "variable_name":
            return
        key = self.func, self.text(handle)
        self.judged.add(node.start_byte)
        if address is None:
            if name == "curl_init" or any(c.type == "array_element_initializer" and "CURLOPT_URL" in self.text(c)
                                          for c in _named(nodes[1] if name == "curl_setopt_array" else None)):
                self.bad_handles.add(key)
        elif not is_own(address):
            self.bad_handles.add(key)
        elif is_stored(address):
            self.stored_handles.add(key)

    def own_handle(self, node, nodes: list) -> str | None:
        """The label of the reply of `curl_exec`, where this handle asks an address of the app's own."""
        if not nodes or nodes[0].type != "variable_name" or self.unchecked_somewhere():
            return None
        name = self.text(nodes[0])
        key = self.func, name
        reader = self._plain_local(name, "curl", node)
        if reader is None or key in self.bad_handles:
            return None
        # every address of the handle that can come before this call has to be one that was looked at
        places = reader.givers.get(name, [])
        limit = reader.reach(node)
        at = self.looked_at.get(key, 0)
        while at < len(places) and places[at] in self.judged:
            at += 1
        self.looked_at[key] = at
        if at < len(places) and places[at] < limit or reader.first_given.get(name, limit) >= limit:
            return None
        return tables.STORED_REPLY if key in self.stored_handles else tables.OWN_REPLY_FIXED

    def own_fetch(self, node, name: str, address: Value, nodes: list) -> str | None:
        """The same for `file_get_contents` and `fopen`: no context, or one that is read here."""
        if not is_own(address) or self.unchecked_somewhere() \
                or self._asked("context_defaults", _CONTEXT_DEFAULTS.search):
            return None
        for at, argument in enumerate(nodes[1:], 1):
            argument = _bare(argument)
            if argument.type in ("string", "integer", "boolean", "null") and self._reader().arguments(node) is not None:
                continue
            if _CONTEXT_AT.get(name) != at:
                return None
            if argument.type == "variable_name":
                if self._plain_local(self.text(argument), "context", node) is None:
                    return None
            elif not self._reader().new_context(argument):
                return None
        return tables.STORED_REPLY if is_stored(address) else tables.OWN_REPLY_FIXED

    def own_request(self, node, address: Value) -> str | None:
        """The same for a request of an HTTP client."""
        if not is_own(address) or self.unchecked_somewhere() \
                or self._asked("client_defaults", _CLIENT_DEFAULTS.search):
            return None
        reader = self._reader()
        if node.type == "scoped_call_expression":
            good = reader.client_class(node.child_by_field_name("scope"), self.func) == "laravel" \
                and reader.method(node, guzzle=False)
        elif node.type == "member_call_expression":
            holder = _bare(node.child_by_field_name("object"))
            if holder.type == "variable_name":
                good = self._plain_local(self.text(holder), "client", node) is not None and reader.method(node, guzzle=True)
            else:
                library = reader.client_root(holder)
                good = library is not None and reader.method(node, guzzle=library == "guzzle")
        else:
            good = False
        if not good:
            return None
        return tables.STORED_REPLY if is_stored(address) else tables.OWN_REPLY_FIXED
