"""Outbound requests: certificate checks that are switched off for Guzzle and Laravel (PHP-012), and a proxy, or a
target of a cURL handle, that the request picks (SSRF-001).

Guzzle turns checking off for `false` only; null is removed, a string is the path of a certificate:
https://github.com/guzzle/guzzle/blob/7.9/src/Handler/CurlFactory.php
https://github.com/guzzle/guzzle/blob/7.9/src/Handler/StreamHandler.php
Laravel: `withoutVerifying()` sets 'verify' to false, `withOptions()` gives its array to Guzzle:
https://github.com/laravel/framework/blob/12.x/src/Illuminate/Http/Client/PendingRequest.php
"""
from __future__ import annotations

import re
from dataclasses import replace

from checks.php import tables
from checks.php.parse import _preorder, node_text
from checks.php.tables import ALL_USES, Use
from checks.php.values import TAINTED, Value
from core.models import Finding

# the classes whose arguments are options; `guzzlehttp\psr7` has objects that take none
_FACADE = frozenset({"illuminate\\support\\facades\\http", "http"})
# the position of the options: of a method, and of a verb of a client that is not the facade
_OPTIONS = {"create": 0, "withoptions": 0, "createforbaseuri": 1, "request": 2, "requestasync": 2}
_PROXIES = frozenset({"CURLOPT_PROXY", "CURLOPT_PRE_PROXY"})
_TARGETS = frozenset({"CURLOPT_RESOLVE", "CURLOPT_CONNECT_TO"})      # "host:port:address[:port]"
_GUZZLE = re.compile(rb"GuzzleHttp|Illuminate\\Http\\Client|\bHttp::|Facades\\Http\b|\buse\s+Http\s*;")
_READS = frozenset({"subscript_expression", "member_call_expression", "scoped_call_expression"})     # of the request
_PATHS = frozenset({"storage_path", "base_path", "resource_path", "public_path", "config_path", "database_path",
                    "app_path"})


# ---------------------------------------------------------------- called by the walk

def facade(cls: str, holder, static: bool) -> frozenset:
    """The mark of Laravel's HTTP facade: its verbs take no options."""
    return frozenset({"facade"}) if "facade" in holder.marks or static and cls in _FACADE else frozenset()


def client(walker, node, label: str, method: str, values: list, is_facade: bool) -> None:
    """A call on an HTTP client; "" is its constructor."""
    if method == "withoutverifying":
        name = node.child_by_field_name("name")
        _off(walker, (walker.func.file, name.start_point[0] + 1))
    if method == "":
        position = 0
    elif method == "send":
        position = 2 if is_facade else 1
    elif method in tables.HTTP_VERBS and method != "baseurl":
        position = None if is_facade else 1
    else:
        position = _OPTIONS.get(method)
    if position is None or len(values) <= position:
        return
    options = values[position]
    verify = dict(options.fields or ()).get("verify")
    if verify is not None and verify.off:       # only a written `false` has it
        _off(walker, verify.off)
    _option(walker, node, label, options, "proxy", b"proxy")


def _off(walker, place: tuple) -> None:
    walker.project._flow.setdefault("verify_off", set()).add(place)


def _proxy(walker, node, label: str, value: Value, tag: str, kind: str = "proxy") -> None:
    walker.hit(Use.URL, node, label, value, kind, tag=(kind, tag))


def _doubt(value: Value) -> Value:
    return replace(value, maybe=ALL_USES, fields=None, each=None, closed=False)


def _option(walker, node, label: str, options: Value, key: str, word: bytes) -> None:
    """The proxy among the options. Where it may be among elements that are not known one by one, request data among
    them is for review, in a file that speaks of a proxy."""
    found = dict(options.fields or ()).get(key)
    if found is None:
        if not options.closed and options.state == TAINTED and word in walker.tree.text.lower():
            _proxy(walker, node, label, _doubt(options), key)
    elif found.fields:       # Guzzle: one for each scheme, and the hosts that need none
        for scheme, value in found.fields:
            if scheme != "no":
                _proxy(walker, node, label, value, scheme)
        if not found.closed and found.state == TAINTED:
            _proxy(walker, node, label, _doubt(found), key)
    else:
        _proxy(walker, node, label, found, key)


def stream(walker, node, label: str, options: Value) -> None:
    """`stream_context_create`: the proxy is under 'http'."""
    http = dict(options.fields or ()).get("http")
    if http is None:
        _option(walker, node, label, options, "http", b"proxy")
    else:
        _option(walker, node, label, http, "proxy", b"proxy")


def curl(walker, node, label: str, option: str, value: Value, written=None) -> None:
    """One option of a cURL handle; `written` is the node of its value, where that is at hand."""
    if option in _PROXIES:
        _proxy(walker, node, label, value, option)
    elif option in _TARGETS:
        _targets(walker, node, label, value, option, written)


def curl_array(walker, node, label: str, options: Value) -> None:
    for key, value in options.fields or ():
        curl(walker, node, label, key, value)
    if not options.closed and options.state == TAINTED:
        named = dict(options.fields or ())
        for option in sorted(_PROXIES | _TARGETS):
            if option not in named and option.encode() in walker.tree.text:
                _proxy(walker, node, label, _doubt(options), option)
                return


def _targets(walker, node, label: str, value: Value, option: str, written) -> None:
    """A list of "host:port:address": the address is where the server connects to. Certain only for an entry of a list
    written in the call that is a request value itself, or has one in the place of the address. Any other request value
    is for review: it may only pick which name is sent elsewhere. A port behind the address picks no machine."""
    entries = _named(written) if written is not None and written.type == "array_creation_expression" else None
    if entries is None or value.items is None or len(entries) != len(value.items):
        from checks.php.flow import element      # the walk imports this module
        found = element(value)
        _proxy(walker, node, label, _doubt(found) if found.state == TAINTED else found, option, "target")
        return
    for number, (entry, item) in enumerate(zip(entries, value.items)):
        entry = _named(entry)[-1]
        pieces = _pieces(walker.tree, entry)
        unfixed = [i for i, piece in enumerate(pieces) if piece is None]
        if not unfixed:
            continue
        before = sum((piece or "").count(":") for piece in pieces[:unfixed[0]])
        if option == "CURLOPT_CONNECT_TO" and before >= 3:
            continue
        sure = before >= 2 or len(pieces) == 1 and entry.type in _READS
        if not sure and item.state == TAINTED:
            item = _doubt(item)
        _proxy(walker, node, label, item, f"{option} {number}", "target")


def _pieces(tree, node) -> list:
    """The pieces of a joined or filled-in text in their order: what is written as it stands, None for the rest."""
    out, todo = [], [node]
    while todo:
        current = todo.pop()
        operator = current.child_by_field_name("operator") if current.type == "binary_expression" else None
        if operator is not None and operator.type == ".":
            todo += [current.child_by_field_name("right"), current.child_by_field_name("left")]
        elif current.type == "encapsed_string":
            todo.extend(reversed(_named(current)))
        elif current.type in ("string", "string_content", "escape_sequence"):
            out.append(node_text(tree, current))
        else:
            out.append(None)
    return out


# ---------------------------------------------------------------- certificate checks

def _named(node) -> list:
    return [c for c in node.named_children if c.type != "comment"]


def _is_key(tree, node) -> bool:
    """'verify', or `RequestOptions::VERIFY`."""
    if node.end_byte - node.start_byte > 80:
        return False
    text = node_text(tree, node)
    if node.type in ("string", "encapsed_string"):
        return text[1:-1] == "verify"
    return node.type == "class_constant_access_expression" and text.replace(" ", "").endswith("RequestOptions::VERIFY")


def _on(tree, node) -> bool:
    """Whether the value written here surely leaves the check on: true, null, a number but 0, or a text."""
    todo = [node]
    while todo:
        current = todo.pop()
        kind = current.type
        if kind == "parenthesized_expression":
            todo.extend(_named(current))
        elif kind == "conditional_expression":
            todo.append(current.child_by_field_name("body") or current.child_by_field_name("condition"))
            todo.append(current.child_by_field_name("alternative"))
        elif kind == "binary_expression":
            operator = current.child_by_field_name("operator")
            if operator is not None and operator.type == "??":
                todo += [current.child_by_field_name("left"), current.child_by_field_name("right")]
            elif operator is None or operator.type != ".":
                return False
        elif kind == "function_call_expression":
            function = current.child_by_field_name("function")
            if function is None or node_text(tree, function).lstrip("\\").lower() not in _PATHS:
                return False
        elif kind == "boolean":
            if node_text(tree, current).lower() != "true":
                return False
        elif kind == "integer":
            if node_text(tree, current) == "0":
                return False
        elif kind not in ("null", "string", "encapsed_string", "heredoc", "array_creation_expression"):
            return False
    return True


def _written(tree) -> set:
    """The lines of a Guzzle or Laravel file where checking may be switched off."""
    out = set()
    for node, _ in _preorder(tree.root):
        kind, found = node.type, None
        if kind == "array_element_initializer":
            parts = _named(node)
            if len(parts) == 2 and _is_key(tree, parts[0]) and not _on(tree, parts[1]):
                found = parts[0]
        elif kind == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and right is not None and left.type == "subscript_expression":
                parts = _named(left)
                if len(parts) == 2 and _is_key(tree, parts[1]) and not _on(tree, right):
                    found = parts[1]
        elif kind in ("member_call_expression", "scoped_call_expression", "nullsafe_member_call_expression"):
            name = node.child_by_field_name("name")
            if name is not None and node_text(tree, name).lower() == "withoutverifying":
                found = name
        if found is not None and not (tree.unread and tree.is_unread(found)):
            out.add(found.start_point[0] + 1)
    return out


def findings(project) -> list:
    """PHP-012, one for a line: certain where a client that is known surely gets `false`, otherwise for review."""
    sure = project.__dict__.get("_flow", {}).get("verify_off", set())      # none where nothing was walked
    places = set(sure)
    for rel, file in project.files.items():
        text = file.tree.text
        if b"verify" in text.lower() and _GUZZLE.search(text):
            places.update((rel, line) for line in _written(file.tree))
    out = []
    for rel, line in sorted(places):
        certain = (rel, line) in sure
        text = ("The certificate of the server is not checked for this request, so anyone between the two can read "
                "and change the traffic." if certain else
                "The certificate check of an outbound request may be switched off here. Check which value 'verify' "
                "gets, and where these options are used.")
        out.append(Finding(check_id="PHP-012", severity="high", title="TLS verification disabled", description=text,
                           file=rel, line=line, confidence=None if certain else "REVIEW"))
    return out
