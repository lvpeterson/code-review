"""Who answered an outbound call. A reply is request data of its own kind; when the address that was asked is one the
app chose itself (a constant, configuration, the environment, its database) and the connection is checked, the reply
is "for review" and not certain. Where any of that is not known, it stays certain.

`Replies` is a part of the walker of `flow.py`: it keeps what was done to each curl handle of a function. That is read
without order: one bad address or one switched-off check anywhere in the function counts for the handle.
"""
from __future__ import annotations

import re

from checks.php import tables
from checks.php.parse import _preorder
from checks.php.values import PLAIN, TAINTED, Value

_URL_OR_CHECK = re.compile(rb"CURLOPT_URL|CURLOPT_SSL_|curl_setopt_array|curl_setopt\s*\([^,()]*,\s*\$")
# a certificate check that is switched off, or set to something that is not plainly "on", anywhere in the project
_UNCHECKED = re.compile(r"""['"]verify(?:_peer|_peer_name|_host)?['"]\s*(?:=>|,)(?!\s*(?:true|1)\b)"""
                        r"""|withoutVerifying|CURLOPT_SSL_VERIFY[A-Z]+\s*(?:=>|,)\s*(?:false\b|0\b)""", re.I)
_ON = frozenset({"true", "1", "2"})
_DEPTH = 3      # helpers that a handle is passed through
_HOST = re.compile(r"https?://[^/?#\s\\]+[/?#]", re.I)


def is_own(value: Value) -> bool:
    """Whether the app itself chose this address. A value that was not followed may be anyone's, but not where the
    server is written out before it: then only the client's text counts against the address."""
    first = value.parts[0] if value.parts and not value.either else value
    hosted = bool(_HOST.match(first.const or ""))
    todo = [value]
    while todo:
        current = todo.pop()
        if current.parts:
            todo.extend(current.parts)
        elif current.const is None and current.state != PLAIN:
            if current.state == TAINTED:
                if not (current.source or "").startswith(tables.OWN_REPLY):
                    return False
            elif not hosted and not current.marks & {"record", "fetched", "setting"}:
                return False
    return True


class Replies:
    """Methods of the walker."""

    def unchecked_somewhere(self) -> bool:
        cache = self.project._flow
        if "unchecked" not in cache:
            cache["unchecked"] = any(_UNCHECKED.search(f.tree.text.decode("utf-8", "replace"))
                                     for f in self.project.files.values())
        return cache["unchecked"]

    def handle(self, node) -> list | None:
        """[has an address, something is against it] of the handle that this variable holds."""
        if node is None or node.type != "variable_name":
            return None
        return self.handles.setdefault((self.func, self.text(node)), [False, False])

    def handle_call(self, name: str, node, values: list, nodes: list) -> None:
        """`curl_init`, `curl_setopt` and `curl_setopt_array`: what they say of the handle."""
        if name == "curl_init":
            parent = node.parent
            if parent is not None and parent.type == "assignment_expression" and values:
                state = self.handle(parent.child_by_field_name("left"))
                if state is not None:
                    state[0], state[1] = True, state[1] or not is_own(values[0])
            return
        state = self.handle(nodes[0]) if nodes else None
        if state is None:
            return
        if name == "curl_setopt" and len(nodes) > 2:
            self._option(state, self.text(nodes[1]).lstrip("\\"), values[2], self.text(nodes[2]))
        elif name == "curl_setopt_array" and len(nodes) > 1:
            if nodes[1].type != "array_creation_expression":
                state[1] = True
                return
            fields = dict(values[1].fields or ())
            for entry in (c for c in nodes[1].named_children if c.type != "comment"):
                parts = [c for c in entry.named_children if c.type != "comment"]
                if len(parts) != 2:
                    state[1] = True     # spread, or no constant option
                    continue
                option = self.text(parts[0]).lstrip("\\")
                self._option(state, option, fields.get("CURLOPT_URL"), self.text(parts[1]))

    def _option(self, state: list, option: str, value: Value | None, written: str) -> None:
        if not option.startswith("CURLOPT_"):
            state[1] = True
        elif option == "CURLOPT_URL":
            state[0], state[1] = True, state[1] or value is None or not is_own(value)
        elif option.startswith("CURLOPT_SSL_VERIFY") and written.strip().lower() not in _ON:
            state[1] = True

    def own_handle(self, nodes: list) -> bool:
        """Whether `curl_exec` of this handle asks an address of the app's own, with the certificate checked."""
        state = self.handle(nodes[0]) if nodes else None
        if not state or not state[0] or state[1]:
            return False
        return not self._changed_elsewhere(self.func, self.text(nodes[0]))

    def _changed_elsewhere(self, func, name: str) -> bool:
        """Whether a function that the handle is passed to may give it another address or switch its check off."""
        cache = self.project._flow.setdefault("handed", {})
        if (func, name) not in cache:
            cache[func, name] = False       # while it is worked out
            cache[func, name] = self._handed(func, name, _DEPTH)
        return cache[func, name]

    def _handed(self, func, name: str, depth: int) -> bool:
        cache = self.project._flow.setdefault("handed_on", {})
        key = (func, name, depth)
        if key not in cache:
            cache[key] = self._passed_on(func, name, depth)
        return cache[key]

    def _passed_on(self, func, name: str, depth: int) -> bool:
        tree = self.project.files[func.file].tree
        for node, _ in _preorder(func.node):
            if node.type in ("assignment_expression", "reference_assignment_expression"):
                right = node.child_by_field_name("right")
                if right is not None and tree.text[right.start_byte:right.end_byte].decode("utf-8", "replace") == name:
                    return True         # under another name it may be given anything
            if not node.type.endswith("call_expression"):
                continue
            arguments = node.child_by_field_name("arguments")
            given = [i for i, a in enumerate(c for c in (arguments.named_children if arguments else ())
                                             if c.type == "argument")
                     if tree.text[a.start_byte:a.end_byte].decode("utf-8", "replace") == name]
            if not given:
                continue
            function = node.child_by_field_name("function")
            if function is not None and tree.text[function.start_byte:function.end_byte].startswith(b"curl_"):
                continue
            target = self.project.resolve_call(node, func)
            if target.kind != "project" or target.func is None or not depth:
                return True
            body = target.func.node
            if _URL_OR_CHECK.search(self.project.files[target.func.file].tree.text[body.start_byte:body.end_byte]):
                return True
            for i in given:
                if i < len(target.func.params) and self._handed(target.func, "$" + target.func.params[i].name, depth - 1):
                    return True
        return False
