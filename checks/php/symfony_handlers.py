"""What a Symfony controller, the project's listeners and its security calls do: guards, signs of a check, changes of
data, and checks that stop no one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from checks.php.parse import _preorder, node_text
from checks.php.project import (Cls, Func, Project, _arguments, _bare, _BUILTINS, _CALLERS, _literal, _NAMES,
                                _value, _variable, _written)
from checks.php.symfony_security import voter_classes
from checks.php.symfony_values import ancestors, attributes, class_name, doc_comment, method, value

ABSTRACT_CONTROLLERS = frozenset({"symfony\\bundle\\frameworkbundle\\controller\\abstractcontroller",
                                  "symfony\\bundle\\frameworkbundle\\controller\\controller"})
_CHECKERS = frozenset({"symfony\\bundle\\securitybundle\\security", "symfony\\component\\security\\core\\security",
                       "symfony\\component\\security\\core\\authorization\\authorizationcheckerinterface"})
_EVENTS = frozenset({"symfony\\component\\httpkernel\\event\\" + n for n in (
    "requestevent", "controllerevent", "controllerargumentsevent", "filtercontrollerevent", "getresponseevent")})
_EVENT_TEXT = re.compile(r"KernelEvents::(?:REQUEST|CONTROLLER)\w*|['\"]kernel\.(?:request|controller)\w*['\"]"
                         r"|\b(?:Request|Controller|ControllerArguments)Event::class")
_SIGNS = frozenset({"getuser", "isgranted", "denyaccessunlessgranted", "createaccessdeniedexception",
                    "accessdeniedexception", "accessdeniedhttpexception", "unauthorizedhttpexception"})
_MANAGERS = frozenset({"doctrine\\orm\\entitymanagerinterface", "doctrine\\orm\\entitymanager",
                       "doctrine\\persistence\\objectmanager", "doctrine\\common\\persistence\\objectmanager"})
_REPOSITORIES = frozenset({"doctrine\\bundle\\doctrinebundle\\repository\\serviceentityrepository",
                           "doctrine\\orm\\entityrepository"})
_CALLS = frozenset({"member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression",
                    "function_call_expression"})
_SQL = re.compile(r"\s*(delete|update)\b", re.I)
_FINDS = frozenset({"find", "findoneby", "findby", "findoneorfail", "getreference"})
_WRITES = frozenset({"persist", "flush", "remove", "delete", "insert", "update", "executestatement", "save", "send",
                     "move", "unlink", "file_put_contents", "move_uploaded_file", "rename", "mkdir", "rmdir"})
_LOGIN_WORDS = frozenset({"ispasswordvalid", "hashpassword", "encodepassword", "password_verify", "password_hash",
                          "hash_equals", "hash_hmac"})
_FOLLOWED = 40
# how far a way to a stop is followed
_STOP_DEPTH = 6
_STOP_CALLS = 120
_UNDER = frozenset({"if_statement", "switch_statement", "match_expression", "conditional_expression",
                    "while_statement", "for_statement", "foreach_statement", "do_statement", "catch_clause"})
_EITHER = frozenset({"&&", "||", "and", "or", "??"})
_FINE = re.compile(r"(?:^|::)HTTP_(?:OK|CREATED|ACCEPTED|NO_CONTENT|RESET_CONTENT|PARTIAL_CONTENT)$")
_REFUSED = re.compile(r"(?:^|::)HTTP_(?:UNAUTHORIZED|FORBIDDEN)$")
_NOT_FOUND = re.compile(r"(?:404|(?:\w+::)?HTTP_NOT_FOUND)$")
_FOUNDATION = "symfony\\component\\httpfoundation\\"
_NOT_FOUND_EXCEPTION = "symfony\\component\\httpkernel\\exception\\notfoundhttpexception"
_FORM_TYPE = "symfony\\component\\form\\abstracttype"
# what a form type that looks at who is asking would name
_ASKS = (b"userpassword", b"security", b"tokenstorage", b"authorizationchecker", b"isgranted", b"getuser",
         b"accessdenied", b"unauthorizedhttp", b"addeventsubscriber")
_TYPES = 40     # classes of one form that are looked at
# builtins that run what they are given, or may stop on their own
_UNSURE_BUILTINS = frozenset({"assert", "trigger_error", "user_error"}) | frozenset(_CALLERS)


@dataclass
class Facts:
    sign: str = ""          # where a check may be made
    changes: bool = False   # an existing record is changed or deleted
    writes: bool = False
    by_id: bool = False
    login: bool = False     # a password or signature is looked at
    json: bool = False
    html: bool = False


def _name(tree, node) -> str:
    named = node.child_by_field_name("name") or node.child_by_field_name("function")
    return node_text(tree, named).lstrip("\\").lower() if named is not None and named.type in ("name", *_NAMES) else ""


def _ends(tree, node) -> bool:
    """`exit` or `die`. With no parentheses inside an expression the grammar reads it as a name."""
    if node.type == "exit_statement":
        return True
    return node.type == "name" and node.parent is not None and node.parent.type in (
        "binary_expression", "conditional_expression", "expression_statement", "parenthesized_expression",
        "assignment_expression") and node_text(tree, node).lower() in ("exit", "die")


def _type_names(project: Project, name: str | None) -> set:
    """A type and what it extends, in lower case."""
    if not name:
        return set()
    cls = project.cls(name)
    return {name.lower()} | (ancestors(project, cls)[1] if cls is not None else set())


def _receiver(project: Project, tree, call, func: Func) -> set:
    holder = call.child_by_field_name("object")
    if holder is None:
        return set()
    text = node_text(tree, holder)[:200]
    if re.fullmatch(r"\$this->getEntityManager\(\)", text) and func.cls is not None:
        if ancestors(project, func.cls)[1] & _REPOSITORIES:
            return set(_MANAGERS)
    if re.fullmatch(r"\$this->(?:getDoctrine\(\)|\w+)->getManager\(\)", text):
        return set(_MANAGERS)
    kind = project._type_of(tree, holder, func)
    return _type_names(project, kind.cls) if kind is not None else set()


def facts(project: Project, func: Func) -> Facts:
    """What the handler does, itself and in the project's functions it calls, two levels deep."""
    out = Facts()
    todo, seen = [(func, 0)], {func}
    sets_loaded = flushes = False
    for current, depth in todo:
        tree = project.files[current.file].tree
        body = current.node.child_by_field_name("body")
        if body is None:
            continue
        own = current is func or current.cls is func.cls
        loaded = {p.name for p in current.params if p.type and project.cls(p.type) is not None}
        for node, _ in _preorder(body):
            kind = node.type
            if kind == "name" or kind == "qualified_name":
                word = node_text(tree, node).rpartition("\\")[2].lower()
                if word in _SIGNS and own and not out.sign:
                    out.sign = f"{current.file}:{node.start_point[0] + 1}"
            elif kind == "assignment_expression":
                right = _bare(node.child_by_field_name("right"))
                target = _variable(tree, node.child_by_field_name("left"))
                if target and right is not None and right.type == "member_call_expression" \
                        and _name(tree, right).startswith("find"):
                    loaded.add(target)
            elif kind == "object_creation_expression":
                if "jsonresponse" in node_text(tree, node)[:80].lower():
                    out.json = True
            if kind not in _CALLS:
                continue
            called = _name(tree, node)
            args = [_value(a) for a in _arguments(node) if a.type == "argument"]
            out.writes = out.writes or called in _WRITES
            out.login = out.login or called in _LOGIN_WORDS or "signature" in called
            flushes = flushes or called == "flush"
            if current is func:
                out.json = out.json or called == "json" or called == "json_encode"
                out.html = out.html or called in ("render", "renderview", "renderform")
            if called in _FINDS or called.startswith(("findoneby", "findby")):
                out.by_id = out.by_id or any(a is not None and a.type not in ("string", "integer") for a in args)
            if called.startswith("set") and _variable(tree, node.child_by_field_name("object")) in loaded:
                sets_loaded = True
            if called in ("remove", "delete") and args and _receiver(project, tree, node, current) & (
                    _MANAGERS | _REPOSITORIES):
                out.changes = True
            if called in ("query", "exec", "executestatement", "executequery", "createquery", "prepare",
                          "executeupdate") and args and args[0] is not None \
                    and args[0].type in ("string", "encapsed_string") and _SQL.match(node_text(tree, args[0])[1:40]):
                out.changes = True
            if called in ("delete", "update") and "createQueryBuilder" in node_text(tree, node)[:400]:
                out.changes = True
            if depth < 2 and len(seen) < _FOLLOWED and node.type != "object_creation_expression":
                target = project.resolve_call(node, project.scope_at(current.file, node))
                if target.kind == "project" and target.func is not None and target.func not in seen:
                    seen.add(target.func)
                    todo.append((target.func, depth + 1))
        if current is func:
            for param in func.node.child_by_field_name("parameters").named_children:
                if func.cls is not None and any(a.name.rpartition("\\")[2].lower() == "currentuser"
                                                for a in attributes(project, func.cls, param)):
                    out.sign = out.sign or f"{func.file}:{param.start_point[0] + 1}"
            for param in func.params:
                entity = project.cls(param.type) if param.type else None
                if entity is not None and any(a.name.lower() == "doctrine\\orm\\mapping\\entity"
                                              for a in attributes(project, entity, entity.node)):
                    out.by_id = True        # Doctrine loads it by what the path says
                if param.type and param.type.lower() in _CHECKERS | {
                        "symfony\\component\\security\\core\\user\\userinterface"}:
                    out.sign = out.sign or f"{func.file}:{func.node.start_point[0] + 1}"
    out.changes = out.changes or sets_loaded and flushes
    out.writes = out.writes or out.changes
    return out


# ---------------------------------------------------------------- where a request may be stopped

def _status(tree, node) -> str:
    """"fine" for a 2xx status, else "stop"."""
    text = node_text(tree, node)[:80] if node is not None else ""
    return "fine" if re.fullmatch(r"2\d\d", text) or _FINE.search(text) else "stop"


def _stopping_call(project: Project, tree, node) -> bool:
    """Whether a call or `new`, made under a condition, answers 4xx or sends the client elsewhere."""
    args = [a for a in _arguments(node) if a.type == "argument"]
    status = next((a for a in args if a.child_by_field_name("name") is not None
                   and node_text(tree, a.child_by_field_name("name")) == "status"), None)
    if node.type == "object_creation_expression":
        named = next((c for c in node.named_children if c.type in ("name", *_NAMES)), None)
        name = node_text(tree, named).rpartition("\\")[2].lower() if named is not None else ""
        if name == "redirectresponse":
            return True
        if not name.endswith("response"):
            return False
    else:
        name = _name(tree, node)
        if "redirect" in name:
            return True
        if name in ("setstatuscode", "http_response_code"):
            return bool(args) and _status(tree, _value(args[0])) == "stop"
        if name == "header":
            text = node_text(tree, args[0]).lower() if args else ""
            return "location:" in text or "http/" in text or len(args) > 2
        if name != "json":
            return False
    if status is None and len(args) > 1 and args[1].child_by_field_name("name") is None:
        status = args[1]
    return status is not None and _status(tree, _value(status)) == "stop"


def _assigned(tree, body) -> dict:
    """variable name -> the expressions assigned to it in a function; None for one set in another way."""
    out: dict = {}
    for node, _ in _preorder(body):
        if node.type in ("assignment_expression", "augmented_assignment_expression",
                         "reference_assignment_expression"):
            target = _variable(tree, node.child_by_field_name("left"))
            if target:
                plain = node.type == "assignment_expression"
                out.setdefault(target, []).append(_bare(node.child_by_field_name("right")) if plain else None)
    return out


class _Found:
    """What a stop in one function hangs on: only a record that was not found, or a submitted form."""
    def __init__(self, project: Project, func: Func, handler: bool, path: frozenset):
        self.project, self.func, self.handler, self.path = project, func, handler, path
        self.tree = project.files[func.file].tree
        self.assigned = _assigned(self.tree, func.node)

    def parameter(self, name: str):
        """A parameter of the handler with no attribute, which could take its value from elsewhere."""
        listed = self.func.node.child_by_field_name("parameters")
        for param, node in zip(self.func.params, [c for c in listed.named_children if c.type != "comment"]):
            if param.name == name:
                return None if any(c.type == "attribute_list" for c in node.named_children) else param
        return None

    def in_path(self, node) -> bool:
        """A parameter of the handler that the route's path gives."""
        name = _variable(self.tree, _bare(node))
        if not name or name in self.assigned or name not in self.path:
            return False
        param = self.parameter(name)
        return param is not None and (param.type or "").lower() in ("", "int", "string")

    def lookup(self, node) -> bool:
        """`$repository->find($id)`, `$id` being a part of the path."""
        node = _bare(node)
        if node is None or node.type != "member_call_expression" or _name(self.tree, node) != "find":
            return False
        holder = _bare(node.child_by_field_name("object"))
        repository = holder is not None and holder.type == "member_call_expression" \
            and _name(self.tree, holder) == "getrepository" \
            or _receiver(self.project, self.tree, node, self.func) & (_REPOSITORIES | _MANAGERS)
        if not repository or self.project.resolve_call(node, self.func).kind == "project":
            return False        # not a repository, or one whose own `find` may do more
        args = _arguments(node)
        if not args or any(a.type != "argument" or a.child_by_field_name("name") is not None for a in args):
            return False
        *first, last = [_bare(_value(a)) for a in args]
        return self.in_path(last) and all(a.type == "class_constant_access_expression"
                                          and node_text(self.tree, a).lower().endswith("::class") for a in first)

    def record(self, name: str) -> bool:
        """Whether a variable holds a record or nothing."""
        if name in self.assigned:
            return all(value is not None and self.lookup(value) for value in self.assigned[name])
        param = self.parameter(name)
        entity = self.project.cls(param.type) if param is not None and param.type else None
        return entity is not None and (
            any(a.name.lower() == "doctrine\\orm\\mapping\\entity"
                for a in attributes(self.project, entity, entity.node))
            or "@ORM\\Entity" in doc_comment(self.project, entity, entity.node))

    def missing(self, condition) -> bool:
        """`!$v`, `$v === null`, `is_null($v)` or `empty($v)` of a record."""
        node = _bare(condition)
        if node is None:
            return False
        tested = None
        if node.type == "unary_op_expression" and node.children[0].type == "!":
            tested = _bare(node.named_children[-1])
        elif node.type == "binary_expression":
            sides = [_bare(node.child_by_field_name(s)) for s in ("left", "right")]
            operator = node.child_by_field_name("operator")
            if operator is not None and operator.type in ("===", "==") and None not in sides \
                    and "null" in [s.type for s in sides]:
                tested = next((s for s in sides if s.type != "null"), None)
        elif node.type == "function_call_expression" and _name(self.tree, node) in ("is_null", "empty"):
            args = _arguments(node)
            tested = _bare(_value(args[0])) if len(args) == 1 else None
        name = _variable(self.tree, tested) if tested is not None else ""
        return bool(name) and self.record(name)

    def inherited(self, call, names: tuple) -> bool:
        """`$this->name(...)`, one of `names`, that the project does not define itself."""
        return call is not None and call.type == "member_call_expression" \
            and _variable(self.tree, call.child_by_field_name("object")) == "this" \
            and _name(self.tree, call) in names \
            and self.project.resolve_call(call, self.func).kind != "project"

    def made(self, node) -> str:
        """The class that `new X(...)` names, in lower case; "" for anything else."""
        if node is None or node.type != "object_creation_expression":
            return ""
        named = next((c for c in node.named_children if c.type in ("name", *_NAMES)), None)
        if named is None:
            return ""
        return self.project.resolve_name(_written(self.tree, named), self.func, "class").lower()

    def not_found(self, node) -> bool:
        """A plain 404: the framework's exception for it, or an answer with that status."""
        if node.type == "throw_expression":
            thrown = _bare(next((c for c in node.named_children if c.type != "comment"), None))
            return self.inherited(thrown, ("createnotfoundexception",)) or self.made(thrown) == _NOT_FOUND_EXCEPTION
        if self.made(node) not in (_FOUNDATION + "response", _FOUNDATION + "jsonresponse") \
                and not self.inherited(node, ("json",)):
            return False
        args = [a for a in _arguments(node) if a.type == "argument"]
        status = next((a for a in args if a.child_by_field_name("name") is not None
                       and node_text(self.tree, a.child_by_field_name("name")) == "status"), None)
        if status is None and len(args) > 1 and args[1].child_by_field_name("name") is None:
            status = args[1]
        return status is not None and _NOT_FOUND.fullmatch(node_text(self.tree, _value(status))[:80]) is not None

    def only(self, node) -> bool:
        """Whether this stop, written in the handler, is a plain 404 reached just because a record was not found."""
        if not self.handler or not self.not_found(node):
            return False
        above = node.parent
        while above is not None and above != self.func.node:
            if above.type in ("anonymous_function", "arrow_function"):
                return False        # its variables are not the handler's
            above = above.parent
        here = node
        for _ in range(4):
            above = here.parent
            if above is None:
                return False
            if above.type == "binary_expression" and above.child_by_field_name("operator").type == "??" \
                    and here.type == "throw_expression":
                return self.lookup(above.child_by_field_name("left"))
            if above.type == "if_statement":
                return self.missing(above.child_by_field_name("condition"))
            if above.type not in ("compound_statement", "expression_statement", "return_statement"):
                return False
            here = above
        return False

    def form(self, name: str) -> str:
        """The type class of a variable that only holds the handler's own `createForm(X::class, ...)`, or ""."""
        given = self.assigned.get(name, ())
        if not self.handler or len(given) != 1 or any(p.name == name for p in self.func.params) \
                or not self.inherited(given[0], ("createform",)):
            return ""
        args = _arguments(given[0])
        first = _bare(_value(args[0])) if args and args[0].type == "argument" \
            and args[0].child_by_field_name("name") is None else None
        if first is None or first.type != "class_constant_access_expression":
            return ""
        text = node_text(self.tree, first)
        return self.project.resolve_name(text[:-7], self.func, "class") if text.lower().endswith("::class") else ""

    def handles(self, node) -> str:
        """The form's type, when this is `$form->handleRequest($request)` of the handler's own form."""
        if node.type != "member_call_expression" or _name(self.tree, node) != "handlerequest":
            return ""
        args = _arguments(node)
        if len(args) != 1 or args[0].type != "argument":
            return ""
        given = _variable(self.tree, _value(args[0]))
        if given in self.assigned or not any(
                p.name == given and (p.type or "").lower() == _FOUNDATION + "request" for p in self.func.params):
            return ""
        return self.form(_variable(self.tree, node.child_by_field_name("object")) or "")

    def success(self, node) -> str:
        """The form's type, when `node` is a redirect returned right under an `if` of the handler's body whose whole
        condition is that the form was submitted or is valid."""
        if not self.inherited(node, ("redirecttoroute", "redirect")) \
                and self.made(node) != _FOUNDATION + "redirectresponse":
            return ""
        given = node.parent
        if given is None or given.type != "return_statement":
            return ""
        asked = given.parent
        if asked is not None and asked.type == "compound_statement":
            asked = asked.parent
        if asked is None or asked.type != "if_statement" \
                or asked.parent != self.func.node.child_by_field_name("body"):
            return ""
        parts = [_bare(asked.child_by_field_name("condition"))]
        operator = parts[0].child_by_field_name("operator") if parts[0].type == "binary_expression" else None
        if operator is not None and operator.type in ("&&", "and"):
            parts = [_bare(parts[0].child_by_field_name(s)) for s in ("left", "right")]
        names = set()
        for part in parts:
            if part is None or part.type != "member_call_expression" or _arguments(part) \
                    or _name(self.tree, part) not in ("issubmitted", "isvalid"):
                return ""
            names.add(_variable(self.tree, part.child_by_field_name("object")))
        return self.form(names.pop() or "") if len(names) == 1 else ""


class Stops:
    """Where a request may be stopped on the way: by an exit, a throw, a 4xx answer or a redirect under a condition,
    or by a call of something that is not known, in a function or in what it calls. What is not followed counts as a
    stop."""
    def __init__(self, project: Project):
        self.project = project
        self.seen: dict = {}
        self.types: dict = {}

    def one(self, func: Func, under: bool, handler: bool, path: frozenset) -> tuple[str, list, list]:
        """(the first stop written in this function, [(what it calls, whether under a condition, the place)], the
        places of a form's success redirect)."""
        key = (func, under, handler, path)
        if key not in self.seen:
            self.seen[key] = self._one(func, under, handler, path)
        return self.seen[key]

    def _one(self, func: Func, under: bool, handler: bool, path: frozenset) -> tuple[str, list, list]:
        project = self.project
        tree = project.files[func.file].tree
        if func.unread:
            return f"code on the way was not read ({func.file}:{func.node.start_point[0] + 1})", [], []
        body = func.node.child_by_field_name("body")
        if body is None:
            return "", [], []
        found = _Found(project, func, handler, path)
        calls: list = []
        forms: list = []
        returned = False        # an earlier return under a condition: what follows runs only without it
        todo = [(body, under)]
        while todo:
            node, below = todo.pop()
            below = below or returned
            kind = node.type
            place = f"{func.file}:{node.start_point[0] + 1}"
            stop = kind == "throw_expression" or _ends(tree, node)
            if kind == "return_statement":
                returned = returned or below
            elif not stop and kind in ("name", "qualified_name") and below:
                stop = _REFUSED.search(node_text(tree, node)[:80]) is not None
            elif kind in _CALLS or kind == "object_creation_expression":
                stop = below and _stopping_call(project, tree, node)
                if not stop and kind == "function_call_expression" and _name(tree, node) in ("exit", "die"):
                    stop = True
                stop = stop or self.runs(func, node) is None
                handled = found.handles(node)
                if not (handled and self.asks_no_one(handled)):
                    calls.append((node, below, place))
            if stop and not found.only(node):
                sent = found.success(node)
                if not (sent and self.asks_no_one(sent)):
                    return f"the request may be stopped on the way ({place})", [], []
                forms.append(place)
            inner = below or kind in _UNDER
            children = node.named_children
            if kind == "binary_expression":
                operator = node.child_by_field_name("operator")
                if operator is not None and operator.type in _EITHER:
                    right = node.child_by_field_name("right")
                    todo += [(c, below or c == right) for c in reversed(children)]
                    continue
            if kind in ("if_statement", "while_statement", "switch_statement"):
                asked = node.child_by_field_name("condition")
                todo += [(c, below if c == asked else True) for c in reversed(children)]
                continue
            todo += [(c, inner) for c in reversed(children)]
        return "", calls, forms

    def runs(self, func: Func, node) -> list | None:
        """For a call of something computed, or of a builtin that runs what it is given: the project functions that
        surely run, [] when there is nothing more to follow, None when what runs is not known."""
        project = self.project
        tree = project.files[func.file].tree
        if node.type == "object_creation_expression":
            first = node.named_children[0] if node.named_children else None
            computed = first is not None and first.type not in ("name", *_NAMES, "relative_scope", "arguments",
                                                                "anonymous_class", "attribute_list",
                                                                "declaration_list")
            return None if computed and project.resolve_call(
                node, project.scope_at(func.file, node)).kind == "unresolved" else []
        if node.type != "function_call_expression":
            named = node.child_by_field_name("name")
            return [] if named is not None and named.type == "name" else None
        function = node.child_by_field_name("function")
        scope = project.scope_at(func.file, node)
        if function.type not in _NAMES:
            return self.callee(scope, function)
        target = project.resolve_call(node, scope)
        at = _CALLERS.get(target.name) if target.kind == "builtin" else None
        if at is None:
            return []
        args = _arguments(node)
        if any(a.type != "argument" or a.child_by_field_name("name") is not None
               or any(c.type == "..." for c in a.children) for a in args[:at + 1]):
            return None
        return self.callee(scope, _value(args[at])) if len(args) > at else []

    def callee(self, scope: Func, node) -> list | None:
        """What calling this value runs, as `runs` says it."""
        project = self.project
        tree = project.files[scope.file].tree
        node = _bare(node)
        if node is None:
            return None
        if node.type in ("anonymous_function", "arrow_function"):
            return []       # its code is walked where it is written
        if node.type == "null":
            return []
        if node.type in ("string", "encapsed_string"):
            text = _literal(tree, node)
            return [] if text is not None and text.lower() in _BUILTINS - _UNSURE_BUILTINS else None
        method_name = "__invoke"
        if node.type == "array_creation_expression":
            items = [c for c in node.named_children if c.type != "comment"]
            parts = [[c for c in i.named_children if c.type != "comment"] for i in items]
            if len(parts) != 2 or any(len(p) != 1 for p in parts):
                return None
            (holder,), (named,) = parts
            method_name = (_literal(tree, named) or "").lower() if named.type in ("string", "encapsed_string") else ""
            if not method_name:
                return None
            node = holder
        kind = project._type_of(tree, node, scope)
        if kind is None:
            return None
        if kind.closure is not None:
            return None if kind.closure.unread else [kind.closure]
        if kind.cls is None or project.cls(kind.cls) is None:
            return None
        target = project._dispatch(kind, method_name, scope, instance=True)
        return [target.func] if target.kind == "project" and target.func is not None else None

    def targets(self, func: Func, node) -> tuple[list, bool]:
        """(the project functions a call may run, whether there are too many to say)."""
        project = self.project
        run = self.runs(func, node)
        if run:
            return run, False
        target = project.resolve_call(node, project.scope_at(func.file, node))
        if target.func is not None:
            return [target.func], False
        holder = _bare(node.child_by_field_name("object"))
        # `$request->query->get()`: a part of something else, of which nothing says it is the project's
        chained = holder is not None and holder.type == "member_access_expression" \
            and _variable(project.files[func.file].tree, holder.child_by_field_name("object")) != "this"
        known = target.cls is not None and project.cls(target.cls) is not None
        if target.kind != "unresolved" or chained and not known:
            return [], False
        return list(target.candidates), bool(target.cut) or known and len(project._family(target.cls)) >= 50

    def on_the_way(self, entries: list, given: bool = False, path: frozenset = frozenset(),
                   forms: list | None = None) -> str:
        """Why a request may be stopped in `entries` [(function, whether it is the handler)], or "". `given` says that
        code from outside the project which gets one of their parameters may stop it too. `path` are the names that
        the route's path gives; the places of a form's success redirect are put in `forms`, not answered."""
        todo = [(func, False, handler, 0) for func, handler in entries]
        done = {(f, u, h) for f, u, h, _ in todo}
        for func, under, handler, depth in todo:
            why, calls, sent = self.one(func, under, handler, path if handler else frozenset())
            if why:
                return why
            if forms is not None:
                forms += sent
            params = {p.name for p in func.params} if given else set()
            for node, below, place in calls:
                found, many = self.targets(func, node)
                if many:
                    return f"what is called was not followed to the end ({place})"
                if params and not found and self.outside(func, node, params):
                    return f"code from outside the project is given the request ({place})"
                for target in found:
                    key = (target, below, False)
                    if key in done:
                        continue
                    if depth >= _STOP_DEPTH or len(done) >= _STOP_CALLS:
                        return f"what is called was not followed to the end ({place})"
                    done.add(key)
                    todo.append((target, below, False, depth + 1))
        return ""

    def asks_no_one(self, name: str) -> bool:
        """Whether a form type, and what it names, was read and nothing in it looks at who is asking."""
        if name not in self.types:
            self.types[name] = False        # a form that holds itself
            self.types[name] = self._asks_no_one(name)
        return self.types[name]

    def _asks_no_one(self, name: str) -> bool:
        project = self.project
        first = project.cls(name)
        if first is None or _FORM_TYPE not in ancestors(project, first)[1]:
            return False
        todo, seen, methods = [first], {first}, []
        for cls in todo:
            tree = project.files[cls.file].tree
            if cls.unread or cls.incomplete or any(word in tree.text.lower() for word in _ASKS):
                return False
            named = [other for other in (cls.parent, *cls.traits, *cls.interfaces) if other]
            if any(project.cls(o) is None and o.lower() != _FORM_TYPE for o in named):
                return False
            more = [project.cls(o) for o in named if project.cls(o) is not None]
            methods += cls.methods.values()
            for node, _ in _preorder(cls.node):
                other = None
                if node.type == "class_constant_access_expression" \
                        and node_text(tree, node).lower().endswith("::class"):
                    other = project.cls(class_name(project, cls, node_text(tree, node)[:-7]))
                elif node.type == "object_creation_expression":
                    written = next((c for c in node.named_children if c.type in ("name", *_NAMES)), None)
                    if written is not None:
                        other = project.cls(class_name(project, cls, _written(tree, written)))
                elif node.type == "member_call_expression" and _name(tree, node) == "addeventlistener":
                    args = _arguments(node)
                    listener = _bare(_value(args[1])) if len(args) > 1 and args[1].type == "argument" else None
                    if listener is None or listener.type not in ("anonymous_function", "arrow_function") \
                            and not node_text(tree, listener).startswith(("[$this,", "array($this,")):
                        return False
                if other is None:
                    continue
                if _FORM_TYPE in ancestors(project, other)[1]:
                    more.append(other)
                elif b"userpassword" in project.files[other.file].tree.text.lower():
                    return False        # the data of the form asks for the password of who is logged in
            for other in more:
                if other not in seen:
                    if len(seen) >= _TYPES:
                        return False
                    seen.add(other)
                    todo.append(other)
        return not self.on_the_way([(f, False) for f in methods])      # a throw or an exit in it, too

    def outside(self, func: Func, node, params: set) -> bool:
        target = self.project.resolve_call(node, self.project.scope_at(func.file, node))
        if target.kind == "builtin" and target.cls is None and target.name in _BUILTINS:
            return False
        tree = self.project.files[func.file].tree
        return any(_variable(tree, n) in params for a in _arguments(node) for n, _ in _preorder(a))

    def route(self, cls: Cls | None, func: Func, path: frozenset) -> tuple[str, str]:
        """(why the handler, its controller's constructor or what they call may stop the request, the place of a
        form's success redirect when that is the one stop there is)."""
        entries = [(func, True)]
        made = method(self.project, cls, "__construct")[1] if cls is not None else None
        if made is not None:
            entries.append((made, False))
        forms: list = []
        why = self.on_the_way(entries, path=path, forms=forms)
        if why or not forms:
            return why, ""
        return f"the request may be stopped on the way ({forms[0]})", forms[0] if len(forms) == 1 else ""


def extends_controller(project: Project, cls: Cls) -> bool:
    return bool(ancestors(project, cls)[1] & ABSTRACT_CONTROLLERS)


def first_guard(project: Project, owner: Cls, func: Func) -> tuple | None:
    """(attribute, place) when the handler's first statement is `$this->denyAccessUnlessGranted(...)`."""
    body = func.node.child_by_field_name("body")
    first = next((c for c in body.named_children if c.type != "comment"), None) if body is not None else None
    if first is None or first.type != "expression_statement" or func.unread:
        return None
    call = first.named_children[0]
    tree = project.files[owner.file].tree
    if call.type != "member_call_expression" or _variable(tree, call.child_by_field_name("object")) != "this" \
            or _name(tree, call) != "denyaccessunlessgranted":
        return None
    listed = _arguments(call)
    plain = listed and listed[0].type == "argument" and listed[0].child_by_field_name("name") is None
    return value(project, owner, _value(listed[0])) if plain else None, f"{owner.file}:{first.start_point[0] + 1}"


def listeners(project: Project, classes: list, stops: Stops) -> list[str]:
    """Listeners of the request or controller events that may stop a request: "file:line"."""
    out = []
    for cls in classes:
        tree = project.files[cls.file].tree
        hooked = any(p.type and p.type.lower() in _EVENTS for f in cls.methods.values() for p in f.params)
        subscribed = cls.methods.get("getsubscribedevents")
        if not hooked and subscribed is not None:
            hooked = _EVENT_TEXT.search(node_text(tree, subscribed.node)) is not None
        if not hooked:      # on a method it counts when the parameter does not say which event comes
            nodes = [cls.node] + [f.node for f in cls.methods.values() if not any(p.type for p in f.params)]
            hooked = any(a.name.rpartition("\\")[2] == "AsEventListener"
                         for node in nodes for a in attributes(project, cls, node))
        if not hooked:
            continue
        for node, _ in _preorder(cls.node):
            stopping = node.type == "throw_expression" or _ends(tree, node)
            if node.type == "member_call_expression":
                called = _name(tree, node)
                holder = node.child_by_field_name("object")
                stopping = called in ("setresponse", "setcontroller", "denyaccessunlessgranted") \
                    or holder is not None and holder.type == "member_access_expression"
            if stopping:
                out.append(f"{cls.file}:{cls.node.start_point[0] + 1}")
                break
        else:
            methods = [f for name, f in cls.methods.items() if name not in ("__construct", "getsubscribedevents")]
            if stops.on_the_way([(f, False) for f in methods], given=True):
                out.append(f"{cls.file}:{cls.node.start_point[0] + 1}")
    return out


def may_check(project: Project, cls: Cls | None, func: Func) -> bool:
    """Whether the handler, its constructor or a function they call may stop a request, so that an open route with a
    change of data is not certainly open."""
    todo = [(func, 0)]
    made = method(project, cls, "__construct")[1] if cls is not None else None
    if made is not None:
        todo.append((made, 0))
    seen = {f for f, _ in todo}
    for current, depth in todo:
        tree = project.files[current.file].tree
        body = current.node.child_by_field_name("body")
        if body is None:
            continue
        if current.unread:
            return True
        requests = {p.name for p in current.params
                    if p.type and p.type.lower().endswith("\\httpfoundation\\request")}
        todo_nodes = [(body, False)]
        while todo_nodes:
            node, under = todo_nodes.pop()
            kind = node.type
            if kind == "throw_expression" or _ends(tree, node) or under and kind == "return_statement":
                return True
            if kind in ("name", "qualified_name") and node_text(tree, node).rpartition("\\")[2].lower() in _SIGNS:
                return True
            under = under or kind in ("if_statement", "switch_statement", "match_expression",
                                      "conditional_expression")
            todo_nodes += [(c, under) for c in node.named_children]
            if kind not in _CALLS:
                continue
            target = project.resolve_call(node, project.scope_at(current.file, node))
            if target.kind == "project" and target.func is not None:
                if target.func not in seen:
                    if depth >= 3 or len(seen) >= _FOLLOWED:
                        return True
                    seen.add(target.func)
                    todo.append((target.func, depth + 1))
            elif node.parent is not None and node.parent.type == "expression_statement" \
                    and _name(tree, node) not in _WRITES \
                    and any(_variable(tree, _value(a)) in requests for a in _arguments(node) if a.type == "argument"):
                return True     # unknown code is given the request and its answer is not looked at
    return False


def ignored_checks(project: Project, files: list) -> list[tuple[str, int, bool]]:
    """`isGranted()` whose answer is thrown away: (file, line, whether it is surely the framework's)."""
    out = []
    for rel in files:
        file = project.files[rel]
        if b"isgranted" not in file.tree.text.lower():
            continue
        for node, _ in _preorder(file.tree.root):
            if node.type != "expression_statement" or not node.named_children:
                continue
            call = node.named_children[0]
            if call.type != "member_call_expression" or _name(file.tree, call) != "isgranted" \
                    or file.tree.is_unread(node):
                continue
            func = project.scope_at(file, call)
            if _variable(file.tree, call.child_by_field_name("object")) == "this":
                if func.cls is None or not extends_controller(project, func.cls) \
                        or method(project, func.cls, "isgranted")[1] is not None:
                    continue
                sure = True
            else:
                sure = bool(_receiver(project, file.tree, call, func) & _CHECKERS)
                if not sure:
                    continue
            out.append((rel, node.start_point[0] + 1, sure))
    return out


def _cannot_deny(project: Project, func: Func) -> bool:
    """Whether everything a voter calls was read and can neither throw nor end the request."""
    todo, seen = [func], {func}
    for current in todo:
        tree = project.files[current.file].tree
        if current.unread:
            return False
        for node, _ in _preorder(current.node):
            if _ends(tree, node) or node.type in ("throw_expression", "include_expression", "require_expression",
                             "include_once_expression", "require_once_expression"):
                return False
            if node.type not in _CALLS and node.type != "object_creation_expression":
                continue
            target = project.resolve_call(node, project.scope_at(current.file, node))
            if target.func is not None and target.kind in ("project", "closure"):
                if target.func not in seen:
                    if len(seen) >= _FOLLOWED:
                        return False
                    seen.add(target.func)
                    todo.append(target.func)
            elif not (node.type == "function_call_expression" and target.kind == "builtin"
                      and target.name in _BUILTINS - _UNSURE_BUILTINS):
                return False
    return True


def open_voters(project: Project, classes: list) -> list[tuple[str, int, bool]]:
    """Voters that always grant: (file, line, whether every way plainly returns true)."""
    out = []
    for cls, _ in voter_classes(project, classes):
        for name in ("voteonattribute", "vote"):
            func = cls.methods.get(name)
            if func is None or func.unread:
                continue
            tree = project.files[cls.file].tree
            returns, throws = [], False
            for node, _ in _preorder(func.node):
                throws = throws or node.type == "throw_expression"
                if node.type == "return_statement":
                    given = next((c for c in node.named_children if c.type != "comment"), None)
                    returns.append(node_text(tree, given).lower() if given is not None else "")
            granted = "true" if name == "voteonattribute" else "self::access_granted"
            body = func.node.child_by_field_name("body")
            last = [c for c in body.named_children if c.type != "comment"] if body is not None else []
            if returns and not throws and all(r == granted for r in returns) and last \
                    and last[-1].type == "return_statement":
                out.append((cls.file, func.node.start_point[0] + 1, _cannot_deny(project, func)))
    return out
