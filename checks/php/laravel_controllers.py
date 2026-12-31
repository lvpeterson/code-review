"""What a controller adds in front of its handler: constructor middleware, `HasMiddleware`, and the attributes of 13."""
from __future__ import annotations

import re

from checks.php.laravel_guards import busy_constructor
from checks.php.laravel_middleware import Item, Setup, entries
from checks.php.laravel_syntax import Source, body_of, expression, lineage, nodes, statements
from checks.php.project import _arguments, _value

_ROUTING = "illuminate\\routing\\"
_HAS_MIDDLEWARE = _ROUTING + "controllers\\hasmiddleware"
_ATTRIBUTES = _ROUTING + "attributes\\"
# what a trait of a controller can bring that runs before the handler or changes what does
_HOOKS = frozenset({"__construct", "middleware", "getmiddleware", "callaction", "__call"})
_SETS = re.compile(rb"\b(?:middleware|authorizeResource)\s*\(", re.I)


def method_of(project, name: str, method: str):
    """(class, function) of a controller method, or (class or None, None) when it is not certain."""
    cls = project.cls(name)
    if cls is None:
        return None, None
    what, found = project._find(cls, method.lower())
    return cls, found[0] if what == "found" else None


def _filter(source: Source, only, excepted, method: str) -> bool | None:
    """Whether middleware with these `only` and `except` applies to the method. None when that cannot be told."""
    for node, wanted in ((only, True), (excepted, False)):
        if node is None:
            continue
        listed = source.values(node)
        names = [source.string(v) for v in ([node] if listed is None else listed)]
        if None in names:
            return None
        if (method in names) != wanted:
            return False
    return True


def _named(source: Source, call, names: tuple) -> dict | None:
    """The arguments of a call or attribute by parameter name."""
    out = {}
    for i, argument in enumerate(_arguments(call)):
        label = argument.child_by_field_name("name")
        key = source.text(label) if label is not None else names[i] if i < len(names) else None
        if key not in names or argument.type != "argument":
            return None
        out[key] = _value(argument)
    return out


class Controllers:
    def __init__(self, setup: Setup):
        self.setup, self.project = setup, setup.project
        self._done: dict = {}
        self._classes: dict = {}        # what holds for every method of a controller
        self._steps: dict = {}          # what its constructor does

    def source(self, file: str) -> Source:
        return Source(self.project, self.project.files[file])

    def added(self, name: str, method: str) -> tuple[tuple, list[Item]]:
        """((middleware entry, its place) pairs, what else is known) for one method of a controller."""
        key = (name.lower(), method.lower())
        if key not in self._done:
            found, notes = self._added(name, method)
            self._done[key] = tuple(found), notes[:5] + [n for n in notes[5:] if n.takes][:1]
        return self._done[key]

    def _added(self, name: str, method: str) -> tuple[list, list[Item]]:
        found: list = []
        lines, outer, sure = lineage(self.project, name)
        if not lines or not sure:
            return found, [Item("maybe", f"the controller {name} and what it extends were not all read")]
        key = name.lower()
        if key not in self._classes:
            self._classes[key] = self._of_class(name, lines, outer)
        declares, framework, before, after = self._classes[key]
        notes = list(before)
        if declares:
            self._declared(lines, method, found, notes)
        elif framework:
            self._constructed(key, lines, method, found, notes)
        notes += after
        self._attributes(lines, method, found, notes)
        return found, notes

    def _of_class(self, name: str, lines: list, outer: str | None) -> tuple:
        """(whether it declares its middleware, whether its constructor adds them, notes before, notes after)."""
        before: list[Item] = []
        after: list[Item] = []
        external = (outer or "").lower()
        methods = {m for c in lines for m in c.methods}
        declares = _HAS_MIDDLEWARE in self._interfaces(lines)
        framework = not declares and external == _ROUTING + "controller"
        if methods & {"callaction", "__call"}:
            before.append(Item("maybe", f"the controller {name} runs code of its own before a method"))
        if framework:
            if methods & {"middleware", "getmiddleware"}:
                before.append(Item("maybe", f"the controller {name} has its own way to list middleware",
                                   takes=True))
            for cls in lines:
                if any(_SETS.search(self._body(cls, m)) for m in cls.methods if m != "__construct"):
                    before.append(Item("maybe", f"{cls.name} asks for middleware outside its constructor"))
        elif not declares and outer is not None:
            before.append(Item("maybe", f"the controller {name} extends {outer}, which was not read"))
        elif not declares and any(_SETS.search(self._body(c, "__construct")) for c in lines):
            before.append(Item("maybe", f"the controller {name} asks for middleware but does not extend the "
                                        "framework's Controller"))
        busy = busy_constructor(self.project, lines, listing=True)
        if busy:
            after.append(Item("maybe", f"the constructor of the controller may stop the request ({busy})"))
        for cls in lines:
            if any(self._hooks(t) for t in cls.traits):
                after.append(Item("maybe", f"a trait of {cls.name} may add a check ({cls.file})"))
        return declares, framework, before[:5], after[:5]

    def _hooks(self, trait: str) -> bool:
        """Whether a trait may run before a handler: one of the framework's does not."""
        cls = self.project.cls(trait)
        if cls is None:
            return not trait.lstrip("\\").lower().startswith("illuminate\\")
        return bool(cls.traits) or bool(_HOOKS & set(cls.methods))

    def _body(self, cls, method: str) -> bytes:
        func = cls.methods.get(method)
        if func is None:
            return b""
        return self.project.files[func.file].tree.text[func.node.start_byte:func.node.end_byte]

    def _interfaces(self, lines: list) -> set:
        todo = [i.lower() for c in lines for i in c.interfaces]
        out: set = set()
        while todo:
            name = todo.pop()
            if name not in out:
                out.add(name)
                cls = self.project.cls(name)
                if cls is not None:
                    todo += [i.lower() for i in cls.interfaces]
        return out

    # ---------------------------------------------------------------- the constructor

    def _constructed(self, key: str, lines: list, method: str, found: list, notes: list) -> None:
        if key not in self._steps:      # read once, however many methods ask
            self._steps[key] = self._constructor(lines)
        steps, doubts = self._steps[key]
        notes += doubts
        unread = 0
        for source, place, listed, limits in steps:
            applies = _filter(source, limits.get("only"), limits.get("except"), method) if limits else True
            if applies is None:
                unread += 1
                if unread <= 3:
                    notes.append(Item("maybe", f"constructor middleware that could not be read ({place})"))
            elif applies:
                found += listed

    def _constructor(self, lines: list) -> tuple[list, list[Item]]:
        """(the `$this->middleware` statements of the constructors that run, what else they may do)."""
        steps: list = []
        notes: dict = {}
        todo = [c for c in lines if "__construct" in c.methods]
        while todo:
            cls = todo.pop(0)
            func = cls.methods["__construct"]
            source = self.source(func.file)
            parent = False
            for statement in statements(body_of(func.node)):
                base, calls = source.chain(expression(statement))
                text = source.text(base).lower() if base is not None else ""
                if calls and text == "parent" and calls[0].name == "__construct":
                    parent = True
                elif calls and text == "$this" and calls[0].name == "middleware":
                    steps.append(self._statement(source, calls))
                else:
                    raw = source.tree.text[statement.start_byte:statement.end_byte]
                    if b"authorizeResource" in raw:
                        notes.setdefault("authorize", Item("maybe", f"authorizeResource in {cls.name} may refuse "
                                                                    "the request"))
                    elif _SETS.search(raw):
                        notes.setdefault("unread", Item("maybe", f"middleware of {cls.name} that could not be read "
                                                                 f"({source.at(statement)})"))
            if not parent:
                break
        return steps, list(notes.values())

    def _statement(self, source: Source, calls: list) -> tuple:
        """`$this->middleware(x, options)->only(y)->except(z)`: (source, place, entries, limits)."""
        first = calls[0]
        limits: dict = {}
        unread = not 1 <= len(first.args) <= 2 or None in first.args
        if not unread and len(first.args) == 2:
            options = source.items(first.args[1])
            unread = options is None
            for key, value in options or ():
                label = source.literal(key) if key is not None else None
                unread = unread or label not in ("only", "except")
                limits[label] = value
        for call in calls[1:]:
            if call.name not in ("only", "except") or not call.args or None in call.args:
                unread = True
            elif len(call.args) > 1:
                unread = True
            else:
                limits[call.name] = call.args[0]
        place = source.at(first.node)
        if unread:          # no list of methods to filter by can be told: a doubt for every method
            return source, place, (), {"only": first.node}
        listed = tuple((e, place) for e in entries(source, first.args[0]))
        return source, place, listed, limits

    # ---------------------------------------------------------------- HasMiddleware

    def _declared(self, lines: list, method: str, found: list, notes: list) -> None:
        cls = next((c for c in lines if "middleware" in c.methods), None)
        func = cls.methods["middleware"] if cls else None
        body = statements(body_of(func.node)) if func else []
        source = self.source(func.file) if func else None
        listed = None
        if len(body) == 1 and body[0].type == "return_statement" and body[0].named_children:
            listed = source.values(body[0].named_children[0])
        if listed is None:
            notes.append(Item("maybe", f"the middleware() method of {lines[0].name} could not be read"))
            return
        for node in listed:
            if node.type != "object_creation_expression":
                found += [(e, source.at(node)) for e in entries(source, node)]
                continue
            made = next((c for c in node.named_children if c.type in ("name", "qualified_name")), None)
            given = _named(source, node, ("middleware", "only", "except"))
            applies = None
            if (source.class_name(made) or "").lower() == _ROUTING + "controllers\\middleware" and given \
                    and "middleware" in given:
                applies = _filter(source, given.get("only"), given.get("except"), method)
            if applies is None:
                notes.append(Item("maybe", f"middleware of {lines[0].name} that could not be read "
                                           f"({source.at(node)})"))
            elif applies:
                found += [(e, source.at(node)) for e in entries(source, given["middleware"])]

    # ---------------------------------------------------------------- attributes (13)

    def _attributes(self, lines: list, method: str, found: list, notes: list) -> None:
        places = [(cls, cls.node, cls.file, cls is lines[0]) for cls in lines]
        for cls in lines:
            func = cls.methods.get(method.lower())
            if func is not None:
                places.append((cls, func.node, func.file, True))
                break
        major = self.setup.app.major
        for cls, node, file, own in places:
            listed = node.child_by_field_name("attributes")
            if listed is None:
                continue
            source = self.source(file)
            for attribute in nodes(listed, "attribute"):
                written = next((c for c in attribute.named_children if c.type in ("name", "qualified_name")), None)
                name = (source.class_name(written) or "").lower()
                known = self.project.cls(name)
                if known is not None and (known.parent or "").lower().startswith(_ATTRIBUTES):
                    notes.append(Item("maybe", f"an attribute of the project's own that changes middleware "
                                               f"({source.at(attribute)})", takes=True))
                if not name.startswith(_ATTRIBUTES):
                    continue
                short = name.rpartition("\\")[2]
                if short == "withoutmiddleware" and (major is None or major >= 13):
                    notes.append(Item("maybe", f"#[WithoutMiddleware] ({source.at(attribute)})", takes=True))
                elif short == "authorize":
                    notes.append(Item("maybe", f"#[Authorize] may refuse the request ({source.at(attribute)})"))
                elif short == "middleware":
                    if major is None or major < 13:
                        notes.append(Item("maybe", f"#[Middleware] counts only from Laravel 13 "
                                                   f"({source.at(attribute)})"))
                    elif not own:
                        notes.append(Item("maybe", f"#[Middleware] of a parent class ({source.at(attribute)})"))
                    else:
                        given = _named(source, attribute, ("middleware", "only", "except"))
                        applies = None
                        if given and "middleware" in given:
                            applies = _filter(source, given.get("only"), given.get("except"), method)
                        if applies is None:
                            notes.append(Item("maybe", f"#[Middleware] that could not be read "
                                                       f"({source.at(attribute)})"))
                        elif applies:
                            found += [(e, source.at(attribute)) for e in entries(source, given["middleware"])]
