"""What the whole project says about who `current_<noun>` is and what the person has. Built once.

`current_<noun>` owns records only when no code of the project lets the request choose it: a value from the request that
reaches `session[..]`, `Current.x`, `current_x` or `@current_x` (through variables, method arguments or the session
itself) ends that, unless the login was checked (a password, a provider, a record this request created)."""
from __future__ import annotations

import re
from pathlib import Path

from core.fsutil import read_text_safe
from languages.ruby.engine.ir import Expr, Stmt, default_stmts
from languages.ruby.engine.idor_policy import walk_all
from languages.ruby.engine.lookups import chain_root
from languages.ruby.engine.rules_auth import _gem_present

_PEOPLE = frozenset("user admin admin_user member customer employee staff person".split())
_AUTHZ_GEMS = ("pundit", "cancancan", "cancan", "action_policy")
_CREDENTIAL = re.compile(r"token|api_?key|secret|signature|jwt|authorization|password|warden|omniauth", re.I)
_CHECKS = frozenset("authenticate authenticate! authenticate_by valid_password? verify_password "
                    "from_omniauth".split())
# what of `request` the client does not simply write
_REQUEST_SAFE = frozenset("session cookie_jar cookies authorization headers env".split())
_SIGN_IN = frozenset("sign_in bypass_sign_in impersonate_user".split())
_LOGIN_EVIDENCE = frozenset("session cookies warden headers env authorization doorkeeper_token super Current "
                            "authenticate_with_http_token authenticate_with_http_basic".split())
# steps that widen a relation or leave it for something else
WIDENS = frozenset("unscoped unscope or rewhere merge class klass base_class superclass send public_send __send__ "
                   "model itself then tap constantize from except excluding and_not invert_where extending extend".split())
# query steps that give no more rows than they are given
QUERY = frozenset("where not includes preload eager_load joins left_joins left_outer_joins order reorder select "
                  "distinct lock friendly references readonly limit offset group having all strict_loading "
                  "accessible_by".split())
# every way of giving a method a name: an association of that name may be something else
_DEFINES = re.compile(r"\bdef\s+(?:[\w:]+\.)?(\w+)|\b(?:define_method|define_singleton_method|alias_method|attr_reader|"
                      r"attr_accessor|attribute)\b[ \t(,]*[:\"']+(\w+)|\balias\s+:?(\w+)")
_DELEGATE = re.compile(r"\b(?:delegate|def_delegators?)\b([^\n]*(?:,[ \t]*\n[^\n]*)*)")
_COMPUTED = re.compile(r"\b(?:define_(?:singleton_)?method|alias_method)\b(?![ \t]*[(,]?[ \t]*(?::\w|[\"']\w+[\"']))"
                       r"|\bdef[ \t]+(?:self\.)?\w*#\{")
ASSOCIATIONS = frozenset("has_many has_one belongs_to has_and_belongs_to_many".split())
MAX_DEPTH = 4


def camel(word: str) -> str:
    return "".join(p[:1].upper() + p[1:] for p in word.split("_"))


def singular(word: str) -> str:
    if word.endswith("ies"):
        return word[:-3] + "y"
    if word.endswith(("sses", "uses", "xes", "ches", "shes")):
        return word[:-2]
    return word[:-1] if word.endswith("s") and not word.endswith("ss") else word


def _word(e: Expr) -> str:
    return str(e.value).lstrip(":")


def _key_of(e: Expr) -> str:
    """The literal key of `x[:k]`, `x.fetch("k")`."""
    return _word(e.args[0]) if e.args and e.args[0].kind in ("sym", "str") else ""


def _jar(t: Expr) -> bool:
    """`t` is written into the session or a cookie jar, not into some hash."""
    return any(x.kind == "call" and x.name in ("session", "cookies")
               or x.kind in ("lvar", "ivar") and str(x.value).lstrip("@") in ("session", "cookies")
               for x in walk_all(t.receiver))


def _client_read(x: Expr) -> bool:
    """`x` reads something the client writes: a parameter, a header or an unsigned cookie that is no credential."""
    if x.kind != "call":
        return False
    if x.name == "params" and x.receiver is None or x.name.endswith("_params"):
        return True
    r = x.receiver
    if r is None or r.kind != "call":
        return False
    if r.name == "request" and r.receiver is None:
        return x.name not in _REQUEST_SAFE
    if x.name in ("[]", "fetch", "dig") and r.name in ("cookies", "headers", "env"):
        return not _CREDENTIAL.search(_key_of(x))
    return False


def _token_params(body: list) -> set:
    """The `params` that are only asked for a token."""
    out = set()
    for x in body:
        r = x.receiver if x.kind == "call" else None
        if r is not None and r.kind == "call" and r.name == "params" and x.name in ("[]", "fetch") \
                and _CREDENTIAL.search(_key_of(x)):
            out.add(id(r))
    return out


def _own_scope(value: Expr) -> bool:
    """A lambda that starts with a query step of the relation it is called on, and names no constant or call."""
    lambda_ = value.kind == "lambda" or value.kind == "call" and value.receiver is None \
        and value.name in ("lambda", "proc")
    body = value.block.body if lambda_ and value.block is not None else []
    if len(body) != 1 or body[0].kind != "expr":
        return False
    x = body[0].expr
    while x is not None and x.kind == "call" and x.name in QUERY and x.block is None and x.block_pass is None:
        if any(y.kind in ("call", "const") for a in (*x.args, *x.kwargs.values()) for y in walk_all(a)):
            return False
        if x.receiver is None:
            return True
        x = x.receiver
    return False


class Project:
    def __init__(self, project):
        self.project = project
        self.gems = any(_gem_present(project, g) for g in _AUTHZ_GEMS)
        self.defs: dict = {}
        self.class_methods: set = set()
        self.written: set = set()       # `current_x` / `session:k` the request may choose
        self.people = set(_PEOPLE)
        self.session_written = False    # the request chooses something in the session
        self._redefined: set | None = None
        self._owners: dict = {}
        self._assoc: dict = {}
        bodies: list = []               # (statements, parameter names, method name, request-fed ivars of its class)
        for name in sorted(project.classes):
            info = project.classes[name]
            ivars: set = set()
            for table in (info.methods, info.singleton_methods):
                for m in table.values():
                    bodies.append((default_stmts(m) + m.body, _names(m), m.name, ivars))
            for m in info.methods.values():
                self.defs.setdefault(m.name, []).append(m)
            self.class_methods.update(info.singleton_methods)
            bodies.append(([s for _, s in project.class_body(name)], [], "", ivars))
        for rel in sorted(project.files):
            fir = project.files[rel]
            bodies.append((fir.top, [], "", set()))
            for m in fir.top_methods:
                self.defs.setdefault(m.name, []).append(m)
                bodies.append((default_stmts(m) + m.body, _names(m), m.name, set()))
            for x in walk_all_stmts(fir.top):
                if x.kind == "call" and x.name == "devise_for":
                    self.people.update(_word(a).rstrip("s") for a in x.args if a.kind == "sym")
        self._writes(bodies)

    # -- what the request chooses ----------------------------------------------------------------------------------------
    def _writes(self, bodies: list) -> None:
        passed: dict = {}       # method name -> positions / keywords that get request data
        def size() -> tuple:
            return len(self.written), sum(map(len, passed.values())), sum(len(ivars) for *_, ivars in bodies)

        for _ in range(4):
            before = size()
            for stmts, params, name, ivars in bodies:
                self._body_writes(stmts, params, passed.get(name, set()), passed, ivars)
            if before == size():
                break

    def _body_writes(self, stmts: list, params: list, given: set, passed: dict, ivars: set) -> None:
        flat: list = []
        stack = list(stmts)
        while stack:
            s = stack.pop()
            flat.append(s)
            stack += [*s.then, *s.orelse, *s.ensure, *(x for r in s.rescues for x in r.body)]
            exprs = [x for x in (s.expr, s.cond) if x is not None]
            while exprs:                # each block once: `walk_all` would give the inner ones again
                e = exprs.pop()
                exprs += [y for y in (e.receiver, e.block_pass, *e.args, *e.parts, *e.kwargs.values()) if y is not None]
                stack += e.block.body if e.block is not None else []
        every = list(walk_all_stmts(stmts))
        checked = {str(x.receiver.value) for x in every
                   if x.kind == "call" and x.name in _CHECKS and x.receiver is not None
                   and x.receiver.kind in ("lvar", "ivar")}
        tokens = _token_params(every)
        env = {p for i, p in enumerate(params) if i in given or p in given} | ivars

        def verified(e: Expr) -> bool:
            if any(x.kind == "call" and x.name in _CHECKS for x in walk_all(e)):
                return True
            if e.kind == "call" and e.name in ("new", "create", "create!") and e.receiver is not None \
                    and e.receiver.kind == "const" and _word(e.receiver).lower().replace("_", "") \
                    in {p.replace("_", "") for p in self.people}:
                return True
            root = chain_root(e)
            return root.kind in ("lvar", "ivar") and str(root.value) in checked

        def derived(e: Expr | None) -> bool:
            if e is None or verified(e):
                return False
            if chain_root(e).name.startswith("current_"):
                return False
            for x in walk_all(e):
                if x.kind in ("lvar", "ivar") and str(x.value) in env:
                    return True
                if x.kind == "ivar" and "current_" + str(x.value)[len("@current_"):] in self.written \
                        and str(x.value).startswith("@current_"):
                    return True
                if x.kind != "call":
                    continue
                if x.name == "params" and x.receiver is None and id(x) in tokens:
                    continue
                if _client_read(x):
                    return True
                if x.name == "[]" and x.receiver is not None and "session:" + _key_of(x) in self.written:
                    return True
                if x.receiver is not None and x.receiver.kind == "const" and str(x.receiver.value) == "Current" \
                        and "current_" + x.name in self.written:
                    return True
                if x.receiver is None and x.name in self.written:
                    return True
            return False

        for _ in range(2):
            for s in reversed(flat):
                if s.kind in ("assign", "opassign") and s.target is not None and s.expr is not None:
                    t = s.target
                    if t.kind in ("lvar", "ivar") and derived(s.expr):
                        env.add(str(t.value))
                        if t.kind == "ivar":
                            ivars.add(str(t.value))
                        if str(t.value).startswith("@current_"):
                            self.written.add(str(t.value)[1:])
                    elif t.kind == "array" and derived(s.expr):
                        env.update(str(y.value) for y in t.args if y.kind in ("lvar", "ivar"))
                    elif t.kind == "call" and derived(s.expr):
                        self.session_written |= t.name == "[]" and _session(t)
                        if t.name == "[]" and _key_of(t) and _jar(t):
                            self.written.add("session:" + _key_of(t))
                        elif t.receiver is not None and t.receiver.kind == "const" and str(t.receiver.value) == "Current":
                            self.written.add("current_" + t.name)
                        elif t.name.startswith("current_"):
                            self.written.add(t.name)
                        elif t.name == "id" and t.receiver is not None and t.receiver.name.startswith("current_"):
                            self.written.add(t.receiver.name)
        for x in every:
            if x.kind != "call":
                continue
            if x.name in ("store", "merge!", "update", "replace", "[]=") and _session(x) \
                    and any(derived(a) for a in (*x.args, *x.kwargs.values())):
                self.session_written = True
            if x.name.startswith("current_") and x.name.endswith("=") and x.args and derived(x.args[0]):
                self.written.add(x.name[:-1])
            if x.receiver is not None and x.receiver.kind == "const" and str(x.receiver.value) == "Current" \
                    and x.name in ("set", "with"):
                self.written.update("current_" + k.lstrip(":") for k, v in x.kwargs.items() if derived(v))
            if x.name in _SIGN_IN and x.receiver is None and x.args and derived(x.args[-1]):
                self.written.update("current_" + n for n in self.people)
            made = x.name == "new" and x.receiver is not None and x.receiver.kind == "const"
            if made or (x.receiver is None or x.receiver.kind == "self") and x.name in self.defs:
                got = {i for i, a in enumerate(x.args) if derived(a)}
                got |= {k.lstrip(":") for k, v in x.kwargs.items() if derived(v)}
                if got:
                    passed.setdefault("initialize" if made else x.name, set()).update(got)

    # -- who is the person -----------------------------------------------------------------------------------------------
    def owner(self, name: str) -> bool:
        """`current_<noun>` is the logged-in person, or derived from them by the session."""
        if not name.startswith("current_") or name in self.written \
                or self.session_written and name[len("current_"):] not in self.people:
            return False
        if name not in self._owners:
            self._owners[name] = False      # a definition that goes round proves nothing
            defs = self.defs.get(name)
            noun = name[len("current_"):]
            self._owners[name] = noun in self.people if not defs \
                else all(self._derived(m, 0) is True for m in defs)
        return self._owners[name]

    def _derived(self, method, depth: int) -> bool | None:
        """True: from the login. False: from the request. None: neither shows."""
        found = None
        body = list(walk_all_stmts(default_stmts(method) + method.body))
        tokens = _token_params(body)
        for x in body:
            if x.kind == "const" and str(x.value) == "Current" or x.kind == "ivar" and str(x.value) == "Current":
                found = True
                continue
            if x.kind == "ivar" and str(x.value).startswith("@current_") and str(x.value)[1:] in self.written:
                return False
            if x.kind == "other" and x.value == "super":
                found = True
                continue
            if x.kind != "call":
                continue
            if x.name == "params" and x.receiver is None:
                if id(x) not in tokens:
                    return False
                continue
            if _client_read(x):
                return False        # what the client writes is no login
            if x.receiver is not None and x.receiver.kind == "const" and str(x.receiver.value) == "Current" \
                    and "current_" + x.name in self.written:
                return False
            if x.name == "[]" and "session:" + _key_of(x) in self.written:
                return False
            if x.name in _LOGIN_EVIDENCE:
                found = True
            elif x.name.startswith("current_") and x.name != method.name:
                if not self.owner(x.name):
                    return False
                found = True
            elif (x.receiver is None or x.receiver.kind == "self") and x.name in self.defs and x.name != method.name \
                    and depth < MAX_DEPTH:
                for m in self.defs[x.name]:
                    got = self._derived(m, depth + 1)
                    if got is False:
                        return False
                    found = found or got
        return found

    # -- what a model declares ---------------------------------------------------------------------------------------------
    def redefined(self) -> set | None:
        """Every name the code gives a method; None when a name is computed."""
        if self._redefined is None:
            names, computed = set(), False
            for rel in sorted(self.project.files):
                text = read_text_safe(Path(self.project.root) / rel) or ""
                names.update(n for found in _DEFINES.findall(text) for n in found if n)
                for found in _DELEGATE.findall(text):
                    names.update(re.findall(r":(\w+)", re.sub(r"\bto:\s*:\w+", "", found)))
                computed = computed or bool(_COMPUTED.search(text))
            self._redefined = (computed, names)
        return None if self._redefined[0] else self._redefined[1]

    def declared(self, model: str) -> dict:
        """{name: (macro, target model, through, narrows)} of the model's associations and scopes."""
        if model not in self._assoc:
            out: dict = {}
            taken = self.redefined()
            body = self.project.class_body(model) if model in self.project.classes and taken is not None else []
            for _, s in body:
                e = s.expr
                if e is None or e.kind != "call" or e.receiver is not None or not e.args \
                        or e.args[0].kind not in ("sym", "str") or e.name not in ASSOCIATIONS | {"scope"}:
                    continue
                key = _word(e.args[0])
                options = dict(e.kwargs)
                for a in e.args[1:]:
                    if a.kind == "hash":
                        options.update(a.kwargs)
                options = {k.lstrip(":"): v for k, v in options.items()}
                if e.name == "scope":
                    narrow = e.block is None and len(e.args) == 2 and _own_scope(e.args[1])
                else:
                    narrow = e.block is None and out.get(key, (0, 0, 0, True))[3] \
                        and not options.keys() & {"extend", "extending"} \
                        and not any(x.kind == "call" and x.name in WIDENS for a in e.args[1:] for x in walk_all(a))
                if "class_name" in options:
                    target = _word(options["class_name"])
                else:
                    word = _word(options["source"]) if "source" in options else key
                    target = camel(singular(word)) if e.name != "scope" else model
                if "polymorphic" in options or "as" in options and e.name == "belongs_to":
                    target = ""
                out[key] = (e.name, target, "through" in options, narrow)
            # a method of that name replaces what was declared
            self._assoc[model] = {k: v for k, v in out.items() if k not in (taken or ())}
        return self._assoc[model]


def _session(t: Expr) -> bool:
    """`t` is written into the session."""
    return any(x.kind == "call" and x.name == "session" or x.kind in ("lvar", "ivar")
               and str(x.value).lstrip("@") == "session" for x in walk_all(t.receiver))


def walk_all_stmts(stmts: list):
    """Every expression under `stmts`, nested statements and blocks included."""
    for s in stmts:
        yield from (x for x in walk_all(s) if isinstance(x, Expr))


def _names(m) -> list:
    return [p.lstrip("*&").rstrip(":") for p in m.params]


def facts(project) -> Project:
    if "rb_idor_facts" not in project.cache:
        project.cache["rb_idor_facts"] = Project(project)
    return project.cache["rb_idor_facts"]


__all__ = ["MAX_DEPTH", "Project", "QUERY", "WIDENS", "camel", "facts", "singular", "walk_all_stmts"]
