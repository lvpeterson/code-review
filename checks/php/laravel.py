"""Laravel 8 to 13: its routes, which of them nothing guards, and the findings tied to them (design: "Routes").
A login is named, never proven: no route reads "protected", a route is "unprotected" or "unknown". What else Laravel
does is not checked here."""
from __future__ import annotations

import re
from collections import Counter

from checks.php.frameworks import Framework
from checks.php.laravel_controllers import Controllers, method_of
from checks.php.laravel_handlers import Does, Handlers, ignored
from checks.php.laravel_middleware import Item, Setup, apply_exclusions
from checks.php.laravel_routes import Reader, Registration, unlisted
from checks.php.laravel_syntax import Source, body_of, lineage, statements
from checks.php.laravel_version import App, apps
from core.models import Finding, Route

_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_OPEN_BY_DESIGN = frozenset({"illuminate\\auth\\middleware\\redirectifauthenticated",
                             "illuminate\\routing\\middleware\\validatesignature"})
# packages that register routes of their own, which are not listed
_ROUTING_PACKAGES = ("api-platform/laravel", "filament/filament", "laravel/fortify", "laravel/horizon",
                     "laravel/jetstream", "laravel/nova", "laravel/passport", "laravel/telescope",
                     "livewire/livewire", "nuwave/lighthouse", "rebing/graphql-laravel")
_PLACE = re.compile(r" ?\(([^()]*):(\d+)\)| at (\S+):(\d+)")
_PLACES = 20
_HERE = "\x00"          # stands for the place of the route in a reason that is shared
_NAMED = "Logins on Laravel routes are named, not proven"


def _listed(places: list) -> str:
    more = f", and {len(places) - _PLACES} more" if len(places) > _PLACES else ""
    return ", ".join(places[:_PLACES]) + more


def _rank(item: Item) -> int:
    """A login is said first, a plain one of the framework before any other, then what the reader wants next."""
    if item.kind == "login":
        return 1 if item.loose else 0
    return 2 if item.lead else 3


class _Application:
    def __init__(self, project, app: App, mine):
        self.project, self.app, self.mine = project, app, mine
        self.setup = Setup(project, app, mine)
        self.reader = Reader(project, app, mine)
        self.reader.read()
        self.controllers = Controllers(self.setup)
        self.handlers = Handlers(project)
        self._api_answers: dict = {}
        self._before: dict = {}

    def handler(self, found: Registration):
        """(the function that answers the route or None, why it was not found)."""
        handler = found.handler
        if handler.kind == "closure":
            return handler.func, None
        if handler.kind == "controller":
            _, func = method_of(self.project, handler.cls, handler.method)
            if func is None:
                return None, f"the controller method {handler.cls}::{handler.method} was not found"
            return func, None
        return None, "the handler could not be read" if handler.kind == "unknown" else None

    # ---------------------------------------------------------------- what stands before a handler

    def judged(self, found: Registration):
        """(why the route is not surely open, the handler's function, whether it is meant to be open to visitors,
        whether the first reason is a framework login that nothing on the way may take off). The reasons that name a
        login come first; an empty list means that nothing on the way may be a check."""
        context, setup = found.context, self.setup
        place = f"{found.file}:{found.line}"
        func, missing = self.handler(found)
        items = [Item("maybe", why) for why in [*setup.broken[:3], *context.unknown[:3]] if why]
        if context.optional:
            items.append(Item("maybe", f"the route is registered only when a condition holds ({place})"))
        if missing:
            items.append(Item("maybe", missing))
        own: tuple = ()
        if found.handler.kind == "controller":
            own, notes = self.controllers.added(found.handler.cls, found.handler.method)
            items += notes
        before, open_by_design, named = self.before(context.middleware, context.excluded, own)
        named = named and not (context.optional or context.unknown or context.replaced or setup.broken
                               or setup.reaches or any(i.takes for i in items))
        items += [i._replace(why=i.why.replace(_HERE, place)) for i in before]
        if func is not None:
            if func.unread:
                items.append(Item("maybe", f"the handler was not read ({func.file})"))
            else:
                doubt = self.handlers.doubt(func)
                if doubt:
                    items.append(Item("login" if doubt[1] else "maybe", doubt[0]))
        items.sort(key=_rank)
        return list(dict.fromkeys(i.why for i in items)), func, open_by_design, named

    def before(self, middleware: tuple, excluded: tuple, own: tuple) -> tuple[list, bool, bool]:
        """(what the middleware of a route says, whether it is meant to be open to visitors, whether it names a plain
        framework login that no `withoutMiddleware` may take off). Worked out once for
        all routes that have the same, and cut to the few of each rank that a route can show. In the reason of an
        entry of the route itself, the place of the route is left open."""
        key = (middleware, excluded, own)
        done = self._before.get(key)
        if done is None:
            setup = self.setup
            items: dict = {}
            named = dict.fromkeys([(e, _HERE) for e in (*setup.everywhere, *middleware)] + list(own))
            for entry, where in named:
                for item in setup.expand(entry):
                    if item.kind == "login":
                        item = item._replace(why=f"{item.why} is on this route ({where}), but that it holds was "
                                                 "not proven")
                    items[item] = None
            listed = apply_exclusions(setup, list(items), list(excluded))
            open_by_design = any(str(e).partition(":")[0] in ("guest", "signed") for e in middleware) \
                or any(i.cls in _OPEN_BY_DESIGN for i in listed)
            ranks: dict = {}
            for item in listed:
                held = ranks.setdefault(_rank(item), {})
                if item.kind != "absent" and len(held) < 3:
                    held.setdefault(item.why, item)
            named = any(_rank(i) == 0 for i in listed) and not any(i.takes for i in listed) \
                and all(setup.holds(i) for i in listed if i.kind == "login")
            done = self._before[key] = ([i for held in ranks.values() for i in held.values()], open_by_design, named)
        return done

    def route(self, found: Registration, reasons: list, func) -> Route:
        """The one place where a Laravel route is made. It has no way to read "protected"."""
        state = "unknown" if reasons else "unprotected"
        why = "; ".join(reasons[:3]) or "no login check was found"
        meta = {"auth": {"state": state, "source": "none", "reasons": [why], "notes": []}, "auth_state": state}
        if reasons:
            meta["auth_unresolved"] = why
            causes = []
            for reason in reasons[:2]:
                at = _PLACE.search(reason)
                file, line = (at[1] or at[3], int(at[2] or at[4])) if at else (None, None)
                text = _PLACE.sub("", reason)
                causes.append({"key": text, "text": text, "file": file, "line": line})
            meta["auth"]["why_unknown"] = {"check_found": None, "causes": causes}
        api = self._api(found, func)
        if api is not None:
            meta["api_surface"] = api
        handler = found.handler
        name = (f"{handler.cls.rpartition(chr(92))[2]}@{handler.method}" if handler.kind == "controller"
                else "{closure}" if handler.kind == "closure" else handler.kind)
        route = Route(path=found.path, methods=list(found.verbs), handler_name=name, file=found.file,
                      line=found.line, auth_decorators=[], meta=meta)
        if func is not None:
            route.source_file = func.file
            route.source_start_line = func.node.start_point[0] + 1
            route.source_end_line = func.node.end_point[0] + 1
        return route

    def _api(self, found: Registration, func) -> bool | None:
        if "api" in found.context.middleware:
            return True
        if found.view:
            return False
        if func is None:
            return None
        key = (func.file, func.node.start_byte)
        if key not in self._api_answers:
            self._api_answers[key] = self._answers_json(func)
        return self._api_answers[key]

    def _answers_json(self, func) -> bool | None:
        text = self.project.files[func.file].tree.text[func.node.start_byte:func.node.end_byte]
        if b"->json(" in text or re.search(rb"Resource(?:Collection)?(?:::|\()", text):
            return True
        return False if re.search(rb"(?<![\w>:])view\(", text) else None

    def not_loaded(self) -> list:
        folder = self.app.root + "routes/"
        return [rel for rel in sorted(self.project.files)
                if rel.startswith(folder) and rel not in self.reader.loaded and self.mine(rel)
                and rel[len(folder):] not in ("console.php", "channels.php")]


def _finding(route: Route, does: Does, open_by_design: bool, doubled: bool, named: bool) -> Finding | None:
    """AUTH-001 by the one table of the design."""
    state = route.meta["auth_state"]
    changing = bool(_CHANGING & set(route.methods))
    where = f"{'/'.join(route.methods)} {route.path}"
    if state == "unknown" and named and not doubled:
        severity, title = "low", "A login is named but not proven"
        text = (f"{where}: {route.meta['auth']['reasons'][0]}. Confirm that this login refuses a visitor who is not "
                f"logged in, and that nothing on this route lets one pass it. {_NAMED}.")
    elif state == "unknown":
        severity = "medium" if changing else "low"
        title = "Whether this route needs a login could not be determined"
        text = (f"{where}: whether a login is required is not known: {route.meta['auth']['reasons'][0]}. "
                f"{_NAMED}. Check it by hand.")
    elif state == "unprotected" and (changing or does.writes or does.by_id):
        high = (does.existing if changing else does.replaces) and not (open_by_design or does.secret or doubled)
        severity = "high" if high else "medium" if changing or does.writes else "low"
        title = "Route without a login check"
        if high:
            text = (f"{where} changes or deletes an existing record, and no login check was found on the way to it; "
                    "confirm that anyone may do this." + ("" if changing else " Opening a link is enough to do it."))
        else:
            what = "changes data" if changing or does.writes else "loads a record that the client chooses"
            text = f"{where} {what}, and no login check was found on the way to it. Confirm that anyone may do this."
            if doubled:
                text += " The same verb and path is registered more than once."
    else:
        return None
    return Finding(check_id="AUTH-001", severity=severity, title=title, description=text, file=route.file,
                   line=route.line, route=route, confidence="REVIEW")


def _ignored(application: _Application, func, seen: set) -> list[Finding]:
    out = []
    if (func.file, func.node.start_byte) in seen:
        return out
    seen.add((func.file, func.node.start_byte))
    for statement in ignored(Source(application.project, application.project.files[func.file]), func):
        line = statement.start_point[0] + 1
        if (func.file, line) in seen:
            continue
        seen.add((func.file, line))
        out.append(Finding(
            check_id="PHP-AUTHZ-004", severity="high", title="A check whose answer is thrown away",
            description="Auth::check() or Gate::allows() only answers yes or no. The answer is not used here, so the "
                        "handler goes on for anyone.",
            file=func.file, line=line))
    return out


def _keys(found: Registration) -> list:
    path = re.sub(r"\{[^{}/]*\}", "{}", found.path)      # `{id}` and `{post}` take the same requests
    return [(verb, path) for verb in found.verbs]


def _incomplete(places: list) -> Finding:
    """One finding for the project: there are routes that are not on the list."""
    at = re.match(r"(.*?)(?::(\d+))?(?: \(.*)?$", places[0])
    return Finding(
        check_id="AUTH-001", severity="medium", title="The list of routes is incomplete",
        description="Some route registrations could not be listed, so whether their routes need a login is not known. "
                    f"{_NAMED}. Check them by hand: {_listed(places)}.",
        file=at[1], line=int(at[2] or 1), confidence="REVIEW")


def found(project) -> Framework | None:
    all_apps = apps(project)
    if not all_apps:
        return None
    routes: list[Route] = []
    findings: list[Finding] = []
    notes: list[str] = []
    seen: set = set()
    states, quiet, why = Counter(), 0, Counter()
    judged: list = []
    unread: list = []
    nobody: list = []
    readers: list = []
    packages: set = set()
    for app in all_apps:
        deeper = tuple(a.root for a in all_apps if a.root != app.root and a.root.startswith(app.root))

        def mine(rel: str, root=app.root, deeper=deeper) -> bool:
            return rel.startswith(root) and not (deeper and rel.startswith(deeper))

        application = None
        with project.failed.only("the routes and logins of a Laravel application", "AUTH-001"):
            application = _Application(project, app, mine)
        if application is None:
            continue
        def same(r: Registration) -> tuple:
            return tuple(r.verbs), r.path, r.file, r.line, r.context._replace(optional=False)

        # a file read once for sure and once under a condition registers its routes once
        sure = {same(r) for r in application.reader.found if not r.context.optional}
        done: set = set()
        for registration in application.reader.found:
            key = same(registration)
            if key in done or registration.context.optional and key in sure:
                continue
            done.add(key)
            judged.append((application, registration, *application.judged(registration)))
        unread += application.reader.unread
        nobody += application.not_loaded()
        readers.append(application.reader)
        packages |= app.packages & set(_ROUTING_PACKAGES)
        if app.major is None:
            notes.append(f"Laravel version of {app.root or 'the application'} could not be told from composer.lock or "
                         "composer.json.")
        elif not 8 <= app.major <= 13:
            notes.append(f"Laravel {app.major} is outside the versions that the scanner was written for (8 to 13).")
    elsewhere = unlisted(project, readers, nobody)
    # Laravel keeps the last route of a verb and path. Which is last is not told here
    times: Counter = Counter()
    guarded: dict = {}                  # (verb, path) -> the first registration of it that is not always open
    for _, registration, reasons, *_ in judged:
        for key in _keys(registration):
            times[key] += 1
            if reasons:
                guarded.setdefault(key, registration)
    for application, registration, reasons, func, open_by_design, named in judged:
        keys = _keys(registration)
        doubled = any(times[key] > 1 for key in keys)
        if not reasons:
            other = next((guarded[key] for key in keys if key in guarded), None)
            if other is not None:
                reasons = [f"the same verb and path is registered again, not always open ({other.file}:{other.line})"]
        route = application.route(registration, reasons, func)
        routes.append(route)
        state = route.meta["auth_state"]
        states[state] += 1
        if reasons:
            why[_PLACE.sub("", reasons[0])] += 1
        does = Does(False, False, False, False, False)
        if func is not None and not reasons:
            does = application.handlers.does(func)
        finding = _finding(route, does, open_by_design, doubled, named)
        if finding is not None:
            findings.append(finding)
        else:
            quiet += not reasons
        if func is not None:
            findings += _ignored(application, func, seen)
    missing = sorted(set(unread) | set(elsewhere)) + nobody
    if missing:
        findings.append(_incomplete(missing))
    reasons = "; ".join(f"{text} ({n})" for text, n in why.most_common(_PLACES))
    notes.insert(0, f"Laravel routes ({len(routes)}): {states['unprotected']} unprotected ({quiet} of them open "
                    f"with no finding), {states['unknown']} unknown{' -- ' + reasons if reasons else ''}. {_NAMED}: "
                    "no route is reported as protected, and a route with a login counts as unknown.")
    if unread:
        notes.append(f"Laravel route registrations not read ({len(unread)}), so their routes are missing: "
                     f"{_listed(sorted(set(unread)))}.")
    if nobody:
        notes.append(f"Laravel route files that nobody is seen to load ({len(nobody)}): {_listed(nobody)}.")
    if elsewhere:
        notes.append(f"Laravel route registrations that are not on the list ({len(elsewhere)}): "
                     f"{_listed(elsewhere)}.")
    if packages:
        notes.append(f"Laravel packages that add routes of their own, which are not listed: "
                     f"{', '.join(sorted(packages))}.")
    return Framework("Laravel", routes, findings, notes)
