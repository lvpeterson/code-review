"""Symfony: its routes, and for each whether no login check was found or that is not known.

`symfony_routes` lists the routes, `symfony_security` reads the security config, `symfony_handlers` reads what the code
does. Here they are put together for the one login judge (`checks.php.login`).

No route is called "protected": whether a rule or an attribute holds is not proven. It is named with its place.
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from pathlib import Path

from checks.php.files import allows_php_below_8, read
from checks.php.frameworks import Framework
from checks.php.login import UNKNOWN, Login, Step, judge
from checks.php.plain_login import _PLACE, _why_unknown
from checks.php.symfony_handlers import (Facts, Stops, facts, first_guard, ignored_checks, listeners, may_check,
                                         open_voters)
from checks.php.symfony_config import sensio_off
from checks.php.symfony_kernel import kernel_config
from checks.php.symfony_routes import Reader, RouteDef
from checks.php.symfony_security import Security, is_login_role, read_config, template
from checks.php.symfony_values import ancestors, annotations, attributes
from core.fsutil import _SKIP_DIRS, is_link, walk
from core.models import Finding, Route

_PACKAGES = ("symfony/framework-bundle", "symfony/symfony")
_SECURITY_PACKAGES = ("symfony/security-bundle", "symfony/security", "symfony/symfony")
_KERNEL = "symfony\\component\\httpkernel\\kernel"
_MICRO = "symfony\\bundle\\frameworkbundle\\kernel\\microkerneltrait"
_GRANTED = "symfony\\component\\security\\http\\attribute\\isgranted"
_SENSIO = "sensio\\bundle\\frameworkextrabundle\\configuration\\"
# attributes of these libraries are no check of who is asking
_HARMLESS = ("symfony\\component\\routing\\", "symfony\\component\\httpkernel\\attribute\\",
             "symfony\\component\\dependencyinjection\\", "symfony\\bridge\\", "symfony\\component\\serializer\\",
             "symfony\\component\\validator\\", "doctrine\\", "openapi\\", "nelmio\\", "jetbrains\\",
             "symfony\\component\\console\\")
_HARMLESS_NAMES = frozenset({"override", "deprecated", "returntypewillchange", "sensitiveparameter",
                             "allowdynamicproperties", _SENSIO + "route", _SENSIO + "method",
                             _SENSIO + "template", _SENSIO + "cache", _SENSIO + "paramconverter",
                             _SENSIO + "entity", "symfony\\bridge\\twig\\attribute\\template"})
_SENSIO_PACKAGE = "sensio/framework-extra-bundle"
# the packages whose version says which `IsGranted` there is
_GRANTING = ("symfony/security-http", "symfony/security-bundle", "symfony/security", "symfony/symfony")
_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CONFIG_SUFFIXES = (".yaml", ".yml", ".xml", ".php")
# `{id}`, `{id<\d+>}`, `{id?1}`; not `{slug:post}`, which gives an argument of another name
_PLACEHOLDER = re.compile(r"\{!?(\w+)(?=[<?}])")


class App:
    """One Symfony application in the project."""
    def __init__(self, project, folder: str, require: dict):
        self.project = project
        self.prefix = f"{folder}/" if folder else ""
        self.require = require
        wanted = [require[p] for p in _PACKAGES if isinstance(require.get(p), str)]
        # the constraint reads as PHP's do
        self.annotated = not wanted or any(allows_php_below_8(c, (7, 0)) for c in wanted)
        self.classes: list = []
        self.kernels: list = []
        self.loaded = None      # what the kernel loads, when it says so (`symfony_kernel.Loaded`)
        self.files: set = set()
        self._texts: dict = {}
        self._locked: dict | None = None

    def installed(self, package: str) -> str | None:
        """The version of a package in composer.lock, else the constraint of composer.json; None when neither has it."""
        if self._locked is None:
            self._locked = {}
            path = self.project.root / f"{self.prefix}composer.lock"
            try:
                data = json.loads(read(path)[0]) if path.is_file() and not is_link(path.lstat()) else {}
                for part in ("packages", "packages-dev"):
                    for one in data.get(part) or ():
                        self._locked[str(one["name"]).lower()] = str(one["version"])
            except (OSError, ValueError, RecursionError, TypeError, KeyError, AttributeError):
                self._locked = {}
        found = self._locked.get(package, self.require.get(package))
        return found if isinstance(found, str) else None

    def text(self, rel: str) -> str:
        if rel not in self._texts:
            self._texts[rel] = read(self.project.root / rel)[0]
        return self._texts[rel]

    def collect(self, others: list) -> None:
        """Its files: config files and the PHP that is read. A folder of a nested app is that app's own."""
        root = self.project.root
        real_root = os.path.realpath(root)
        inner = tuple(o for o in others if o != self.prefix and o.startswith(self.prefix))

        def own(rel: str) -> bool:
            return rel.startswith(self.prefix) and not rel.startswith(inner) if inner else rel.startswith(self.prefix)

        for folder, dirs, names in walk(root / self.prefix):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and d != "var")
            below = Path(folder).relative_to(root).as_posix()
            below = "" if below == "." else below + "/"
            for name in names:
                rel = below + name
                path = root / rel
                if not own(rel) or not name.lower().endswith(_CONFIG_SUFFIXES):
                    continue
                try:
                    if is_link(os.lstat(path)) and not os.path.realpath(path).startswith(real_root + os.sep):
                        continue
                except OSError:
                    continue
                self.files.add(rel)
        tests = (self.prefix + "tests/", self.prefix + "Tests/", self.prefix + "test/")
        for group in self.project.classes.values():
            for cls in group:
                if own(cls.file) and not cls.file.startswith(tests) and not cls.name.startswith("class@"):
                    self.classes.append(cls)
        self.classes.sort(key=lambda c: (c.file, c.node.start_byte))


def apps(project) -> list:
    """The Symfony applications: where composer.json asks for the framework, or a kernel extends the framework's.
    Single components do not make one."""
    found: dict = {}
    for path in project.found.composer:
        try:
            data = json.loads(read(path)[0])
        except (ValueError, RecursionError):
            continue
        require: dict = {}
        for key in ("require-dev", "require"):
            wanted = data.get(key) if isinstance(data, dict) else None
            if isinstance(wanted, dict):
                require.update({k.lower(): v for k, v in wanted.items()})
        if any(p in require for p in _PACKAGES):
            folder = path.parent.relative_to(project.root).as_posix()
            found["" if folder == "." else folder] = require
    kernels = []
    for group in project.classes.values():
        for cls in group:
            names = ancestors(project, cls)[1]
            if cls.concrete and (_KERNEL in names or _MICRO in names):
                kernels.append(cls)
                folder = cls.file.rpartition("/")[0]
                if any(not f or (folder + "/").startswith(f + "/") for f in found):
                    continue
                found[folder[:-4] if folder.endswith("/src") else "" if folder == "src" else folder] = {}
    out = [App(project, folder, require) for folder, require in sorted(found.items())]
    for app in out:
        app.collect([a.prefix for a in out])
        app.kernels = [k for k in kernels if k in app.classes]
    return out


def _has_is_granted(app: App) -> bool:
    """Whether every security package that is installed is 6.2 or later, and at least one is."""
    found = [v for v in map(app.installed, _GRANTING) if v is not None]
    return bool(found) and not any(allows_php_below_8(v.strip().lstrip("vV"), (6, 2)) for v in found)


class _Judge:
    def __init__(self, project, app: App, security: Security, loaded: list):
        self.project, self.app, self.security = project, app, security
        self.stops = Stops(project)
        self.listeners = listeners(project, app.classes, self.stops)
        self.granted = _has_is_granted(app)     # the framework's `#[IsGranted]` does something
        self.sensio = app.installed(_SENSIO_PACKAGE) is not None
        self.sensio_off = sensio_off(app, loaded) if self.sensio else ""
        self.form_only = ""     # for the last route: the success redirect that is its one doubt

    def guards(self, route: RouteDef, routing) -> tuple[list, list]:
        """(the login that the handler asks for, why something else there may be a check)."""
        asked, doubts = [], []
        cls, owner, func = route.cls, route.owner, route.func
        if func is None:
            return asked, doubts
        if func.unread or cls.unread or owner.unread:
            return asked, [f"the handler was not read ({owner.file}:{func.node.start_point[0] + 1})"]
        project = self.project
        chain = ancestors(project, cls)[0]
        places = [(cls, cls.node, True), (owner, func.node, True)]
        places += [(c, c.node, False) for c in chain[1:]]
        for holder, node, applies in places:
            found = attributes(project, holder, node)
            written = [a for a in annotations(project, holder, node)
                       if a.name.lower().startswith(_SENSIO)] if self.app.annotated else []
            for attr in found + written:
                name = attr.name.lower()
                where = f"{holder.file}:{attr.line}"
                if name in (_GRANTED, _SENSIO + "isgranted"):
                    sensio = name.startswith(_SENSIO)
                    role = attr.arg("attribute" if not sensio else "attributes", 0)
                    role = attr.arg("value") if sensio and role is None else role
                    if not applies:
                        doubts.append(f"IsGranted on a parent class ({where})")
                    elif attr.args is None or any(k == "methods" for k, _ in attr.args) \
                            or sum(k is None for k, _ in attr.args) > 5:
                        doubts.append(f"IsGranted for some methods only, or not read ({where})")
                    elif is_login_role(role) and sensio and not self.sensio:
                        doubts.append(f"IsGranted asks for {role[:60]} ({where}), but {_SENSIO_PACKAGE} is not "
                                      "installed, so it may do nothing")
                    elif is_login_role(role) and sensio and self.sensio_off:
                        doubts.append(f"IsGranted asks for {role[:60]} ({where}), but the config may switch Sensio's "
                                      f"security annotations off ({self.sensio_off})")
                    elif is_login_role(role) and not sensio and not self.granted:
                        doubts.append(f"IsGranted asks for {role[:60]} ({where}), but the installed Symfony is older "
                                      "than 6.2 or its version is not known, so it may do nothing")
                    elif is_login_role(role):
                        asked.append(f"IsGranted asks for {role[:60]} ({where})")
                    else:
                        what = role[:60] if isinstance(role, str) else "something that is not a constant"
                        doubts.append(f"IsGranted asks for {what}, which is not a login role ({where})")
                elif name not in _HARMLESS_NAMES and not name.startswith(_HARMLESS) and not routing(attr.name):
                    doubts.append(f"the attribute {attr.name.rpartition(chr(92))[2]} may be a check ({where})")
        found = first_guard(project, owner, func)
        if found is not None:
            role, where = found
            if is_login_role(role):
                asked.append(f"denyAccessUnlessGranted asks for {role[:60]} ({where})")
            else:
                doubts.append(f"denyAccessUnlessGranted with something that is not a constant login role ({where})")
        return asked, doubts

    def login(self, route: RouteDef, parts, what, routing) -> tuple[Login, bool]:
        """(the state, whether a login is surely asked for on the way). `routing` says whether an attribute is a
        Route. No step is a proof, so the judge says "unprotected" or "unknown"."""
        asked, doubts = self.guards(route, routing)
        stopped = form = self.form_only = ""
        if route.doubts or route.path is not None and "%" in route.path:
            parts = None        # no rule can be said to cover a path that is not sure
        verdict, why, named = self.security.access(parts)
        sure = verdict == "login" and not self.security.doubts or bool(asked)     # unread config may open it
        missing = self.security.unguarded(parts) if named or asked else ""
        sure = sure and not missing
        steps = [f"{one}, but that it holds was not proven" for one in ([named] if named else []) + asked]
        if missing:
            steps.append(f"{missing}, so the login that is named may not be asked")
        if self.security.doubts:
            steps.append(self.security.doubts[0])
        elif not self.security.present and any(p in self.app.require for p in _SECURITY_PACKAGES):
            steps.append("the security configuration was not found")
        steps += doubts
        if verdict == "unknown":
            steps.append(why)
        if verdict == "open" and self.security.manager:
            steps.append(f"the decision on access rules is not the default one ({self.security.manager})")
        steps += [text for text in [*route.doubts, route.unread] if text]
        if route.cond:
            steps.append(f"the route has a condition, which may be a check ({route.file}:{route.line})")
        if what.sign:
            steps.append(f"the handler may check the login itself ({what.sign})")
        if route.func is not None:
            stopped, form = self.stops.route(route.cls, route.func,
                                             frozenset(_PLACEHOLDER.findall(route.path or "")))
            if stopped:
                steps.append(stopped)
        if self.listeners:
            steps.append(f"a listener of the project may check the login ({self.listeners[0]})")
        turned = self.security.turned_away(parts)
        if turned:
            steps.append(turned)
        complete = route.framework or route.func is not None and not route.func.unread and not route.func.abstract \
            and not route.cls.unread and not route.cls.incomplete
        if form and complete and steps == [stopped] and not what.login:
            self.form_only = form
        return judge([Step(UNKNOWN, text) for text in steps], complete), sure


def _finding(route: Route, severity: str, title: str, text: str) -> Finding:
    return Finding(check_id="AUTH-001", severity=severity, title=title, description=text, file=route.file,
                   line=route.line, route=route, confidence="REVIEW")


def _auth_finding(made: Route, what, asked: bool, guarded: bool, form: str) -> Finding | None:
    """AUTH-001, by the design's table "When an open route becomes a finding". None of them is certain."""
    changing = made.methods == ["ANY"] or bool(_CHANGING & set(made.methods))
    verbs = ", ".join(made.methods)
    if made.meta["auth_state"] == "unknown":
        if form and changing and what.changes:      # rated like an open route, though that is not known
            return _finding(made, "high", "Route that changes data without a login check",
                            f"{verbs} {made.path}: no login check was seen on the way to it, and the handler changes "
                            "or deletes existing records. The one possible stop seen is the redirect after a "
                            f"submitted form ({form}): look there.")
        return _finding(made, "medium" if changing and not asked else "low",
                        "Whether this route needs a login could not be determined",
                        f"{verbs} {made.path}: whether a login is required is not known: "
                        f"{made.meta['auth_unresolved']}. Check it by hand.")
    open_ = f"{verbs} {made.path}: no login check was found"
    if what.changes and not what.login and not guarded:
        return _finding(made, "high", "Route that changes data without a login check",
                        f"{open_} on the way to it; confirm that anyone may do this. The handler changes or deletes "
                        "existing records." + ("" if changing else " Opening a link is enough to do it."))
    if what.writes or changing:
        does = "the handler writes, deletes or sends something" if what.writes else "it takes a verb that changes data"
    elif what.by_id:
        does = "it loads a record that the client chooses"
    else:
        return None
    return _finding(made, "medium" if changing or what.writes else "low", "Route without a login check",
                    f"{open_}, and {does}. Confirm that anyone may do this.")


def _incomplete(places: list) -> Finding:
    """The one finding that says the list of routes does not have them all. `places` are (what, "file:line")."""
    places = list(dict.fromkeys(places))
    shown = "; ".join(f"{what} ({where})" for what, where in places[:20])
    more = f"; and {len(places) - 20} more" if len(places) > 20 else ""
    file, _, line = places[0][1].partition(":")
    return Finding(check_id="AUTH-001", severity="medium", title="The list of Symfony routes is incomplete",
                   description="Some route registrations could not be listed, so whether their routes need a login "
                               f"was not looked at: {shown}{more}. Check them by hand.",
                   file=file, line=int(line) if line.isdigit() else 1, confidence="REVIEW")


def found(project) -> Framework | None:
    applications = apps(project)
    if not applications:
        return None
    routes: list = []
    findings: list = []
    notes: list = []
    states, why, quiet = Counter(), Counter(), 0
    problems: list = []
    unused: list = []
    unlisted: list = []
    orphans = dev = 0
    seen: set = set()
    looked: dict = {}
    for app in applications:
        loaded = kernel_config(project, app)
        app.loaded = loaded if loaded.exact else None
        security = read_config(project, app, [(rel, app.text(rel)) for rel in loaded.files])
        security.doubts += [d for d in loaded.doubts if d not in security.doubts]
        problems += loaded.problems
        unlisted += loaded.unlisted
        if len(app.kernels) > 1:
            security.doubts.insert(0, f"there is more than one kernel ({app.kernels[1].file})")
            unlisted += [("another kernel, which may load routes of its own", f"{k.file}:1") for k in app.kernels[1:]]
        reader = Reader(project, app)
        reader.read()
        problems += reader.problems
        unlisted += reader.unlisted
        orphans += reader.orphans
        left = [rel for rel in sorted(app.files) if rel not in reader.used
                and rel.startswith((app.prefix + "config/routes/", app.prefix + "config/routes."))
                and not rel.startswith(app.prefix + "config/routes/test/")]
        unused += left
        unlisted += [("a route file that nothing was seen to load", rel) for rel in left]
        judging = _Judge(project, app, security, loaded.files)
        for one in reader.routes:
            parts, shown = template(one.path, one.requirements, one.defaults) if one.path is not None \
                else (None, "(path not read)")
            key = (shown, one.methods, one.file, one.line, one.handler, one.dev, tuple(one.doubts), one.unread,
                   repr(sorted(one.requirements.items(), key=repr)), repr(sorted(one.defaults.items(), key=repr)),
                   one.cond, one.differs)
            if key in seen:
                continue
            seen.add(key)
            if one.func not in looked:
                looked[one.func] = facts(project, one.func) if one.func is not None else Facts()
            what = looked[one.func]
            login, asked = judging.login(one, parts, what, reader.route_kind)
            made = _route(one, shown, login, what)
            routes.append(made)
            state = made.meta["auth_state"]
            states[state] += 1
            if state == "unknown":
                why[_PLACE.sub("", made.meta["auth_unresolved"].split("; ")[0])] += 1
            if one.dev:
                dev += 1
                continue
            guarded = state == "unprotected" and one.func is not None and may_check(project, one.cls, one.func)
            if judging.form_only and not what.changes:
                made.meta["open_in_handler"] = ("its redirect after a submitted form may stop the request "
                                                f"({judging.form_only})")
            finding = None if one.framework and state == "unprotected" \
                else _auth_finding(made, what, asked, guarded, judging.form_only)
            if finding is not None:
                findings.append(finding)
            else:
                quiet += state == "unprotected"
        findings += _stopping_no_one(project, app)
    if unlisted:
        findings.append(_incomplete(unlisted))
    reasons = "; ".join(f"{text} ({n})" for text, n in why.most_common(5))
    notes.append(f"Symfony routes ({len(routes)}): {states['unprotected']} unprotected ({quiet} of them open with "
                 f"no finding), {states['unknown']} unknown{' -- ' + reasons if reasons else ''}. No Symfony route is "
                 "called protected: an access rule or attribute that asks for a login is named, but that it holds is "
                 "not proven. Who may see or change which record, Doctrine, Twig and other settings are not checked.")
    if dev:
        notes.append(f"Symfony routes that are loaded only in the dev environment ({dev}) are listed with no "
                     "AUTH-001 finding.")
    if problems:
        shown = list(dict.fromkeys(problems))
        notes.append(f"Symfony route registrations that were not read, so their routes may be missing "
                     f"({len(shown)}): {'; '.join(shown[:10])}.")
    if orphans:
        notes.append(f"Symfony routes of controllers that no route file was seen to load ({orphans}) are listed as "
                     "written, with the login unknown unless the handler asks for it.")
    if unused:
        notes.append(f"Symfony route files that nothing was seen to load, whose routes are not listed "
                     f"({len(unused)}): {', '.join(unused[:10])}.")
    return Framework("Symfony", routes, findings, notes)


def _route(one: RouteDef, shown: str, login: Login, what) -> Route:
    """The one place where a Symfony route is made: whatever was judged, it never reads "protected"."""
    state = "unprotected" if login.state == "unprotected" else "unknown"
    meta = {"auth": {"state": state, "source": "none", "reasons": [login.why], "notes": []}, "auth_state": state}
    if state == "unknown":
        meta["auth_unresolved"] = login.why
        meta["auth"]["why_unknown"] = _why_unknown(type("Item", (), {"login": login, "seen": None})())
    if one.dev:
        meta["dev_only"] = True
        meta["auth"]["notes"].append("loaded only in the dev environment")
    if what.json or what.html:
        meta["api_surface"] = what.json
    made = Route(path=shown, methods=list(one.methods) or ["ANY"], handler_name=one.handler, file=one.file,
                 line=one.line, auth_decorators=[], meta=meta)
    if one.func is not None:
        made.source_file = one.func.file
        made.source_start_line = one.func.node.start_point[0] + 1
        made.source_end_line = one.func.node.end_point[0] + 1
    return made


def _stopping_no_one(project, app: App) -> list[Finding]:
    """PHP-AUTHZ-004: an `isGranted()` nobody reads, and a voter that always grants."""
    out = []
    tests = (app.prefix + "tests/", app.prefix + "Tests/", app.prefix + "test/")
    files = [rel for rel in sorted(project.files) if rel.startswith(app.prefix) and not rel.startswith(tests)]
    for rel, line, sure in ignored_checks(project, files):
        out.append(Finding(check_id="PHP-AUTHZ-004", severity="high", title="A permission check that stops no one",
                           description="The answer of isGranted() is not used, so the code goes on for everyone. "
                                       "Use denyAccessUnlessGranted(), or act on the answer.",
                           file=rel, line=line, confidence=None if sure else "REVIEW"))
    for rel, line, sure in open_voters(project, app.classes):
        text = ("Every way through this voter gives permission, so the check that asks it lets everyone through "
                "who it supports.") if sure else (
            "Each `return` seen in this voter gives permission, but what it calls was not all read or may throw, so "
            "it may still refuse. Check what it calls.")
        out.append(Finding(check_id="PHP-AUTHZ-004", severity="medium", title="A voter that always grants",
                           description=text,
                           file=rel, line=line, confidence=None if sure else "REVIEW"))
    return out
