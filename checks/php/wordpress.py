"""WordPress: the entry points of plugins and themes, who can reach each one, and AUTH-001, which is always REVIEW.

The aim is a complete list of entry points. Each is "unprotected" (no permission check was seen on the way) or
"unknown"; none is ever "protected", as no check that is seen is proven to hold for every way in. Only the entry points
and their permissions are read: not `$wpdb`, the esc_* family, the slashes added to request data or nonces as
protection against forged requests.

What WordPress itself does, on which the texts rest. Read in its source, the files of
https://github.com/WordPress/WordPress/blob/1cc718d5702d15c60c1fe71808039e1209055ebe/ :

- wp-admin/admin-ajax.php and admin-post.php: a `wp_ajax_X` or `admin_post_X` hook runs only when
  `is_user_logged_in()`; the `nopriv` one only when not. Both run `admin_init` first.
- wp-admin/admin.php calls `auth_redirect()`; wp-admin/includes/plugin.php, add_menu_page and add_submenu_page: the
  page's callback is hooked only for a user with the capability. wp-admin/includes/schema.php gives the subscriber role
  `read` and `level_0` and nothing else.
- wp-includes/rest-api/class-wp-rest-server.php, respond_to_request: a permission_callback refuses with a WP_Error,
  false or null; anything else lets the request through, and so does a missing one.
- wp-includes/functions.php: `wp_die` runs a handler chosen by a `wp_die_*handler` filter; each of WordPress's own
  ends the request unless the third argument sets `exit` to false. `wp_send_json` ends with `die` or `wp_die`.
"""
from __future__ import annotations

import os
import re
from collections import Counter

from checks.php.files import read
from checks.php.frameworks import Framework
from checks.php.nodes import _children
from checks.php.parse import node_text
from checks.php.project import _bare
from checks.php.wordpress_access import Code, Walk, reads_request
from checks.php.wordpress_hooks import EARLY, Entry, Hooks
from checks.php import wordpress_tables as tables
from core.fsutil import is_link
from core.models import Finding, Route

SCAN_SECONDS = 120.0
_PLACES = 20
_HEADER = re.compile(r"^[ \t/*#@]{0,20}Plugin Name:[ \t]*\S", re.I | re.M)
_THEME = re.compile(r"^[ \t/*#@]{0,20}Theme Name:[ \t]*\S", re.I | re.M)
_CORE = ("wp-includes/version.php", "wp-includes/plugin.php")
_OWN = ("wp-content/plugins/", "wp-content/themes/", "wp-content/mu-plugins/")
_NAMES = frozenset({"wp-config.php", "wp-config-sample.php", "wp-load.php"})
_NONCE = "; a nonce is checked, which is no permission check"
_LOGIN = "a login is needed by WordPress for this hook: any logged-in user (a subscriber too) can call it"
_NEEDED = "a login is needed by WordPress"      # who passes what else is there is not known
_ELSEWHERE = "it may be checked outside the handler"
# hooks that run before the handler of any request, in whose callbacks it may be refused
_BOOT = ("plugins_loaded", "setup_theme", "after_setup_theme", "init", "wp_loaded")
_UNPROVEN = "; that it holds for every way in was not proven"


def found(project) -> Framework | None:
    # both files, so that a folder that is only named like one of WordPress's hides nothing
    roots = {rel[:-len(_CORE[0])] for rel in project.files
             if rel.endswith(_CORE[0]) and rel[:-len(_CORE[0])] + _CORE[1] in project.files}
    core = frozenset(rel for rel in project.files for root in roots
                     if rel.startswith(root) and not rel[len(root):].startswith(_OWN))
    code = Code(project, core)
    walks: dict = {}
    hooks = Hooks(code, [f for rel, f in sorted(project.files.items()) if rel not in core])
    if not (hooks.sign or roots or _signs(project)):
        return None
    budget = project.clock(SCAN_SECONDS)
    routes, findings = [], []
    states, quiet, lost = Counter(), 0, []
    seen: set = set()
    reads: dict = {}
    outside = _Outside(code, hooks, walks)
    for entry in hooks.entries:
        if entry.kind == "hook" and entry.lost.startswith("__return_"):
            continue
        unread = ""     # why it is not known whether an init-type handler reads the request
        if entry.kind == "hook" and entry.handler is not None and not budget.spent():
            if entry.handler not in reads:
                reads[entry.handler] = reads_request(code, entry.handler)
            if not reads[entry.handler]:
                continue
            if reads[entry.handler] != "yes":
                unread = f"whether the handler reads the request is not known ({reads[entry.handler]})"
        key = (entry.path, entry.methods, entry.handler, entry.lost, entry.guard, entry.checked,
               entry.permission and entry.permission.id,
               entry.capability, entry.login, entry.file if entry.handler is None else "",
               entry.line if entry.handler is None else 0)
        if key in seen:
            continue
        seen.add(key)
        judged = None
        if budget.spent():
            judged = _Judged("unknown", "the time for the scan was spent", entry.login)
        else:
            with project.failed.only("judging who can reach a WordPress entry point", entry.file):
                try:
                    judged = _judge(code, hooks, entry, walks, unread, outside)
                except RecursionError:
                    judged = _Judged("unknown", "the code is nested too deeply to follow", entry.login)
        judged = judged or _Judged("unknown", "the scanner failed on this entry point", entry.login)
        route = _route(entry, judged)
        routes.append(route)
        states[judged.group] += 1
        if entry.lost and not entry.lost.startswith("__"):
            lost.append(f"{entry.file}:{entry.line}")
        finding = _finding(entry, route, judged)
        if finding is not None:
            findings.append(finding)
        else:
            quiet += 1
    notes = _notes(hooks, routes, states, quiet, lost, core)
    missing = list(dict.fromkeys(hooks.computed + hooks.unlisted + hooks.blocks))
    if missing:
        findings.append(_incomplete(missing))
    return Framework("WordPress", routes, findings, notes)


def _places(found: list) -> str:
    more = f", and {len(found) - _PLACES} more" if len(found) > _PLACES else ""
    return ", ".join(found[:_PLACES]) + more


def _incomplete(missing: list) -> Finding:
    """One finding for all that could not be listed as an entry point of its own."""
    file, _, line = missing[0].rpartition(":")
    return Finding(
        check_id="AUTH-001", severity="medium", title="The list of WordPress entry points is incomplete",
        description="Entry points may be missing, or are listed without their code: a hook name that is computed, a "
                    "registration through a loader class or another call, a block or a handler that could not be "
                    f"read ({len(missing)}): {_places(missing)}. Check these places by hand.",
        file=file, line=int(line), confidence="REVIEW")


def _signs(project) -> bool:
    """A plugin header, a theme's style.css or a file that only WordPress has."""
    for rel, file in project.files.items():
        parts = rel.split("/")
        if parts[-1].lower() in _NAMES or "wp-content" in parts[:-1]:
            return True
        if _HEADER.search(file.tree.text[:8192].decode("utf-8", errors="replace")):
            return True
    folders = {""} | {rel.rpartition("/")[0] for rel in project.files}
    for folder in sorted(folders):
        path = project.root / folder / "style.css"
        if os.path.isfile(path) and not is_link(os.lstat(path)) and _THEME.search(read(path)[0][:8192]):
            return True
    return False


class _Judged:
    def __init__(self, state: str, why: str, login: bool, change: str = "", adds: str = "", first: bool = False,
                 cut: bool = False, outside: str = ""):
        # why a visitor may still be refused, when that is the one doubt: no check or doubt lies in the handler
        self.outside = outside
        self.state, self.why, self.login = state, why, login
        self.change, self.adds, self.first = change, adds, first
        self.cut = cut      # not all of the handler was followed

    @property
    def group(self) -> str:
        if self.state != "unprotected":
            return "unknown"
        return "logged-in" if self.login else "open"


def _permission(code: Code, hooks: Hooks, entry: Entry) -> tuple:
    """(why anyone passes, the checks that are seen, why it is not known) of a REST endpoint's permission_callback,
    and whether it begins with a permission check."""
    node = entry.permission
    tree = code.project.files[entry.scope.file].tree
    if node is None or node.type == "null" or node.type == "boolean" and tree.text[node.start_byte:node.end_byte] \
            .lower() == b"false":
        return "there is no permission_callback", [], "", False
    at = f"{entry.file}:{node.start_point[0] + 1}"
    func, lost = hooks.callback(node, entry.scope)
    if func is None:
        if lost == "__return_true":
            return "the permission_callback is __return_true", [], "", False
        if lost in ("__return_false", "__return_null"):
            return "", [], f"the permission_callback always refuses ({at})", False
        name = hooks.text(node, entry.scope)[0].lstrip("\\").lower()
        if name in tables.CHECKS and not code.project.functions.get(name):
            return "", [f"`{name}` is the permission_callback ({at})"], "", False
        return "", [], f"the permission_callback: {lost} ({at})", False
    if _lets_everyone(code, func):
        return "the permission_callback lets everyone through", [], "", False
    if func not in code.permission_walks:
        code.permission_walks[func] = Walk(code, func)
    walk = code.permission_walks[func]
    first = code.checked_first(func)
    if walk.checks:
        return "", walk.checks, "", first
    where = f"{func.qualname}() ({func.file}:{func.node.start_point[0] + 1})"
    said = walk.doubts[0] if walk.doubts else f"{where} may check, in a form that is not understood"
    return "", [], f"the permission_callback is not understood: {said}", first


def _lets_everyone(code: Code, func) -> bool:
    """Whether a function is nothing but `return` of what WordPress takes for yes, or of a nonce check."""
    body = func.node.child_by_field_name("body")
    tree = code.project.files[func.file].tree
    if func.unread or body is None or tree.is_unread(body):
        return False
    value = body
    if body.type == "compound_statement":
        statements = [n for n in _children(body) if n.type not in ("comment", "empty_statement")]
        # what follows a first `return` never runs
        if not statements or statements[0].type != "return_statement" or not _children(statements[0]):
            return False
        value = _children(statements[0])[0]
    value = _bare(value)
    if value is None:
        return False
    if code.wp_call(value, func) == "wp_verify_nonce":
        return True
    text = node_text(tree, value).lower()
    declared = func.node.child_by_field_name("return_type")
    if value.type == "boolean":
        return text == "true"
    # a declared type may turn another value into no
    return declared is None and value.type in ("integer", "string")


def _walked(code: Code, walks: dict, handler) -> tuple:
    """(the walk, whether a check is the first thing); one walk for all that name one handler."""
    if handler not in walks:
        walks[handler] = Walk(code, handler), code.checked_first(handler)
    return walks[handler]


class _Outside:
    """What may refuse a request before the handler of an entry point runs. Each hook is looked at once."""

    def __init__(self, code: Code, hooks: Hooks, walks: dict):
        self.code, self.hooks, self.walks = code, hooks, walks
        self.on: dict = {}          # hook name -> its entries
        self.computed: list = []    # entries whose hook name is only known to begin so
        for entry in hooks.entries:
            if entry.kind in ("ajax", "post", "hook"):
                if entry.name.endswith("*"):
                    self.computed.append(entry)
                else:
                    self.on.setdefault(entry.name, []).append(entry)
        self.found: dict = {}       # (hook name, its own) -> up to two (handler, place) that may refuse

    def _may_refuse(self, name: str, same: bool) -> list:
        """The callbacks of a hook that are not known to let every request go on. On the hook of the entry point
        itself one that can end the request counts too."""
        if (name, same) not in self.found:
            entries = self.on.get(name, []) + [e for e in self.computed if name.startswith(e.name[:-1])]
            out: list = []
            for entry in entries:
                if len(out) == 2 or entry.lost.startswith("__return_"):
                    continue
                if entry.handler is not None:
                    walk = _walked(self.code, self.walks, entry.handler)[0]
                    if not (walk.checks or walk.doubts or same and walk.stops):
                        continue
                if not out or out[0][0] != entry.handler:
                    out.append((entry.handler, f"{entry.file}:{entry.line}"))
            self.found[name, same] = out
        return self.found[name, same]

    def doubt(self, entry: Entry) -> str:
        hooks = [(entry.name, True)] if entry.kind in ("ajax", "post", "hook") else []
        hooks += [(name, False) for name in _BOOT]
        if entry.kind in ("ajax", "post", "menu") or entry.name == "admin_init":
            hooks.append(("admin_init", False))
        for name, same in hooks:
            for handler, place in self._may_refuse(name, same):
                if handler != entry.handler or handler is None:
                    return f"{_ELSEWHERE}: by a callback of `{name}` ({place})"
        if entry.kind == "rest" and self.hooks.rest_filter:
            return f"{_ELSEWHERE}: by a filter on REST requests ({self.hooks.rest_filter})"
        if entry.checked:
            return f"{_ELSEWHERE}: by the callbacks of the route's arguments ({entry.checked})"
        return ""


def _judge(code: Code, hooks: Hooks, entry: Entry, walks: dict, unread: str, outside: _Outside) -> _Judged:
    nothing = entry.lost.startswith("__return_")      # a callback of WordPress that does nothing
    checks, doubts, opened, first = [], [], "", False
    if entry.kind == "menu":
        at = f"{entry.file}:{entry.line}"
        if not entry.capability:
            doubts.append(f"the capability of the page is computed ({at})")
        elif entry.capability not in tables.WEAK_CAPABILITIES | {"exist"}:
            checks.append(f"the capability `{entry.capability}` of the admin page is checked ({at})")
            first = True
    elif entry.kind == "rest" and (entry.handler is not None or entry.permission is not None):
        opened, checks, why, first = _permission(code, hooks, entry)
        doubts.extend([why] if why else [])
    walk = None
    if entry.handler is not None:
        walk, begins = _walked(code, walks, entry.handler)
        first = first or begins
        checks = checks + walk.checks
        doubts.extend(walk.doubts)
    elif not nothing:
        doubts.append(f"{entry.lost or 'the handler was not found'} ({entry.file}:{entry.line})")
    if entry.lost and not nothing and walk is not None:
        doubts.insert(0, entry.lost)
    if unread:
        doubts.insert(0, unread)
    if entry.guard:
        doubts.insert(0, entry.guard)
    change = walk.change or "" if walk is not None else ""
    adds = walk.adds or "" if walk is not None else ""
    nonce = _NONCE if walk is not None and walk.nonce else ""
    checks = list(dict.fromkeys(checks))
    alone = ""
    if not (checks or doubts):
        elsewhere = outside.doubt(entry)
        if elsewhere:
            alone = "" if entry.login else elsewhere
            said_of = f" ({opened})" if opened else ""
            doubts = [f"no permission or login check was seen in the handler{said_of}, but {elsewhere}"]
    if checks or doubts:
        said = [", ".join(checks[:2]) + _UNPROVEN] if checks else []
        said += list(dict.fromkeys(doubts))[:3 - len(said)]
        needed = f"; {_NEEDED}" if entry.login else ""
        return _Judged("unknown", "; ".join(said) + nonce + needed, entry.login, change, adds, first and bool(checks),
                       cut=walk is not None and walk.done, outside=alone)
    if entry.login:
        why = f"{_LOGIN}; no permission check was seen"
    else:
        why = f"open to anyone: {opened or 'no login or permission check was seen'}"
    return _Judged("unprotected", why + nonce, entry.login, change, adds)


def _route(entry: Entry, judged: _Judged) -> Route:
    """The one place where a route is made. No WordPress entry point is ever "protected"."""
    state = "unprotected" if judged.state == "unprotected" else "unknown"
    reason = judged.why + (f"; {entry.note}" if entry.note else "")
    meta = {"auth": {"state": state, "source": "none", "reasons": [reason], "notes": []}, "auth_state": state}
    if state == "unknown":
        meta["auth_unresolved"] = reason
    if judged.outside and not judged.change:
        meta["open_in_handler"] = judged.outside     # linked to other findings like an open route
    if entry.kind in ("rest", "ajax"):
        meta["api_surface"] = True
    elif entry.kind in ("menu", "shortcode", "block"):
        meta["api_surface"] = False
    handler = entry.handler
    route = Route(path=entry.path, methods=list(entry.methods),
                 handler_name=handler.qualname if handler is not None else "?",
                 file=handler.file if handler is not None else entry.file,
                 line=handler.node.start_point[0] + 1 if handler is not None else entry.line,
                 auth_decorators=[], meta=meta)
    if handler is not None:
        # where the handler's code is, for what is found inside it
        route.source_file = handler.file
        route.source_start_line = handler.node.start_point[0] + 1
        route.source_end_line = handler.node.end_point[0] + 1
    return route


def _finding(entry: Entry, route: Route, judged: _Judged) -> Finding | None:
    who = f"{route.path} ({route.handler_name})"
    does = judged.change or judged.adds
    severity = "medium" if does or judged.cut else "low"
    if judged.state == "unknown":
        title = "Who can reach this entry point could not be determined"
        text = f"{who}: who can reach it is not known: {judged.why}. Check it by hand."
        if judged.first:
            severity = "low"
        elif judged.outside and judged.change:
            severity = "high"
            text = f"{who} runs {judged.change}: {judged.why}. Check that place."
    elif not does:
        return None
    elif judged.login:
        title = "No permission is checked: any logged-in user can call this"
        text = f"{who}: {judged.why}. It runs {does}."
    else:
        severity = "high" if judged.change else "medium"
        title = "Anyone can change data through this entry point" if judged.change \
            else "Anyone can run this, and it writes or sends"
        text = (f"{who} is {judged.why}, and it runs {does}: no permission check was found on the way to it; "
                "confirm that anyone may do this.")
    return Finding(check_id="AUTH-001", severity=severity, title=title, description=text, file=route.file,
                   line=route.line, route=route, confidence="REVIEW")


def _notes(hooks: Hooks, routes: list, states: Counter, quiet: int, lost: list, core: frozenset) -> list[str]:
    note = (f"WordPress entry points ({len(routes)}): {states['open']} are open to anyone, {states['logged-in']} "
            f"need only a login, {states['unknown']} unknown. None is called protected. {quiet} of those without a "
            "permission check have no finding, as nothing that changes data was seen in them. Not known: "
            "what $wpdb->prepare(), esc_html() and WordPress's other functions make safe, so a request value that "
            "went through them stays reported. Of the $wpdb methods only query() is looked at: request data in "
            "get_var(), get_row(), get_col() or get_results() gives no finding. Not checked: the slashes "
            "WordPress adds to request data, and nonces as protection against forged requests. "
            "Of the hooks only wp_ajax_*, admin_post_* and these are listed: "
            f"{', '.join(EARLY)}; the named ones unless all of the handler was read and it surely does not read the "
            "request.")
    if core:
        note += (" WordPress itself is in the folder: its own hooks are not listed, only those of plugins and themes "
                 "below wp-content.")
    out = [note]
    if lost:
        out.append(f"WordPress entry points whose code was not found, listed as unknown ({len(lost)}): "
                   f"{_places(lost)}.")
    if hooks.computed:
        out.append(f"WordPress registrations with a hook name or arguments that are not written out, so entry points "
                   f"may be missing ({len(hooks.computed)}): {_places(hooks.computed)}.")
    if hooks.blocks:
        out.append(f"WordPress blocks whose render code is not named where they are registered, such as in "
                   f"block.json, which is not read ({len(hooks.blocks)}): {_places(hooks.blocks)}.")
    return out
