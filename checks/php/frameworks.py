"""Where the frameworks plug into the PHP analyzer. Each has a module of its own with one function, `found(project)`,
which gives a `Framework`, or None when the project does not use it. A framework that was not read stays "not checked"
in LANG-COV-001."""
from __future__ import annotations

from typing import NamedTuple

from core.models import Finding, Route


class Framework(NamedTuple):
    name: str                       # as in `coverage._PACKAGES`
    routes: list[Route]             # with `meta` as `plain_login.routes` writes it
    findings: list[Finding]
    notes: list[str]


def found(project) -> list[Framework]:
    from checks.php import laravel, symfony, wordpress
    out = []
    for module in (laravel, symfony, wordpress):
        name = module.__name__.rpartition(".")[2]
        with project.failed.only(f"the routes and logins of {name}", "AUTH-001"):
            result = module.found(project)
            if result is not None:
                out.append(result)
    return out


_LISTED = 3     # findings named in one text


def reached(frameworks: list[Framework], findings: list[Finding]) -> list[Finding]:
    """An open route is normal, but one whose handler holds another finding is for review (the AUTH-001 table of the
    design). Only what lies in the handler itself counts, not what it calls.

    A framework may set `open_in_handler` in the meta of a route whose state is not known only because of something
    outside the handler, which it names: such a route is linked like an open one, beside its own finding."""
    has_one = {id(f.route) for framework in frameworks for f in framework.findings if f.route is not None}
    by_file: dict[str, list[Finding]] = {}
    for finding in findings:
        if not finding.check_id.startswith(("AUTH-", "LANG-")):
            by_file.setdefault(finding.file, []).append(finding)
    out = []
    for route in (r for framework in frameworks for r in framework.routes):
        outside = route.meta.get("open_in_handler")
        if not (outside or route.meta.get("auth_state") == "unprotected" and id(route) not in has_one) \
                or route.source_start_line is None:
            continue
        file = route.source_file or route.file
        inside = sorted((f for f in by_file.get(file, ())
                         if route.source_start_line <= f.line <= (route.source_end_line or route.source_start_line)),
                        key=lambda f: f.line)
        if not inside:
            continue
        named = ", ".join(f"{f.check_id} at {f.file}:{f.line}" for f in inside[:_LISTED])
        more = f" and {len(inside) - _LISTED} more" if len(inside) > _LISTED else ""
        about = f"{'/'.join(route.methods)} {route.path}"
        if outside:
            text = (f"{about}: no login or permission check was seen in its handler, which holds {named}{more}; but "
                    f"{outside}. Unless that place refuses, anyone can reach that code.")
        else:
            text = (f"{about} needs no login, and its handler holds {named}{more}. "
                    "Anyone can reach that code. Confirm that this route is meant to be open.")
        out.append(Finding(
            check_id="AUTH-001", severity="medium", title="Open route that leads to another finding",
            description=text,
            file=route.file, line=route.line, route=route, confidence="REVIEW"))
    return out
