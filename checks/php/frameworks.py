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
