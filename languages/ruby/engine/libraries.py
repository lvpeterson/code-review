"""Libraries whose code is only partly followed: which of them a project uses, and the one gap each gets."""
from __future__ import annotations

from languages.ruby.engine import deps

EXPOSES = frozenset({"expose", "expose!", "expose_decorated"})
_NOTES = {
    "decent_exposure": "decent_exposure: not every form of `expose` is followed (options that cannot be read, a name "
                       "that is not literal), and the record a bare `expose :name` looks up is not judged for "
                       "ownership: check those by hand",
    "Mongoid": "Mongoid: a `field` used inside its own model and a relation used in a loop are not followed to "
               "dangerous calls: check those by hand",
    "Draper": "Draper: records in `decorate_collection` and `h.link_to`, `h.raw` or `helpers.raw` in a decorator are "
              "not followed: check those by hand",
}


_NO_GEM = ("`expose` with no decent_exposure gem in the Gemfile or lockfile: it may be a macro of the project's own, "
           "so what it declares is never certain: check those by hand")


def gems(project) -> frozenset:
    """Every gem a Gemfile or lockfile of the project names."""
    if "rb_gem_names" not in project.cache:
        found: set = set()
        for app in deps.applications(project.root):
            if app.gemfile:
                found |= {g.name for g in deps.read_gemfile(project, app.gemfile).gems}
            lock = deps.read_lock(project.root, app.lockfile) if app.lockfile else None
            if lock is not None:
                found |= set(lock.specs)
        project.cache["rb_gem_names"] = frozenset(found)
    return project.cache["rb_gem_names"]


def controller_class(project, cls: str, file: str) -> bool:
    """A Rails controller by name, folder or superclass. A Grape Entity has an `expose` of its own."""
    ancestors = project.ancestors(cls)
    if "Grape::Entity" in ancestors:
        return False
    return cls.endswith("Controller") or "app/controllers/" in file \
        or any(a.startswith("ActionController::") for a in ancestors)


def _used(project) -> set:
    out: set = set()
    for name, info in project.classes.items():
        for d in info.defs:
            stmts = list(d.concern_included)
            if info.kind == "class" and controller_class(project, name, d.file):
                stmts += d.body
            if any(s.expr is not None and s.expr.kind == "call" and s.expr.receiver is None and s.expr.name in EXPOSES
                   for s in stmts):
                out.add("decent_exposure")
        ancestors = project.ancestors(name)
        if "Mongoid::Document" in info.includes:
            out.add("Mongoid")
        if "Draper::Decorator" in ancestors:
            out.add("Draper")
    return out


def library_notes(project) -> None:
    named = gems(project)
    used = _used(project)
    used |= {lib for lib, gem in (("decent_exposure", "decent_exposure"), ("Mongoid", "mongoid"),
                                  ("Draper", "draper")) if gem in named}
    for lib, text in _NOTES.items():
        if lib in used:
            if lib == "decent_exposure" and lib not in named:
                text = _NO_GEM
            project.gap(".", 1, f"ruby taint: {text}")
