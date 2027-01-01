"""What the PHP checks did not look at: the LANG-COV-001 finding for PHP, and the scan notes."""
from __future__ import annotations

import json
from pathlib import Path

from checks.php.files import PhpFiles, read
from core.models import Finding
from core.rulescan import rel

_PACKAGES = {
    "laravel/framework": "Laravel", "laravel/lumen-framework": "Lumen", "symfony/framework-bundle": "Symfony",
    "symfony/symfony": "Symfony", "slim/slim": "Slim", "cakephp/cakephp": "CakePHP",
    "codeigniter4/framework": "CodeIgniter", "codeigniter/framework": "CodeIgniter", "yiisoft/yii2": "Yii",
    "laminas/laminas-mvc": "Laminas", "drupal/core": "Drupal", "drupal/core-recommended": "Drupal",
    "livewire/livewire": "Livewire", "filament/filament": "Filament", "laravel/nova": "Nova",
    "api-platform/core": "API Platform", "api-platform/symfony": "API Platform",
    "johnpbloch/wordpress": "WordPress", "roots/wordpress": "WordPress",
}
_WORDPRESS = frozenset({"wp-config.php", "wp-config-sample.php", "wp-load.php"})


def frameworks(found: PhpFiles) -> list[str]:
    """Names of the frameworks that composer.json asks for, or that a file name gives away. Only used in texts."""
    names = {"WordPress" for p in found.sources if p.name.lower() in _WORDPRESS or "wp-content" in p.parts}
    for path in found.composer:
        try:
            data = json.loads(read(path)[0])
        except (ValueError, RecursionError):
            continue
        for key in ("require", "require-dev"):
            wanted = data.get(key) if isinstance(data, dict) else None
            if isinstance(wanted, dict):
                names |= {_PACKAGES[k.lower()] for k in wanted if k.lower() in _PACKAGES}
    return sorted(names)


def finding(root: Path, found: PhpFiles, judged: list[str] = ()) -> Finding:
    """`judged`: the frameworks whose routes and logins were read."""
    n = len(found.sources)
    used = frameworks(found)
    files = f"{n} PHP file{'' if n == 1 else 's'}{' (uses ' + ', '.join(used) + ')' if used else ''}"
    ran = ("the hardcoded-credential rules ran; values were followed within and across functions and files, as far "
           "as a call or an include names one piece of the project's code, to a limited depth and not back into "
           "functions that call each other, to SQL queries, shell commands, code that is run from text, includes, file "
           "paths, uploads, unserialize, outbound requests, XML parsing, redirects, LDAP, XPath and MongoDB queries, "
           "variable names, templates made from text, log messages, regular expressions and the sort order of queries; "
           "loose comparisons of passwords, tokens and hashes were looked for (not every way a value can travel is "
           "followed: see the scan notes and languages/php/README.md); each of these is looked for in the calls that "
           "the rules know, so other wrappers, libraries and query-builder methods are missed; what plain PHP and HTML "
           "print was checked for cross-site scripting; the pages of plain PHP were listed, each with whether it "
           "needs a login as far as a session test on the short list shows, and checked for redirects that stop no "
           "one (see the scan notes); and in a full scan the cryptography rules "
           "(section crypto / php) run"
           if n else "no PHP file was checked")
    others = [n for n in ("Laravel", "Symfony") if n not in judged]
    read = (f"The routes of {', '.join(judged)} were listed, each with the login or permission check that was seen for "
            "it. That such a check works is not proven, so none is called protected. " if judged else "")
    where = (found.composer or found.sources or found.skipped or [root])[0]
    return Finding(
        check_id="LANG-COV-001",
        severity="medium",
        title="Language Coverage: php code was " + ("only partly checked" if n
                                                    else "not checked"),
        description=f"{files}: {ran}. {read}Not checked: the routes, login and permission checks of "
                    f"{', '.join(others) + ' and ' if others else ''}other frameworks, who may do what after logging in (roles and ownership), mass assignment, Blade "
                    "and Twig templates, CSRF protection, sessions and error handling, configuration, mail headers, "
                    "links built from the Host header and Composer dependencies. The "
                    "absence of other php findings says nothing about its security. Review this code by hand.",
        file=rel(where, root),
        line=1,
        confidence="REVIEW",
    )


def degraded(project) -> str | None:
    """What the report says above everything else when the app's own files were not all followed."""
    out = []
    if project.short:
        own = len(project.files.keys() - project.bundled)
        more = f", and {len(project.short) - 20} more" if len(project.short) > 20 else ""
        out.append(f"values were not all followed in {len(project.short)} of the app's own {own} PHP files, so what is "
                   f"missing there says nothing: {', '.join(project.short[:20])}{more}")
    if project.clocked:
        out.append("a time limit ended part of the PHP scan, so results may differ between runs")
    return "PHP: " + "; ".join(out) if out else None


def _listed(root: Path, paths: list, total: int = 20) -> str:
    more = f", and {len(paths) - total} more" if len(paths) > total else ""
    return ", ".join(rel(Path(p), root) for p in paths[:total]) + more


def notes(root: Path, found: PhpFiles, cut: list) -> list[str]:
    """`cut` holds (path, reason) for each file that was not read in full."""
    out = []
    left = found.skipped + found.skipped_env
    if left:
        out.append(f"PHP or .env files not checked, because their folder is named bin, build, dist or target "
                   f"({len(left)}): {_listed(root, left)}.")
    if cut:
        out.append(f"PHP or .env files not read in full ({len(cut)}): "
                   + "; ".join(f"{rel(p, root)} ({why})" for p, why in cut[:20])
                   + (f"; and {len(cut) - 20} more" if len(cut) > 20 else "") + ".")
    if found.unlisted:
        out.append(f"Folders that could not be opened, so PHP in them was not checked ({len(found.unlisted)}): "
                   f"{_listed(root, found.unlisted)}.")
    return out
