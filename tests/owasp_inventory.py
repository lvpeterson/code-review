"""Static inventory of every rule id the scanner can emit outside the
dotnet_legacy (DNL-) analyzers, and which language families emit it.

Shared by tests/test_owasp_all_rules.py (every id is mapped) and
tests/test_owasp_readme.py (the README coverage table matches RULES).

Rule ids are found by reading source, not by running anything: any quoted
literal shaped like PREFIX-NNN / PREFIX-SUB-NNN in checks/, languages/ and
core/ (minus the DNL packages and the mapping tables themselves) counts.

Family membership (python, java, javascript, go, ruby, dotnet, sql, infra,
crypto, plus "sca" for the --sca osv-scanner path in main.py):
  1. A literal inside languages/<lang>/ belongs to <lang>.
  2. A literal inside a checks/ module belongs to the languages whose code
     reaches that module. Package modules under checks/ are keyed
     "pkg.module" (checks/py/parse.py -> "py.parse"), top-level ones by stem. When the literal sits in a top-level function
     that language code references by name (auth.insecure_cookie_finding
     called from the Spring analyzer), only the languages referencing that
     function count -- that keeps shared modules like checks/auth.py from
     claiming every language emits every rule in them.
  3. Otherwise the module's families are its importers' families,
     transitively (checks/secrets.py -> shell/terraform/... -> infra).
  4. main.py is the "sca" family. EXCLUDED_EDGES lists imports that exist
     only to correlate data, not to emit the importee's rules.
"""
from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Rule ids are found as quoted literals only: an emitter must spell its id out
# ("TF-S3-001"), never build it with an f-string or format(), or this
# inventory -- and the every-id-is-mapped test -- cannot see it.
# Same shape as every rule id in the tree (letters/dashes, trailing number).
ID_SHAPE = re.compile(r"^[A-Z]+(?:-[A-Z][A-Z0-9]*)*-\d+$")
_LITERAL = re.compile(r"""["']([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)["']""")

# Quoted tokens that match ID_SHAPE but are not rule ids (none today).
NOT_RULE_IDS: frozenset[str] = frozenset()

# Imports that correlate data rather than emit the importee's rules: the
# Lambda scanner asks tf_graph which role a handler runs as (LMB-019) but
# never emits POL-* itself.
EXCLUDED_EDGES = {("aws_lambda", "tf_graph")}

# Families whose analyzers can mark a finding as sitting on an API surface
# (see core.owasp_web.api_surface_for); the rest only get API tags from
# "always" rules.
API_CAPABLE = {"python", "java", "javascript", "go", "dotnet"}

FAMILIES = ["python", "java", "javascript", "go", "ruby", "dotnet", "sql", "infra", "crypto", "sca"]


def module_key(rel: str) -> str:
    """"checks/auth.py" -> "auth"; "checks/py/parse.py" -> "py.parse"."""
    parts = Path(rel).with_suffix("").parts
    return ".".join(parts[1:]) if parts and parts[0] == "checks" else parts[-1]


def import_key(module: str) -> str | None:
    """"checks.auth" -> "auth"; "checks.py.parse" -> "py.parse"; non-checks -> None."""
    if module.startswith("checks."):
        return module[len("checks."):]
    return None


def _sources() -> list[Path]:
    out = []
    for base in ("checks", "languages", "core"):
        for p in (ROOT / base).rglob("*.py"):
            parts = p.relative_to(ROOT).parts
            if "dnl" in parts or "dotnet_legacy" in parts or "__pycache__" in parts:
                continue
            if p.name in ("owasp_web.py", "owasp_isr.py"):
                continue
            out.append(p)
    out.append(ROOT / "main.py")
    return out


def _rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


def _enclosing_functions(tree: ast.AST) -> dict[int, str | None]:
    """line -> name of the top-level function containing it (else None)."""
    spans = {}
    for node in tree.body:  # type: ignore[attr-defined]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for ln in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                spans[ln] = node.name
    return spans


@lru_cache(maxsize=1)
def _scan() -> tuple[dict[str, set[tuple[str, str | None]]], dict[str, set[str]], dict[str, set[str]]]:
    """(id -> {(file, function)}, file -> imported checks modules, file -> referenced names)."""
    id_sites: dict[str, set[tuple[str, str | None]]] = {}
    imports: dict[str, set[str]] = {}
    names: dict[str, set[str]] = {}
    for path in _sources():
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        rel = _rel(path)
        funcs = _enclosing_functions(tree)
        imps: set[str] = set()
        refs: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "checks":
                    imps.update(a.name for a in node.names)
                else:
                    key = import_key(node.module)
                    if key is not None:
                        imps.add(key)
                        if "." not in key:
                            # from checks.py import parse -> py.parse (also py itself)
                            imps.update(f"{key}.{a.name}" for a in node.names)
            elif isinstance(node, ast.Import):
                imps.update(k for k in (import_key(a.name) for a in node.names) if k is not None)
            elif isinstance(node, ast.Attribute):
                refs.add(node.attr)
            elif isinstance(node, ast.Name):
                refs.add(node.id)
        imports[rel] = imps
        names[rel] = refs
        for m in _LITERAL.finditer(text):
            rid = m.group(1)
            if ID_SHAPE.match(rid) and rid not in NOT_RULE_IDS:
                line = text.count("\n", 0, m.start()) + 1
                id_sites.setdefault(rid, set()).add((rel, funcs.get(line)))
    return id_sites, imports, names


def rule_ids() -> set[str]:
    """Every non-DNL rule id literal in the sources."""
    return {i for i in _scan()[0] if not i.startswith("DNL-")}


def _lang_of(rel: str) -> str | None:
    parts = rel.split("/")
    return parts[1] if parts[0] == "languages" and len(parts) > 2 else None


def _module_families(module: str, seen: frozenset[str] = frozenset()) -> set[str]:
    _, imports, _ = _scan()
    fams: set[str] = set()
    for rel, imps in imports.items():
        if module not in imps or (module_key(rel), module) in EXCLUDED_EDGES:
            continue
        if _lang_of(rel):
            fams.add(_lang_of(rel))
        elif rel == "main.py":
            fams.add("sca")
        elif rel.startswith("checks/"):
            stem = module_key(rel)
            if stem != module and stem not in seen:
                fams |= _module_families(stem, seen | {module})
    return fams


def families_of(rid: str) -> set[str]:
    """Language families that can emit `rid`."""
    _, imports, names = _scan()
    fams: set[str] = set()
    for rel, func in _scan()[0][rid]:
        lang = _lang_of(rel)
        if lang:
            fams.add(lang)
        elif rel == "main.py":
            fams.add("sca")
        elif rel.startswith("checks/"):
            module = module_key(rel)
            by_func = set()
            if func and not func.startswith("_"):
                by_func = {_lang_of(r) for r, n in names.items()
                           if _lang_of(r) and func in n and module in imports[r]}
            fams |= by_func or _module_families(module)
    return fams & set(FAMILIES)


# -- README coverage table ---------------------------------------------------

TABLE_HEADER = (
    "| Family | Rules | Web 2025 covered | Web 2025 gaps | API 2023 covered | API 2023 gaps |\n"
    "|---|---|---|---|---|---|"
)


def _codes(codes) -> str:
    return " ".join(sorted(codes, key=lambda c: int("".join(ch for ch in c if ch.isdigit())))) or "none"


def coverage_rows(rules: dict) -> list[str]:
    """One markdown row per language family: how many rules it can emit and
    which Web 2025 / API 2023 categories at least one of them maps to.

    An API 2023 tag only reaches a finding when the rule is "always" or the
    family can mark an API surface (API_CAPABLE), so a rule that is
    "api_surface" only counts for those families.
    """
    from core.owasp_web import TITLES

    by_family: dict[str, list[str]] = {f: [] for f in FAMILIES}
    for rid in sorted(rule_ids()):
        for fam in families_of(rid):
            by_family[fam].append(rid)
    rows = []
    for fam in FAMILIES:
        ids = [i for i in by_family[fam] if i in rules]
        web = {rules[i][0] for i in ids}
        api = {rules[i][2] for i in ids if rules[i][2] and (rules[i][3] == "always" or fam in API_CAPABLE)}
        web_gaps = set(TITLES["2025"]) - web
        api_gaps = set(TITLES["api2023"]) - api
        rows.append(f"| {fam} | {len(ids)} | {_codes(web)} | {_codes(web_gaps)} | {_codes(api)} | {_codes(api_gaps)} |")
    return rows
