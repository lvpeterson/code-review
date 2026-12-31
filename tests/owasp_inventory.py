"""Static inventory of every rule id the scanner can emit outside the
dotnet_legacy (DNL-) analyzers, and which language families emit it.

Shared by tests/test_owasp_all_rules.py (every id is mapped) and
tests/test_owasp_readme.py (the README coverage table matches RULES).

Rule ids are found by reading source, not by running anything: any quoted
literal shaped like PREFIX-NNN / PREFIX-SUB-NNN in checks/, languages/ and
core/ (minus the DNL packages and the mapping tables themselves) counts.

Family membership (python, java, javascript, go, ruby, php, dotnet, sql, infra,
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
  5. DNL- ids are not in the scan above (dotnet_legacy owns them), except
     those in checks/dnl modules reachable by imports, transitively within
     checks/dnl, from languages/dotnet/*.py: they count for dotnet
     (dnl_ids_for_dotnet). Modules reached only from languages/dotnet_legacy
     do not count.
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
# never emits POL-* itself. checks/py/rules_flows reads the same graph to find a function's triggers.
# checks/py/dynamo_schema reads it for table key names.
# rules_crypto borrows rules_config's regexes for
# hardcoded credentials but never emits the Web.config rules (DNL-CFG-*);
# rules_logging borrows its package / config-file regexes the same way.
# rules_deser_xml imports rules_taint lazily and rules_resources imports rules_object; Core runs both
# (taint and object rules are wired into languages/dotnet/analyzers.py), so those edges are NOT excluded.
# main.py imports only the JS engine's helper preflight (JsPreflightError), none of its rules.
EXCLUDED_EDGES = {("aws_lambda", "tf_graph"), ("py.rules_flows", "tf_graph"), ("py.dynamo_schema", "tf_graph"),
                  ("rules_crypto", "rules_config"), ("rules_logging", "rules_config"),
                  ("main", "jsengine"), ("main", "jsengine.helper"),
                  ("javaengine.rules_secrets", "secrets")}      # its token patterns only; no SECRET-* id

# Ids inside modules Core does run that do not fire on conventional SDK projects (see
# languages/dotnet/CARRIED_RULES.md for the edge layouts, e.g. a stray .aspx inside an SDK project
# directory, or a user type named like OWIN's AuthenticationManager): they do not count towards the dotnet row.
CORE_NEVER_EMITTED = {"DNL-INT-004", "DNL-XXE-002", "DNL-SESS-006", "DNL-SESS-007", "DNL-LOG-002"}

# Java's older analyzer still builds these, and its caller drops them: they do not count for java
# (languages/java/spring_combined.py).
from languages.java.spring_combined import REPLACED  # noqa: E402

# Families whose analyzers can mark a finding as sitting on an API surface
# (see core.owasp_web.api_surface_for); the rest only get API tags from
# "always" rules.
API_CAPABLE = {"python", "java", "javascript", "go", "ruby", "dotnet", "sql"}

FAMILIES = ["python", "java", "javascript", "go", "ruby", "php", "dotnet", "sql", "infra", "crypto", "sca"]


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
            if parts == ("checks", "py", "catalog.py"):  # declares ids, emits none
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


def _dnl_imports(path: Path) -> set[str]:
    """Module stems of checks/dnl that `path` imports (absolute or relative)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    in_dnl = "dnl" in path.relative_to(ROOT).parts
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level and in_dnl:
                if node.module:
                    out.add(node.module.split(".")[0])
                else:
                    out.update(a.name for a in node.names)
            elif node.module == "checks.dnl":
                out.update(a.name for a in node.names)
            elif node.module and node.module.startswith("checks.dnl."):
                out.add(node.module.split(".")[2])
        elif isinstance(node, ast.Import):
            out.update(a.name.split(".")[2] for a in node.names
                       if a.name.startswith("checks.dnl.") and a.name.count(".") >= 2)
    return out


def dnl_ids_for_dotnet() -> set[str]:
    """DNL- id literals in checks/dnl modules reachable by imports from
    languages/dotnet/*.py (the dotnet package; dotnet_legacy is not a root)."""
    dnl_dir = ROOT / "checks" / "dnl"
    available = {p.stem: p for p in dnl_dir.glob("*.py")}
    todo: list[str] = []
    for src in (ROOT / "languages" / "dotnet").glob("*.py"):
        todo.extend(m for m in _dnl_imports(src) if m in available)
    seen: set[str] = set()
    ids: set[str] = set()
    while todo:
        mod = todo.pop()
        if mod in seen:
            continue
        seen.add(mod)
        text = available[mod].read_text(encoding="utf-8")
        ids.update(m.group(1) for m in _LITERAL.finditer(text)
                   if m.group(1).startswith("DNL-") and ID_SHAPE.match(m.group(1)))
        todo.extend(m for m in _dnl_imports(available[mod])
                    if m in available and m != mod and (mod, m) not in EXCLUDED_EDGES)
    return ids - CORE_NEVER_EMITTED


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
    if rid.startswith("DNL-"):
        return {"dotnet"} if rid in dnl_ids_for_dotnet() else set()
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
                for r, n in names.items():
                    if func not in n or module not in imports[r] or (module_key(r), module) in EXCLUDED_EDGES:
                        continue
                    if _lang_of(r):
                        by_func.add(_lang_of(r))
                    elif r.startswith("checks/") and module_key(r) != module:
                        # A shared helper called from another checks module (for example
                        # checks/py/* calling config.debug_mode_finding) belongs to that
                        # module's families, not to every importer of the helper's module.
                        by_func |= _module_families(module_key(r), frozenset({module}))
                    elif r == rel:
                        # Also used inside its own module (e.g. secrets.secret_rules behind
                        # scan helpers): every importer of the module can reach it.
                        by_func |= _module_families(module)
            fams |= by_func or _module_families(module)
    return fams & set(FAMILIES)


# -- README coverage table ---------------------------------------------------

TABLE_HEADER = (
    "| Family | Rules | Web 2025 covered | Web 2025 gaps | API 2023 covered | API 2023 gaps |\n"
    "|---|---|---|---|---|---|"
)


def _codes(codes) -> str:
    return " ".join(sorted(codes, key=lambda c: int("".join(ch for ch in c if ch.isdigit())))) or "none"


# Families that must cover every Web 2025 and API 2023 category, except those
# listed for them in core.owasp_web.NOT_APPLICABLE
# (tests/test_owasp_family_coverage.py).
FULL_COVERAGE_FAMILIES: set[str] = {"sql"}

NA_TABLE_HEADER = (
    "| Family | List | Category | Why not applicable |\n"
    "|---|---|---|---|"
)


@lru_cache(maxsize=1)
def _family_map() -> dict[str, frozenset[str]]:
    """Families of every id the coverage table counts (the scanned ids plus the DNL- ids
    dotnet runs), worked out once: the table asks for each family in turn."""
    dnl = dnl_ids_for_dotnet()
    out = {rid: frozenset(families_of(rid) - ({"java"} if rid in REPLACED else set())) for rid in rule_ids()}
    out.update({rid: frozenset({"dotnet"}) for rid in dnl})
    return out


def covered_codes(rules: dict, family: str) -> tuple[set[str], set[str]]:
    """(Web 2025 codes, API 2023 codes) the family can emit.

    An API 2023 tag only reaches a finding when the rule is "always" or the
    family can mark an API surface (API_CAPABLE), so a rule that is
    "api_surface" only counts for those families. Coverage-only ids
    (containing -COV-) are not counted.
    """
    ids = [r for r, fams in _family_map().items() if family in fams and r in rules and "-COV-" not in r]
    web = {rules[i][0] for i in ids}
    api = {rules[i][2] for i in ids if rules[i][2] and (rules[i][3] == "always" or family in API_CAPABLE)}
    return web, api


def na_rows(na: dict) -> list[str]:
    """One markdown row per (family, code) in `na`, families in FAMILIES order."""
    from core.owasp_web import TITLES

    rows = []
    for fam in FAMILIES:
        for code, why in na.get(fam, {}).items():
            lst, key = ("Web 2025", "2025") if code in TITLES["2025"] else ("API 2023", "api2023")
            rows.append(f"| {fam} | {lst} | {code} {TITLES[key][code]} | {why} |")
    return rows


def coverage_rows(rules: dict, na: dict | None = None) -> list[str]:
    """One markdown row per language family: how many rules it can emit and
    which Web 2025 / API 2023 categories at least one of them maps to.
    Codes marked not applicable for the family (`na`, default
    core.owasp_web.NOT_APPLICABLE) do not count as gaps.
    """
    from core.owasp_web import NOT_APPLICABLE, TITLES

    if na is None:
        na = NOT_APPLICABLE
    counts: dict[str, int] = {f: 0 for f in FAMILIES}
    for rid, fams in _family_map().items():
        if rid in rules:
            for fam in fams:
                counts[fam] += 1
    rows = []
    for fam in FAMILIES:
        web, api = covered_codes(rules, fam)
        skip = set(na.get(fam, {}))
        web_gaps = set(TITLES["2025"]) - web - skip
        api_gaps = set(TITLES["api2023"]) - api - skip
        rows.append(f"| {fam} | {counts[fam]} | {_codes(web)} | {_codes(web_gaps)} | {_codes(api)} | {_codes(api_gaps)} |")
    return rows
