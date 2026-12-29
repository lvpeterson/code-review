# Java Engine Foundation Implementation Plan (Plan 1 of 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the tree-sitter Java engine foundation -- IR, parse-error accounting, project model, config, name resolution, Spring MVC and WebFlux routes, the Spring Security model, three-state auth, entry points -- and the new `spring`/`webflux` analyzers (unregistered), with today's Spring route, auth and entry-point tests ported onto them.

**Architecture:** `checks/javaengine/` parses every main-source `.java` file with `tree-sitter-java`, lowers it into IR dataclasses (`ir.py`), and builds one cached `ProjectModel` per scan root (modules, config per module, a name index). Route discovery, the Spring Security chain model and the auth resolver run on that model; `rules_auth.py` turns verdicts into `JAVA-AUTHZ-*` findings via `findings.java_finding`. `languages/java/engine_analyzers.py` exposes `spring` and `webflux` analyzer classes that are **not** registered until plan 4 (spec decision 8), so `spring_analyzer.py` stays the live analyzer on every commit.

**Tech Stack:** Python 3.10+, pytest, `tree-sitter==0.26.0` (already pinned), `tree-sitter-java==0.23.5` (new), stdlib `xml.etree.ElementTree`.

**Spec:** `docs/superpowers/specs/2026-11-17-java-design.md` (read it with this plan; section names below refer to it).

**Later plans (not in scope here):**
- Plan 2: JAX-RS, servlets and `web.xml`, Quarkus config, generic fallback, their auth, never-denies checks (`JAVA-AUTHZ-002/007`), `JAVA-FW-001`, `JAVA-PARSE-001` emission.
- Plan 3: taint solver and injection / XSS / path / redirect / SSRF / deserialization / XXE / template rules.
- Plan 4: object/property level, configuration, resource, business-flow, consumption, logging and error rules; switch-over (register new analyzers, retire `spring_analyzer.py`).
- Plan 5: SCA and supply chain, coverage test, end-to-end fixture test, READMEs, acceptance.

## Global Constraints

- Public repo: no client, engagement, target app, local path or person named anywhere (code, fixtures, tests, commits). Fixtures are synthetic.
- Prose and comments use `--`, never em-dashes.
- Do not touch `checks/dnl/`, `languages/dotnet*`, `checks/crypto.py`, `checks/java_crypto_ast.py`.
- `checks/javaengine/` imports nothing from `checks/` outside itself (spec decision 4). `core/` helpers are fine.
- `languages/java/` must not import `checks/crypto.py` or `checks/java_crypto_ast.py`.
- New rule ids are `JAVA-<FAMILY>-NNN`, written as quoted literals (the OWASP inventory reads source), created only through `checks.javaengine.findings.java_finding`.
- Severity values `high | medium | low | info`; `confidence="REVIEW"` whenever the engine could not decide. Unknown is never reported as protected or clean.
- No JDK, no network, no executing build files. Must run on Linux and Windows: paths compared as POSIX relative strings.
- Source decoding: `core.fsutil.read_text_safe`; tree-sitter gets the UTF-8 bytes of that text, so node line numbers are 1-based `start_point[0] + 1`.
- The new analyzer classes stay unregistered in this plan: `spring_analyzer.py` keeps running and its tests stay green.
- Run tests with the repo venv (`<repo>/.venv`; from this worktree on Windows: `../../../.venv/Scripts/python -m pytest`). Whole suite green before every commit.
- Commit on the current worktree branch; no push, merge or PR. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A Spring Boot 3 controller whose DTO is a `record` and whose handler uses a text block and a switch expression must still yield its route with full params (test in Task 10, `test_modern_syntax_controller_keeps_routes`).
2. A file with one broken method must keep every other route in that file; only routes overlapping the error region get `auth.state == "unknown"` (test in Task 13, `test_route_in_error_region_is_unknown`).
3. A matcher built from a `static final String` in another class (`SecurityPaths.PUBLIC`) must resolve; one built from a method call must make the chain unknown for paths it could match, not silently skip (tests in Task 12).
4. Two `SecurityFilterChain` beans with `securityMatcher` and `@Order`: a route must be judged by the chain Spring would pick, not the first one in the file (test in Task 12, `test_order_and_security_matcher_pick_the_chain`).
5. Windows-authored source with CRLF line endings and a UTF-8 BOM must produce the same line numbers as LF (test in Task 4, `test_crlf_and_bom_line_numbers`).

---

### Task 1: Inventory counts engine packages as one module

**Files:**
- Modify: `tests/owasp_inventory.py`
- Test: `tests/test_owasp_inventory_packages.py`

**Interfaces:**
- Produces: `owasp_inventory.module_key(rel: str) -> str | None` -- for `checks/<pkg>/<file>.py` returns `<pkg>`; for `checks/<file>.py` returns the file stem; otherwise `None`.
- Produces: `families_of()` and `_module_families()` keyed by `module_key`, so ids in `checks/<pkg>/**` count for the families that import `checks.<pkg>` (any submodule). Imports between files of the same package are ignored. `checks/dnl` stays excluded by `_sources()` exactly as today.

- [ ] **Step 1: Write the failing tests**

```python
import owasp_inventory as inv

def test_module_key_for_package_and_flat_modules():
    assert inv.module_key("checks/javaengine/rules_auth.py") == "javaengine"
    assert inv.module_key("checks/javaengine/__init__.py") == "javaengine"
    assert inv.module_key("checks/auth.py") == "auth"
    assert inv.module_key("languages/java/detector.py") is None

def test_package_ids_resolve_to_importing_family(monkeypatch):
    # Synthetic scan: a package file emitting an id, imported from languages/java.
    id_sites = {"JAVA-AUTHZ-001": {("checks/javaengine/rules_auth.py", "check")}}
    imports = {"languages/java/engine_analyzers.py": {"javaengine"},
               "checks/javaengine/rules_auth.py": {"javaengine"}}
    names = {"languages/java/engine_analyzers.py": {"check"},
             "checks/javaengine/rules_auth.py": set()}
    monkeypatch.setattr(inv, "_scan", lambda: (id_sites, imports, names))
    assert inv.families_of("JAVA-AUTHZ-001") == {"java"}

def test_existing_flat_attribution_unchanged():
    # SCA-001 is emitted from checks/sca.py, imported only by main.py.
    assert inv.families_of("SCA-001") == {"sca"}
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_owasp_inventory_packages.py -v`
Expected: FAIL (`module_key` not defined; package id resolves to `set()`).

- [ ] **Step 3: Implement `module_key` and use it in `families_of` / `_module_families`**

In `families_of`, replace `module = Path(rel).stem` with `module = module_key(rel)`. In `_module_families(module, seen)`, the importer's own key for the recursion is `module_key(rel)` instead of `Path(rel).stem`, and an importer whose key equals `module` is skipped (same-package import). `EXCLUDED_EDGES` keeps comparing stems (unchanged entries).

- [ ] **Step 4: Run the new tests and the existing OWASP tests**

Run: `python -m pytest tests/test_owasp_inventory_packages.py tests/test_owasp_readme.py tests/test_owasp_all_rules.py -v`
Expected: PASS (README table unchanged because no package exists yet).

- [ ] **Step 5: Commit**

```bash
git add tests/owasp_inventory.py tests/test_owasp_inventory_packages.py
git commit -m "OWASP inventory: attribute ids in checks/<pkg>/ engine packages to their importers"
```

---

### Task 2: Result-level API surface for route-less findings

**Files:**
- Modify: `core/models.py` (`ScanResult`), `core/owasp_web.py` (`api_surface_for`)
- Test: `tests/test_owasp_web.py` (append)

**Interfaces:**
- Produces: `ScanResult.api_surface: Optional[bool] = None`.
- Produces: `api_surface_for(result, finding)` order: (1) route meta, as today; (2) if `finding.route is None` and `result.api_surface is not None`, return it; (3) `result.framework in API_FRAMEWORKS`.

- [ ] **Step 1: Write the failing tests**

```python
from core.models import Finding, Route, ScanResult
from core.owasp_web import api_surface_for

def _f(route=None):
    return Finding("X", "low", "t", "d", "a.java", 1, route=route)

def test_result_level_api_surface_applies_to_routeless_findings():
    r = ScanResult(language="java", framework="spring", api_surface=True)
    assert api_surface_for(r, _f()) is True

def test_route_meta_still_wins_over_result_flag():
    route = Route("/x", ["GET"], "h", "a.java", 1, meta={"api_surface": False})
    r = ScanResult(language="java", framework="spring", api_surface=True)
    assert api_surface_for(r, _f(route)) is False

def test_default_none_keeps_old_behaviour():
    assert api_surface_for(ScanResult(language="python", framework="fastapi"), _f()) is True
    assert api_surface_for(ScanResult(language="python", framework="flask"), _f()) is False
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_owasp_web.py -k "api_surface" -v`
Expected: FAIL (`unexpected keyword argument 'api_surface'`).

- [ ] **Step 3: Add the field and the rule in `api_surface_for`**; update its docstring list.

- [ ] **Step 4: Run the whole suite**

Run: `python -m pytest -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add core/models.py core/owasp_web.py tests/test_owasp_web.py
git commit -m "OWASP tagging: optional result-level API surface for findings with no route"
```

---

### Task 3: Engine package, parser loader, finding helper and plan-1 rule rows

**Files:**
- Modify: `requirements.txt`, `pyproject.toml` (dependency, `checks.javaengine` in `packages`), `core/owasp_web.py` (Java block), `core/allowlist.py`
- Create: `checks/javaengine/__init__.py` (docstring: what the engine is, link to spec), `checks/javaengine/ts.py`, `checks/javaengine/findings.py`
- Test: `tests/test_java_engine_base.py`

**Interfaces:**
- Produces: `checks.javaengine.ts.unavailable_reason() -> str | None` -- `None` when `tree_sitter_java` imports and a `Language` builds; otherwise a one-line reason (`"tree-sitter-java not installed: ModuleNotFoundError ..."`). Never raises.
- Produces: `checks.javaengine.ts.parse(src: bytes) -> tree_sitter.Tree` (raises `RuntimeError(unavailable_reason())` if unavailable), `ts.text(node, src: bytes) -> str`, `ts.line(node) -> int` (1-based start), `ts.end_line(node) -> int`.
- Produces: `checks.javaengine.findings.java_finding(check_id: str, severity: str, title: str, description: str, file: str, line: int, *, route: Route | None = None, confidence: str | None = None) -> Finding` -- asserts `check_id` is in `core.owasp_web.RULES` (a typo fails loudly in tests); does not fill `owasp` (left to `tag_results`).
- Produces: `RULES` row `JAVA-AUTHZ-001` -> `("A01", "A01", "API5", "api_surface")`, in a commented Java block. Every other `JAVA-*` row is added by the task that first emits the id: `tests/test_owasp_all_rules.py::test_no_stale_non_dnl_mapping` fails on a mapped id that no source spells out.
- Produces: `core.allowlist.MISSING_AUTH_IDS` gains `"JAVA-AUTHZ-001"`.

- [ ] **Step 1: Install the grammar into the venv**

Run: `python -m pip install tree-sitter-java==0.23.5`
Expected: installs a prebuilt wheel. Add `tree-sitter-java==0.23.5` to `requirements.txt` (comment: "Java grammar (checks/javaengine)") and to `pyproject.toml` dependencies.

- [ ] **Step 2: Write the failing tests**

```python
import pytest
from checks.javaengine import ts
from checks.javaengine.findings import java_finding
from core.owasp_web import owasp_for
from core.allowlist import MISSING_AUTH_IDS

def test_parser_available_and_parses_records():
    assert ts.unavailable_reason() is None
    tree = ts.parse(b"public record Dto(String a) {}")
    assert not tree.root_node.has_error

def test_unavailable_reason_when_grammar_missing(monkeypatch):
    import builtins
    real = builtins.__import__
    def fake(name, *a, **k):
        if name == "tree_sitter_java":
            raise ModuleNotFoundError("No module named 'tree_sitter_java'")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    ts._reset_for_tests()
    assert "tree-sitter-java" in ts.unavailable_reason()
    ts._reset_for_tests()

def test_java_finding_rejects_unmapped_ids():
    with pytest.raises(AssertionError):
        java_finding("JAVA-NOPE-001", "low", "t", "d", "a.java", 1)

def test_plan1_ids_are_mapped_and_allowlisted():
    assert owasp_for("JAVA-AUTHZ-001", api_surface=True)["api2023"].startswith("API5")
    assert "JAVA-AUTHZ-001" in MISSING_AUTH_IDS
```

`ts._reset_for_tests()` clears the cached language/parser.

- [ ] **Step 3: Run to verify they fail**

Run: `python -m pytest tests/test_java_engine_base.py -v`
Expected: FAIL (module not found).

- [ ] **Step 4: Implement `ts.py`, `findings.py`, the `RULES` rows and the allowlist entry**

`ts.py` builds `Language(tree_sitter_java.language())` lazily on first use and caches it.

- [ ] **Step 5: Run the whole suite**

Run: `python -m pytest -q`
Expected: PASS. `JAVA-AUTHZ-001` is spelled in `core/allowlist.py`, so it is not stale; `core/` files belong to no family, so the README table is unchanged.

- [ ] **Step 6: Commit**

```bash
git add requirements.txt pyproject.toml core/owasp_web.py core/allowlist.py checks/javaengine tests/test_java_engine_base.py
git commit -m "Java engine: tree-sitter-java parser, java_finding helper, plan-1 OWASP rows"
```

---

### Task 4: IR and declaration lowering

**Files:**
- Create: `checks/javaengine/ir.py`, `checks/javaengine/frontend.py`
- Test: `tests/test_java_frontend.py`

**Interfaces:**
- Produces (`ir.py`, all `@dataclass`):
  - `Annotation(name: str, args: dict[str, dict], line: int)` -- `name` is the simple name (last segment of `a.b.Name`); `args` maps element names to lowered Expr dicts (Task 5); a positional single value is key `"value"`; a marker annotation has `{}`.
  - `Param(name: str, type: str, annotations: list[Annotation], line: int, varargs: bool = False)` -- `type` is the source text with generic args kept (`"List<String>"`) and `final` removed.
  - `Field(name: str, type: str, modifiers: set[str], annotations: list[Annotation], init: dict | None, line: int)`.
  - `Method(name: str, params: list[Param], return_type: str | None, annotations: list[Annotation], modifiers: set[str], body: list[dict] | None, line: int, start_line: int, end_line: int, is_constructor: bool = False, synthetic: str | None = None, partial: bool = False)` -- `line` is the name's line, `start_line` the first annotation's line, `end_line` the closing brace line; `synthetic` is `"lambda"`/`"anonymous"` for lowered closures (Task 5); `body` is `None` for abstract/interface methods.
  - `TypeDecl(name: str, kind: str, package: str, qualified: str, annotations: list[Annotation], modifiers: set[str], extends: list[str], implements: list[str], fields: list[Field], methods: list[Method], inner: list["TypeDecl"], file: str, line: int, end_line: int, outer: str | None = None, record_components: list[Param] = [])` -- `kind` in `class|interface|enum|record|annotation`; `qualified` is `pkg.Outer.Inner`; `extends`/`implements` are simple names with generics stripped.
  - `FileIR(path: str, package: str, imports: list[str], static_imports: list[str], types: list[TypeDecl], error_regions: list[tuple[int, int]], parsed: bool)` -- `path` is POSIX relative to the scan root; `imports` keep `.*` suffixes for on-demand imports.
  - `iter_types(f: FileIR) -> Iterator[TypeDecl]` (nested included), `iter_methods(t: TypeDecl) -> Iterator[Method]` (declared methods plus synthetic closures recorded on the type).
- Produces (`frontend.py`): `lower_file(path_rel: str, text: str) -> FileIR`.
- Record components become `Param`s in `record_components`, plus one `Field` each (`modifiers={"private","final"}`) and an accessor `Method` each (`synthetic="accessor"`) unless an explicit method with that name exists.

- [ ] **Step 1: Write the failing tests**

```python
from checks.javaengine.frontend import lower_file
from checks.javaengine import ir

SRC = '''package com.example.web;
import org.springframework.web.bind.annotation.*;
import static com.example.Paths.BASE;

@RestController
@RequestMapping(path = {"/a", "/b"}, produces = "application/json")
public class OrderController extends Base implements Api<Order> {
    private final OrderService service;
    @GetMapping("/{id}")
    public Order get(@PathVariable("id") final Long id, @RequestParam(required = false) String q) { return null; }
    public record OrderDto(String name, int qty) {}
}
'''

def test_declarations_lowered():
    f = lower_file("src/main/java/com/example/web/OrderController.java", SRC)
    assert f.parsed and f.package == "com.example.web"
    assert "org.springframework.web.bind.annotation.*" in f.imports
    assert f.static_imports == ["com.example.Paths.BASE"]
    t = f.types[0]
    assert (t.name, t.kind, t.qualified) == ("OrderController", "class", "com.example.web.OrderController")
    assert t.extends == ["Base"] and t.implements == ["Api"]
    assert [a.name for a in t.annotations] == ["RestController", "RequestMapping"]
    assert t.annotations[1].args["path"]["k"] == "array"
    m = next(m for m in t.methods if m.name == "get")
    assert m.params[0].type == "Long" and m.params[0].annotations[0].name == "PathVariable"
    assert m.params[0].annotations[0].args["value"] == {"k": "lit", "t": "str", "v": "id", "line": 10}
    rec = t.inner[0]
    assert rec.kind == "record" and [p.name for p in rec.record_components] == ["name", "qty"]
    assert {mm.name for mm in rec.methods if mm.synthetic == "accessor"} == {"name", "qty"}

def test_method_ranges_include_annotations():
    f = lower_file("A.java", SRC)
    m = next(m for m in f.types[0].methods if m.name == "get")
    assert (m.start_line, m.line, m.end_line) == (9, 10, 10)

def test_crlf_and_bom_line_numbers():
    crlf = "\ufeff" + SRC.replace("\n", "\r\n")
    a = lower_file("A.java", SRC).types[0].methods[0]
    b = lower_file("A.java", crlf).types[0].methods[0]
    assert (a.line, a.end_line) == (b.line, b.end_line)

def test_interface_enum_and_annotation_types():
    f = lower_file("X.java", "package p; @interface Api {} interface I { void m(); } enum E { A; void f(){} }")
    kinds = {t.name: t.kind for t in ir.iter_types(f)}
    assert kinds == {"Api": "annotation", "I": "interface", "E": "enum"}
    assert next(ir.iter_types(f)).name == "Api"
    i = [t for t in f.types if t.name == "I"][0]
    assert i.methods[0].body is None
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_frontend.py -v`
Expected: FAIL (module not found).

- [ ] **Step 3: Implement `ir.py` and the declaration half of `frontend.lower_file`**

Strip a leading BOM before encoding. Method bodies call `lower_block` from Task 5; until Task 5 lands, store `body=[]` for methods with a body (the test above does not inspect bodies). Annotation args use `lower_expr` from Task 5 for literals and arrays only (implement those two Expr kinds here: `lit`, `array`, plus `name`/`field` for constants).

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_frontend.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/ir.py checks/javaengine/frontend.py tests/test_java_frontend.py
git commit -m "Java engine: IR dataclasses and declaration lowering"
```

---

### Task 5: Statement and expression lowering (modern Java)

**Files:**
- Modify: `checks/javaengine/frontend.py`
- Test: `tests/test_java_frontend_body.py`

**Interfaces:**
- Produces: `frontend.lower_expr(node, src: bytes, ctx) -> dict` and `frontend.lower_block(node, src: bytes, ctx) -> list[dict]` (`ctx` is the frontend's private per-file state; later tasks only consume the dicts).
- Expr kinds (every dict has `"k"` and `"line"`):
  `lit {t: str|int|float|bool|null|char, v}` (text blocks -> `t="str"` with Java text-block indentation stripping); `name {id}`; `field {obj, name}`; `call {obj: Expr|None, name, args}`; `new {type, args, anon: str|None}` (anonymous class body lowered to a synthetic `TypeDecl` added to the enclosing type's `inner`, `anon` = its qualified name); `bin {op, l, r}`; `unary {op, e}`; `cond {c, a, b}`; `cast {type, e}`; `instanceof {e, type, bind: str|None}`; `lambda {params: [str], body: list[Stmt] | Expr, method: str}` (also lowered as a synthetic `Method` named `lambda$<line>$<n>` on the enclosing type; `method` is that name); `mref {obj: Expr|None, type: str|None, name}`; `array {items}`; `newarray {type, dims, items|None}`; `index {obj, idx}`; `assign {target, op, value}`; `switch {e, cases: [{labels: [Expr], guard: Expr|None, body: list[Stmt] | Expr}]}`; `this`; `super`; `class_lit {type}`; `unknown {text}` for anything not listed.
- Stmt kinds: `local {type, name, init}` (one per declarator; `var` kept as type text `"var"`); `expr {e}`; `return {e|None}`; `if {c, then, else|None}`; `while {c, body}`; `do {c, body}`; `for {init, c, update, body}`; `foreach {type, name, iter, body}`; `try {resources: [Stmt], body, catches: [{types: [str], name, body}], fin|None}`; `throw {e}`; `switch {e, cases}` (statement form, same case shape); `block {body}`; `sync {lock, body}`; `yield {e}`; `break`; `continue`; `labeled {body}`; `local_class {type: str}`; `unknown {text}`.

- [ ] **Step 1: Write the failing tests**

```python
from checks.javaengine.frontend import lower_file

def body_of(src, name="f"):
    f = lower_file("A.java", "class A { " + src + " }")
    return next(m for m in f.types[0].methods if m.name == name), f

def test_call_chain_and_lambda():
    m, f = body_of('void f(HttpSecurity http) { http.authorizeHttpRequests(a -> a.requestMatchers("/x").permitAll()); }')
    call = m.body[0]["e"]
    assert call["k"] == "call" and call["name"] == "authorizeHttpRequests"
    lam = call["args"][0]
    assert lam["k"] == "lambda" and lam["params"] == ["a"]
    inner = lam["body"]
    assert inner["name"] == "permitAll" and inner["obj"]["name"] == "requestMatchers"
    assert any(mm.synthetic == "lambda" and mm.name == lam["method"] for mm in f.types[0].methods)

def test_text_block_switch_expression_and_pattern():
    m, _ = body_of('String f(Object o, int x) { var s = """\n    select *\n    from t\n    """; '
                   'int y = switch (x) { case 1 -> 2; default -> { yield 3; } }; '
                   'if (o instanceof String str) { return str; } return s; }')
    assert m.body[0] == {"k": "local", "type": "var", "name": "s",
                         "init": {"k": "lit", "t": "str", "v": "select *\nfrom t\n", "line": 1}, "line": 1}
    sw = m.body[1]["init"]
    assert sw["k"] == "switch" and len(sw["cases"]) == 2
    # The text block spans lines 1-4, so the switch and the pattern sit on line 4.
    assert sw["line"] == 4
    assert m.body[2]["c"] == {"k": "instanceof", "e": {"k": "name", "id": "o", "line": 4},
                              "type": "String", "bind": "str", "line": 4}

def test_concat_try_catch_and_anonymous_class():
    m, f = body_of('void f(String a) { try (var c = open()) { run("x" + a); } '
                   'catch (IOException | RuntimeException e) { } '
                   'new Thread(new Runnable() { public void run() { } }); }')
    t = m.body[0]
    assert t["k"] == "try" and t["catches"][0]["types"] == ["IOException", "RuntimeException"]
    arg = t["body"][0]["e"]["args"][0]
    assert arg["k"] == "bin" and arg["op"] == "+"
    anon = m.body[1]["e"]["args"][0]
    assert anon["k"] == "new" and anon["anon"] is not None
    assert any(inner.qualified == anon["anon"] for inner in f.types[0].inner)

def test_method_reference_and_unknown_fallback():
    m, _ = body_of("void f() { list.forEach(this::handle); }")
    mref = m.body[0]["e"]["args"][0]
    assert mref == {"k": "mref", "obj": {"k": "this", "line": 1}, "type": None, "name": "handle", "line": 1}
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_frontend_body.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `lower_expr` / `lower_block`**, mapping tree-sitter-java node types (`method_invocation`, `field_access`, `object_creation_expression`, `lambda_expression`, `method_reference`, `switch_expression`, `instanceof_expression`, `text_block`/`string_literal`, `binary_expression`, `ternary_expression`, `cast_expression`, `array_access`, `assignment_expression`, `try_with_resources_statement`, ...). Any unmapped node becomes `unknown` with its source text; never raise.

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_frontend.py tests/test_java_frontend_body.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/frontend.py tests/test_java_frontend_body.py
git commit -m "Java engine: statement and expression lowering for modern Java"
```

---

### Task 6: Parse-error accounting

**Files:**
- Modify: `checks/javaengine/frontend.py`
- Test: `tests/test_java_parse_errors.py`

**Interfaces:**
- Produces: `FileIR.error_regions` -- merged, sorted `(start_line, end_line)` of every `ERROR` node and every `is_missing` node.
- Produces: `Method.partial = True` when the method's `[start_line, end_line]` overlaps any error region (annotations included).
- Produces: `FileIR.parsed = False` and `types == []` when the root has no type declaration at all and has errors, or when parsing raises; `lower_file` never raises.
- Produces: `ir.overlaps(regions: list[tuple[int, int]], start: int, end: int) -> bool`.

- [ ] **Step 1: Write the failing tests**

```python
from checks.javaengine.frontend import lower_file
from checks.javaengine import ir

BROKEN = '''package p;
@RestController
class C {
    @GetMapping("/ok")
    public String ok() { return "x"; }
    @GetMapping("/bad")
    public String bad() { return ((( ; }
    @GetMapping("/also-ok")
    public String alsoOk() { return "y"; }
}
'''

def test_error_region_marks_only_overlapping_methods():
    f = lower_file("C.java", BROKEN)
    assert f.parsed and f.error_regions
    by = {m.name: m.partial for m in f.types[0].methods}
    assert by["ok"] is False and by["bad"] is True and by["alsoOk"] is False

def test_garbage_file_is_unparsed_not_raised():
    f = lower_file("G.java", "}}}} this is not java {{{{")
    assert f.parsed is False and f.types == []

def test_overlaps():
    assert ir.overlaps([(5, 7)], 7, 9) and not ir.overlaps([(5, 7)], 8, 9)
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_parse_errors.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement the accounting in `lower_file`** (walk the tree once collecting `ERROR`/missing nodes; set `partial` after members are lowered). If tree-sitter recovers a method so badly that it is lost entirely, it is simply absent; Task 13 handles routes whose annotations sit in an error region.

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_parse_errors.py tests/test_java_frontend.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/frontend.py checks/javaengine/ir.py tests/test_java_parse_errors.py
git commit -m "Java engine: record parse-error regions and mark partial methods"
```

---

### Task 7: Project model

**Files:**
- Create: `checks/javaengine/project.py`
- Create: `tests/javaengine_util.py` (test helper)
- Test: `tests/test_java_project.py`

**Interfaces:**
- Produces (`tests/javaengine_util.py`): `write_tree(root: Path, files: dict[str, str]) -> Path`; `fresh_model(root: Path) -> ProjectModel` (calls `project.clear_cache()` then `project.get_model(root)`).
- Produces (`project.py`):
  - `Module(name: str, dir: str, source_roots: list[str], build_file: str | None, dependencies: list[tuple[str, str, str | None]])` -- paths POSIX relative to the scan root (`""` for the root); `dependencies` are `(groupId, artifactId, version_text_or_None)` read literally from `pom.xml` `<dependencies>` or Gradle string/map notation (no resolution in this plan; plan 5 resolves versions).
  - `ProjectModel(root: Path, modules: list[Module], files: list[FileIR], notes: list[str], counts: dict[str, int], cache: dict, unavailable: str | None)` with methods `file(rel: str) -> FileIR | None`, `module_of(rel: str) -> Module`, `has_dependency(artifact_substring: str) -> bool` (any module).
  - `get_model(root: Path) -> ProjectModel` -- cached per `root.resolve()`; `clear_cache() -> None`.
- Rules (spec "Project model"):
  - Modules: Maven `<modules>` recursively, Gradle `settings.gradle(.kts)` `include("a", ":b:c")`/`include 'a'`; a root build file is a module; `.java` files outside every module's dir form the implicit root module.
  - Source roots: `src/main/java` per module plus literal `<sourceDirectory>`; if a module has no `src/main/java`, every `.java` under its dir that is not under a test root is a source.
  - Excluded: test roots (`src/test`, `src/it`, `src/integrationTest`, and any dir named `test` or `tests` directly under a module dir), build output (`target`, `build`, `out`, `.gradle`, `bin`) and `core.fsutil._SKIP_DIRS`.
  - `counts`: `"test_sources"`, `"kotlin"` (`.kt`, `.kts` minus Gradle build scripts), `"groovy"` (`.groovy` minus `build.gradle`/`settings.gradle`), `"scala"`, `"jsp"`.
  - `notes`: one line per non-zero count, e.g. `"3 Kotlin files not analyzed (tree-sitter-java reads Java only)"`, `"12 test source files excluded from routes and findings"`, and one line per file with parse errors (`"src/.../C.java: syntax errors at lines 7-7; partial methods: bad"`) and per unparsed file.
  - `unavailable`: `ts.unavailable_reason()`; when set, `files == []` and the note `"Java not analyzed: <reason>"` is added.

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model

POM_ROOT = '<project><modules><module>api</module><module>core</module></modules></project>'
POM_API = ('<project><dependencies><dependency><groupId>org.springframework.boot</groupId>'
           '<artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>')

def test_maven_modules_sources_and_exclusions(tmp_path):
    write_tree(tmp_path, {
        "pom.xml": POM_ROOT, "api/pom.xml": POM_API, "core/pom.xml": "<project/>",
        "api/src/main/java/p/A.java": "package p; class A {}",
        "api/src/test/java/p/ATest.java": "package p; class ATest {}",
        "core/src/main/java/q/B.java": "package q; class B {}",
        "core/target/generated/C.java": "class C {}",
        "core/src/main/kotlin/K.kt": "class K",
    })
    m = fresh_model(tmp_path)
    assert sorted(mod.name for mod in m.modules) == ["", "api", "core"]
    assert sorted(f.path for f in m.files) == ["api/src/main/java/p/A.java", "core/src/main/java/q/B.java"]
    assert m.counts["test_sources"] == 1 and m.counts["kotlin"] == 1
    assert any("Kotlin" in n for n in m.notes)
    assert m.module_of("api/src/main/java/p/A.java").name == "api"
    assert m.has_dependency("spring-boot-starter-web")

def test_gradle_settings_includes(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle.kts": 'include("web", ":svc:impl")',
        "build.gradle.kts": "", "web/build.gradle.kts": 'dependencies { implementation("org.springframework:spring-webflux:6.1.0") }',
        "svc/impl/build.gradle": "dependencies { implementation 'g:a:1.0' }",
        "web/src/main/java/W.java": "class W {}",
    })
    m = fresh_model(tmp_path)
    assert {mod.name for mod in m.modules} == {"", "web", "svc/impl"}
    assert ("org.springframework", "spring-webflux", "6.1.0") in m.modules[[x.name for x in m.modules].index("web")].dependencies

def test_parse_error_note_and_loose_files(tmp_path):
    write_tree(tmp_path, {"Loose.java": "class Loose { void f() { ((( ; } }"})
    m = fresh_model(tmp_path)
    assert [f.path for f in m.files] == ["Loose.java"]
    assert any("Loose.java: syntax errors" in n for n in m.notes)

def test_model_is_cached(tmp_path):
    write_tree(tmp_path, {"A.java": "class A {}"})
    from checks.javaengine import project
    assert project.get_model(tmp_path) is project.get_model(tmp_path)

def test_unavailable_grammar_yields_note_and_no_files(tmp_path, monkeypatch):
    from checks.javaengine import project, ts
    write_tree(tmp_path, {"A.java": "class A {}"})
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    m = fresh_model(tmp_path)
    assert m.files == [] and m.unavailable and any("Java not analyzed" in n for n in m.notes)
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_project.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `project.py`** (ElementTree with namespace-agnostic tag matching for POMs; regex for Gradle `include` and dependency notations).

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_project.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/project.py tests/javaengine_util.py tests/test_java_project.py
git commit -m "Java engine: project model with modules, source roots, exclusions and notes"
```

---

### Task 8: Configuration loader with profiles

**Files:**
- Create: `checks/javaengine/config.py`
- Modify: `checks/javaengine/project.py` (`ProjectModel.config_for`)
- Test: `tests/test_java_config.py`

**Interfaces:**
- Produces: `ConfigValue(value: str, file: str, line: int, profile: str | None)`.
- Produces: `Config` with `get(key: str) -> ConfigValue | None` (effective production value), `all_values(key: str) -> list[ConfigValue]` (every file and profile, dev included), `keys(prefix: str = "") -> list[str]`, `notes: list[str]`.
- Produces: `load_config(module_dir: Path, root: Path) -> Config` and `ProjectModel.config_for(rel: str) -> Config` (config of the file's module, cached per module).
- Rules (spec "Project model" / "Profiles"):
  - Files: `application.{properties,yml,yaml}`, `application-<profile>.*`, `bootstrap.*`, looked up in `<module>/src/main/resources/`, `<module>/src/main/resources/config/`, `<module>/config/` and `<module>/`.
  - Keys normalized for lookup with Spring relaxed binding: lowercase, `_` and `-` removed inside each dot-separated segment (`server.servlet.context-path` == `SERVER.SERVLET.CONTEXTPATH`); list items become `key[0]`, `key[1]`.
  - Properties: `=`, `:` or whitespace separators, `\` continuations, `#`/`!` comments.
  - YAML: an indentation-based subset (nested mappings, `- ` lists of scalars or mappings, quoted and plain scalars, `|`/`>` blocks joined, comments, multiple `---` documents). A document with `spring.config.activate.on-profile` (or legacy `spring.profiles`) belongs to that profile. Anchors, aliases, flow collections `{}`/`[]` beyond one line: the document is skipped and a note added naming the file and line.
  - Quarkus: keys prefixed `%prod.` apply to production; `%dev.`/`%test.` and other `%x.` prefixes go to `all_values` only.
  - Effective production value: base documents, then documents/files for `prod` or `production` (later wins). Profiles `dev`, `development`, `local`, `test` never affect `get`.

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model

def test_properties_yaml_profiles_and_relaxed_binding(tmp_path):
    write_tree(tmp_path, {
        "src/main/java/A.java": "class A {}",
        "src/main/resources/application.properties": "server.servlet.context-path=/app\n",
        "src/main/resources/application-prod.yml": "server:\n  servlet:\n    context-path: /prod\n",
        "src/main/resources/application-dev.yml": "debug: true\n",
        "src/main/resources/application.yml": ("management:\n  endpoints:\n    web:\n      exposure:\n"
                                              "        include:\n          - health\n          - env\n"
                                              "---\nspring:\n  config:\n    activate:\n      on-profile: dev\n"
                                              "spring.h2.console.enabled: true\n"),
    })
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    v = c.get("SERVER_SERVLET_CONTEXTPATH".replace("_", "."))
    assert v.value == "/prod" and v.profile == "prod" and v.file.endswith("application-prod.yml")
    assert c.get("debug") is None and c.all_values("debug")[0].profile == "dev"
    assert c.get("management.endpoints.web.exposure.include[1]").value == "env"
    assert c.get("spring.h2.console.enabled") is None
    assert c.all_values("spring.h2.console.enabled")[0].profile == "dev"

def test_quarkus_profile_prefixes(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.properties":
                              "quarkus.http.cors=false\n%prod.quarkus.http.cors=true\n%dev.quarkus.http.cors=false\n"})
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    assert c.get("quarkus.http.cors").value == "true"
    assert len(c.all_values("quarkus.http.cors")) == 3

def test_unsupported_yaml_is_noted_not_silently_dropped(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.yml": "base: &b\n  x: 1\nother: *b\n"})
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    assert any("application.yml" in n for n in c.notes)

def test_line_numbers_point_at_the_value(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.yml": "a:\n  b: 1\n  c: 2\n"})
    assert fresh_model(tmp_path).config_for("src/main/java/A.java").get("a.c").line == 3
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_config.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `config.py`** and `config_for`; config notes are appended to `ProjectModel.notes` once per file.

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_config.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/config.py checks/javaengine/project.py tests/test_java_config.py
git commit -m "Java engine: application config loader with profiles and relaxed binding"
```

---

### Task 9: Name resolution

**Files:**
- Create: `checks/javaengine/names.py`
- Modify: `checks/javaengine/project.py` (`ProjectModel.index`, built lazily)
- Test: `tests/test_java_names.py`

**Interfaces:**
- Produces: `Index(files: list[FileIR])` available as `model.index`, with:
  - `resolve_type(name: str, f: FileIR) -> TypeDecl | None` -- order: nested types of the file, single imports, same package, on-demand imports; qualified names directly; generics stripped. Returns `None` for types not in the repo.
  - `supertypes(t: TypeDecl) -> list[TypeDecl]` -- in-repo `extends` and `implements`, transitive, nearest first, no duplicates.
  - `implementations(t: TypeDecl) -> list[TypeDecl]` -- in-repo types that have `t` among their supertypes.
  - `file_of(t: TypeDecl) -> FileIR`.
  - `string_values(expr: dict, f: FileIR, t: TypeDecl | None) -> list[str] | None` -- string literals, `+` concatenation (cartesian, capped at 16 results), arrays, `name`/`field` references to `static final` fields with a resolvable initializer in the same type, its supertypes, another in-repo type (`Paths.PUBLIC`, `com.x.Paths.PUBLIC`) or a static import, recursion depth 6; returns `None` when any part is unresolvable (never a partial list presented as complete).
  - `annotation_names(a: Annotation, f: FileIR) -> set[str]` -- `{a.name}` plus, when `a.name` resolves to an in-repo annotation type, the names of the annotations on that type, transitively (meta-annotations), cycle-safe.
  - `resolve_call(f: FileIR, t: TypeDecl, m: Method, call: dict) -> list[tuple[TypeDecl, Method]]` -- same-class and `this.` calls (plus supertypes), calls on fields/params/locals whose declared type resolves in the repo (an interface or abstract type expands to its `implementations()`), static calls on an imported or same-package type; matched by name and argument count (varargs allowed); `[]` when unresolved.

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model

FILES = {
    "src/main/java/com/x/Paths.java": 'package com.x; public final class Paths { public static final String BASE = "/api"; public static final String PUBLIC = BASE + "/public/**"; }',
    "src/main/java/com/x/web/Cfg.java": ('package com.x.web; import com.x.Paths; import static com.x.Paths.BASE;\n'
                                          'class Cfg { static final String LOCAL = BASE + "/v1"; void f() { a(Paths.PUBLIC); a(LOCAL); a(make()); } String make(){return "";} void a(String s){} }'),
    "src/main/java/com/x/web/Api.java": "package com.x.web; @RestController @interface Api {}",
    "src/main/java/com/x/web/Svc.java": "package com.x.web; interface Svc { void run(int a); }",
    "src/main/java/com/x/web/SvcImpl.java": "package com.x.web; class SvcImpl implements Svc { public void run(int a) {} }",
    "src/main/java/com/x/web/Ctl.java": "package com.x.web; @Api class Ctl { private final Svc svc; void h() { svc.run(1); helper(); } void helper() {} }",
}

def _setup(tmp_path):
    write_tree(tmp_path, FILES)
    m = fresh_model(tmp_path)
    return m, {t.name: (f, t) for f in m.files for t in f.types}

def test_constants_across_classes_and_static_imports(tmp_path):
    m, by = _setup(tmp_path)
    f, cfg = by["Cfg"]
    calls = [s["e"] for s in next(x for x in cfg.methods if x.name == "f").body]
    assert m.index.string_values(calls[0]["args"][0], f, cfg) == ["/api/public/**"]
    assert m.index.string_values(calls[1]["args"][0], f, cfg) == ["/api/v1"]
    assert m.index.string_values(calls[2]["args"][0], f, cfg) is None

def test_meta_annotations(tmp_path):
    m, by = _setup(tmp_path)
    f, ctl = by["Ctl"]
    assert "RestController" in m.index.annotation_names(ctl.annotations[0], f)

def test_interface_call_expands_to_implementations_and_same_class_calls(tmp_path):
    m, by = _setup(tmp_path)
    f, ctl = by["Ctl"]
    h = next(x for x in ctl.methods if x.name == "h")
    svc_call, helper_call = (s["e"] for s in h.body)
    assert [(t.name, mm.name) for t, mm in m.index.resolve_call(f, ctl, h, svc_call)] == [("SvcImpl", "run")]
    assert [(t.name, mm.name) for t, mm in m.index.resolve_call(f, ctl, h, helper_call)] == [("Ctl", "helper")]

def test_supertypes_and_implementations(tmp_path):
    m, by = _setup(tmp_path)
    assert [t.name for t in m.index.supertypes(by["SvcImpl"][1])] == ["Svc"]
    assert [t.name for t in m.index.implementations(by["Svc"][1])] == ["SvcImpl"]
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_names.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `names.py`**; declared local types come from `local` statements and parameters of the method (a `var` local takes the type of a `new X(...)` initializer, else unknown).

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_names.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/names.py checks/javaengine/project.py tests/test_java_names.py
git commit -m "Java engine: name resolution for types, constants, meta-annotations and calls"
```

---

### Task 10: Spring MVC and annotated WebFlux routes, Spring Data REST

**Files:**
- Create: `checks/javaengine/routes_spring.py`
- Test: `tests/test_java_routes_spring.py`

**Interfaces:**
- Produces: `routes_spring.discover(model: ProjectModel) -> list[Route]` (annotated controllers and Spring Data REST), cached on `model.cache["routes_spring"]`.
- Each `Route` carries: `path`, `methods`, `handler_name`, `file`, `line` (method name line), `source_start_line`/`source_end_line`, `raw_snippet` (`"@GetMapping(...) get(...)"`), `extra_param_names`, `path_variable_binding_names`, `param_validations`, `class_validated`, `request_body_validations`, `request_body_param_types`, `accepts_pageable_or_sort`, `xml_media_types` (same semantics as the field comments in `core/models.py`), `auth_decorators` (names of `PreAuthorize`/`PostAuthorize`/`Secured`/`RolesAllowed` found on the method or class, meta-annotations included), `explicit_access` (`"PermitAll"`/`"DenyAll"`, method wins over class), and `meta`:
  - `"kind"`: `"webflux"` if the module depends on `spring-webflux`/`spring-boot-starter-webflux` and not on `spring-webmvc`/`spring-boot-starter-web`, else `"spring"`; Spring Data REST routes: `"springdata"` (reported by the `spring` analyzer).
  - `"api_surface"`: true for `@RestController` (or meta), a `@ResponseBody` method or class, or a return type starting with `ResponseEntity`/`HttpEntity`/`Mono`/`Flux`; false otherwise; Spring Data REST true.
  - `"handler"`: `(type_qualified, method_name, param_count)`; `"partial"`: the handler `Method.partial`; `"produces"`/`"consumes"`: string lists.
- Rules (spec "Routes" Spring MVC bullets):
  - Controllers: `RestController`/`Controller` in `index.annotation_names` of any class annotation.
  - A controller method without its own mapping inherits the mapping (and parameter annotations by position) from the nearest in-repo supertype method with the same name and parameter count.
  - Every path of an array-valued mapping is its own route (class paths x method paths); `value`/`path` aliases; values resolved through `index.string_values` -- an unresolvable path yields one route with path `"<unresolved>"` and `meta["path_unresolved"] = True` (never dropped).
  - Verbs: verb annotations; `@RequestMapping` `method` list; no `method` -> `GET POST PUT DELETE PATCH`.
  - Prefixes, in order: `server.servlet.context-path` (or `spring.webflux.base-path` for webflux), `spring.mvc.servlet.path`, class `@RequestMapping`, method mapping; joined with `core.paths.join_path_segments`.
  - Spring Data REST: when any module depends on `spring-boot-starter-data-rest` or `spring-data-rest-webmvc`, every in-repo interface extending `Repository`/`CrudRepository`/`PagingAndSortingRepository`/`JpaRepository`/`ListCrudRepository`/`MongoRepository` is exported unless `@RepositoryRestResource(exported = false)` or `@RestResource(exported = false)`: routes `GET,POST /{path}` and `GET,PUT,PATCH,DELETE /{path}/{id}` where `path` is `@RepositoryRestResource(path=...)` or the uncapitalized entity simple name plus `s`, prefixed by `spring.data.rest.base-path`; `handler_name` is the repository interface name.

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring

CTL = '''package com.x;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping({"/api", "/v2"})
public class OrderController {
    @GetMapping(path = {"/orders/{order-id}", "/o/{order-id}"}, produces = MediaType.APPLICATION_XML_VALUE)
    public OrderDto get(@PathVariable("order-id") Long orderId, @RequestParam String q) { return null; }
    @RequestMapping("/any")
    public void any() {}
    @PreAuthorize("hasRole('A')") @PostMapping("/orders")
    public void create(@RequestBody @Valid OrderDto dto) {}
    public record OrderDto(String name) {}
}
'''

def _routes(tmp_path, files):
    write_tree(tmp_path, files)
    return routes_spring.discover(fresh_model(tmp_path))

def test_arrays_aliases_verbs_and_params(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/OrderController.java": CTL})
    paths = sorted((r.path, tuple(r.methods)) for r in rs)
    assert ("/api/orders/{order-id}", ("GET",)) in paths and ("/v2/o/{order-id}", ("GET",)) in paths
    assert ("/api/any", ("GET", "POST", "PUT", "DELETE", "PATCH")) in paths
    get = next(r for r in rs if r.path == "/api/orders/{order-id}")
    assert get.path_variable_binding_names == ["orderId"] and get.extra_param_names == ["q"]
    assert get.xml_media_types == ["MediaType.APPLICATION_XML_VALUE"]
    assert get.meta["api_surface"] is True and get.meta["kind"] == "spring"
    create = next(r for r in rs if r.methods == ["POST"] and r.path == "/api/orders")
    assert create.auth_decorators == ["PreAuthorize"] and create.request_body_validations == {"dto": True}
    assert len(rs) == 2 * 2 + 2 + 2

def test_modern_syntax_controller_keeps_routes(tmp_path):
    src = CTL.replace("public void any() {}",
                      'public String any() { var s = """\n  x\n  """; return switch (s.length()) { case 0 -> "a"; default -> s; }; }')
    rs = _routes(tmp_path, {"src/main/java/com/x/OrderController.java": src})
    assert any(r.path == "/api/any" for r in rs)

def test_interface_declared_mapping_and_meta_annotation(tmp_path):
    rs = _routes(tmp_path, {
        "src/main/java/com/x/Api.java": 'package com.x; public interface Api { @GetMapping("/items/{id}") Item get(@PathVariable("id") Long id); }',
        "src/main/java/com/x/MyRest.java": "package com.x; @RestController public @interface MyRest {}",
        "src/main/java/com/x/Impl.java": "package com.x; @MyRest class Impl implements Api { public Item get(Long id) { return null; } }",
    })
    assert [(r.path, r.handler_name, r.file) for r in rs] == [("/items/{id}", "get", "src/main/java/com/x/Impl.java")]
    assert rs[0].path_variable_binding_names == ["id"]

def test_context_path_and_unresolved_path(tmp_path):
    rs = _routes(tmp_path, {
        "src/main/resources/application.properties": "server.servlet.context-path=/app\n",
        "src/main/java/com/x/C.java": 'package com.x; @Controller class C { @GetMapping(Routes.dyn()) String v() { return "v"; } @GetMapping("/p") String p() { return "p"; } }',
    })
    by = {r.handler_name: r for r in rs}
    assert by["p"].path == "/app/p" and by["p"].meta["api_surface"] is False
    assert by["v"].path == "<unresolved>" and by["v"].meta["path_unresolved"] is True

def test_webflux_kind_and_spring_data_rest(tmp_path):
    rs = _routes(tmp_path, {
        "pom.xml": ("<project><dependencies>"
                    "<dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency>"
                    "<dependency><artifactId>spring-boot-starter-data-rest</artifactId></dependency>"
                    "</dependencies></project>"),
        "src/main/java/com/x/R.java": 'package com.x; @RestController class R { @GetMapping("/r") Mono<String> r() { return null; } }',
        "src/main/java/com/x/UserRepo.java": "package com.x; interface UserRepo extends JpaRepository<User, Long> {}",
        "src/main/java/com/x/HiddenRepo.java": "package com.x; @RepositoryRestResource(exported = false) interface HiddenRepo extends CrudRepository<Secret, Long> {}",
    })
    assert next(r for r in rs if r.path == "/r").meta["kind"] == "webflux"
    sd = sorted((r.path, tuple(r.methods)) for r in rs if r.meta["kind"] == "springdata")
    assert sd == [("/users", ("GET", "POST")), ("/users/{id}", ("GET", "PUT", "PATCH", "DELETE"))]
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_routes_spring.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `routes_spring.discover`**

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_routes_spring.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/routes_spring.py tests/test_java_routes_spring.py
git commit -m "Java engine: Spring MVC / annotated WebFlux routes and Spring Data REST exports"
```

---

### Task 11: WebFlux functional routes

**Files:**
- Modify: `checks/javaengine/routes_spring.py`
- Test: `tests/test_java_routes_webflux.py`

**Interfaces:**
- Produces: `routes_spring.discover_functional(model: ProjectModel) -> list[Route]`, cached on `model.cache["routes_functional"]`; `meta["kind"] = "webflux"`, `meta["api_surface"] = True`, `meta["handler"]` resolved like Task 10 when the handler is a method reference or lambda (lambda: the synthetic lambda method on the enclosing type).
- Rules: inside any method returning `RouterFunction<...>` (typically `@Bean`): `RouterFunctions.route(RequestPredicates.GET("/x"), handler)` (and static-imported `route`/`GET`), `.andRoute(...)`, builder `route().GET("/x", h).POST(...)...build()`, `.path("/p", b -> b.GET(...))`, `.nest(path("/p"), ...)`, predicate `.and(accept(...))` ignored for path purposes. Unresolvable path -> `"<unresolved>"` as in Task 10. Handler range points at the handler method body when resolvable, else the registration call line.

- [ ] **Step 1: Write the failing test**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring

SRC = '''package com.x;
import static org.springframework.web.reactive.function.server.RequestPredicates.*;
import static org.springframework.web.reactive.function.server.RouterFunctions.*;
class Router {
  @Bean RouterFunction<ServerResponse> api(UserHandler h) {
    return route(GET("/users/{id}"), h::get)
        .andRoute(POST("/users"), h::create)
        .and(route().path("/admin", b -> b.DELETE("/users/{id}", h::delete)).build());
  }
}
class UserHandler {
  Mono<ServerResponse> get(ServerRequest r) { return null; }
  Mono<ServerResponse> create(ServerRequest r) { return null; }
  Mono<ServerResponse> delete(ServerRequest r) { return null; }
}
'''

def test_functional_routes_and_handlers(tmp_path):
    write_tree(tmp_path, {"src/main/java/com/x/Router.java": SRC})
    rs = routes_spring.discover_functional(fresh_model(tmp_path))
    assert sorted((r.path, tuple(r.methods), r.handler_name) for r in rs) == [
        ("/admin/users/{id}", ("DELETE",), "delete"),
        ("/users", ("POST",), "create"),
        ("/users/{id}", ("GET",), "get"),
    ]
    assert all(r.meta["kind"] == "webflux" and r.meta["api_surface"] for r in rs)
    assert next(r for r in rs if r.handler_name == "get").source_start_line == 12
```

- [ ] **Step 2: Run to verify it fails**

Run: `python -m pytest tests/test_java_routes_webflux.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `discover_functional`**

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_routes_webflux.py tests/test_java_routes_spring.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/routes_spring.py tests/test_java_routes_webflux.py
git commit -m "Java engine: WebFlux functional RouterFunction routes"
```

---

### Task 12: Spring Security model

**Files:**
- Create: `checks/javaengine/security_spring.py`
- Test: `tests/test_java_security.py`

**Interfaces:**
- Produces (dataclasses):
  - `MatchRule(patterns: list[str] | None, methods: list[str] | None, verdict: str, file: str, line: int)` -- `patterns=None` for `anyRequest()`; `verdict` in `permitAll | denyAll | authenticated | anonymous | role | access_permit | unknown` (`hasRole`/`hasAnyRole`/`hasAuthority`/`hasAnyAuthority`/`access(...)` other than permit -> `role`; `access("permitAll")`/`access("true")` -> `access_permit`; anything else, e.g. a custom `AuthorizationManager` bean -> `unknown`).
  - `Chain(name: str, file: str, line: int, order: int | None, matchers: list[str] | None, rules: list[MatchRule], resolvable: bool, reason: str, reactive: bool, calls: list[dict])` -- `matchers=None` means any request; `resolvable=False` with `reason` when a matcher or rule argument could not be resolved (`index.string_values` returned `None`); `calls` keeps every lowered call on the `HttpSecurity`/`ServerHttpSecurity` builder for later plans (CSRF, headers).
  - `MethodSecurity(pre_post: bool, secured: bool, jsr250: bool, source: tuple[str, int] | None)`.
  - `SecurityModel(chains: list[Chain], ignoring: list[MatchRule], starter: bool, external_config: str | None, method_security: MethodSecurity)` -- `starter` true when any module depends on `spring-boot-starter-security` or `spring-security-config`; `external_config` is a reason string when security config may live outside the repo (an `@Import` of a type not in the repo whose simple name contains `Security`, or a build dependency whose artifactId contains `security` and whose groupId is not `org.springframework.security`/`org.springframework.boot`), else `None`.
- Produces: `build(model: ProjectModel) -> SecurityModel` (cached on `model.cache["security"]`) and `select(sec: SecurityModel, path: str, method: str) -> tuple[Chain | None, MatchRule | None, bool]` -- returns the owning chain (Spring order: `@Order` ascending, unset last, then declaration order; first chain whose `matchers` match or is `None`), the first matching rule within it, and `ambiguous` = true when an earlier unresolvable chain or rule could have matched.
- Parsing rules (spec "Spring Security"): `@Bean` methods returning `SecurityFilterChain`/`SecurityWebFilterChain`; legacy `configure(HttpSecurity)` in a class extending `WebSecurityConfigurerAdapter`; lambda DSL and chained DSL with `.and()`; `authorizeHttpRequests`/`authorizeRequests`/`authorizeExchange`; matchers `requestMatchers`/`antMatchers`/`mvcMatchers`/`regexMatchers`/`pathMatchers`, optionally with a leading `HttpMethod.X` argument; `securityMatcher(s)`/`requestMatcher(s)`/`securityMatcher(new AntPathRequestMatcher("..."))`; `WebSecurityCustomizer` beans and `configure(WebSecurity)` `ignoring().requestMatchers/antMatchers(...)` -> `ignoring` rules with `verdict="permitAll"`.
- Pattern matching: Ant style (`**`, `*`, `?`, `{var}`, `{var:regex}` treated as one segment) and PathPattern `{*var}`; `regexMatchers` compiled as regex; trailing slash tolerated. A route path `"<unresolved>"` makes `select` return `ambiguous=True`.
- Method security: `@EnableMethodSecurity` (pre_post default true; `securedEnabled`, `jsr250Enabled` flags), `@EnableGlobalMethodSecurity(prePostEnabled, securedEnabled, jsr250Enabled)`, `@EnableReactiveMethodSecurity` (pre_post true).

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import security_spring as S

CFG = '''package com.x;
import com.x.SecurityPaths;
@Configuration @EnableMethodSecurity(securedEnabled = true)
class SecurityConfig {
  @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a
        .requestMatchers(SecurityPaths.PUBLIC).permitAll()
        .requestMatchers(HttpMethod.DELETE, "/api/**").hasRole("ADMIN")
        .anyRequest().authenticated());
    return http.build();
  }
  @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
    http.securityMatcher("/internal/**").authorizeHttpRequests(a -> a.anyRequest().permitAll());
    return http.build();
  }
  @Bean WebSecurityCustomizer ignore() { return web -> web.ignoring().requestMatchers("/static/**"); }
}
'''
PATHS = 'package com.x; public class SecurityPaths { public static final String PUBLIC = "/api/public/**"; }'

def _sec(tmp_path, files):
    write_tree(tmp_path, files)
    return S.build(fresh_model(tmp_path))

def test_rules_constants_and_method_security(tmp_path):
    sec = _sec(tmp_path, {"src/main/java/com/x/SecurityConfig.java": CFG, "src/main/java/com/x/SecurityPaths.java": PATHS})
    web = next(c for c in sec.chains if c.name == "web")
    assert [(r.patterns, r.methods, r.verdict) for r in web.rules] == [
        (["/api/public/**"], None, "permitAll"), (["/api/**"], ["DELETE"], "role"), (None, None, "authenticated")]
    assert sec.method_security.pre_post and sec.method_security.secured and not sec.method_security.jsr250
    assert [r.patterns for r in sec.ignoring] == [["/static/**"]]

def test_order_and_security_matcher_pick_the_chain(tmp_path):
    sec = _sec(tmp_path, {"src/main/java/com/x/SecurityConfig.java": CFG, "src/main/java/com/x/SecurityPaths.java": PATHS})
    chain, rule, amb = S.select(sec, "/internal/x", "GET")
    assert chain.name == "api" and rule.verdict == "permitAll" and not amb
    chain, rule, _ = S.select(sec, "/api/orders/1", "DELETE")
    assert chain.name == "web" and rule.verdict == "role"
    chain, rule, _ = S.select(sec, "/api/public/status", "GET")
    assert rule.verdict == "permitAll"

def test_unresolvable_matcher_makes_chain_ambiguous(tmp_path):
    src = CFG.replace("SecurityPaths.PUBLIC", "paths.publicOnes()")
    sec = _sec(tmp_path, {"src/main/java/com/x/SecurityConfig.java": src})
    web = next(c for c in sec.chains if c.name == "web")
    assert web.resolvable is False and "publicOnes" in web.reason
    _, _, amb = S.select(sec, "/api/orders", "GET")
    assert amb is True

def test_legacy_adapter_chained_dsl_and_reactive(tmp_path):
    sec = _sec(tmp_path, {
        "src/main/java/com/x/Legacy.java": ('package com.x; class Legacy extends WebSecurityConfigurerAdapter { '
                                            'protected void configure(HttpSecurity http) throws Exception { '
                                            'http.authorizeRequests().antMatchers("/login").permitAll().anyRequest().authenticated().and().formLogin(); } }'),
        "src/main/java/com/x/Reactive.java": ('package com.x; @EnableReactiveMethodSecurity class Reactive { @Bean SecurityWebFilterChain c(ServerHttpSecurity http) { '
                                              'return http.authorizeExchange(e -> e.pathMatchers("/actuator/**").permitAll().anyExchange().authenticated()).build(); } }'),
    })
    legacy = next(c for c in sec.chains if not c.reactive)
    assert [r.verdict for r in legacy.rules] == ["permitAll", "authenticated"]
    reactive = next(c for c in sec.chains if c.reactive)
    assert reactive.rules[0].patterns == ["/actuator/**"] and sec.method_security.pre_post

def test_starter_and_external_config_signals(tmp_path):
    sec = _sec(tmp_path, {
        "pom.xml": ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
                    "<artifactId>spring-boot-starter-security</artifactId></dependency>"
                    "<dependency><groupId>com.acme</groupId><artifactId>platform-security-starter</artifactId></dependency>"
                    "</dependencies></project>"),
        "src/main/java/com/x/A.java": "package com.x; class A {}",
    })
    assert sec.starter is True and sec.chains == []
    assert "platform-security-starter" in sec.external_config
```

(`com.acme` is a synthetic placeholder groupId.)

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_security.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `security_spring.py`** by walking the lowered call chains and lambda bodies (Task 5 dicts), resolving arguments with `index.string_values`.

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_security.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/security_spring.py tests/test_java_security.py
git commit -m "Java engine: Spring Security filter-chain and method-security model"
```

---

### Task 13: Three-state auth resolver and auth findings

**Files:**
- Create: `checks/javaengine/auth.py`, `checks/javaengine/rules_auth.py`
- Modify: `core/owasp_web.py` (rows `JAVA-AUTHZ-003`, `JAVA-AUTHZ-008` -> `("A01", "A01", "API5", "api_surface")`)
- Test: `tests/test_java_auth.py`

**Interfaces:**
- Produces: `auth.AuthVerdict(state: str, source: str, reason: str = "", ignored: bool = False)` with `state` in `protected | public | unprotected | unknown`.
- Produces: `auth.resolve(model: ProjectModel, sec: SecurityModel, route: Route) -> AuthVerdict`; it also writes `route.meta["auth"] = {"state", "source", "reason", "ignored"}` and sets `route.auth_matcher_verdict` to `source` when the verdict came from a chain.
- Produces: `rules_auth.check(model: ProjectModel, routes: list[Route]) -> list[Finding]` (resolves every route, emits `JAVA-AUTHZ-001`, `JAVA-AUTHZ-003`, `JAVA-AUTHZ-008`).
- Resolution order (spec "Auth" / "Spring Security"):
  1. Method-level verdict M from `route.auth_decorators` and `explicit_access` (method annotation beats class): `PreAuthorize`/`PostAuthorize` count only if `pre_post`, `Secured` only if `secured`, `RolesAllowed` only if `jsr250`; a counted annotation whose expression string is `permitAll()` or `true` -> M public, else M protected (source `"@PreAuthorize on <handler>"`). `explicit_access == "PermitAll"` -> M public (source `"@PermitAll"`); `"DenyAll"` -> M protected.
  2. URL verdict U: route in `sec.ignoring` -> unprotected, `ignored=True`. Else, if `sec.chains`: `select()`; `ambiguous` -> unknown (reason names the unresolvable chain); no owning chain -> unprotected (reason "no SecurityFilterChain matches this path"); owning chain but no rule matches -> unknown ("no matcher in chain <name> covers this path"); rule `permitAll`/`anonymous`/`access_permit` -> public; `denyAll`/`authenticated`/`role` -> protected; `unknown` -> unknown. Source text: `"SecurityFilterChain <name> (<file>:<line>): <pattern or anyRequest> <verdict>"`.
  3. No chains: `sec.external_config` -> unknown (reason = it); `sec.starter` -> protected (source `"Spring Boot default security"`); otherwise, an in-repo class extending `OncePerRequestFilter`/`GenericFilterBean` or implementing `Filter`/`HandlerInterceptor`/`WebFilter` -> unknown (reason `"custom filter <Name> may enforce auth; not analyzed until plan 2"`); otherwise unprotected (`"no Spring Security and no auth annotation"`).
  4. Combine: M protected -> protected. Else U protected -> protected. Else M public -> public. Else U.
  5. `route.meta["partial"]` true or `route.meta.get("path_unresolved")` -> state unknown unless M is protected (reason `"handler overlaps a syntax error"` / `"route path not resolvable"`).
- Findings:
  - `JAVA-AUTHZ-001` per route: unprotected and not ignored -> severity `medium` if any of `POST PUT PATCH DELETE` in methods else `low`; unknown -> same severity, `confidence="REVIEW"`, description includes the reason; public whose source is a chain -> `info` ("explicitly public per SecurityFilterChain"); public from `@PermitAll` or a permit expression -> no finding; protected -> no finding. Title `"Route has no effective authentication"`.
  - `JAVA-AUTHZ-008` per ignored route not protected by M: `medium`, title `"Route excluded from Spring Security entirely"`, description names the ignoring rule location.
  - `JAVA-AUTHZ-003` once per missing flag: any method or class in the repo (routes or not) carrying `PreAuthorize`/`PostAuthorize` without `pre_post`, `Secured` without `secured`, `RolesAllowed` without `jsr250` -> `high`, anchored at the first such annotation, description lists the affected annotation names and the enabling annotation to add.

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth

CTL = '''package com.x;
@RestController class C {
  @GetMapping("/api/public/s") public String s() { return ""; }
  @DeleteMapping("/api/o/{id}") public void d(@PathVariable Long id) {}
  @PostMapping("/static/upload") public void up() {}
  @PreAuthorize("hasRole('A')") @PostMapping("/static/admin") public void adm() {}
  @PermitAll @GetMapping("/open") public String open() { return ""; }
}
'''
CFG = '''package com.x;
@EnableMethodSecurity class Sec {
  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/api/public/**").permitAll().requestMatchers("/api/**").authenticated());
    return http.build();
  }
  @Bean WebSecurityCustomizer w() { return web -> web.ignoring().requestMatchers("/static/**"); }
}
'''

def _run(tmp_path, files):
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    return {r.handler_name: r for r in routes}, rules_auth.check(m, routes)

def test_verdicts_and_findings(tmp_path):
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": CTL, "src/main/java/com/x/Sec.java": CFG})
    assert rs["s"].meta["auth"]["state"] == "public"
    assert rs["d"].meta["auth"]["state"] == "protected"
    assert rs["up"].meta["auth"] == {"state": "unprotected", "source": rs["up"].meta["auth"]["source"], "reason": "", "ignored": True}
    assert rs["adm"].meta["auth"]["state"] == "protected"
    # No matcher in chain c covers /open (U unknown), but @PermitAll documents it: M public wins.
    assert rs["open"].meta["auth"]["state"] == "public"
    by = {(f.check_id, f.route.handler_name if f.route else None): f for f in fs}
    assert by[("JAVA-AUTHZ-001", "s")].severity == "info"
    assert ("JAVA-AUTHZ-008", "up") in by and ("JAVA-AUTHZ-001", "up") not in by
    assert ("JAVA-AUTHZ-001", "d") not in by and ("JAVA-AUTHZ-008", "adm") not in by
    assert ("JAVA-AUTHZ-001", "open") not in by

def test_unknown_is_review_never_clean(tmp_path):
    cfg = CFG.replace('"/api/**"', "dyn()")
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": CTL, "src/main/java/com/x/Sec.java": cfg})
    assert rs["d"].meta["auth"]["state"] == "unknown"
    f = next(f for f in fs if f.check_id == "JAVA-AUTHZ-001" and f.route.handler_name == "d")
    assert f.confidence == "REVIEW" and f.severity == "medium"

def test_boot_default_external_config_and_no_security(tmp_path):
    ctl = 'package com.x; @RestController class C { @PostMapping("/x") public void x() {} }'
    starter = ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
               "<artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>")
    rs, fs = _run(tmp_path / "a", {"pom.xml": starter, "src/main/java/com/x/C.java": ctl})
    assert rs["x"].meta["auth"]["source"] == "Spring Boot default security" and not fs
    rs, fs = _run(tmp_path / "b", {"src/main/java/com/x/C.java": ctl})
    assert rs["x"].meta["auth"]["state"] == "unprotected" and fs[0].severity == "medium" and fs[0].confidence is None
    rs, fs = _run(tmp_path / "c", {"src/main/java/com/x/C.java": ctl,
                                   "src/main/java/com/x/F.java": "package com.x; class F extends OncePerRequestFilter {}"})
    assert rs["x"].meta["auth"]["state"] == "unknown" and fs[0].confidence == "REVIEW"

def test_method_security_not_enabled(tmp_path):
    ctl = 'package com.x; @RestController class C { @Secured("ROLE_A") @GetMapping("/x") public String x() { return ""; } }'
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl,
                             "src/main/java/com/x/S.java": "package com.x; @EnableMethodSecurity class S {}"})
    f = next(f for f in fs if f.check_id == "JAVA-AUTHZ-003")
    assert f.severity == "high" and "@Secured" in f.description and "securedEnabled" in f.description
    assert rs["x"].meta["auth"]["state"] == "unprotected"

def test_route_in_error_region_is_unknown(tmp_path):
    ctl = ('package com.x; @RestController class C {\n'
           '  @GetMapping("/ok") public String ok() { return ""; }\n'
           '  @GetMapping("/bad") public String bad() { return ((( ; }\n}\n')
    rs, fs = _run(tmp_path, {"src/main/java/com/x/C.java": ctl})
    assert rs["ok"].meta["auth"]["state"] == "unprotected"
    assert rs["bad"].meta["auth"]["state"] == "unknown"
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_auth.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `auth.py` and `rules_auth.py`** (findings via `java_finding`).

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_auth.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/auth.py checks/javaengine/rules_auth.py core/owasp_web.py tests/test_java_auth.py
git commit -m "Java engine: three-state auth resolver and JAVA-AUTHZ-001/003/008"
```

---

### Task 14: Proxy self-invocation bypass

**Files:**
- Modify: `checks/javaengine/rules_auth.py`, `core/owasp_web.py` (row `JAVA-AUTHZ-005` -> `("A01", "A01", "API5", "api_surface")`)
- Test: `tests/test_java_proxy.py`

**Interfaces:**
- Produces: `rules_auth.check_self_invocation(model: ProjectModel) -> list[Finding]` -- `JAVA-AUTHZ-005` at each call site where a method calls, bare or via `this.`, a method of the same class (or a supertype the class inherits it from) that carries any of `PreAuthorize`, `PostAuthorize`, `Secured`, `RolesAllowed`, `Transactional`, `Cacheable`, `Async`, `Retryable` (via `index.annotation_names`, so meta-annotations count). Severity `high` if an auth annotation is involved, else `medium`. Calls inside lambdas of the same class count (their synthetic method belongs to the class). Calls through an injected self reference (`self.x()` where `self` is a field of the class's own type) are not flagged. `rules_auth.check` also calls this.

- [ ] **Step 1: Write the failing tests** (ported from `tests/test_spring_vuln_checks.py` lines 60-120)

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import rules_auth

def _find(tmp_path, src):
    write_tree(tmp_path, {"src/main/java/com/x/S.java": src})
    return rules_auth.check_self_invocation(fresh_model(tmp_path))

def test_bare_self_invocation_bypasses_transactional(tmp_path):
    fs = _find(tmp_path, "package com.x; class S { void a() { b(); } @Transactional void b() {} }")
    assert [(f.check_id, f.severity, f.line) for f in fs] == [("JAVA-AUTHZ-005", "medium", 1)]

def test_this_qualified_self_invocation_bypasses_preauthorize(tmp_path):
    fs = _find(tmp_path, 'package com.x; class S {\n void a() { this.b(); }\n @PreAuthorize("hasRole(\'A\')") void b() {} }')
    assert fs[0].severity == "high" and fs[0].line == 2

def test_call_from_a_different_class_is_not_flagged(tmp_path):
    fs = _find(tmp_path, "package com.x; class S { @Transactional void b() {} } class T { S s; void a() { s.b(); } }")
    assert fs == []

def test_call_inside_lambda_counts(tmp_path):
    fs = _find(tmp_path, "package com.x; class S { void a() { list.forEach(x -> b()); } @Secured(\"R\") void b() {} }")
    assert len(fs) == 1 and fs[0].severity == "high"
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_proxy.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `check_self_invocation`** using `index.resolve_call` and filtering targets to the caller's own class chain.

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_proxy.py tests/test_java_auth.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/rules_auth.py core/owasp_web.py tests/test_java_proxy.py
git commit -m "Java engine: JAVA-AUTHZ-005 proxy self-invocation bypass"
```

---

### Task 15: Entry points

**Files:**
- Create: `checks/javaengine/entry_points.py`
- Modify: `core/models.py` (extend the `EntryPoint.kind` comment with the new kinds)
- Test: `tests/test_java_entry_points.py`

**Interfaces:**
- Produces: `entry_points.find(model: ProjectModel) -> list[EntryPoint]`, cached on `model.cache["entry_points"]`, sorted by `(file, line)`.
- Kinds and details:
  - Annotation kinds, same detail rules as today's `_ENTRY_POINT_ANNOTATIONS` / `_entry_point_detail` in `spring_analyzer.py` (first present attribute wins, formatted `key=value`, value from `index.string_values` joined with `,` or the expression text when unresolvable; `EventListener` with no attribute and one parameter -> `event=<ParamType>`): `Scheduled`, `KafkaListener`, `RabbitListener`, `JmsListener`, `EventListener`, `MessageMapping`, `QueryMapping`, `MutationMapping`, `SubscriptionMapping`, `SchemaMapping`, `ServiceActivator`, `InboundChannelAdapter`, `ReadOperation`, `WriteOperation`, `DeleteOperation`, plus `ManagedOperation` (detail `""`).
  - `Filter`: classes extending `OncePerRequestFilter`/`GenericFilterBean` or implementing `Filter`/`WebFilter`; handler `doFilterInternal`/`doFilter`/`filter`; detail `urlPatterns=<...>` from `@WebFilter` when present, else `""`.
  - `HandlerInterceptor`: classes implementing `HandlerInterceptor`/`AsyncHandlerInterceptor`; handler `preHandle`; detail the `addPathPatterns(...)` values from any `addInterceptors` registration of that type, else `""`.
  - `CloudStreamFunction`: `@Bean` methods returning `Function<`/`Consumer<`/`Supplier<` whose name appears in `spring.cloud.function.definition` (split on `;`/`|`) or in a `spring.cloud.stream.bindings.<name>-in-0...` key; detail `binding=<name>`.
  - `QuartzJob`: classes implementing `Job` or extending `QuartzJobBean`; handler `execute`/`executeInternal`.
  - `WebSocketHandler`: classes implementing `WebSocketHandler` or extending `TextWebSocketHandler`/`BinaryWebSocketHandler`/`AbstractWebSocketHandler`; handler `handleTextMessage`/`handleMessage`/`handleBinaryMessage` (first present).
  - `CommandLineRunner` / `ApplicationRunner`: implementing classes (handler `run`) and `@Bean` methods returning those types.
- Every entry point's `source_start_line`/`source_end_line` is the handler method's range.

- [ ] **Step 1: Write the failing tests** (ported from `tests/test_entry_points.py` lines 15-143, plus new kinds)

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import entry_points

def _eps(tmp_path, files):
    write_tree(tmp_path, files)
    return entry_points.find(fresh_model(tmp_path))

def test_annotation_kinds_keep_todays_details(tmp_path):
    eps = _eps(tmp_path, {"src/main/java/com/x/J.java": '''package com.x;
class J {
  @Scheduled(cron = "0 0 * * * *") void nightly() {}
  @KafkaListener(topics = "orders") void onOrder(String m) {}
  @QueryMapping(name = "user") User user() { return null; }
  @SchemaMapping(field = "items") List<Item> items() { return null; }
  @ServiceActivator(inputChannel = "in") void act(Message<?> m) {}
  @ReadOperation Object read() { return null; }
  @EventListener void on(OrderPlaced e) {}
  void plain() {}
}'''})
    assert [(e.kind, e.detail, e.handler_name) for e in eps] == [
        ("Scheduled", "cron=0 0 * * * *", "nightly"), ("KafkaListener", "topics=orders", "onOrder"),
        ("QueryMapping", "name=user", "user"), ("SchemaMapping", "field=items", "items"),
        ("ServiceActivator", "inputChannel=in", "act"), ("ReadOperation", "", "read"),
        ("EventListener", "event=OrderPlaced", "on")]
    assert eps[0].source_start_line == 3 and eps[0].source_end_line == 3

def test_class_based_kinds(tmp_path):
    eps = _eps(tmp_path, {
        "src/main/resources/application.yml": "spring:\n  cloud:\n    function:\n      definition: process\n",
        "src/main/java/com/x/K.java": '''package com.x;
@WebFilter(urlPatterns = "/api/*") class AuthF extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest a, HttpServletResponse b, FilterChain c) {} }
class I implements HandlerInterceptor { public boolean preHandle(HttpServletRequest a, HttpServletResponse b, Object h) { return true; } }
class W implements WebMvcConfigurer { public void addInterceptors(InterceptorRegistry r) { r.addInterceptor(new I()).addPathPatterns("/admin/**"); } }
class Q implements Job { public void execute(JobExecutionContext c) {} }
class S extends TextWebSocketHandler { protected void handleTextMessage(WebSocketSession s, TextMessage m) {} }
class Fns { @Bean Function<String, String> process() { return x -> x; } @Bean CommandLineRunner init() { return a -> {}; } }
'''})
    got = {(e.kind, e.detail, e.handler_name) for e in eps}
    assert {("Filter", "urlPatterns=/api/*", "doFilterInternal"), ("HandlerInterceptor", "addPathPatterns=/admin/**", "preHandle"),
            ("QuartzJob", "", "execute"), ("WebSocketHandler", "", "handleTextMessage"),
            ("CloudStreamFunction", "binding=process", "process"), ("CommandLineRunner", "", "init")} <= got
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_entry_points.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `entry_points.find`**

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_java_entry_points.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/javaengine/entry_points.py core/models.py tests/test_java_entry_points.py
git commit -m "Java engine: entry points including filters, interceptors, Quartz, Cloud Stream and WebSocket handlers"
```

---

### Task 16: Unregistered `spring` / `webflux` analyzers and the ported Spring tests

**Files:**
- Create: `languages/java/engine_analyzers.py`
- Create: `tests/fixtures/java/boot3_app/` (synthetic Spring Boot 3 app: `pom.xml` with `spring-boot-starter-web` and `spring-boot-starter-security`; a records-based controller, a `SecurityFilterChain` with two chains, a `@KafkaListener`, one file with a deliberate syntax error, `application.yml` with a context path; generic names only)
- Test: `tests/test_java_engine_analyzers.py`, `tests/test_java_spring_port.py`

**Interfaces:**
- Consumes: `project.get_model`, `routes_spring.discover`, `routes_spring.discover_functional`, `rules_auth.check`, `entry_points.find`.
- Produces: `languages.java.engine_analyzers.SpringEngineAnalyzer` and `WebFluxEngineAnalyzer`, subclasses of `BaseFrameworkAnalyzer` with `language = "java"` and `framework = "spring"` / `"webflux"` set as class attributes, **not decorated with `@register`** (a module docstring line says registration happens at the plan 4 switch-over). `languages/java/__init__.py` is not changed.
- Behaviour, shared through `_results(model) -> dict[str, tuple[list[Route], list[Finding]]]` cached on `model.cache["engine_results"]` (pattern of `languages/dotnet_legacy/analyzers.py`):
  - Routes split by `meta["kind"]`: `spring` and `springdata` -> spring; `webflux` (annotated and functional) -> webflux.
  - Route findings go with their route; route-less findings (`JAVA-AUTHZ-003`, `JAVA-AUTHZ-005`) go to `spring` if the spring analyzer has routes or the project depends on `spring-webmvc`/`spring-boot-starter-web`, else `webflux`.
  - Each rule module call is wrapped like dotnet_legacy's `guarded()`: an exception becomes a model note `"<module> failed (<Type>: <msg>); its findings are missing"`, never a silent empty list.
  - `analyze()` sets `result.entry_points` (spring only, or webflux when there is no spring result), `result.api_surface = any(r.meta["api_surface"] for r in routes)` (or `None` with no routes), and `result.notes` (model notes taken by the first analyzer that reports, as dotnet_legacy does).
  - When `model.unavailable` is set: no routes and no findings; the result carries the note `"Java not analyzed: <reason>"` and `result.degraded = model.unavailable` (`ScanResult.degraded: Optional[str]` already exists). Plan 2 adds `JAVA-PARSE-001` so this also becomes a finding.
  - Rule modules are called through their module (`rules_auth.check(...)`), never from-imported, so tests can monkeypatch them.
- Port: `tests/test_java_spring_port.py` re-expresses these existing tests against the new analyzers (same fixtures, ids and expectations updated as listed):

| Old test (file:line) | New expectation |
|---|---|
| `test_spring_analyzer.py:8, 26, 50, 72, 110, 128, 181, 900, 925, 943` | unchanged route assertions via `SpringEngineAnalyzer(tmp).find_routes()` |
| `test_spring_analyzer.py:89` (array mapping) | every path is a route now (both `/a` and `/b`), not only the first |
| `test_spring_analyzer.py:483` (class-level PreAuthorize) | every route's `auth_decorators == ["PreAuthorize"]`; with `@EnableMethodSecurity` present, no `JAVA-AUTHZ-001` |
| `test_spring_analyzer.py:508, 527` (method security) | `JAVA-AUTHZ-003` present / absent |
| `test_spring_analyzer.py:635` (matcher permitAll) | `auth_matcher_verdict` names the chain and `permitAll`; `JAVA-AUTHZ-001` severity `info` |
| `test_spring_analyzer.py:669` (role, first match wins) | route `meta["auth"]["state"] == "protected"`, no `JAVA-AUTHZ-001` (today emits `low`) |
| `test_spring_analyzer.py:960, 982, 1004` (PermitAll / DenyAll) | no `JAVA-AUTHZ-001` |
| `test_spring_vuln_checks.py:60, 79, 98` | covered by Task 14 tests; port re-runs them through `SpringEngineAnalyzer(tmp).analyze()` |
| `test_entry_points.py:15-143` | `analyze().entry_points` kinds and details unchanged |

  The remaining old tests (CORS, validation findings, version, CSRF, actuator, XML, deserialization, sinks, mass assignment, pageable, cookies, redirect, SQL, sink correlation in entry points) are ported by the plans that add their replacement rules (plans 3-5); list them in the port file's module docstring with the owning plan.

- [ ] **Step 1: Write the failing tests**

`tests/test_java_engine_analyzers.py`:

```python
from pathlib import Path
from core.registry import all_registered
from languages.java.engine_analyzers import SpringEngineAnalyzer, WebFluxEngineAnalyzer
from checks.javaengine import project

FIXTURE = Path(__file__).parent / "fixtures" / "java" / "boot3_app"

def test_not_registered_yet():
    assert ("java", "spring") in all_registered()          # the old analyzer
    from core.registry import get_analyzer
    assert get_analyzer("java", "spring").__name__ == "SpringAnalyzer"

def test_fixture_app_end_to_end():
    project.clear_cache()
    result = SpringEngineAnalyzer(FIXTURE).analyze()
    assert result.framework == "spring" and result.api_surface is True
    assert {r.meta["auth"]["state"] for r in result.routes} >= {"protected", "public", "unknown"}
    assert any(e.kind == "KafkaListener" for e in result.entry_points)
    assert any("syntax errors" in n for n in result.notes)
    assert all(f.check_id.startswith("JAVA-") for f in result.findings)

def test_webflux_analyzer_gets_only_webflux_routes(tmp_path):
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency></dependencies></project>")
    src = tmp_path / "src/main/java/com/x"; src.mkdir(parents=True)
    (src / "R.java").write_text('package com.x; @RestController class R { @GetMapping("/r") Mono<String> r() { return null; } }')
    project.clear_cache()
    assert [r.path for r in WebFluxEngineAnalyzer(tmp_path).find_routes()] == ["/r"]
    assert SpringEngineAnalyzer(tmp_path).find_routes() == []

def test_failing_rule_module_becomes_a_note(tmp_path, monkeypatch):
    from checks.javaengine import rules_auth
    (tmp_path / "A.java").write_text('@RestController class A { @GetMapping("/a") String a() { return ""; } }')
    project.clear_cache()
    monkeypatch.setattr(rules_auth, "check", lambda *a: 1 / 0)
    result = SpringEngineAnalyzer(tmp_path).analyze()
    assert any("rules_auth failed (ZeroDivisionError" in n for n in result.notes)

def test_missing_grammar_is_reported(tmp_path, monkeypatch):
    from checks.javaengine import ts
    (tmp_path / "A.java").write_text("class A {}")
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    project.clear_cache()
    result = SpringEngineAnalyzer(tmp_path).analyze()
    assert result.routes == [] and result.degraded and any("Java not analyzed" in n for n in result.notes)
```

`tests/test_java_spring_port.py`: one test per row of the port table, copying each old test's source strings and replacing the analyzer and ids as the table says.

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_engine_analyzers.py tests/test_java_spring_port.py -v`
Expected: FAIL (module not found).

- [ ] **Step 3: Build the fixture app and implement `engine_analyzers.py`**

- [ ] **Step 4: Run the new tests, then the whole suite**

Run: `python -m pytest tests/test_java_engine_analyzers.py tests/test_java_spring_port.py -v` then `python -m pytest -q`
Expected: PASS; the old Spring tests still pass unchanged (the old analyzer is still the registered one).

- [ ] **Step 5: Check the README coverage table and the inventory leak guard**

Run: `python -m pytest tests/test_owasp_readme.py tests/test_owasp_all_rules.py -v`
Expected: the `java` row now also counts `JAVA-AUTHZ-001/003/005/008` (attributed through `languages/java/engine_analyzers.py`); regenerate the README table from `owasp_inventory.coverage_rows(RULES)` if the test shows a diff, and confirm the `java` row does not gain any `JC-*` or `SECRET-*` id.

- [ ] **Step 6: Commit**

```bash
git add languages/java/engine_analyzers.py tests/fixtures/java tests/test_java_engine_analyzers.py tests/test_java_spring_port.py README.md
git commit -m "Java engine: unregistered spring/webflux analyzers with ported route, auth and entry-point tests"
```
