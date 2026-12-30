# Java JAX-RS, Servlet and Fallback Implementation Plan (Plan 2 of 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the remaining false-"protected" paths in module and Boot-default handling, then add routes and effective auth for JAX-RS (including Quarkus) and servlets (`web.xml` and annotations), never-denies analysis of guards, and the generic fallback with parse findings.

**Architecture:** Build-file facts (`project.py`) and deployment units (`units.py`) decide which security configuration applies to a route. `guards.py` classifies filters, interceptors, JAX-RS filters and authorization checks as `never_denies | may_deny | unknown`; `auth.py` dispatches to one resolver per stack (Spring, JAX-RS, servlet) and takes the least protected verdict over every deployment unit that serves the route. New route modules feed the same `rules_auth.check`; new analyzers stay **unregistered** until plan 4.

**Tech Stack:** Python 3.10+, `tree-sitter-java==0.23.5`, stdlib `xml.etree.ElementTree` / `xml.parsers.expat`. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-17-java-design.md`, sections "Routes", "Auth", "Entry points", "Detection", "Rule catalog". Plan 1: `docs/superpowers/plans/2026-11-17-java-foundation.md`.

**Later plans:** Plan 3 taint and templates; Plan 4 object/config/resource/logging rules and the switch-over (registration); Plan 5 SCA, coverage test, READMEs, acceptance.

## Global Constraints

- A false "safe" is the worst outcome. Unknown is state `unknown` (`confidence="REVIEW"`), never `protected`, `public` or no finding. Nothing is silently skipped: a fact that cannot be read produces a note or a reason.
- Public repo: no client, engagement, target app, local path or person named anywhere. Fixtures are synthetic (`com.example`). Prose and comments use `--`, never em-dashes.
- Do not touch `checks/dnl/`, `languages/dotnet*`, `checks/crypto.py`, `checks/java_crypto_ast.py`, `languages/java/spring_analyzer.py`, `languages/java/__init__.py` or `languages/java/detector.py` (detection switches over in plan 4).
- `checks/javaengine/` imports nothing from `checks/` outside itself. `languages/java/` must not import the crypto scanner.
- Rule ids are quoted literals, created only through `checks.javaengine.findings.java_finding`; the `RULES` row lands in the task that first emits the id (`test_no_stale_non_dnl_mapping`).
- New analyzers are **not** decorated with `@register`.
- No JDK, no network, no running build files. Linux and Windows; POSIX relative paths in models and findings.
- Existing public signatures stay compatible (new parameters are optional keywords, new dataclass fields have defaults).
- Output is deterministic: never iterate a `set` to produce routes, findings, notes or reasons.
- Every finding that depends on parsing carries a file and a 1-based line.
- Tests use `tests/javaengine_util.py` (`write_tree(root, files)`, `fresh_model(root)`), run with the repo venv (`../../../.venv/Scripts/python -m pytest` from this worktree on Windows), targeted files only, in the foreground, no background jobs. Every task runs `tests/test_java_*.py tests/test_owasp_all_rules.py tests/test_owasp_readme.py tests/test_owasp_inventory_packages.py` before its commit; the controller runs the full suite at the end.
- When a new row changes the README coverage table, regenerate it with `owasp_inventory.coverage_rows(RULES)`; never edit it by hand.
- Commit on the current worktree branch only; no push, merge (including merging `main` in) or PR. Commit messages end with a `Co-Authored-By` trailer naming the model that wrote the commit.

## Review Focus

1. A shared controllers library served by an app whose chain says `permitAll`, where the library itself has the security starter: the route must not read "Boot default" (Task 2, `test_library_route_uses_the_deploying_apps_chain`).
2. A Spring Boot jar with a leftover `web.xml` that "protects" `/admin/*`: embedded containers ignore `web.xml`, so it must not protect anything (Task 8, `test_boot_jar_ignores_web_xml`).
3. Two `security-constraint`s for the same pattern, one with no `auth-constraint`: the servlet spec then permits everyone, so the route must not read protected (Task 8, `test_constraint_without_auth_constraint_wins`).
4. A filter that looks like authentication, but whose `catch` continues the chain (Task 5, `test_catch_that_continues_is_never_denies`).
5. `@RolesAllowed` on an interface method implemented by a JAX-RS resource class that carries its own JAX-RS annotations: annotation inheritance is all-or-nothing for JAX-RS annotations, and security annotations are not inherited from interfaces (Task 9 and Task 11 tests).

## File Structure

| File | Responsibility |
|---|---|
| `checks/javaengine/project.py` (modify) | build-file facts: scopes, parents, Gradle blocks and build roots, exact project paths |
| `checks/javaengine/units.py` (new) | dependency closure and the deployment units serving a module |
| `checks/javaengine/security_spring.py` (modify) | views per unit, Boot-default preconditions, XML security signal |
| `checks/javaengine/guards.py` (new) | never-denies analysis and guard classification |
| `checks/javaengine/webxml.py` (new) | `web.xml` parsing only |
| `checks/javaengine/routes_servlet.py` (new) | servlet routes, filter registrations |
| `checks/javaengine/auth_servlet.py` (new) | container constraints, `@ServletSecurity`, filters |
| `checks/javaengine/routes_jaxrs.py` (new) | JAX-RS routes and application/provider registrations |
| `checks/javaengine/auth_jaxrs.py` (new) | JAX-RS enforcement, Quarkus permissions, request filters |
| `checks/javaengine/frameworks.py` (new) | framework detection per module |
| `checks/javaengine/rules_coverage.py` (new) | `JAVA-FW-001`, `JAVA-PARSE-001` |
| `checks/javaengine/auth.py`, `rules_auth.py` (modify) | dispatch, unit combination, `JAVA-AUTHZ-002/007` |
| `languages/java/engine_analyzers.py` (modify) | `jaxrs`, `servlet`, `java` analyzers (unregistered) |

---

### Task 1: Build-file dependency truth (parked gaps 1 and 2)

**Files:**
- Modify: `checks/javaengine/project.py`
- Test: `tests/test_java_project.py` (append)

**Interfaces:**
- Produces on `Module` (all defaulted):
  - `dependencies` -- unchanged shape, now **only** non-test dependencies the module declares itself.
  - `inherited_dependencies: list[tuple[str, str, str | None]]` -- from its build parents.
  - `uncertain_dependencies: list[tuple[str, str, str | None]]` -- declared where we cannot tell whether they apply.
  - `project_deps: list[str]` -- in-repo module **dirs** relative to the scan root (resolved, exact).
  - `unresolved_project_deps: list[str]` -- project references as written that match no module.
  - `group_id: str | None`, `packaging: str | None` (`"war"`/`"jar"`/`None`; Gradle `war` plugin gives `"war"`).
  - property `effective_dependencies` = `dependencies + inherited_dependencies`, in that order.
- `has_artifact` and `has_dependency` use `effective_dependencies`.

Rules:
- **Maven:** skip `<scope>test</scope>`. `<profiles>` dependencies are uncertain. A parent is inherited only through `<parent>`: the POM at `<relativePath>` (default `../pom.xml`; an empty `<relativePath/>` means none; a directory means its `pom.xml`) whose `artifactId` equals the declared one, followed transitively and cycle-safe. Directory nesting or `<modules>` alone inherits nothing. `group_id` is the POM's own, else its `<parent>`'s.
- **Gradle blocks** (balanced braces after comment stripping, string-aware):
  - A `dependencies {}` at the top level of a build file belongs to that module.
  - Inside `allprojects {}` it belongs to that module and to every module below it in the same build. Inside `subprojects {}` it belongs only to the modules below it. Inside `project(':x') {}` it belongs to module `x`.
  - Inside any other enclosing block (`if`, `configure(...)`, `subprojects.findAll { }`, `afterEvaluate`, ...) it is uncertain, for the declaring module and every module below it.
  - `buildscript {}` and `plugins {}` are ignored.
- **Gradle configurations:** entries whose configuration name starts with `test` or `androidTest`, ends with `TestImplementation`, `TestRuntimeOnly` or `TestCompileOnly`, or equals `classpath` are dropped. Map notation follows the same rule.
- **Gradle project references** (dependency entries only, never a `project(':x') {` block head): `project(':a:b')`, `project(path: ':a:b')`, `project(path = ":a:b")`, and type-safe `projects.a.bC` (each segment compared with the module directory segment after both are converted from kebab/snake case to camelCase).
- **Gradle build root:** a project path is resolved from the directory of the nearest enclosing `settings.gradle(.kts)`, or from the scan root if there is none. `settings.gradle` files in subdirectories are read for `include` too. Literal remaps `project(':x').projectDir = file('d')` and `= new File(settingsDir, 'd')` are honoured. Matching uses the whole path: no last-segment match. A test-only project reference is dropped.

- [ ] **Step 1: Write the failing tests**

```python
def _mods(root):
    return {m.dir: m for m in fresh_model(root).modules}

SEC = "org.springframework.boot:spring-boot-starter-security:3.2.0"

def _arts(deps):
    return [d[1] for d in deps]

def test_test_scoped_dependencies_are_dropped(tmp_path):
    write_tree(tmp_path, {
        "m/pom.xml": "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
                     "<scope>test</scope></dependency></dependencies></project>",
        "g/build.gradle": f"dependencies {{ testImplementation '{SEC}'\n classpath 'g:c:1'\n"
                          f" integrationTestImplementation 'g:i:1'\n implementation 'g:ok:1' }}"})
    mods = _mods(tmp_path)
    assert mods["m"].dependencies == [] and _arts(mods["g"].dependencies) == ["ok"]

def test_maven_inherits_only_through_parent(tmp_path):
    root = ("<project><groupId>com.example</groupId><artifactId>root</artifactId><modules><module>linked</module>"
            "<module>unlinked</module></modules><dependencies><dependency><groupId>g</groupId>"
            "<artifactId>a</artifactId></dependency></dependencies></project>")
    write_tree(tmp_path, {
        "pom.xml": root,
        "linked/pom.xml": "<project><parent><groupId>com.example</groupId><artifactId>root</artifactId></parent>"
                          "<artifactId>linked</artifactId></project>",
        "unlinked/pom.xml": "<project><artifactId>unlinked</artifactId></project>"})
    mods = _mods(tmp_path)
    assert _arts(mods["linked"].inherited_dependencies) == ["a"] and mods["linked"].group_id == "com.example"
    assert mods["unlinked"].inherited_dependencies == []

def test_gradle_block_ownership(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'lib'",
        "build.gradle": "dependencies { implementation 'g:rootonly:1' }\n"
                        "allprojects { dependencies { implementation 'g:all:1' } }\n"
                        "subprojects { dependencies { implementation 'g:sub:1' } }\n"
                        "project(':lib') { dependencies { implementation 'g:lib:1' } }\n"
                        "configure(subprojects.findAll { it.name == 'app' }) { dependencies { implementation 'g:maybe:1' } }",
        "app/build.gradle": "", "lib/build.gradle": ""})
    mods = _mods(tmp_path)
    assert _arts(mods[""].dependencies) == ["rootonly", "all"]
    assert mods[""].project_deps == []                        # a block head is not a dependency
    assert _arts(mods["app"].inherited_dependencies) == ["all", "sub"]
    assert _arts(mods["lib"].effective_dependencies) == ["lib", "all", "sub"]
    assert "maybe" in _arts(mods["app"].uncertain_dependencies)

def test_gradle_project_paths_are_exact_and_relative_to_the_build_root(tmp_path):
    write_tree(tmp_path, {
        "backend/settings.gradle": "include 'app', 'common:util', 'other:util', 'mapped'\n"
                                   "project(':mapped').projectDir = file('libs/mapped-dir')",
        "backend/app/build.gradle": "dependencies { implementation project(':common:util')\n"
                                    " implementation project(path: ':mapped')\n api(projects.other.util)\n"
                                    " implementation project(':gone')\n testImplementation project(':other') }",
        "backend/common/util/build.gradle": "", "backend/other/util/build.gradle": "",
        "backend/libs/mapped-dir/build.gradle": ""})
    app = _mods(tmp_path)["backend/app"]
    assert app.project_deps == ["backend/common/util", "backend/libs/mapped-dir", "backend/other/util"]
    assert app.unresolved_project_deps == [":gone"]

def test_type_safe_accessor_matches_kebab_directories(tmp_path):
    write_tree(tmp_path, {"settings.gradle.kts": 'include("app", "order-service")',
                          "app/build.gradle.kts": "dependencies { implementation(projects.orderService) }",
                          "order-service/build.gradle.kts": "plugins { war }"})
    mods = _mods(tmp_path)
    assert mods["app"].project_deps == ["order-service"] and mods["order-service"].packaging == "war"
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_java_project.py -v`
Expected: the five new tests FAIL (missing fields, inherited or test dependencies present).

- [ ] **Step 3: Implement the rules in `project.py`.** Use one small brace-aware block scanner that yields `(enclosing block heads, body)` for each `dependencies` block. Do not add more file-wide regexes. Note: `_ancestors` in `security_spring.py` keeps working until Task 2 replaces it.

- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS. A Plan 1 test that relied on directory-only inheritance may change only to add the missing `<parent>`, with a comment saying why.

- [ ] **Step 5: Commit** -- `Java engine: build-file dependencies by scope, real parents and exact Gradle project paths`

---

### Task 2: Deployment units

**Files:**
- Create: `checks/javaengine/units.py`
- Modify: `checks/javaengine/security_spring.py` (replace `_ancestors`, `_chain_of_modules` and `visible_dirs`; keep `scoped`), `checks/javaengine/auth.py`, `checks/javaengine/rules_auth.py`
- Test: `tests/test_java_units.py`

**Interfaces:**
- Produces (`units.py`):
  - `Closure(dirs: list[str], uncertain: list[tuple[str, str]])` -- the module dirs reachable from a module, itself first, and `(dir, reason)` for modules that **may** be reachable.
  - `closure(model, module_dir: str) -> Closure` (cached on `model.cache`). Edges: `project_deps`, and `effective_dependencies` whose artifactId equals another module's `artifact_id` **and** whose group equals its `group_id` (or the dependency group is empty, `${project.groupId}`, `${groupId}` or `${pom.groupId}`). If the target's group is unknown, or the dependency group is another `${...}`, the edge is uncertain. `uncertain_dependencies` edges are uncertain. An unresolved project reference makes every module outside the closure uncertain (reason names the reference). A module with no build file of its own also reaches the root module `""`.
  - `units_for(model, rel: str) -> list[str]` -- the module dirs that deploy the code at `rel`: among the modules whose closure contains its module (itself included), those with no dependants in that set (ignoring edges inside a module's own dependency cycle) plus those that are deployable on their own. Sorted; never empty.
  - `deployable(model, module_dir: str) -> bool` -- `packaging == "war"`, or a type with `@SpringBootApplication` or `@QuarkusMain` (meta-annotations included), or a `public static void main(String[])` method.
- Produces (`security_spring.py`): `views(model, sec, rel) -> list[tuple[str, SecurityModel]]`, one `(unit dir, view)` per unit. Each view covers the unit's closure. If an uncertain module declares a chain, an ignoring rule, `@Enable*MethodSecurity` or the starter, the view's `hidden_config` says `module <dir> may provide security configuration (<reason>)`, and its method-security flags that are not already on become unresolved.
- `scoped(model, sec, rel)` stays for callers that need one view: it returns the only unit's view when there is one, else a view over the module's own closure.
- `auth.resolve(model, sec, route)` resolves against every view and keeps the least protected verdict by `_RANK` (ties: first unit). With more than one unit, `route.meta["auth"]["units"]` lists `{"unit", "state", "source", "reason"}`, and the kept verdict's `source` (or `reason`, if `source` is empty) gets ` [deployed by <unit or 'root module'>]`. `ignored` is true if any unit ignores the route.
- `_starter` and `_external_config` use `effective_dependencies`. A `uncertain_dependencies` entry that is a security artifact is an external-config reason: `build dependency <g:a> is declared conditionally and may provide security`.
- `JAVA-AUTHZ-003` is emitted when the flag is off in any unit that deploys the annotated code (the description names the unit when there is more than one).

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth, units

CTL = 'package x; @RestController class C { @PostMapping("/admin") public void a() {} }'
STARTER = "implementation 'org.springframework.boot:spring-boot-starter-security:3.2.0'"
MAIN = "package %s; @SpringBootApplication class App { public static void main(String[] a) {} }"

def chain(pkg, tail):
    return (f"package {pkg}; class Sec {{ @Bean SecurityFilterChain c(HttpSecurity http) {{ "
            f"http.authorizeHttpRequests(a -> a.anyRequest().{tail}()); return http.build(); }} }}")

def auth_of(root):
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return rs[0].meta["auth"], fs

def test_library_route_uses_the_deploying_apps_chain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'web'",
        "app/build.gradle": "dependencies { implementation project(':web') }",
        "web/build.gradle": f"dependencies {{ {STARTER} }}",
        "web/src/main/java/x/C.java": CTL,
        "app/src/main/java/y/Sec.java": chain("y", "permitAll")})
    auth, fs = auth_of(tmp_path)
    assert auth["state"] == "public" and "Sec.java" in auth["source"]
    assert [f.severity for f in fs if f.check_id == "JAVA-AUTHZ-001"] == ["info"]

def test_least_protected_unit_decides(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'a', 'b', 'web'",
        "a/build.gradle": f"dependencies {{ implementation project(':web')\n {STARTER} }}",
        "b/build.gradle": "dependencies { implementation project(':web') }",
        "web/build.gradle": "", "web/src/main/java/x/C.java": CTL,
        "a/src/main/java/a/App.java": MAIN % "a", "b/src/main/java/b/App.java": MAIN % "b"})
    auth, fs = auth_of(tmp_path)
    assert auth["state"] == "unprotected" and "[deployed by b]" in auth["reason"]
    assert [u["unit"] for u in auth["units"]] == ["a", "b"]

def test_gradle_root_starter_is_not_inherited(tmp_path):
    write_tree(tmp_path, {"settings.gradle": "include 'app'", "build.gradle": f"dependencies {{ {STARTER} }}",
                          "app/build.gradle": "", "app/src/main/java/x/C.java": CTL})
    assert auth_of(tmp_path)[0]["state"] == "unprotected"

def test_same_named_module_does_not_leak_its_chain(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'common:util', 'other:util'",
        "app/build.gradle": "dependencies { implementation project(':common:util') }",
        "common/util/build.gradle": "", "other/util/build.gradle": f"dependencies {{ {STARTER} }}",
        "app/src/main/java/x/C.java": CTL, "other/util/src/main/java/o/Sec.java": chain("o", "authenticated")})
    assert auth_of(tmp_path)[0]["state"] == "unprotected"

def test_unresolved_project_reference_is_unknown_when_a_chain_could_apply(tmp_path):
    write_tree(tmp_path, {
        "settings.gradle": "include 'app', 'sec'",
        "app/build.gradle": f"dependencies {{ implementation project(':gone')\n {STARTER} }}",
        "sec/build.gradle": "", "app/src/main/java/x/C.java": CTL,
        "sec/src/main/java/s/Sec.java": chain("s", "permitAll")})
    auth, _ = auth_of(tmp_path)
    assert auth["state"] == "unknown" and ":gone" in auth["reason"]

def test_same_artifact_id_in_another_group_is_not_an_edge(tmp_path):
    pom = "<project><groupId>%s</groupId><artifactId>%s</artifactId><dependencies>%s</dependencies></project>"
    dep = "<dependency><groupId>org.other</groupId><artifactId>common</artifactId></dependency>"
    write_tree(tmp_path, {"app/pom.xml": pom % ("com.example", "app", dep),
                          "common/pom.xml": pom % ("com.example", "common", "")})
    assert units.closure(fresh_model(tmp_path), "app").dirs == ["app"]

def test_dependency_cycle_terminates_with_a_unit(tmp_path):
    write_tree(tmp_path, {"settings.gradle": "include 'a', 'b'",
                          "a/build.gradle": "dependencies { implementation project(':b') }",
                          "b/build.gradle": "dependencies { implementation project(':a') }",
                          "a/src/main/java/x/C.java": CTL})
    assert units.units_for(fresh_model(tmp_path), "a/src/main/java/x/C.java") == ["a", "b"]
```

(In a cycle no module is free of dependants, so every module in the set is a unit.)

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_units.py -v`; expected: FAIL (no `units` module).

- [ ] **Step 3: Implement `units.py`, `views`, the combination in `auth.resolve`, and the per-unit `JAVA-AUTHZ-003`.** Remove `_ancestors`, `_chain_of_modules` and `visible_dirs`.

- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.

- [ ] **Step 5: Commit** -- `Java engine: resolve auth per deployment unit instead of per source module`

---

### Task 3: When the Spring Boot default really applies

**Files:**
- Modify: `checks/javaengine/security_spring.py`, `checks/javaengine/auth.py`
- Test: `tests/test_java_boot_default.py`

**Interfaces:**
- Produces: `SecurityModel.starter` / `ModuleSignals.starter` is true only if the unit can have the Boot default chain: `spring-boot-starter-security` in `effective_dependencies`, or `spring-security-config` together with `@EnableWebSecurity` or `@EnableWebFluxSecurity` in the same view. A bare `spring-security-config` is an external-config reason: `spring-security-config is a dependency but no security configuration was found`.
- Produces: `SecurityModel.default_off: dict[str, str]` (also on `ModuleSignals`), keyed `"servlet"` and `"reactive"` because the two auto-configurations are separate. A value holds the reason and location when a production setting turns that stack's default chain off. `auth._url_one` then returns `unprotected` with that reason when there is no chain for the route's stack. Sources:
  - `exclude`/`excludeName` on `@SpringBootApplication`/`@EnableAutoConfiguration` (class literals or strings), and `spring.autoconfigure.exclude` (`Config.get_list`). The class names are `SecurityAutoConfiguration`, `ServletWebSecurityAutoConfiguration` and `SpringBootWebSecurityAutoConfiguration` for servlet routes, and `ReactiveSecurityAutoConfiguration` for WebFlux routes.
  - An exclude value that cannot be resolved is an external-config reason (unknown), never ignored.
- Produces: an external-config reason for each XML file under a source root's sibling `resources` directory, `src/main/webapp` or the module dir that uses the namespace `http://www.springframework.org/schema/security` (any prefix): `Spring Security XML configuration in <path>:<line> is not modelled`. This reason makes the route **unknown even if Java chains exist**, so it goes into `hidden_config`. An XML file that cannot be parsed but contains that namespace string is treated the same way.
- Extend `_SECURITY_TOKENS` with `EnableWebFluxSecurity`, `DefaultSecurityFilterChain`, `SpringBootApplication` and `EnableAutoConfiguration`.

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth

CTL = 'package x; @RestController class C { @PostMapping("/admin") public void a() {} }'
BOOT, CFG = "org.springframework.boot:spring-boot-starter-security", "org.springframework.security:spring-security-config"

def pom(*deps):
    body = "".join("<dependency><groupId>{}</groupId><artifactId>{}</artifactId></dependency>".format(*d.split(":"))
                   for d in deps)
    return f"<project><dependencies>{body}</dependencies></project>"

def auth(root, dep, files):
    write_tree(root, {"pom.xml": pom(dep), "src/main/java/x/C.java": CTL, **files})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    return rs[0].meta["auth"]

def test_starter_gives_the_default_and_bare_config_does_not(tmp_path):
    assert auth(tmp_path / "a", BOOT, {})["state"] == "protected"
    assert auth(tmp_path / "b", CFG, {})["state"] == "unknown"
    assert auth(tmp_path / "c", CFG, {"src/main/java/x/S.java": "package x; @EnableWebSecurity class S {}"})["state"] == "protected"

@pytest.mark.parametrize("files", [
    {"src/main/java/x/App.java": "package x; @SpringBootApplication(exclude = SecurityAutoConfiguration.class) class App {}"},
    {"src/main/java/x/App.java": 'package x; @EnableAutoConfiguration(excludeName = {"o.s.SecurityAutoConfiguration"}) class App {}'},
    {"src/main/resources/application.yml": "spring:\n  autoconfigure:\n    exclude:\n      - o.s.SecurityAutoConfiguration\n"},
])
def test_excluded_auto_configuration_is_unprotected(tmp_path, files):
    got = auth(tmp_path, BOOT, files)
    assert got["state"] == "unprotected" and "SecurityAutoConfiguration" in got["reason"]

def test_unresolvable_exclude_is_unknown(tmp_path):
    got = auth(tmp_path, BOOT, {"src/main/java/x/App.java":
                                "package x; @SpringBootApplication(excludeName = ext.Names.ALL) class App {}"})
    assert got["state"] == "unknown"

def test_dev_profile_exclude_does_not_count(tmp_path):
    got = auth(tmp_path, BOOT, {"src/main/resources/application-dev.properties":
                                "spring.autoconfigure.exclude=o.s.SecurityAutoConfiguration\n"})
    assert got["state"] == "protected"

@pytest.mark.parametrize("xml", [
    '<beans xmlns:s="http://www.springframework.org/schema/security"><s:http security="none" pattern="/**"/></beans>',
    '<beans xmlns:s="http://www.springframework.org/schema/security"><broken',
])
def test_xml_security_is_unknown_even_beside_a_java_chain(tmp_path, xml):
    got = auth(tmp_path, BOOT, {
        "src/main/resources/security.xml": xml,
        "src/main/java/x/S.java": "package x; class S { @Bean SecurityFilterChain c(HttpSecurity http) { "
                                  "http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); return http.build(); } }"})
    assert got["state"] == "unknown" and "security.xml" in got["reason"]
```

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_boot_default.py -v`.
- [ ] **Step 3: Implement.** Read XML files as text first and parse only those containing the namespace string. `project.py` may expose the walked file list as `ProjectModel.all_files: list[str]`, with test and resource-fixture paths still included; callers filter them.
- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: Boot default security only when it really applies; XML security and exclusions`

---

### Task 4: IR, name and config carry-overs

**Files:**
- Modify: `checks/javaengine/ir.py`, `frontend.py`, `names.py`, `config.py`, `routes_spring.py` (composed-mapping paths only)
- Test: `tests/test_java_carryovers.py`

**Interfaces:**
- `lower_expr(node, src, ctx)` requires `ctx` (the annotation path passes the type's context), so an anonymous class is never dropped.
- `Field.partial: bool = False`, set by overlap with an error region. `Index.string_values` returns `None` for a partial field.
- C-style dimensions are part of the type text: `String a[]` gives `String[]` (parameters, fields, locals).
- Annotation elements are lowered as `Method`s with `body=None` and `synthetic="element"`. Their annotations are kept, and `Method.default: dict | None = None` holds the lowered default. Handler, route, entry-point and self-invocation code skip synthetic methods.
- `Index.resolve_call`: for an unqualified or `super.` call, candidates come from the nearest type in the chain that has a method with a body. Interface declarations are used only when no body exists.
- `Config.get_list(key)` returns `[]`-free results for a block list of mappings: one `ConfigValue` per item, whose `value` is the item's first scalar. It still returns `None` only when the key is absent.
- Composed Spring mappings: a use-site element counts as the path when that element carries `@AliasFor` for the mapping's `value` or `path`. A use-site `value` without `@AliasFor` is ignored and the meta-annotation's path applies. A use-site `path` without `@AliasFor` is a convention-based override that depends on the Spring version, so the route is `path_unresolved`. If the composed annotation type is in the repo but that element is missing or partial, the route is `path_unresolved`. This replaces the Plan 1 ruling.
- The `ir.py` module docstring states that a lambda expression and its synthetic method share body dicts, so a walker visits one or the other.

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring
from checks.javaengine.frontend import lower_file

def test_dimensions_elements_and_field_partial():
    f = lower_file("A.java", 'class A { String a[]; void f(int b[]) { char c[] = null; } }')
    t = f.types[0]
    m = next(x for x in t.methods if x.name == "f")
    assert (t.fields[0].type, m.params[0].type, m.body[0]["type"]) == ("String[]", "int[]", "char[]")
    el = lower_file("B.java", '@interface B { @AliasFor(annotation = GetMapping.class) String[] path() default {"/d"}; }').types[0].methods[0]
    assert el.synthetic == "element" and el.annotations[0].name == "AliasFor" and el.default["k"] == "array"
    broken = lower_file("C.java", 'class C {\n  static final String OK = "/ok";\n  static final String BAD = "/b" + ((;\n}\n')
    assert {x.name: x.partial for x in broken.types[0].fields}["OK"] is False
    assert all(x.partial for x in broken.types[0].fields if x.name == "BAD")

def test_annotation_anonymous_class_is_kept():
    f = lower_file("A.java", "class A { Runnable r = new Runnable() { public void run() {} }; }")
    assert f.types[0].inner and f.types[0].fields[0].init["anon"] == f.types[0].inner[0].qualified

def test_unqualified_call_prefers_the_nearest_body(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/A.java":
        "package x; interface I { void go(); } class Base implements I { public void go() {} } "
        "class Sub extends Base implements I { void h() { go(); super.go(); } }"})
    m = fresh_model(tmp_path)
    f = m.files[0]
    sub = next(t for t in f.types if t.name == "Sub")
    h = sub.methods[0]
    for s in h.body:
        assert [(t.name, x.name) for t, x in m.index.resolve_call(f, sub, h, s["e"])] == [("Base", "go")]

def test_get_list_of_mappings(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.yml": "rules:\n  - name: a\n    x: 1\n  - name: b\n"})
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    assert [v.value for v in c.get_list("rules")] == ["a", "b"] and c.get_list("none") is None

def test_composed_mapping_follows_alias_for(tmp_path):
    src = ('package x; @GetMapping("/meta") @interface Plain { String value() default ""; }\n'
           '@GetMapping @interface Aliased { @AliasFor(annotation = GetMapping.class, attribute = "path") String[] value() default {}; }\n'
           '@RestController class C { @Plain("/use") void a() {} @Aliased("/use") void b() {} }')
    write_tree(tmp_path, {"src/main/java/x/C.java": src})
    got = {r.handler_name: r.path for r in routes_spring.discover(fresh_model(tmp_path))}
    assert got == {"a": "/meta", "b": "/use"}
```

(If tree-sitter drops the broken `BAD` field completely, the `all(...)` assertion still holds; keep it.)

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_carryovers.py -v`.
- [ ] **Step 3: Implement.** Update only those Plan 1 tests whose expectation these rules change (the composed-mapping test), and cite this task in a comment.
- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: IR, name-resolution, config and composed-mapping carry-overs`

---

### Task 5: Never-denies analysis

**Files:**
- Create: `checks/javaengine/guards.py`
- Test: `tests/test_java_guards.py`

**Interfaces:**
- Produces:
  - `Guard(kind: str, name: str, qualified: str, method: str, file: str, line: int, verdict: str, auth_related: bool, populates_context: bool, reason: str)`. `verdict` is `never_denies | may_deny | unknown`.
  - `classify(model, f: FileIR, t: TypeDecl, kind: str) -> Guard | None` (`None` when neither the type nor an in-repo supertype declares the kind's method). If the method is missing but the type or a supertype overlaps an error region, the result is a `Guard` with verdict `unknown`, anchored at the type.
  - `check_method(model, f, t, m: Method, kind: str) -> tuple[str, str]` -- `(verdict, reason)` for one method. Task 6 uses it with `kind="boolean"` for SpEL bean checks.
  - `check_lambda(model, f, t, m, lam: dict, kind: str) -> tuple[str, str]` -- the same for a lambda expression.
  - `discover(model) -> list[Guard]` (cached, sorted by file and line) for every kind below.
- Kinds, by type (`extends`/`implements`, through in-repo supertypes), with the method and what counts as passing:

| kind | types | method(s) | passing |
|---|---|---|---|
| `servlet_filter` | `Filter`, `OncePerRequestFilter`, `GenericFilterBean`, `HttpFilter` | `doFilterInternal`, else `doFilter` | call `doFilter` on the `FilterChain` parameter |
| `web_filter` | `WebFilter` | `filter` | the returned value is, or is a chain built on, `<chain parameter>.filter(...)` |
| `interceptor` | `HandlerInterceptor`, `AsyncHandlerInterceptor`, `HandlerInterceptorAdapter` | `preHandle` | `return true` |
| `jaxrs_filter` | `ContainerRequestFilter` | `filter` | normal completion without `abortWith` |
| `authorization_manager` | `AuthorizationManager`, `ReactiveAuthorizationManager` | `authorize`, else `check` | returns `new AuthorizationDecision(true)` (or `Mono.just` of it) |
| `voter` | `AccessDecisionVoter` | `vote` | returns `ACCESS_GRANTED` or `1` |
| `permission_evaluator` | `PermissionEvaluator` | both `hasPermission` overloads (the least strict decides) | `return true` |
| `boolean` | -- | given method | `return true` |

- Flow rules (path-insensitive in conditions: both branches are possible unless the condition is a `true`/`false` literal):
  - **may_deny**: at least one path can end without passing -- it returns without passing, throws, or calls `sendError`, `setStatus`/`setStatusCode` with 401/403 (literal or a constant ending in `UNAUTHORIZED`/`FORBIDDEN`), `abortWith`, or `Mono.error`.
  - **never_denies**: every path passes, and nothing on it can throw a denial. Every other call is on the harmless list, resolves in the repo to a method that cannot throw (checked recursively to depth 3, cycle means unknown), or sits in a `try` whose `catch` covers `Exception`, `RuntimeException` or `Throwable` and itself ends in passing.
  - **unknown**: everything else. That includes a `partial` method, an `unknown` node, a missing body, an unresolved call that is not harmless, and loops or `switch`/labels whose exit cannot be decided.
  - A `throw` inside a `try` whose catch passes does not deny. A `finally` that returns or passes overrides the `try` result. Code after a pass call still runs, but cannot undo it.
- `isAuthenticated()` on an `Authentication` proves nothing, because Spring's anonymous token returns `true`. For the kinds `authorization_manager`, `voter`, `permission_evaluator` and `boolean`, a method whose only possible denial depends on `isAuthenticated()` is `unknown`, not `may_deny`.
- `HARMLESS`: logging calls (receiver name `log`/`logger`, case-insensitive), the request readers (`getHeader`, `getParameter`, `getRequestURI`, `getMethod`, `getCookies`, `getAttribute`, `setAttribute`, `getSession`, ...), the `String`/`Objects`/`Optional` readers that do not throw on a null-safe receiver, `System.currentTimeMillis`/`nanoTime`, and `MDC.*`. Nothing named like `validate`, `verify`, `check`, `parse`, `require*` or `authenticate` is ever harmless.
- `auth_related`: the type name or one of its identifiers or string literals matches `(?i)auth|token|jwt|login|session|principal|permission|role|credential|api[-_]?key|secur`. `populates_context`: it calls `setAuthentication`, `setContext`, `setSecurityContext`, or `withAuthentication`/`withSecurityContext` on a context holder.

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import guards

def guard(root, body, *, head="class AuthFilter extends OncePerRequestFilter",
          sig="protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)", extra=""):
    write_tree(root, {"src/main/java/x/G.java": f"package x;\n{head} {{\n {sig} {{ {body} }}\n {extra} }}"})
    return guards.discover(fresh_model(root))[0]

@pytest.mark.parametrize("body,want", [
    ("chain.doFilter(req, res);", "never_denies"),
    ('if (req.getHeader("Authorization") == null) { log.warn("none"); } chain.doFilter(req, res);', "never_denies"),
    ('if (req.getHeader("Authorization") == null) { res.sendError(401); return; } chain.doFilter(req, res);', "may_deny"),
    ('if (req.getHeader("X") == null) return; chain.doFilter(req, res);', "may_deny"),
    ('if (bad) throw new IllegalStateException(); chain.doFilter(req, res);', "may_deny"),
    ("jwt.verify(req); chain.doFilter(req, res);", "unknown"),
    ("helper(); chain.doFilter(req, res);", "never_denies"),
    ("strict(); chain.doFilter(req, res);", "unknown"),
    ("loop(); chain.doFilter(req, res);", "unknown"),
])
def test_filter_paths(tmp_path, body, want):
    g = guard(tmp_path, body, extra="void helper() { int x = 1; } void strict() { if (x) throw new RuntimeException(); } void loop() { loop(); }")
    assert g.verdict == want, g.reason

def test_catch_that_continues_is_never_denies(tmp_path):
    g = guard(tmp_path, "try { jwt.verify(req); } catch (Exception e) { log.warn(e); } chain.doFilter(req, res);")
    assert g.verdict == "never_denies" and g.auth_related and not g.populates_context

def test_narrow_or_rethrowing_catch_is_not_proof(tmp_path):
    assert guard(tmp_path / "a", "try { jwt.verify(req); } catch (IOException e) { } chain.doFilter(req, res);").verdict == "unknown"
    assert guard(tmp_path / "b", "try { jwt.verify(req); } catch (Exception e) { throw e; } chain.doFilter(req, res);").verdict == "may_deny"

def test_context_population_is_recorded(tmp_path):
    g = guard(tmp_path, "SecurityContextHolder.getContext().setAuthentication(a); chain.doFilter(req, res);")
    assert g.populates_context

@pytest.mark.parametrize("head,sig,body,want", [
    ("class I implements HandlerInterceptor", "public boolean preHandle(HttpServletRequest a, HttpServletResponse b, Object h)", "return true;", "never_denies"),
    ("class I implements HandlerInterceptor", "public boolean preHandle(HttpServletRequest a, HttpServletResponse b, Object h)", "return user != null;", "may_deny"),
    ("class J implements ContainerRequestFilter", "public void filter(ContainerRequestContext c)", 'log.info("x");', "never_denies"),
    ("class J implements ContainerRequestFilter", "public void filter(ContainerRequestContext c)", "if (u == null) c.abortWith(r);", "may_deny"),
    ("class W implements WebFilter", "public Mono<Void> filter(ServerWebExchange e, WebFilterChain chain)", "return chain.filter(e).then();", "never_denies"),
    ("class W implements WebFilter", "public Mono<Void> filter(ServerWebExchange e, WebFilterChain chain)", "if (x) return Mono.error(y); return chain.filter(e);", "may_deny"),
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(true);", "never_denies"),
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(ok);", "may_deny"),
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(a.get().isAuthenticated());", "unknown"),
    ("class V implements AccessDecisionVoter<Object>", "public int vote(Authentication a, Object o, Collection<X> c)", "return ACCESS_GRANTED;", "never_denies"),
    ("class P implements PermissionEvaluator", "public boolean hasPermission(Authentication a, Object o, Object p)", "return false;", "may_deny"),
])
def test_other_kinds(tmp_path, head, sig, body, want):
    assert guard(tmp_path, body, head=head, sig=sig).verdict == want

def test_partial_method_is_unknown_and_abstract_base_is_found(tmp_path):
    assert guard(tmp_path / "a", "int q = ((( ;\n chain.doFilter(req, res);").verdict == "unknown"
    write_tree(tmp_path / "b", {"src/main/java/x/G.java":
        "package x; abstract class Base extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest a, "
        "HttpServletResponse b, FilterChain chain) { chain.doFilter(a, b); } } class LoginFilter extends Base { }"})
    got = {g.name: g.verdict for g in guards.discover(fresh_model(tmp_path / "b"))}
    assert got["LoginFilter"] == "never_denies"
```

(`return user != null;` and `new AuthorizationDecision(ok)` can be false, so they are `may_deny`. `return someCall();` is `may_deny` only when the call resolves to a method that can return something other than `true`; otherwise it is `unknown`. An abstract base class is not itself a guard. Its inherited method is checked for each concrete subclass.)

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_guards.py -v`.
- [ ] **Step 3: Implement `guards.py`** as one abstract interpreter over statement dicts. Each statement returns the set of exits `{"fall", "pass", "deny", "unknown"}`, plus whether passing already happened. Parameterise it by a small per-kind strategy object. Do not write one walker per kind.
- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: never-denies analysis for filters, interceptors and authorization checks`

---

### Task 6: Guards in the Spring resolver and JAVA-AUTHZ-002

**Files:**
- Modify: `checks/javaengine/guards.py` (registrations), `auth.py`, `rules_auth.py`, `security_spring.py` (lambda and bean `access(...)` managers), `core/owasp_web.py` (row `JAVA-AUTHZ-002` -> `("A01", "A01", "API5", "api_surface")`)
- Test: `tests/test_java_guard_rules.py`

**Interfaces:**
- Produces (`guards.py`): `Registration(guard: Guard, patterns: list[str] | None, excludes: list[str], resolved: bool, reason: str, module: str)` and `registrations(model) -> list[Registration]` (cached, ordered). `patterns=None` means every path.
  - A `Filter` or `WebFilter` bean (`@Component`, its stereotypes, or a `@Bean` method returning the type) covers every path, unless a `FilterRegistrationBean` for it sets `addUrlPatterns`/`setUrlPatterns`. `setEnabled(false)` unregisters it. `addFilterBefore`/`addFilterAfter`/`addFilterAt`/`addFilter` on a chain is recorded with `patterns=None` and `resolved=False`, unless that chain matches any request.
  - Interceptors come from `addInterceptors` (`addPathPatterns`, `excludePathPatterns`). Reuse the registration code in `entry_points.py` by moving it into `guards.py`, not by copying it.
  - A guard with no registration does not apply. An unresolvable pattern gives `resolved=False`.
- Produces: `guards.applying(model, route, unit_dirs: list[str], kinds: set[str]) -> list[tuple[Registration, bool]]`, where the bool says the match is certain. Patterns match against `security_path` with the Ant matcher. Servlet-style patterns (`/x/*`, `*.do`, `/`) use servlet semantics for filters.
- `auth._url_one`: with no chain, no starter and no external config, only applying guards that are `auth_related`, not `populates_context` and not `never_denies` make the route unknown. The reason is `<kind> <Name> (<file>:<line>) may enforce auth` plus the guard's reason. Otherwise the route is unprotected. The "not analyzed until plan 2" text goes away. This decision is per unit.
- SpEL bean checks (replaces the Plan 1 exception): a lone `@bean.method(...)` resolves the bean by its name (an explicit `@Component`/`@Service`/`@Bean` name, else the decapitalised type or method name). Every matching method with that name and argument count is checked with `kind="boolean"`:
  - all `may_deny` -> M protected
  - all `never_denies` -> M public, plus `JAVA-AUTHZ-002`
  - anything else, including no match -> M unknown
- `access(<manager>)`: a lambda, an in-repo type (`new X()`, or a parameter or field of that type) or a bean resolves through `guards`. `never_denies` gives verdict `access_permit`; `may_deny` gives `role`; otherwise `unknown`.
- `JAVA-AUTHZ-002`: one finding per guard (or bean method, or manager lambda) that is `never_denies`, is `auth_related` or used as an authorization check, does not populate the security context, and is registered or referenced. Severity `high`, no confidence, title `Authorization check never denies`. The description names the guard and how it is registered. An `auth_related` guard with verdict `unknown` gets no finding of its own (the route carries the REVIEW).

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth

CTL = 'package x; @RestController class C { @PostMapping("/admin/x") public void a() {} @GetMapping("/open") public void o() {} }'
REQ = "HttpServletRequest q, HttpServletResponse s"

def run(root, files):
    write_tree(root, {"src/main/java/x/C.java": CTL, **{f"src/main/java/x/{k}.java": "package x; " + v for k, v in files.items()}})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return {r.path: r.meta["auth"] for r in rs}, [f for f in fs if f.check_id == "JAVA-AUTHZ-002"]

INTERCEPTOR = "class AuthInterceptor implements HandlerInterceptor { public boolean preHandle(%s, Object h) { %s } }"
REG = "class W implements WebMvcConfigurer { public void addInterceptors(InterceptorRegistry r) { r.addInterceptor(new AuthInterceptor()).addPathPatterns(\"/admin/**\"); } }"

def test_denying_interceptor_makes_only_its_paths_unknown(tmp_path):
    auth, f2 = run(tmp_path, {"I": INTERCEPTOR % (REQ, "return q.getUserPrincipal() != null;"), "W": REG})
    assert auth["/admin/x"]["state"] == "unknown" and "AuthInterceptor" in auth["/admin/x"]["reason"]
    assert auth["/open"]["state"] == "unprotected" and f2 == []

def test_never_denying_interceptor_is_reported_and_protects_nothing(tmp_path):
    auth, f2 = run(tmp_path, {"I": INTERCEPTOR % (REQ, "return true;"), "W": REG})
    assert auth["/admin/x"]["state"] == "unprotected"
    assert [(f.severity, f.confidence) for f in f2] == [("high", None)] and "AuthInterceptor" in f2[0].description

def test_unregistered_disabled_and_unrelated_filters_do_not_count(tmp_path):
    body = "protected void doFilterInternal(HttpServletRequest a, HttpServletResponse b, FilterChain c) { if (x) return; c.doFilter(a, b); }"
    cases = {"a": {"F": "class AuthFilter extends OncePerRequestFilter { %s }" % body},
             "b": {"F": "@Component class AuthFilter extends OncePerRequestFilter { %s }" % body,
                   "R": "class R { @Bean FilterRegistrationBean<AuthFilter> r(AuthFilter f) { var b = new FilterRegistrationBean<>(f); b.setEnabled(false); return b; } }"},
             "c": {"F": "@Component class GzipFilter extends OncePerRequestFilter { %s }" % body}}
    for name, files in cases.items():
        assert run(tmp_path / name, files)[0]["/open"]["state"] == "unprotected", name

def test_context_populating_filter_is_not_a_finding(tmp_path):
    _, f2 = run(tmp_path, {"F": "@Component class JwtFilter extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest a, "
                                "HttpServletResponse b, FilterChain c) { SecurityContextHolder.getContext().setAuthentication(x); c.doFilter(a, b); } }"})
    assert f2 == []

def secured(root, expr, bean):
    write_tree(root, {
        "src/main/java/x/C.java": f'package x; @EnableMethodSecurity @RestController class C {{ @PreAuthorize("{expr}") @PostMapping("/p") public void a() {{}} }}',
        "src/main/java/x/B.java": "package x; " + bean})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return rs[0].meta["auth"]["state"], [f.check_id for f in fs]

def test_spel_bean_checks_are_analysed(tmp_path):
    bean = '@Component("authz") class B { boolean ok(Long id) { %s } }'
    assert secured(tmp_path / "a", "@authz.ok(#id)", bean % "return id != null;")[0] == "protected"
    state, ids = secured(tmp_path / "b", "@authz.ok(#id)", bean % "return true;")
    assert state == "public" and "JAVA-AUTHZ-002" in ids
    assert secured(tmp_path / "c", "@elsewhere.ok(#id)", bean % "return false;")[0] == "unknown"

def test_access_manager_lambda(tmp_path):
    chain = ("class S { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeHttpRequests(a -> "
             "a.anyRequest().access((auth, ctx) -> new AuthorizationDecision(%s))); return http.build(); } }")
    auth, f2 = run(tmp_path / "a", {"S": chain % "true"})
    assert auth["/open"]["state"] == "public" and len(f2) == 1
    auth, f2 = run(tmp_path / "b", {"S": chain % 'ctx.getRequest().isUserInRole("A")'})
    assert auth["/open"]["state"] == "protected" and f2 == []
    # Anonymous tokens are "authenticated": this manager proves nothing.
    auth, _ = run(tmp_path / "c", {"S": chain % "auth.get().isAuthenticated()"})
    assert auth["/open"]["state"] == "unknown"
```

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_guard_rules.py -v`.
- [ ] **Step 3: Implement.** Run the guard step inside its own failure guard, in the style of `rules_auth._failed`. If guard discovery fails, every route that would have consulted guards becomes unknown. Plan 1 tests that pin "single bean call stays protected" or the old filter reason change to the rules above, with a comment naming this task.
- [ ] **Step 4: Run the Global Constraints test set**; regenerate the README table. Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: guards decide custom-filter auth; JAVA-AUTHZ-002`

---

### Task 7: web.xml model and servlet routes

**Files:**
- Create: `checks/javaengine/webxml.py`, `checks/javaengine/routes_servlet.py`
- Test: `tests/test_java_routes_servlet.py`

**Interfaces:**
- Produces (`webxml.py`):
  - `ServletDef(name, cls, jsp_file, patterns, line)`, `FilterDef(name, cls, patterns, servlet_names, line)`
  - `Constraint(patterns, methods, omissions, roles, line)` -- `methods`/`omissions` are `list[str] | None`; `roles` is `None` with no `auth-constraint` and `[]` with an empty one.
  - `WebXml(path, module, servlets, filters, constraints, context_params: dict[str, str], metadata_complete, deny_uncovered, has_login_config, parsed, reason)`
  - `load(model) -> list[WebXml]`, cached: each `WEB-INF/web.xml` and each source `META-INF/web-fragment.xml` outside build output and test roots, namespace-agnostic, with the source line of each element. A malformed file gives `parsed=False` with a reason and a note. DTD or entity declarations are never expanded: such a file gives `parsed=False`.
- Produces (`routes_servlet.py`): `discover(model) -> list[Route]` (cached on `model.cache["routes_servlet"]`) and `servlet_stack(model, unit_dir: str) -> str`, which returns `"unclear"` for an `org.springframework.boot` dependency with war packaging, `"container"` for a unit without Boot that has war packaging or a `web.xml` (`web.xml` and annotations are processed), and `"embedded"` for everything else (a Boot jar ignores `web.xml`).
- Routes:
  - A servlet is a class that extends `HttpServlet` or `GenericServlet`, or implements `Servlet`, directly or through in-repo supertypes.
  - One route per URL pattern and per overridden `doGet`, `doPost`, `doPut`, `doDelete`, `doPatch`, `doHead` or `doOptions`. An overridden `service` gives one route with all five verbs. Handlers inherited from in-repo supertypes count, and the route points at the declaring method.
  - Patterns come from `@WebServlet` (`value`/`urlPatterns`, resolved constants), `web.xml` (by class name or servlet name), and `ServletRegistrationBean` (constructor arguments, `addUrlMappings`, `setUrlMappings`). An unresolvable pattern gives `<unresolved>` with `path_unresolved`.
  - `route.path` is the pattern as written, with `server.servlet.context-path` in front when it is set. `meta["security_path"]` is the pattern without it. `meta["kind"] = "servlet"`, `meta["api_surface"] = False`, `meta["handler"]` as in Plan 1, and `meta["partial"]` covers the method, the class header and any in-repo supertype that supplies the handler.
  - `meta["registration"]` lists where each mapping came from. `meta["registration_reason"]` is set when the mapping may not be active: an annotation under `metadata-complete`, or a Boot app with no `@ServletComponentScan`. The route is still listed.
  - A `web.xml` servlet whose class is not in the repo still gives a route (`handler_name` is the class's simple name, all five verbs, `meta["handler"] = (cls, None, None)`). Framework dispatchers are left out: `DispatcherServlet`, the Jersey and RESTEasy servlets, `FacesServlet`, the container's `DefaultServlet` and JSP servlet. A `jsp-file` servlet gives a route whose handler is the JSP path.

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_servlet, webxml

WEB = "src/main/webapp/WEB-INF/web.xml"
WAR = "<project><packaging>war</packaging></project>"
REQ = "(HttpServletRequest a, HttpServletResponse b)"

def routes(root, files):
    write_tree(root, {"pom.xml": WAR, **files})
    return routes_servlet.discover(fresh_model(root))

def test_annotation_verbs_constants_and_inherited_handlers(tmp_path):
    rs = routes(tmp_path, {"src/main/java/x/S.java":
        f'package x; abstract class Base extends HttpServlet {{\n protected void doGet{REQ} {{}} }}\n'
        f'@WebServlet(urlPatterns = {{S.P, "/b/*"}}) class S extends Base {{ static final String P = "/a";\n protected void doPost{REQ} {{}} }}\n'
        f'@WebServlet("/all") class All extends HttpServlet {{ protected void service{REQ} {{}} }}'})
    assert sorted((r.path, tuple(r.methods)) for r in rs) == [
        ("/a", ("GET",)), ("/a", ("POST",)), ("/all", ("GET", "POST", "PUT", "DELETE", "PATCH")),
        ("/b/*", ("GET",)), ("/b/*", ("POST",))]
    get = next(r for r in rs if r.path == "/a" and r.methods == ["GET"])
    assert (get.line, get.meta["handler"][0], get.meta["kind"], get.meta["api_surface"]) == (2, "x.Base", "servlet", False)

def test_web_xml_servlets_external_class_jsp_and_dispatcher(tmp_path):
    def s(n, body, p):
        return f"<servlet><servlet-name>{n}</servlet-name>{body}</servlet><servlet-mapping><servlet-name>{n}</servlet-name><url-pattern>{p}</url-pattern></servlet-mapping>"
    xml = ('<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">\n' + s("a", "<servlet-class>x.A</servlet-class>", "/a")
           + s("e", "<servlet-class>com.example.ext.Ext</servlet-class>", "/e") + s("j", "<jsp-file>/j.jsp</jsp-file>", "/j")
           + s("d", "<servlet-class>org.springframework.web.servlet.DispatcherServlet</servlet-class>", "/") + "</web-app>")
    rs = routes(tmp_path, {WEB: xml, "src/main/java/x/A.java": f"package x; class A extends HttpServlet {{ protected void doGet{REQ} {{}} }}"})
    assert sorted((r.path, r.handler_name, len(r.methods)) for r in rs) == [("/a", "doGet", 1), ("/e", "Ext", 5), ("/j", "/j.jsp", 5)]

def test_registration_bean_context_path_and_unresolved(tmp_path):
    rs = routes(tmp_path, {
        "src/main/resources/application.properties": "server.servlet.context-path=/app\n",
        "src/main/java/x/S.java": f"package x; class S extends HttpServlet {{ protected void doGet{REQ} {{}} }}\n"
            'class R { @Bean ServletRegistrationBean<S> r() { return new ServletRegistrationBean<>(new S(), "/s", Ext.PATH); } }'})
    by = {r.path: r for r in rs}
    assert by["/app/s"].meta["security_path"] == "/s" and by["<unresolved>"].meta["path_unresolved"] is True

def test_inactive_registrations_are_listed_with_a_reason(tmp_path):
    src = {"src/main/java/x/S.java": f'package x; @WebServlet("/s") class S extends HttpServlet {{ protected void doGet{REQ} {{}} }}'}
    rs = routes(tmp_path / "a", {**src, WEB: '<web-app metadata-complete="true"/>'})
    assert "metadata-complete" in rs[0].meta["registration_reason"]
    boot = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
    rs = routes(tmp_path / "b", {**src, "pom.xml": boot})
    assert "@ServletComponentScan" in rs[0].meta["registration_reason"]

def test_malformed_and_entity_web_xml_are_noted(tmp_path):
    for name, xml in {"a": "<web-app><servlet>", "b": '<!DOCTYPE w [<!ENTITY x "y">]><web-app>&x;</web-app>'}.items():
        write_tree(tmp_path / name, {"pom.xml": WAR, WEB: xml})
        m = fresh_model(tmp_path / name)
        w = webxml.load(m)[0]
        assert not w.parsed and w.reason and any("web.xml" in n for n in m.notes)

def test_constraint_shapes_and_lines(tmp_path):
    xml = ("<web-app><security-constraint>\n<web-resource-collection><url-pattern>/a/*</url-pattern><http-method>GET</http-method>"
           "</web-resource-collection><auth-constraint/></security-constraint>\n<security-constraint><web-resource-collection>"
           "<url-pattern>/b</url-pattern><http-method-omission>GET</http-method-omission></web-resource-collection>"
           "</security-constraint><deny-uncovered-http-methods/></web-app>")
    write_tree(tmp_path, {"pom.xml": WAR, WEB: xml})
    w = webxml.load(fresh_model(tmp_path))[0]
    assert [(c.patterns, c.methods, c.omissions, c.roles, c.line) for c in w.constraints] == [
        (["/a/*"], ["GET"], None, [], 1), (["/b"], None, ["GET"], None, 3)]
    assert w.deny_uncovered
```

(One `Constraint` per `web-resource-collection`. Its `line` is the enclosing `security-constraint`'s line.)

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_routes_servlet.py -v`.
- [ ] **Step 3: Implement.** Use `xml.parsers.expat` to get line numbers, and refuse DTD/entity declarations in its declaration handlers.
- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: web.xml model and servlet routes`

---

### Task 8: Servlet auth and JAVA-AUTHZ-007

**Files:**
- Create: `checks/javaengine/auth_servlet.py`
- Modify: `checks/javaengine/auth.py` (dispatch), `guards.py` (`@WebFilter` and `web.xml` filter registrations), `rules_auth.py`, `core/owasp_web.py` (row `JAVA-AUTHZ-007` -> `("A01", "A01", "API5", "api_surface")`)
- Test: `tests/test_java_auth_servlet.py`

**Interfaces:**
- Produces: `auth_servlet.container_verdict(model, unit_dir: str, route: Route, verb: str) -> AuthVerdict | None` -- what the container's constraints say for one verb, or `None` when none apply. It is used for every servlet-stack route (kinds `servlet`, `spring`, `springdata`, `jaxrs`).
- Produces: `auth_servlet.relation(constraint_pattern: str, route_path: str) -> str`, one of `full | partial | maybe | none`. A servlet wildcard route (`/a/*`, `*.do`, `/`) is a set of paths, so a narrower constraint is `partial`. A template segment `{id}` against a literal segment is `maybe`.
- Produces: `auth.handler_checks(model, route) -> str | None` -- the name of the in-method check when the handler calls `isUserInRole`, `getUserPrincipal`, `getRemoteUser`, `authenticate`, or reads a session attribute whose name is auth-like (Task 5's pattern). Task 11 uses it too.
- Rules, per unit and verb:
  1. `web.xml` counts only in a `container` unit. In an `embedded` unit it is ignored, and a note says so once. In an `unclear` unit, a verdict that comes from `web.xml` becomes unknown. If a counted `web.xml` could not be parsed, every servlet-stack route of the unit without stronger protection is unknown.
  2. Servlet matching precedence: exact, then the longest path prefix, then extension, then `/`. All constraints that share the best pattern combine. For one verb, use the constraints that cover it (no method list, a listed method, or not in the omissions):
     - any covering constraint with an empty role list -> protected (deny)
     - otherwise, any covering constraint without `auth-constraint` -> everyone is permitted. If it cancels a role constraint on the same pattern and verb, the state is unprotected and the reason says so; otherwise it is public.
     - otherwise (roles, including `*` and `**`) -> protected
     - no covering constraint, but the best pattern has constraints for other verbs -> unprotected (uncovered), or protected under `deny-uncovered-http-methods`
  3. `partial` or `maybe` relations never protect. If such a constraint exists and the route is otherwise unprotected, the state stays unprotected and the reason names it. If a wider constraint protects the route, but a narrower constraint that is public, or leaves the verb uncovered, carves out part of it, the state is unknown.
  4. `@ServletSecurity` applies to its servlet's own patterns when annotations are active (not `metadata-complete`, not an unscanned Boot app) and no `web.xml` constraint has exactly that pattern. Semantics: `@HttpConstraint` (`value`/`emptyRoleSemantic` `DENY` with no roles denies, `rolesAllowed` protects, default permits) and `@HttpMethodConstraint` per verb. An unresolvable value gives unknown. It is inherited from in-repo superclasses, not from interfaces.
  5. Otherwise guards decide (`guards.applying`, kinds `servlet_filter`), as in Task 6. `web.xml` filters (by `url-pattern` and `servlet-name`) and active `@WebFilter`s are registrations. A `web.xml` filter whose class is not in the repo, other than well-known non-security filters (encoding, CORS, gzip, hidden-method), makes the route unknown. `DelegatingFilterProxy` named `springSecurityFilterChain` means Spring Security applies at its patterns. Spring chains protect a servlet-stack route in a `container` unit only where that mapping (or an `AbstractSecurityWebApplicationInitializer` subclass) covers the route; with neither, the result is unknown.
  6. For kinds `servlet` and `jaxrs`, `handler_checks` turns an otherwise unprotected route into unknown, with the reason naming the call.
  7. A public verdict that comes from configuration (a chain, a constraint, a Quarkus permission or a permit-all manager) always gets the `info` `JAVA-AUTHZ-001` finding that chains get today. Only an explicit annotation on the code gives no finding.
- Combining layers: the protections are independent, so any one that is protected protects the verb. If no layer protects, any undecided layer gives unknown. Otherwise the result is public if an explicit declaration says so, else unprotected. This combiner is one shared function: `auth.combine_layers(verdicts: list[AuthVerdict]) -> AuthVerdict`.
- `JAVA-AUTHZ-007`: one finding per `Constraint` that restricts access (`roles` is not `None`), has `methods` or `omissions`, and leaves at least one of `GET POST PUT PATCH DELETE HEAD` uncovered by every other constraint on the same pattern, unless `deny-uncovered-http-methods` is set. Severity is `high` if a mutating verb is uncovered, else `medium`. Location is the constraint's line; the description lists the uncovered verbs. Only counted files emit it. In an `unclear` unit it has confidence REVIEW. The same rule covers an `@ServletSecurity` whose `httpMethodConstraints` restrict some verbs while the class-level constraint permits the rest, on the annotation's line.

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import auth_servlet, routes_servlet, routes_spring, rules_auth

WAR = "<project><packaging>war</packaging></project>"
BOOT = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
WEB = "src/main/webapp/WEB-INF/web.xml"
REQ = "(HttpServletRequest a, HttpServletResponse b)"
ADMIN = f'@WebServlet("/admin/x") class S extends HttpServlet {{ protected void doGet{REQ} {{}} protected void doPost{REQ} {{}} }}'

def con(pattern, auth="<auth-constraint><role-name>admin</role-name></auth-constraint>", methods=""):
    return (f"<security-constraint><web-resource-collection><url-pattern>{pattern}</url-pattern>{methods}"
            f"</web-resource-collection>{auth}</security-constraint>")

def run(root, web, src=ADMIN, pom=WAR, extra=None):
    write_tree(root, {"pom.xml": pom, "src/main/java/x/S.java": "package x; " + src,
                      **({WEB: f"<web-app>{web}</web-app>"} if web is not None else {}), **(extra or {})})
    m = fresh_model(root)
    rs = routes_servlet.discover(m) + routes_spring.discover(m)
    fs = rules_auth.check(m, rs)
    return {r.methods[0]: r.meta["auth"] for r in rs}, [f for f in fs if f.check_id == "JAVA-AUTHZ-007"], m

def test_roles_protect_and_empty_denies(tmp_path):
    assert run(tmp_path / "a", con("/admin/*"))[0]["POST"]["state"] == "protected"
    assert run(tmp_path / "b", con("/admin/*", "<auth-constraint/>"))[0]["GET"]["state"] == "protected"

def test_constraint_without_auth_constraint_wins(tmp_path):
    auth, _, _ = run(tmp_path, con("/admin/*") + con("/admin/*", ""))
    assert auth["GET"]["state"] == "unprotected" and "auth-constraint" in auth["GET"]["reason"]

def test_best_pattern_wins_over_wider_constraint(tmp_path):
    auth, _, _ = run(tmp_path, con("/*") + con("/admin/x", ""))
    assert auth["GET"]["state"] == "public"

@pytest.mark.parametrize("methods,bad,sev", [
    ("<http-method>GET</http-method>", "POST", "high"),
    ("<http-method-omission>GET</http-method-omission>", "GET", "medium"),
])
def test_verb_tampering(tmp_path, methods, bad, sev):
    auth, f7, _ = run(tmp_path, con("/admin/*", methods=methods))
    assert auth[bad]["state"] == "unprotected" and auth[{"GET": "POST", "POST": "GET"}[bad]]["state"] == "protected"
    assert [f.severity for f in f7] == [sev] and bad in f7[0].description

def test_deny_uncovered_and_complementary_constraints_are_clean(tmp_path):
    get, rest = "<http-method>GET</http-method>", "<http-method-omission>GET</http-method-omission>"
    auth, f7, _ = run(tmp_path / "a", con("/admin/*", methods=get) + "<deny-uncovered-http-methods/>")
    assert auth["POST"]["state"] == "protected" and f7 == []
    auth, f7, _ = run(tmp_path / "b", con("/admin/*", methods=get) + con("/admin/*", methods=rest))
    assert auth["POST"]["state"] == "protected" and f7 == []

def test_boot_jar_ignores_web_xml(tmp_path):
    ctl = '@RestController class S { @PostMapping("/admin/x") void a() {} }'
    auth, f7, m = run(tmp_path / "a", con("/admin/*"), src=ctl, pom=BOOT)
    assert auth["POST"]["state"] == "unprotected" and f7 == [] and any("web.xml" in n and "ignored" in n for n in m.notes)
    war = BOOT.replace("<project>", "<project><packaging>war</packaging>")
    assert run(tmp_path / "b", con("/admin/*"), src=ctl, pom=war)[0]["POST"]["state"] == "unknown"

def test_malformed_web_xml_is_unknown(tmp_path):
    assert run(tmp_path, "<security-constraint>")[0]["GET"]["state"] == "unknown"

def test_relations():
    rel = auth_servlet.relation
    assert rel("/admin/*", "/admin") == rel("/admin/*", "/admin/x") == rel("*.do", "/a/b.do") == rel("/*", "/a/*") == "full"
    assert rel("/a/admin/*", "/a/*") == rel("/a/x", "/") == rel("*.do", "/a/*") == "partial"
    assert rel("/items/1", "/items/{id}") == "maybe" and rel("/admin/*", "/administrator") == "none"

def test_partial_protection_and_carve_out(tmp_path):
    wide = ADMIN.replace("/admin/x", "/api/*")
    assert run(tmp_path / "a", con("/api/admin/*"), src=wide)[0]["GET"]["state"] == "unprotected"
    assert run(tmp_path / "b", con("/api/*") + con("/api/open/*", ""), src=wide)[0]["GET"]["state"] == "unknown"

def test_servlet_security_annotation(tmp_path):
    ann = '@ServletSecurity(value = @HttpConstraint(rolesAllowed = "admin"), httpMethodConstraints = @HttpMethodConstraint(value = "GET")) ' + ADMIN
    auth, _, _ = run(tmp_path / "a", None, src=ann)
    assert auth["POST"]["state"] == "protected" and auth["GET"]["state"] == "public"
    only = '@ServletSecurity(httpMethodConstraints = @HttpMethodConstraint(value = "GET", rolesAllowed = "admin")) ' + ADMIN
    auth, f7, _ = run(tmp_path / "b", None, src=only)
    assert auth["GET"]["state"] == "protected" and auth["POST"]["state"] != "protected" and len(f7) == 1
    complete = run(tmp_path / "c", None, src=ann, extra={WEB: '<web-app metadata-complete="true"/>'})[0]
    assert complete["POST"]["state"] != "protected"

def test_filters_handler_checks_and_external_filter(tmp_path):
    flt = ('@WebFilter("%s") class AuthFilter implements Filter { public void doFilter(ServletRequest a, ServletResponse b, '
           'FilterChain c) { if (x) return; c.doFilter(a, b); } } ')
    assert run(tmp_path / "a", None, src=flt % "/admin/*" + ADMIN)[0]["GET"]["state"] == "unknown"
    assert run(tmp_path / "b", None, src=flt % "/other/*" + ADMIN)[0]["GET"]["state"] == "unprotected"
    checked = ADMIN.replace("protected void doGet" + REQ + " {}", "protected void doGet" + REQ + ' { if (!a.isUserInRole("x")) return; }')
    auth = run(tmp_path / "c", None, src=checked)[0]
    assert auth["GET"]["state"] == "unknown" and "isUserInRole" in auth["GET"]["reason"] and auth["POST"]["state"] == "unprotected"
    ext = ("<filter><filter-name>f</filter-name><filter-class>com.example.ext.Sso</filter-class></filter>"
           "<filter-mapping><filter-name>f</filter-name><url-pattern>/*</url-pattern></filter-mapping>")
    assert run(tmp_path / "d", ext)[0]["GET"]["state"] == "unknown"

def test_war_spring_chain_needs_the_proxy_mapping(tmp_path):
    chain = ("class Sec { @Bean SecurityFilterChain c(HttpSecurity http) { http.authorizeHttpRequests(a -> "
             "a.anyRequest().authenticated()); return http.build(); } } ")
    proxy = ("<filter><filter-name>springSecurityFilterChain</filter-name><filter-class>org.springframework.web.filter."
             "DelegatingFilterProxy</filter-class></filter><filter-mapping><filter-name>springSecurityFilterChain"
             "</filter-name><url-pattern>%s</url-pattern></filter-mapping>")
    assert run(tmp_path / "a", proxy % "/*", src=chain + ADMIN)[0]["GET"]["state"] == "protected"
    assert run(tmp_path / "b", proxy % "/api/*", src=chain + ADMIN)[0]["GET"]["state"] != "protected"
    assert run(tmp_path / "c", "", src=chain + ADMIN)[0]["GET"]["state"] == "unknown"
```

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_auth_servlet.py -v`.
- [ ] **Step 3: Implement.** `auth.resolve` builds the layer list per unit and verb (method security for Spring kinds, Spring URL rules, container constraints, guards, handler checks) and calls `combine_layers`. The Plan 1 Spring semantics stay: M protected wins, and an explicit M public wins over an undecided U. A protected container layer also wins.
- [ ] **Step 4: Run the Global Constraints test set**; regenerate the README table. Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: container constraints, servlet filters and JAVA-AUTHZ-007`

---

### Task 9: JAX-RS routes

**Files:**
- Create: `checks/javaengine/routes_jaxrs.py`
- Test: `tests/test_java_routes_jaxrs.py`

**Interfaces:**
- Produces: `discover(model) -> list[Route]` (cached on `model.cache["routes_jaxrs"]`) and `is_resource(model, f, t) -> bool`.
- Rules:
  - A resource is a concrete class with `@Path`, on the class itself or inherited from an in-repo superclass or interface. Spring `@Controller` types are not resources. An interface that is only a client (`@RegisterRestClient`, `@FeignClient`) is not a resource and never supplies a resource's annotations. `@Path` must resolve to `javax.ws.rs` or `jakarta.ws.rs` by import (single, on-demand, or written fully qualified). With no matching import, the type counts only if the file imports nothing else named `Path`.
  - Verbs: `GET POST PUT DELETE PATCH HEAD OPTIONS`, and in-repo annotations that carry `@HttpMethod("X")` (value resolved; an unresolvable value gives the five-verb fallback with `methods_unresolved`).
  - JAX-RS annotation inheritance follows the specification. If a method (or class) has any JAX-RS annotation, its supertypes' JAX-RS annotations are ignored. Otherwise the superclass wins over interfaces. Parameters follow the method that supplied the annotations.
  - A method with `@Path` and no verb is a sub-resource locator. Each in-repo type it can return (the declared return type, the types it constructs, implementations of an interface, `Class<T>`) has its verb methods routed under the combined path, with or without `@Path` on that type. Cycles stop. A locator whose type cannot be resolved gives one `<unresolved>` route with the five verbs and `methods_unresolved`.
  - The prefix is the context path (`quarkus.http.root-path`, or `server.servlet.context-path` in Boot), then the application path: `quarkus.rest.path`, `quarkus.resteasy.path` or `quarkus.resteasy-reactive.path`, else `@ApplicationPath`, else a Jersey/RESTEasy servlet mapping in `web.xml`, `spring.jersey.application-path`, or none. If several `Application` subclasses in the unit have different paths, emit one route per path, unless `getClasses`/`register(X.class)` decides it. A placeholder or unresolvable prefix gives `path_unresolved`. A Dropwizard `rootPath` in YAML is not read: for Dropwizard modules, add a note.
  - Template regexes (`{id: [0-9]+}`) become `{id}` in `path`. The original stays in `meta["path_template"]`.
  - Set `extra_param_names` (`@QueryParam`, `@FormParam`, `@HeaderParam`, `@CookieParam`, `@MatrixParam`, RESTEasy `@RestQuery` and `@RestForm`, `@BeanParam` members, and the entity parameter), `path_variable_binding_names` (`@PathParam`, `@RestPath`), and `auth_decorators` (the security annotations that apply, by the Task 11 rules).
  - `meta`: `kind="jaxrs"`; `api_surface` is true unless every resolved `@Produces` value is `text/html`; `handler`, `partial` (including the types that supply annotations or locators), `path_unresolved`, `methods_unresolved`, `produces`, `consumes`; `security_path` without the context path; `resource` (the resource class's qualified name); `locators` (the list of `(type, method)` walked).

- [ ] **Step 1: Write the failing tests**

```python
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_jaxrs

IMP = "package x; import jakarta.ws.rs.*;\n"

def routes(root, src, extra=None):
    write_tree(root, {"src/main/java/x/R.java": IMP + src, **(extra or {})})
    return routes_jaxrs.discover(fresh_model(root))

def shape(rs):
    return sorted((r.path, tuple(r.methods), r.handler_name) for r in rs)

def test_paths_verbs_templates_and_params(tmp_path):
    rs = routes(tmp_path, '@ApplicationPath("/api") class App extends Application {}\n@HttpMethod("PURGE") @interface PURGE {}\n'
                '@Path("items") class R { @GET @Path("{id: [0-9]+}") Object one(@PathParam("id") long id, @QueryParam("q") String q) { return 1; }\n'
                ' @PURGE void purge() {} @POST @Produces("text/html") void page(Item body) {} }')
    assert shape(rs) == [("/api/items", ("POST",), "page"), ("/api/items", ("PURGE",), "purge"), ("/api/items/{id}", ("GET",), "one")]
    by = {r.handler_name: r for r in rs}
    assert by["one"].path_variable_binding_names == ["id"] and by["one"].extra_param_names == ["q"]
    assert by["one"].meta["api_surface"] and not by["page"].meta["api_surface"] and by["page"].extra_param_names == ["body"]

def test_annotation_inheritance_is_all_or_nothing(tmp_path):
    rs = routes(tmp_path, '@Path("/a") interface Api { @GET @Path("/x") void x(); @POST @Path("/y") void y(); }\n'
                          'class Impl implements Api { public void x() {} @Produces("text/plain") public void y() {} }')
    assert shape(rs) == [("/a/x", ("GET",), "x")]

def test_sub_resource_locators_cycles_and_unresolved(tmp_path):
    rs = routes(tmp_path, '@Path("/o") class R { @Path("{id}/lines") Lines lines() { return new Lines(); } @Path("ext") ext.Other other() { return null; } }\n'
                          'class Lines { @GET void list() {} @Path("self") Lines self() { return this; } }')
    got = shape(rs)
    assert ("/o/{id}/lines", ("GET",), "list") in got and len([g for g in got if g[0] == "<unresolved>"]) == 1

def test_clients_and_foreign_path_annotations_are_not_resources(tmp_path):
    assert routes(tmp_path / "a", '@RegisterRestClient @Path("/c") interface Client { @GET void g(); } class Impl implements Client { public void g() {} }') == []
    write_tree(tmp_path / "b", {"src/main/java/x/R.java": 'package x; import retrofit2.http.Path; @Path("/z") class R { @GET void g() {} }'})
    assert routes_jaxrs.discover(fresh_model(tmp_path / "b")) == []

def test_prefixes(tmp_path):
    src = '@Path("/r") class R { @GET void g() {} }'
    rs = routes(tmp_path / "a", src, {"src/main/resources/application.properties": "quarkus.http.root-path=/root\nquarkus.rest.path=/v1\n"})
    assert (rs[0].path, rs[0].meta["security_path"]) == ("/root/v1/r", "/v1/r")
    rs = routes(tmp_path / "b", src + '\n@ApplicationPath("/one") class A extends Application {}\n@ApplicationPath("/two") class B extends Application {}')
    assert sorted(r.path for r in rs) == ["/one/r", "/two/r"]
    rs = routes(tmp_path / "c", src + '\n@ApplicationPath(Ext.P) class A extends Application {}')
    assert rs[0].meta["path_unresolved"] is True
    rs = routes(tmp_path / "d", src, {"src/main/webapp/WEB-INF/web.xml":
        "<web-app><servlet><servlet-name>j</servlet-name><servlet-class>org.glassfish.jersey.servlet.ServletContainer</servlet-class></servlet>"
        "<servlet-mapping><servlet-name>j</servlet-name><url-pattern>/rest/*</url-pattern></servlet-mapping></web-app>"})
    assert rs[0].path == "/rest/r"

def test_partial_supplier_marks_the_route_partial(tmp_path):
    rs = routes(tmp_path, 'class Impl extends Base {}', {"src/main/java/x/Base.java":
        IMP + '@Path("/b")\nabstract class Base {\n  @GET public void ok() {}\n  @POST public void bad() { int q = ((( ; }\n}\n'})
    assert {r.handler_name: r.meta["partial"] for r in rs if r.handler_name in ("ok", "bad")}.get("bad", True) is True
```

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_routes_jaxrs.py -v`.
- [ ] **Step 3: Implement.** Share any helper that both route modules need by moving it into a new `checks/javaengine/route_util.py` (for example header-partial and handler-tuple building), instead of importing private names from `routes_spring.py`.
- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: JAX-RS routes with sub-resource locators and application paths`

---

### Task 10: Quarkus and MicroProfile configuration

**Files:**
- Modify: `checks/javaengine/config.py`
- Create: `checks/javaengine/quarkus.py`
- Test: `tests/test_java_quarkus.py`

**Interfaces:**
- `load_config` also reads `src/main/resources/META-INF/microprofile-config.properties` (lowest precedence), and accepts quoted key segments (`quarkus.http.auth.permission."my.name".paths`).
- `%prod,staging.key` applies in production when any listed profile is production. Other `%profile.` prefixes still apply only to `all_values`.
- Produces (`quarkus.py`):
  - `Permission(name, paths: list[str], methods: list[str] | None, policy: str, roles: list[str] | None, enabled: bool | None, shared: bool, resolved: bool, reason: str, file: str, line: int)`
  - `QuarkusAuth(present: bool, permissions: list[Permission], deny_unannotated: bool | None, default_roles: list[str] | None, proactive: bool | None, reason: str)`
  - `load(model, unit_dir: str) -> QuarkusAuth` (cached per unit). `present` is true when the unit's closure has an `io.quarkus` dependency. `None` for a boolean means the value is set but cannot be read.
  - `permission_verdict(q: QuarkusAuth, path: str, verb: str) -> AuthVerdict | None`
- Semantics (Quarkus HTTP permissions):
  - A path that ends in `*` is a prefix, and a `*` segment inside a path matches one segment. The longest match wins, and an exact match beats a prefix. If any permission on the winning path lists the request method, only the ones that list it apply. If the winning path's permissions all list methods and none matches, the request is denied. Otherwise the ones without methods apply. `shared=true` permissions also apply alongside the winner, and all applying policies must pass.
  - Policies: `permit` -> public, `deny` and `authenticated` -> protected, a named policy with `roles-allowed` -> protected (`**` is any authenticated user). A custom or unknown policy name -> unknown. `enabled=false` removes the permission.
  - A placeholder or unreadable value gives `resolved=False`, and any request it could match is unknown.
  - Relative paths are resolved against `quarkus.http.root-path`. The matched path is `security_path`.
  - A template segment `{id}` against a literal configured segment could match, so the result is unknown if the candidates disagree.

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import quarkus

POM = "<project><dependencies><dependency><groupId>io.quarkus</groupId><artifactId>quarkus-rest</artifactId></dependency></dependencies></project>"
P = "quarkus.http.auth.permission."

def load(root, props, name="application.properties"):
    write_tree(root, {"pom.xml": POM, "src/main/java/A.java": "class A {}", f"src/main/resources/{name}": props})
    return quarkus.load(fresh_model(root), "")

def state(q, path, verb="GET"):
    v = quarkus.permission_verdict(q, path, verb)
    return v and v.state

def test_longest_path_exact_and_methods(tmp_path):
    q = load(tmp_path, f"{P}all.paths=/*\n{P}all.policy=authenticated\n{P}pub.paths=/public/*,/health\n{P}pub.policy=permit\n"
                       f"{P}w.paths=/orders\n{P}w.policy=permit\n{P}w.methods=GET,HEAD\n")
    assert [state(q, p) for p in ("/x", "/public/a", "/health", "/orders")] == ["protected", "public", "public", "public"]
    assert state(q, "/orders", "POST") == "protected"          # only listed methods are allowed on that path
    assert quarkus.permission_verdict(load(tmp_path / "n", ""), "/x", "GET") is None

@pytest.mark.parametrize("policy,extra,want", [
    ("deny", "", "protected"), ("adm", "quarkus.http.auth.policy.adm.roles-allowed=admin\n", "protected"),
    ("custom", "", "unknown"), ("${POLICY}", "", "unknown"),
])
def test_policies(tmp_path, policy, extra, want):
    assert state(load(tmp_path, f"{P}a.paths=/a\n{P}a.policy={policy}\n{extra}"), "/a") == want

def test_shared_disabled_and_profiles(tmp_path):
    q = load(tmp_path / "a", f"{P}s.paths=/*\n{P}s.policy=authenticated\n{P}s.shared=true\n{P}p.paths=/p\n{P}p.policy=permit\n")
    assert state(q, "/p") == "protected"
    assert state(load(tmp_path / "b", f"{P}a.paths=/a\n{P}a.policy=deny\n{P}a.enabled=false\n"), "/a") is None
    assert state(load(tmp_path / "c", f"%dev.{P}a.paths=/a\n%dev.{P}a.policy=deny\n"), "/a") is None
    assert state(load(tmp_path / "d", f"%prod,staging.{P}a.paths=/a\n%prod,staging.{P}a.policy=deny\n"), "/a") == "protected"

def test_template_against_literal_is_unknown_when_candidates_disagree(tmp_path):
    q = load(tmp_path, f"{P}a.paths=/items/*\n{P}a.policy=authenticated\n{P}b.paths=/items/open\n{P}b.policy=permit\n")
    assert state(q, "/items/{id}") == "unknown"

def test_microprofile_file_quoted_names_and_flags(tmp_path):
    q = load(tmp_path, f'{P}"my.name".paths=/q\n{P}"my.name".policy=deny\nquarkus.security.jaxrs.deny-unannotated-endpoints=true\n',
             "META-INF/microprofile-config.properties")
    assert state(q, "/q") == "protected" and q.deny_unannotated is True and q.present
    assert load(tmp_path / "b", "quarkus.security.jaxrs.deny-unannotated-endpoints=${X}\n").deny_unannotated is None
```

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_quarkus.py -v`.
- [ ] **Step 3: Implement.** The config keys and `permission` semantics come from this task, not from guesses. If a case is not covered here, it is unknown.
- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: Quarkus HTTP permissions and MicroProfile config`

---

### Task 11: JAX-RS auth

**Files:**
- Create: `checks/javaengine/auth_jaxrs.py`
- Modify: `checks/javaengine/auth.py` (dispatch), `guards.py` (`jaxrs_filter` registrations), `rules_auth.py`
- Test: `tests/test_java_auth_jaxrs.py`

**Interfaces:**
- Produces: `auth_jaxrs.enforcement(model, unit_dir: str) -> tuple[str, str]` -- `(state, why)`, where state is `on | off | unknown`:
  - **on**: an `io.quarkus` dependency together with a Quarkus security extension (`quarkus-security*`, `quarkus-oidc*`, `quarkus-smallrye-jwt*`, `quarkus-elytron-security*`); or `RolesAllowedDynamicFeature` registered (`register(RolesAllowedDynamicFeature.class)`, also as an instance) in the unit's closure; or `resteasy.role.based.security=true` in `web.xml`
  - **off**: only when the unit says so explicitly: `resteasy.role.based.security=false` in `web.xml`, with no `RolesAllowedDynamicFeature` registration
  - **unknown**: everything else, with a reason that says what was not found (Quarkus with no known security extension, because one can arrive transitively; standalone Jersey, RESTEasy, Dropwizard or Helidon without a registration; a `war` on an application server that is not identified). A conditional registration (inside an `if`, or `@Profile`) is unknown too.
- Produces: `auth_jaxrs.layers(model, unit_dir, route, verb) -> list[AuthVerdict]`. `auth.resolve` combines them (`combine_layers`) with the Spring URL rules (only when the unit also has Spring Security), container constraints, servlet guards and `handler_checks`.
- Annotation rules:
  - `@RolesAllowed`, `@PermitAll`, `@DenyAll`, and Quarkus `@Authenticated` and `@PermissionsAllowed`. A method annotation beats the class that declares the method. Security annotations come from the implementing method and its class or an in-repo superclass method it overrides. They are never taken from interfaces: if only the interface carries one, the layer is unknown and the reason says the annotation is on an interface.
  - With enforcement `on`, these give protected (`@PermitAll` gives public). `@RolesAllowed("**")` is protected, and a value that cannot be resolved is protected only if it cannot be empty; an empty list denies. With `unknown`, they give unknown. With `off`, they give unprotected, and the reason says the annotation is not enforced.
  - Conflicting annotations on one element give unknown. In Quarkus the build fails on them.
  - Sub-resource routes: whether security annotations on a sub-resource method or its locator are enforced depends on the runtime and on how the object is created. An annotation on either one therefore gives unknown at most, never protected, and the reason says so. With no annotation on either, this layer adds nothing. Configuration layers (Quarkus permissions, constraints, filters) apply to sub-resource routes as usual.
  - Quarkus `deny_unannotated`: an unannotated method is protected in a class that has at least one annotated method, per the Quarkus rule. `None` makes it unknown. `quarkus.security.jaxrs.default-roles-allowed` (and `quarkus.security.default-roles-allowed`) protect unannotated endpoints.
  - Quarkus HTTP permissions are a separate layer: a `permit` there is not public when an annotation protects the method, and a protected permission protects the route even if it carries `@PermitAll`.
- Request filters: registrations of kind `jaxrs_filter`:
  - A `@Provider` class, or one registered through `register(...)`/`getClasses`, applies to all resources of the unit. `@PreMatching` does not change that.
  - With a `@NameBinding` annotation, it applies only to resource methods, classes or `Application` subclasses that carry **all** of the filter's bindings. A `DynamicFeature` registration gives `resolved=False`.
  - Quarkus `@ServerRequestFilter` methods are guards too. They pass by returning `null`/`Optional.empty()`/`void` and deny by returning a `Response`; their `nonBlocking`/`preMatching` attributes do not matter here.
  - Verdict: `never_denies` -> no protection, plus `JAVA-AUTHZ-002` when `auth_related` and not context-populating (`setSecurityContext` counts as populating).
  - `may_deny` -> **protected** only when the filter certainly applies and every path that completes without `abortWith` has first established that `getUserPrincipal()` is not `null` (for example `if (ctx.getSecurityContext().getUserPrincipal() == null) { abortWith(...); return; }` before anything can exit, with no extra condition joined by `&&`).
  - A null check on a header, cookie or session attribute is never protected, because any value passes it. That case, every other auth-related filter that is not `never_denies`, and any unresolved registration are unknown. Filters that are not auth-related are ignored.
- `JAVA-AUTHZ-003` also covers JAX-RS: a resource with one of these annotations in a unit with enforcement `off` gets one finding per unit (severity `high`, no confidence). With `unknown` there is no separate finding, because each route already carries REVIEW. A `@RolesAllowed` on a JAX-RS resource never counts toward the Spring `jsr250` finding.

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_jaxrs, rules_auth

def pom(*arts):
    return "<project><dependencies>" + "".join(
        "<dependency><groupId>{}</groupId><artifactId>{}</artifactId></dependency>".format(*a.split(":")) for a in arts) + "</dependencies></project>"

Q = pom("io.quarkus:quarkus-rest", "io.quarkus:quarkus-oidc")
Q_NOSEC = pom("io.quarkus:quarkus-rest")
JERSEY = pom("org.glassfish.jersey.containers:jersey-container-servlet")
IMP = "package x; import jakarta.ws.rs.*; import jakarta.annotation.security.*;\n"
RES = '@Path("/r") class R { @RolesAllowed("admin") @POST public void a() {} @GET public void open() {} @PermitAll @GET @Path("/p") public void p() {} }\n'

def run(root, src=RES, build=Q, extra=None):
    write_tree(root, {"pom.xml": build, "src/main/java/x/R.java": IMP + src, **(extra or {})})
    m = fresh_model(root)
    rs = routes_jaxrs.discover(m)
    fs = rules_auth.check(m, rs)
    return {r.handler_name: r.meta["auth"] for r in rs}, fs

def states(auth):
    return {k: v["state"] for k, v in auth.items()}

def test_enforced_annotations(tmp_path):
    auth, fs = run(tmp_path)
    assert states(auth) == {"a": "protected", "open": "unprotected", "p": "public"}
    assert not [f for f in fs if f.check_id == "JAVA-AUTHZ-003"]

def test_unenforced_and_undecided_runtimes(tmp_path):
    off = {"src/main/webapp/WEB-INF/web.xml": "<web-app><context-param><param-name>resteasy.role.based.security</param-name><param-value>false</param-value></context-param></web-app>"}
    auth, fs = run(tmp_path / "a", build=pom("org.jboss.resteasy:resteasy-core"), extra=off)
    assert auth["a"]["state"] == "unprotected" and len([f for f in fs if f.check_id == "JAVA-AUTHZ-003"]) == 1
    auth, fs = run(tmp_path / "q", build=Q_NOSEC)
    assert auth["a"]["state"] == "unknown" and not [f for f in fs if f.check_id == "JAVA-AUTHZ-003"]
    auth, fs = run(tmp_path / "b", build=JERSEY)
    assert auth["a"]["state"] == "unknown" and "RolesAllowedDynamicFeature" in auth["a"]["reason"]
    reg = "class App extends ResourceConfig { App() { register(RolesAllowedDynamicFeature.class); } }"
    assert run(tmp_path / "c", RES + reg, JERSEY)[0]["a"]["state"] == "protected"
    cond = reg.replace("register(", "if (x) register(")
    assert run(tmp_path / "d", RES + cond, JERSEY)[0]["a"]["state"] == "unknown"

def test_interface_security_annotations_do_not_protect(tmp_path):
    src = '@Path("/i") interface Api { @RolesAllowed("admin") @GET void x(); }\nclass Impl implements Api { public void x() {} }'
    auth, _ = run(tmp_path, src)
    assert auth["x"]["state"] == "unknown" and "interface" in auth["x"]["reason"]

def test_class_annotation_override_superclass_and_conflict(tmp_path):
    src = ('@Path("/c") @DenyAll class C { @GET public void deny() {} @PermitAll @POST public void open() {} '
           '@PermitAll @DenyAll @PUT public void both() {} }\n'
           'abstract class Base { @RolesAllowed("x") public void inherited() {} }\n'
           '@Path("/d") class D extends Base { @GET public void inherited() {} }')
    assert states(run(tmp_path, src)[0]) == {"deny": "protected", "open": "public", "both": "unknown", "inherited": "unknown"}

def test_sub_resource_annotations_never_prove_protection(tmp_path):
    src = ('@Path("/s") @RolesAllowed("x") class S { @Path("a") public Sub a() { return new Sub(); } }\n'
           '@Path("/t") class T { @Path("b") public Sub2 b() { return new Sub2(); } }\n'
           'class Sub { @GET public void one() {} }\nclass Sub2 { @GET public void two() {} @RolesAllowed("x") @POST public void three() {} }')
    assert states(run(tmp_path, src)[0]) == {"one": "unknown", "two": "unprotected", "three": "unknown"}

def test_quarkus_config_layers(tmp_path):
    app = "src/main/resources/application.properties"
    perm = "quarkus.http.auth.permission.a.paths=%s\nquarkus.http.auth.permission.a.policy=%s\n"
    assert states(run(tmp_path / "a", extra={app: perm % ("/*", "authenticated")})[0]) == {"a": "protected", "open": "protected", "p": "protected"}
    assert run(tmp_path / "b", extra={app: perm % ("/*", "permit")})[0]["a"]["state"] == "protected"
    deny = "quarkus.security.jaxrs.deny-unannotated-endpoints=true\n"
    assert run(tmp_path / "c", extra={app: deny})[0]["open"]["state"] == "protected"
    assert run(tmp_path / "d", extra={app: "quarkus.security.jaxrs.deny-unannotated-endpoints=${X}\n"})[0]["open"]["state"] == "unknown"

FILTER = "%s class AuthFilter implements ContainerRequestFilter { public void filter(ContainerRequestContext c) { %s } }\n"
PLAIN = '@Path("/r") class R { @GET public void open() {} }\n'

@pytest.mark.parametrize("ann,body,want,f2", [
    ("@Provider", 'if (c.getHeaderString("Authorization") == null) c.abortWith(r);', "unknown", 0),
    ("@Provider", "if (c.getSecurityContext().getUserPrincipal() == null) { c.abortWith(r); return; }", "protected", 0),
    ("@Provider", "if (c.getSecurityContext().getUserPrincipal() == null && strict) { c.abortWith(r); }", "unknown", 0),
    ("@Provider", 'log.info(c.getHeaderString("Authorization"));', "unprotected", 1),
    ("", "c.abortWith(r);", "unprotected", 0),
])
def test_request_filters(tmp_path, ann, body, want, f2):
    auth, fs = run(tmp_path, PLAIN + FILTER % (ann, body))
    assert auth["open"]["state"] == want, auth["open"]
    assert len([f for f in fs if f.check_id == "JAVA-AUTHZ-002"]) == f2

def test_name_binding_needs_every_binding(tmp_path):
    body = "if (c.getSecurityContext().getUserPrincipal() == null) { c.abortWith(r); return; }"
    src = ('@NameBinding @interface Secured {}\n@NameBinding @interface Audit {}\n' + FILTER % ("@Provider @Secured @Audit", body)
           + '@Path("/r") class R { @Secured @Audit @GET public void both() {} @Secured @POST public void one() {} @PUT public void none() {} }')
    assert states(run(tmp_path, src)[0]) == {"both": "protected", "one": "unprotected", "none": "unprotected"}

def test_jaxrs_roles_allowed_is_not_a_spring_finding(tmp_path):
    _, fs = run(tmp_path, build=Q)
    assert all("EnableMethodSecurity" not in f.description for f in fs)
```

(`D.inherited` has its own verb annotation but no security annotation. Whether a runtime takes the overridden superclass method's `@RolesAllowed` differs between runtimes, so this exact case is unknown.)

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_auth_jaxrs.py -v`.
- [ ] **Step 3: Implement.** The superclass rule, precisely: an inherited method that is not overridden uses its declaring class's annotations. When the handler overrides a superclass method and only the superclass method carries a security annotation, the layer is unknown.
- [ ] **Step 4: Run the Global Constraints test set.** Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: JAX-RS effective auth, Quarkus layers and request filters`

---

### Task 12: Framework detection, JAVA-FW-001 and JAVA-PARSE-001

**Files:**
- Create: `checks/javaengine/frameworks.py`, `checks/javaengine/rules_coverage.py`
- Modify: `core/owasp_web.py` (rows `JAVA-FW-001` -> `("A01", "A01", "API9", "always")`, `JAVA-PARSE-001` -> `("A02", "A05", None, "api_surface")`)
- Test: `tests/test_java_coverage_rules.py`

**Interfaces:**
- Produces (`frameworks.py`):
  - `detect_module(model, module_dir: str) -> list[str]`, from `effective_dependencies`, imports, annotations and `web.xml`, with the spec's detection rules, in the order `spring, webflux, jaxrs, servlet`
  - `detect(model) -> list[str]` -- the union in that order, `["java"]` when it is empty and the model has Java sources or a Java build file, plus `deps` last when any build file or jar exists
  - `unmodelled(model, module_dir: str) -> list[tuple[str, str, int]]` -- `(framework, file, line)` for web frameworks the engine does not model: Micronaut, Struts 1 and 2, JSF, Vaadin, Play, Vert.x Web, Spark, Javalin, Ktor, Netty or Undertow servers, gRPC, `com.sun.net.httpserver`, Akka/Pekko HTTP. A dependency anchors to the build-file line where its artifact appears; otherwise the first import or `web.xml` line is used.
- Produces: `rules_coverage.check(model, routes: list[Route]) -> list[Finding]`
- `JAVA-FW-001` (REVIEW, `low`, title `Routes not extracted: framework not recognised`): one per module and unmodelled framework, **even if a modelled framework is present too**. It is also emitted once per module that has no detected framework but has a `main` method, where it anchors to that method. Library modules with neither get nothing. Each description names the framework (or `main`) and says that code rules still ran.
- `JAVA-PARSE-001` (REVIEW): `high` severity for a file with no usable tree (`parsed=False`) and for an unparsed `web.xml`; `medium` for each route whose `meta["partial"]` is true (with `route=route`). One more finding (`medium`, anchored at the first error region) covers each file that has error regions but no such route, when those regions overlap a method or type header, or when the raw text of the regions mentions a route or security annotation. When the grammar is unavailable, emit one `high` finding anchored to the first Java file or build file (line 1), so the scan is never empty.

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import frameworks, routes_spring, rules_coverage
from core.owasp_web import owasp_for

def pom(group, art):
    return f"<project>\n<dependencies><dependency><groupId>{group}</groupId>\n<artifactId>{art}</artifactId></dependency></dependencies></project>"

def run(root, files):
    write_tree(root, files)
    m = fresh_model(root)
    return m, rules_coverage.check(m, routes_spring.discover(m))

def ids(fs):
    return [(f.check_id, f.severity, f.confidence) for f in fs]

@pytest.mark.parametrize("files,want", [
    ({"src/main/java/A.java": "import org.springframework.web.bind.annotation.*; class A {}"}, ["spring"]),
    ({"pom.xml": pom("org.springframework.boot", "spring-boot-starter-webflux")}, ["webflux", "deps"]),
    ({"src/main/java/A.java": "import jakarta.ws.rs.Path; class A {}"}, ["jaxrs"]),
    ({"pom.xml": pom("io.quarkus", "quarkus-rest")}, ["jaxrs", "deps"]),
    ({"src/main/java/A.java": "import javax.servlet.http.HttpServlet; class A {}"}, ["servlet"]),
    ({"src/main/webapp/WEB-INF/web.xml": "<web-app/>", "src/main/java/A.java": "class A {}"}, ["servlet"]),
    ({"pom.xml": "<project/>", "src/main/java/A.java": "class A {}"}, ["java", "deps"]),
])
def test_detection(tmp_path, files, want):
    write_tree(tmp_path, files)
    assert frameworks.detect(fresh_model(tmp_path)) == want

def test_unmodelled_framework_is_reported_beside_spring(tmp_path):
    _, fs = run(tmp_path, {"pom.xml": pom("org.apache.struts", "struts2-core"),
                           "src/main/java/x/C.java": 'package x; import org.springframework.web.bind.annotation.*; @RestController class C { @GetMapping("/a") void a() {} }'})
    assert ids(fs) == [("JAVA-FW-001", "low", "REVIEW")]
    assert (fs[0].file, fs[0].line) == ("pom.xml", 3) and "Struts" in fs[0].description
    assert owasp_for("JAVA-FW-001")["api2023"].startswith("API9")

def test_main_without_framework_and_plain_library(tmp_path):
    _, fs = run(tmp_path / "a", {"src/main/java/A.java": "class A {\n public static void main(String[] a) {}\n}"})
    assert ids(fs) == [("JAVA-FW-001", "low", "REVIEW")] and fs[0].line == 2
    assert run(tmp_path / "b", {"src/main/java/A.java": "class A {}"})[1] == []

def test_parse_findings(tmp_path):
    _, fs = run(tmp_path / "a", {"src/main/java/G.java": "}}}} not java {{{{"})
    assert ids(fs) == [("JAVA-PARSE-001", "high", "REVIEW")]
    _, fs = run(tmp_path / "b", {"src/main/java/x/C.java":
        'package x; import org.springframework.web.bind.annotation.*;\n@RestController class C {\n @GetMapping("/bad") public String b() { return ((( ; }\n}'})
    got = [f for f in fs if f.check_id == "JAVA-PARSE-001"]
    assert len(got) == 1 and got[0].severity == "medium" and got[0].route is not None
    _, fs = run(tmp_path / "c", {"src/main/webapp/WEB-INF/web.xml": "<web-app>", "src/main/java/A.java": "class A {}"})
    assert ("JAVA-PARSE-001", "high", "REVIEW") in ids(fs)

def test_missing_grammar_is_a_finding(tmp_path, monkeypatch):
    from checks.javaengine import ts
    monkeypatch.setattr(ts, "unavailable_reason", lambda: "tree-sitter-java not installed")
    _, fs = run(tmp_path, {"src/main/java/A.java": "class A {}"})
    assert ids(fs) == [("JAVA-PARSE-001", "high", "REVIEW")] and "tree-sitter-java" in fs[0].description
```

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_coverage_rules.py -v`.
- [ ] **Step 3: Implement.** Keep the framework table as data: name, artifact prefixes with groups, and import prefixes. Compare group and artifact prefixes against whole tokens; never use a bare substring.
- [ ] **Step 4: Run the Global Constraints test set**; regenerate the README table. Expected: PASS.
- [ ] **Step 5: Commit** -- `Java engine: framework detection, JAVA-FW-001 and JAVA-PARSE-001`

---

### Task 13: Analyzers, entry points and end-to-end fixtures

**Files:**
- Modify: `languages/java/engine_analyzers.py`, `checks/javaengine/entry_points.py` (filters from all registrations, JAX-RS filters), `core/models.py` (`EntryPoint.kind` comment only)
- Create: `tests/fixtures/java/quarkus_app/`, `tests/fixtures/java/jersey_app/`, `tests/fixtures/java/servlet_app/`, `tests/fixtures/java/mixed_units/` (a controllers library and two apps), `tests/fixtures/java/unknown_fw_app/`
- Test: `tests/test_java_engine_analyzers.py` (append), `tests/test_java_plan2_e2e.py`

**Interfaces:**
- Produces: `JaxRsEngineAnalyzer` (`jaxrs`), `ServletEngineAnalyzer` (`servlet`) and `JavaEngineAnalyzer` (`java`), all unregistered.
- `_KINDS = ("spring", "webflux", "jaxrs", "servlet", "java")`. Every route is in exactly one result, by `meta["kind"]` (`springdata` goes to spring).
- Route-less findings, entry points and scan-wide failures go to the first framework in `frameworks.detect(model)` (ignoring `deps`), so spec decision 3 holds. A framework analyzer that was not detected still returns its own routes but never owns shared findings. `SpringEngineAnalyzer` keeps today's result for a scan with no build file and no routes: there, the owner is `spring` only if something Spring was detected, else `java`. The ported Plan 1 tests may add the import or dependency that identifies their app as Spring; say so in the docstring.
- Each step (`routes_jaxrs`, `routes_servlet`, `rules_auth`, `rules_coverage`, `entry_points`) runs through `_guarded`, called through its module attribute. A route step that crashes marks every result as degraded.
- When the grammar is unavailable, the owning analyzer returns the single `JAVA-PARSE-001` finding.
- Entry points: kind `Filter` gets its details from every registration source (`urlPatterns=<...>`, or `servletNames=<...>` from `web.xml`). `ContainerRequestFilter` is a new kind (handler `filter`; detail `nameBinding=<...>` or `""`). The existing kinds and details do not change.

- [ ] **Step 1: Write the failing tests** (in `tests/test_java_plan2_e2e.py`; the fixtures contain exactly the routes named here)

```python
from pathlib import Path
import pytest
from checks.javaengine import project
from core.owasp_web import tag_results
from core.registry import all_registered, get_analyzer
from languages.java import engine_analyzers as E

FIX = Path(__file__).parent / "fixtures" / "java"
ALL = (E.SpringEngineAnalyzer, E.WebFluxEngineAnalyzer, E.JaxRsEngineAnalyzer, E.ServletEngineAnalyzer, E.JavaEngineAnalyzer)

def scan(name):
    project.clear_cache()
    res = {c.framework: c(FIX / name).analyze() for c in ALL}
    tag_results(res.values())
    return res

def states(result):
    return {(r.methods[0], r.path): r.meta["auth"]["state"] for r in result.routes}

def test_still_unregistered():
    assert get_analyzer("java", "spring").__name__ == "SpringAnalyzer"
    assert [f for lang, f in all_registered() if lang == "java"] == ["spring"]

@pytest.mark.parametrize("app,framework,want", [
    ("quarkus_app", "jaxrs", {("GET", "/api/public/ping"): "public", ("POST", "/api/orders"): "protected",
                              ("GET", "/api/reports"): "protected", ("GET", "/api/status"): "unprotected"}),
    ("jersey_app", "jaxrs", {("GET", "/rest/admin"): "unknown", ("GET", "/rest/me"): "protected", ("GET", "/rest/open"): "unprotected"}),
    ("servlet_app", "servlet", {("GET", "/admin/users"): "protected", ("POST", "/admin/users"): "unprotected",
                                ("GET", "/account"): "unknown", ("GET", "/health"): "unprotected"}),
    ("mixed_units", "spring", {("GET", "/catalog"): "unprotected"}),
])
def test_app_states(app, framework, want):
    res = scan(app)
    assert states(res[framework]) == want
    assert all(not res[f].routes for f in res if f != framework)

def test_servlet_app_findings_and_tags():
    fs = [f for r in scan("servlet_app").values() for f in r.findings]
    by = {f.check_id: f for f in fs}
    assert by["JAVA-AUTHZ-007"].file.endswith("WEB-INF/web.xml") and by["JAVA-AUTHZ-007"].line > 1
    assert "JAVA-AUTHZ-002" in by and all(f.owasp.get("2025") and f.owasp.get("2021") for f in fs)

def test_unknown_framework_app_is_never_empty():
    res = scan("unknown_fw_app")
    assert [f.check_id for f in res["java"].findings] == ["JAVA-FW-001"]
    assert all(not r.findings for n, r in res.items() if n != "java")

def test_each_finding_and_entry_point_is_reported_once():
    for app in ("quarkus_app", "jersey_app", "servlet_app", "mixed_units", "boot3_app"):
        res = scan(app).values()
        keys = [(f.check_id, f.file, f.line, f.route.path if f.route else "", tuple(f.route.methods) if f.route else ())
                for r in res for f in r.findings]
        eps = [(e.kind, e.file, e.line) for r in res for e in r.entry_points]
        assert len(keys) == len(set(keys)) and len(eps) == len(set(eps)), app

def test_output_is_deterministic():
    def snap():
        return [[(f.check_id, f.file, f.line, f.description) for f in r.findings] + [r.path for r in r.routes] + r.notes
                for r in scan("mixed_units").values()]
    assert snap() == snap()

def test_crashing_route_step_degrades_every_result(monkeypatch):
    from checks.javaengine import routes_jaxrs
    monkeypatch.setattr(routes_jaxrs, "discover", lambda m: 1 / 0)
    assert all("routes_jaxrs" in r.degraded for r in scan("servlet_app").values())
```

Fixture contents:
- `quarkus_app`: `quarkus-rest` and `quarkus-oidc`; `quarkus.rest.path=/api`. `ping` has `@PermitAll`, `orders` has `@RolesAllowed`, `/api/reports` is protected only by an HTTP permission, and `status` has nothing.
- `jersey_app`: Jersey with `@ApplicationPath("/rest")` and no `RolesAllowedDynamicFeature`. `admin` has `@RolesAllowed`. `me` is bound by `@NameBinding` to a filter that aborts when the principal is missing. `open` has nothing.
- `servlet_app`: a WAR. `web.xml` constrains `/admin/*` for `GET` only; `AccountServlet` calls `isUserInRole`; `HealthServlet` is open; an `AuthFilter` mapped to `/legacy/*` never denies. No route is under `/legacy/`.
- `mixed_units`: Gradle. `catalog-web` holds the controller, `admin-app` depends on it and has the security starter, and `public-app` depends on it without security. Both apps have `@SpringBootApplication`.
- `unknown_fw_app`: a Javalin `main` class with its dependency, so `JAVA-FW-001` appears exactly once (framework entry only, not a second one for `main`).

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_java_plan2_e2e.py tests/test_java_engine_analyzers.py -v`.
- [ ] **Step 3: Implement the analyzers and fixtures.** A module with an unmodelled framework never gets the extra `main` finding.
- [ ] **Step 4: Run the Global Constraints test set plus `tests/test_entry_points.py tests/test_spring_analyzer.py`.** Expected: PASS. The README `java` row gains exactly `JAVA-AUTHZ-002`, `JAVA-AUTHZ-007`, `JAVA-FW-001` and `JAVA-PARSE-001` over Plan 1, and no `JC-*` or `SECRET-*` id.
- [ ] **Step 5: Commit** -- `Java engine: jaxrs, servlet and fallback analyzers with end-to-end fixtures`
