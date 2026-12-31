"""JAVA-AUTHZ-004 is left out only if every path to the object has passed the check, for this object and
this user; the severity of the object rules."""
import pytest

from javaengine_util import write_tree
from languages.java import engine_analyzers, spring_combined
from test_java_object_proofs import _ORDER, _handler, named, scan

_T = "throw new RuntimeException();"
_LOAD = "Order o = orders.findById(id).get(); "
_SAME = "o.getUserId().equals(me.getId())"
_REQ = ("public class Req { Long id; Long userId; public Long getId() { return id; } "
        "public Long getUserId() { return userId; } public void setUserId(Long u) { userId = u; } }")
_PATHS = """@Service public class Paths { OrderRepo orders;
 public void upd(Req dto, Me me) { if (!dto.getUserId().equals(me.getId())) { throw new RuntimeException(); }
   orders.deleteById(dto.getId()); }
 public Order rd(Req dto, Me me) { if (!dto.getUserId().equals(me.getId())) { throw new RuntimeException(); }
   return orders.findById(dto.getId()).get(); }
 public void deep(Req dto, Me me) { same(dto.getUserId(), me); orders.deleteById(dto.getId()); }
 public void same(Long u, Me me) { if (!u.equals(me.getId())) { throw new RuntimeException(); } }
 public void own(Req dto, Me me) { if (!dto.getUserId().equals(me.getId())) { throw new RuntimeException(); }
   orders.deleteById(dto.getUserId()); }
 public boolean notMine(Order o, Me me, boolean lax) { if (lax) { return false; }
   return !o.getUserId().equals(me.getId()); }
 public boolean notMineT(Order o, Me me, boolean lax) { return lax ? false : !o.getUserId().equals(me.getId()); }
 public boolean mineNull(Order o, Me me) { if (o == null) { return false; }
   return o.getUserId().equals(me.getId()); }
 public Order orNull(Long id) { Order o = orders.findById(id).orElse(null); return o == null ? null : o; } }"""

_UID = 'private Long getUserId() { return Long.valueOf(request.getHeader("X-User-Id")); }'

_NEAR = {
    # 1: a refusal somewhere in the value is not a refusal
    "orElse": "return orders.findById(id).map(ResponseEntity::ok).orElse(ResponseEntity.notFound().build());",
    "orElseNew": "return orders.findById(id).map(o -> new ResponseEntity<>(o, HttpStatus.OK))"
                 ".orElse(new ResponseEntity<>(HttpStatus.NOT_FOUND));",
    "ternary": "Order o = orders.findById(id).orElse(null); "
               "return o == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(o);",
    "present": "Optional<Order> o = orders.findById(id); "
               "return o.isPresent() ? ResponseEntity.ok(o.get()) : ResponseEntity.notFound().build();",
    "errkey": _LOAD + 'return Map.of("error", "", "data", o);',
    "errarg": _LOAD + 'return new Result(o, "error");',
    "errbody": _LOAD + "return ResponseEntity.status(404).body(o);",
    "service": "return paths.orNull(id);",
    "wrongArm": _LOAD + f"return {_SAME} ? ResponseEntity.status(403).build() : ResponseEntity.ok(o);",
    "orArm": _LOAD + f"return lax || {_SAME} ? ResponseEntity.ok(o) : ResponseEntity.status(403).build();",
    # 2: a user id of the request says nothing about the object
    "dtoUpd": "paths.upd(req, me); return null;",
    "dtoRead": "return paths.rd(req, me);",
    "dtoDeep": "paths.deep(req, me); return null;",
    "dtoHere": f"if (!req.getUserId().equals(me.getId())) {{ {_T} }} orders.deleteById(req.getId()); return null;",
    "setOwner": _LOAD + f"o.setUserId(req.getUserId()); if (!{_SAME}) {{ {_T} }} orders.delete(o); return null;",
    "keyed": f"Key k = new Key(req.getId(), req.getUserId()); if (!k.getUserId().equals(me.getId())) {{ {_T} }} "
             "orders.deleteById(req.getId()); return null;",
    # 5
    "lax": _LOAD + f"if (paths.notMine(o, me, lax)) {{ {_T} }} orders.delete(o); return null;",
    "laxTernary": _LOAD + f"if (paths.notMineT(o, me, lax)) {{ {_T} }} orders.delete(o); return null;",
    "orAssign": _LOAD + f"boolean mine = {_SAME}; mine |= lax; if (!mine) {{ {_T} }} orders.delete(o); return null;",
    "branchAssign": _LOAD + f"boolean mine = {_SAME}; if (lax) {{ mine = true; }} if (!mine) {{ {_T} }} "
                            "orders.delete(o); return null;",
    "otherLoaded": _LOAD + "Order b = orders.findById(uid).get(); if (lax) { o = b; } "
                           f"if (!{_SAME}) {{ {_T} }} orders.deleteById(id); return null;",
    # 6
    "headerUser": _LOAD + f"if (!o.getUserId().equals(getUserId())) {{ {_T} }} orders.delete(o); return null;",
    "headerOr": _LOAD + 'Long who = Long.valueOf(request.getHeader("u")); if (who == null) { who = me.getId(); } '
                        f"if (!o.getUserId().equals(who)) {{ {_T} }} orders.delete(o); return null;",
    "mixedUser": _LOAD + f"if (!o.getUserId().equals(whoAmI(me))) {{ {_T} }} orders.delete(o); return null;",
    # minor: the finally block runs when the check has thrown
    "arrowCase": "switch (uid.intValue()) { case 1 -> orders.deleteById(id); default -> log.info(\"x\"); } "
                 "return null;",
    "finally": _LOAD + f"try {{ if (!{_SAME}) {{ {_T} }} }} finally {{ orders.delete(o); }} return null;",
}
_FINE = {
    "refusalArm": _LOAD + f"return {_SAME} ? ResponseEntity.ok(o) : ResponseEntity.status(403).build();",
    "refusalIf": _LOAD + f'if (!{_SAME}) {{ return ResponseEntity.status(HttpStatus.FORBIDDEN).body("no"); }} '
                         "return ResponseEntity.ok(o);",
    "refusalNew": _LOAD + f'if (!{_SAME}) {{ return new ResponseEntity<>(Map.of("error", "no"), '
                          "HttpStatus.FORBIDDEN); } orders.delete(o); return null;",
    "refusalError": _LOAD + f'if (!{_SAME}) {{ return Result.error("not yours"); }} orders.delete(o); return null;',
    "sameId": "paths.own(req, me); return null;",
    "nullTest": _LOAD + f"if (!paths.mineNull(o, me)) {{ {_T} }} orders.delete(o); return null;",
    "principalHelper": _LOAD + f"if (!o.getUserId().equals(principalId())) {{ {_T} }} orders.delete(o); return null;",
    "staticHelper": _LOAD + f"if (!o.getUserId().equals(Sec.getUserId())) {{ {_T} }} orders.delete(o); return null;",
    "tryFinally": f"try {{ {_LOAD}if (!{_SAME}) {{ {_T} }} orders.delete(o); }} finally {{ log.info(\"x\"); }} return null;",
}


def _path_handler(name: str, body: str) -> str:
    extra = (f"HttpServletRequest request; Paths paths; {_UID}\n"
             " private Long whoAmI(Me me) { if (request != null) { return Long.valueOf(1); } return me.getId(); }\n"
             ' private String principalId() { return SecurityContextHolder.getContext().getAuthentication().getName(); }\n'
             " @PostMapping")
    text = _handler(name, body).replace("@PostMapping", extra, 1)
    return text.replace("@RequestParam Long uid,", "@RequestParam Long uid, @RequestBody Req req, "
                                                   "@RequestParam boolean lax,")


def test_every_path_to_the_object_is_checked(tmp_path):
    cases = {**_NEAR, **_FINE}
    files = {**_ORDER, "Req": _REQ, "Paths": _PATHS,
             "Sec": "public class Sec { public static String getUserId() "
                    "{ return SecurityContextHolder.getContext().getAuthentication().getName(); } }",
             **{f"H{n}": _path_handler(n, b) for n, b in cases.items()}}
    found = scan(tmp_path, files)
    assert {n for n in cases if named(found, "JAVA-AUTHZ-004", f"h{n}")} == set(_NEAR)


def test_a_method_meta_annotation_replaces_the_class_role(tmp_path):
    body = ('@RestController @PreAuthorize("hasRole(\'ADMIN\')") public class {0} {{ OrderRepo orders;\n'
            ' {1} @DeleteMapping("/{0}/{{id}}") public void h{0}(@PathVariable Long id) {{ orders.deleteById(id); }} }}')
    found = scan(tmp_path, {**_ORDER,
                            "IsUser": '@PreAuthorize("hasRole(\'USER\')") public @interface IsUser {}',
                            "Plain": "public @interface Plain {}",
                            "Meta": body.format("Meta", "@IsUser"), "Own": body.format("Own", "@Plain")})
    assert named(found, "JAVA-AUTHZ-004", "hMeta") and not named(found, "JAVA-AUTHZ-004", "hOwn")


_USER = "@Entity @Data public class SysUser { @Id Long id; String name; String role; String status; }"


@pytest.mark.parametrize("value", [
    "norm(u.getRole())", "build(u.getRole())", "pick(u.getRole())",
    "switch (u.getName()) { case \"a\" -> u.getRole(); default -> \"user\"; }"])
def test_a_value_from_a_helper_is_still_the_clients(tmp_path, value):
    helpers = ('private String norm(String s) { return s == null ? "user" : s.trim(); }\n'
               " private String build(String s) { StringBuilder b = new StringBuilder(); b.append(s); "
               "return b.toString(); }\n private String pick(String s) { String t = \"x\"; "
               "for (char c : s.toCharArray()) { t += c; } return t; }")
    for kind, entity in (("mapper", _USER.replace("@Entity ", "").replace("@Id ", "")), ("jpa", _USER)):
        repo = ("@org.apache.ibatis.annotations.Mapper public interface Store { "
                '@org.apache.ibatis.annotations.Insert("insert into u values(#{name},#{role},#{status})") '
                "int save(SysUser u); }" if kind == "mapper"
                else "public interface Store extends JpaRepository<SysUser, Long> {}")
        found = scan(tmp_path / kind, {"SysUser": entity, "Store": repo, "C":
                     f"@RestController public class C {{ Store store; {helpers}\n"
                     f' @PostMapping("/u") public void h(@RequestBody SysUser u) {{ u.setRole({value}); '
                     'u.setStatus("0"); store.save(u); } }'})
        assert any("role" in f.description for f in named(found, "JAVA-AUTHZ-009", "h")), kind


def test_a_mybatis_mapper_is_no_converter(tmp_path):
    imports = "import org.apache.ibatis.annotations.*;\n"
    write = {"SysUser": "@Data public class SysUser { Long id; String role; String status; }",
             "UQ": "@Data public class UQ { String status; }",
             "C": "@RestController public class C { SysUserMapper m;\n"
                  ' @PostMapping("/u") public void h(@RequestBody UQ q) { m.page(q); } }'}
    mapper = (imports + "@Mapper public interface SysUserMapper { "
              '@Select("select * from u where status=#{status}") List<SysUser> page(UQ q); '
              '@Insert("insert into u values(#{role})") int insert(SysUser u); }')
    found = scan(tmp_path, {**write, "SysUserMapper": mapper})
    assert not named(found, "JAVA-AUTHZ-009", "h")


_CRED = {"Cred": "@Entity @Data public class Cred { @Id Long id; String apiKey; }",
         "UserRepo": "public interface UserRepo extends JpaRepository<User, Long> {}"}


def _exposed(tmp_path, user: str, body: str, returns: str = "User") -> list:
    files = {**_CRED, "User": user, "C": "@RestController public class C { UserRepo repo;\n"
             f' @GetMapping("/x") public {returns} h() {{ {body} }} }}'}
    return [f for f in scan(tmp_path, files) if f.check_id == "JAVA-AUTHZ-010"]


def test_blanking_one_field_leaves_a_nested_secret(tmp_path):
    user = "@Entity @Data public class User { @Id Long id; String password; @OneToOne Cred cred; }"
    found = _exposed(tmp_path, user, 'User u = repo.findById(1L).get(); u.setPassword(""); return u;')
    assert len(found) == 1 and "apiKey" in found[0].description


@pytest.mark.parametrize("value", ['Map.of("v", v, "u", u)', 'Map.of("u", u, "v", v)',
                                   'Map.of("u", u, "v", repo.findById(2L).get())'])
def test_blanking_counts_for_one_variable(tmp_path, value):
    user = "@Entity @Data public class User { @Id Long id; String password; }"
    found = _exposed(tmp_path, user, "User u = repo.findById(1L).get(); User v = repo.findById(2L).get(); "
                                     f'u.setPassword(""); return {value};', "Object")
    assert found


def test_the_blanked_object_alone_is_left_out(tmp_path):
    user = "@Entity @Data public class User { @Id Long id; String password; }"
    body = 'User u = repo.findById(1L).get(); u.setPassword(""); return ResponseEntity.ok(u);'
    assert not _exposed(tmp_path, user, body, "ResponseEntity<User>")


def _combined(tmp_path, files: dict):
    from test_java_object_proofs import _APP, _IMPORTS, _POM
    tree = {"pom.xml": _POM, **{f"src/main/java/app/{n}.java": f"package app;\n{_IMPORTS}\n{b}\n"
                                for n, b in {"App": _APP, **files}.items()}}
    write_tree(tmp_path, tree)
    return spring_combined.SpringCombinedAnalyzer(tmp_path).analyze().findings


def test_the_object_rules_are_low_and_keep_a_higher_older_severity(tmp_path, monkeypatch):
    from languages.java import spring_analyzer
    files = {**_ORDER,
             "C": "@RestController public class C { OrderRepo orders;\n"
                  ' @PutMapping("/o/{id}") public void h(@PathVariable Long id) { orders.deleteById(id); }\n'
                  ' @PostMapping("/o") public void add(@RequestBody Order o, @RequestParam String role) '
                  "{ orders.save(o); }\n"
                  ' @PostMapping("/r") public void r(@RequestParam String role) '
                  '{ if (role.equals("ADMIN")) { orders.deleteAll(); } } }'}
    ours = ("JAVA-AUTHZ-004", "JAVA-AUTHZ-006", "JAVA-AUTHZ-009")
    found = _combined(tmp_path, files)
    got = [f for f in found if f.check_id in ours]
    assert {f.check_id for f in got} == set(ours)
    # 009 takes the place of the medium MASS-001 and keeps its level
    assert {(f.check_id, f.severity) for f in got} == {("JAVA-AUTHZ-004", "low"), ("JAVA-AUTHZ-006", "low"),
                                                       ("JAVA-AUTHZ-009", "medium")}
    assert not [f for f in found if f.check_id == "MASS-001" and "add" in f.description]

    real = spring_analyzer.SpringAnalyzer.analyze

    def louder(self):
        result = real(self)
        for f in result.findings:
            if f.check_id in ("IDOR-001", "MASS-001"):
                f.severity = "high"
        return result

    monkeypatch.setattr(spring_analyzer.SpringAnalyzer, "analyze", louder)
    engine_analyzers.project.clear_cache() if hasattr(engine_analyzers, "project") else None
    found = _combined(tmp_path / "again", files)
    assert [f.severity for f in found if f.check_id == "JAVA-AUTHZ-004"] == ["high"]
    assert "high" in [f.severity for f in found if f.check_id == "JAVA-AUTHZ-009"]


_A, _B = "orders.findById(a).get()", "orders.findById(b).get()"
_TWO = {
    "plain": f"return lax ? {_B} : {_A};",
    "orElseThrow": "return lax ? orders.findById(b).orElseThrow() : orders.findById(a).orElseThrow();",
    "notNull": f"return b != null ? {_B} : {_A};",
    "nested": f"return lax ? null : (b != null ? {_B} : {_A});",
    "outerGet": "return (lax ? orders.findById(b) : orders.findById(a)).get();",
    "fixed": f"return lax ? orders.findById(1L).get() : {_A};",
    "local": f"Order o = lax ? {_B} : {_A}; return o;",
    "localArm": f"Order o = lax ? {_B} : {_A}; return lax ? o : null;",
    "switched": f"return switch (b.intValue()) {{ case 1 -> {_B}; default -> {_A}; }};",
    "switchArm": f"return lax ? switch (b.intValue()) {{ case 1 -> {_B}; default -> {_A}; }} : null;",
}
_ONE = {
    "single": f"return {_A};",
    "orNull": f"Order o = {_A}; return lax ? o : null;",
    "same": "return lax ? orders.findById(a).get() : orders.findById(a).orElseThrow();",
}


def test_a_helper_that_may_give_either_of_two_objects_proves_nothing(tmp_path):
    cases = {**_TWO, **_ONE}
    files = {**_ORDER}
    for n, body in cases.items():
        files[f"S{n}"] = (f"@Service public class S{n} {{ OrderRepo orders;\n"
                          f" public Order pick(Long a, Long b, boolean lax) {{ {body} }} }}")
        files[f"H{n}"] = (f"@RestController public class H{n} {{ OrderRepo orders; S{n} s;\n"
                          f' @PostMapping("/{n}/{{id}}") public void h{n}(@PathVariable Long id, @RequestParam Long uid, '
                          "@RequestParam boolean force, @AuthenticationPrincipal Me me) { "
                          f"Order o = s.pick(id, uid, force); if (!{_SAME}) {{ {_T} }} orders.deleteById(id); }} }}")
    found = scan(tmp_path, files)
    assert {n for n in cases if named(found, "JAVA-AUTHZ-004", f"h{n}")} == set(_TWO)


_PW = "u.setPassword(null);"
_SKIPPED = {
    "continue": f"for (User u : l) {{ if (u.getName() == null) {{ continue; }} {_PW} }}",
    "break": f"for (User u : l) {{ if (u.getName() == null) {{ break; }} {_PW} }}",
    "return": f"for (User u : l) {{ if (u.getName() == null) {{ return l; }} {_PW} }}",
    "throw": f"for (User u : l) {{ if (u.getName() == null) {{ throw new RuntimeException(); }} {_PW} }}",
    "deep": f"for (User u : l) {{ if (u.getName() != null) {{ for (int i = 0; i < 2; i++) {{ continue; }} }} {_PW} }}",
    "lambda": f"l.forEach(u -> {{ if (u.getName() == null) {{ return; }} {_PW} }});",
}
_ALWAYS = {
    "loop": f"for (User u : l) {{ {_PW} }}",
    "after": f"for (User u : l) {{ {_PW} if (u.getName() == null) {{ continue; }} }}",
    "each": f"l.forEach(u -> {{ {_PW} }});",
}


@pytest.mark.parametrize("name", [*_SKIPPED, *_ALWAYS])
def test_blanking_in_a_loop_counts_only_when_every_item_gets_there(tmp_path, name):
    user = "@Entity @Data public class User { @Id Long id; String name; String password; }"
    body = f"List<User> l = repo.findAll(); {({**_SKIPPED, **_ALWAYS})[name]} return l;"
    found = _exposed(tmp_path, user, body, "List<User>")
    assert [f.confidence for f in found] == (["REVIEW"] if name in _SKIPPED else [])
