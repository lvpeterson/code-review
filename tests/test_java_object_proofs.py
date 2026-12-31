"""The closed list of proofs that lets JAVA-AUTHZ-004 say nothing, and the near misses that must stay
REVIEW; the property rules that are always REVIEW."""
import pytest

from checks.javaengine import rules_object
from javaengine_util import fresh_model, write_tree
from languages.java import engine_analyzers

_POM = """<project><groupId>a</groupId><artifactId>a</artifactId><version>1</version><dependencies>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency>
</dependencies></project>"""

_IMPORTS = """import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.*;
import org.springframework.context.annotation.*;
import org.springframework.beans.BeanUtils;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.access.prepost.*;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.data.jpa.repository.JpaRepository;
import com.fasterxml.jackson.annotation.*;
import org.modelmapper.ModelMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.persistence.*;
import lombok.*;
import java.security.Principal;
import java.util.*;
"""

_APP = ("@SpringBootApplication @EnableMethodSecurity public class App {"
        " public static void main(String[] a) { SpringApplication.run(App.class, a); } }")


def scan(root, files: dict[str, str], app: str = _APP):
    tree = {"pom.xml": _POM}
    for name, body in {"App": app, **files}.items():
        tree[f"src/main/java/app/{name}.java"] = f"package app;\n{_IMPORTS}\n{body}\n"
    write_tree(root, tree)
    model = fresh_model(root)
    routes = engine_analyzers._discover(model)
    engine_analyzers.rules_auth.check(model, routes)
    return rules_object.check(model, routes)


def named(found, rule: str, handler: str) -> list:
    return [f for f in found if f.check_id == rule and f"({handler})" in f.description]


_ORDER = {
    "Me": "public class Me { public Long getId() { return 1L; } public String getName() { return \"\"; }"
          " public boolean isAdmin() { return false; } }",
    "Order": """@Entity @Data public class Order { @Id Long id; Long userId; Long lastEditorId; String owner; String note;
 List<Like> likes; }""",
    "Like": "@Entity @Data public class Like { @Id Long id; Long userId; }",
    "OrderRepo": """public interface OrderRepo extends JpaRepository<Order, Long> {
 Optional<Order> findByIdAndUserId(Long id, Long userId); void deleteByIdAndUserId(Long id, Long userId);
 boolean existsByIdAndUserId(Long id, Long userId); Order findByIdOrUserId(Long id, Long userId);
 Order findByIdAndTenantId(Long id, Long tenantId); Order findByIdAndUserIdNot(Long id, Long userId); }""",
    "View": "public class View { public View(Order o) {} public void setMine(boolean b) {} "
            "public void setLiked(boolean b) {} public void setCount(int i) {} }",
    "Guard": "public class Guard { public static boolean owns(Me me, Order o) "
             "{ return me.getId().equals(o.getUserId()); }\n public static boolean maybe(Me me, Order o) "
             "{ if (o.getNote() == null) { return true; } return me.getId().equals(o.getUserId()); } }",
    "Svc": """@Service public class Svc { OrderRepo orders;
 public void touch(Order o) { if (orders.findById(o.getId()).isEmpty()) { orders.save(o); } }
 public Order mine(Long id, Me me) { Order o = orders.findById(id).get();
   if (!o.getUserId().equals(me.getId())) { throw new RuntimeException(); } return o; }
 public Order mineOrNull(Long id, Me me) { Order o = orders.findById(id).get();
   if (!o.getUserId().equals(me.getId())) { return null; } return o; }
 public void require(Order o, Me me) { if (!o.getUserId().equals(me.getId())) { throw new RuntimeException(); } }
 public void warn(Order o, Me me) { if (!o.getUserId().equals(me.getId())) { return; } }
 public void sometimes(Order o, Me me, boolean x) { if (x) { return; }
   if (!o.getUserId().equals(me.getId())) { throw new RuntimeException(); } }
 public boolean isMine(Long id, Me me) { Order o = orders.findById(id).get();
   if (!o.getUserId().equals(me.getId())) { return false; } return true; } }""",
}

_LOAD = "Order o = orders.findById(id).get(); "
_SAME = "o.getUserId().equals(me.getId())"
_REFUSE = "{ throw new RuntimeException(); }"
_DEL = " orders.delete(o); return null;"
_VIEW = " return new View(o);"

# proof -> (accepted bodies, near misses)
_GUARDS = {
    "guard": ([
        _LOAD + f"if (!{_SAME}) {_REFUSE}" + _VIEW,
        _LOAD + f"if (!{_SAME}) {_REFUSE}" + _DEL,
        _LOAD + f"if (o == null || !{_SAME}) {_REFUSE}" + _DEL,
        _LOAD + f"if (!Objects.equals(o.getUserId(), me.getId())) {_REFUSE}" + _DEL,
        _LOAD + "if (o.getUserId() != me.getId()) { return null; }" + _DEL,
        _LOAD + f"if ({_SAME}) {{ orders.delete(o); }} return null;",
        _LOAD + f"if ({_SAME}) {{ return new View(o); }} return null;",
        _LOAD + f"if ({_SAME}) {{ orders.delete(o); return null; }} else {_REFUSE}",
        _LOAD + f"boolean same = {_SAME}; if (!same) {_REFUSE}" + _DEL,
        _LOAD + f"if (!Guard.owns(me, o)) {_REFUSE}" + _DEL,
        _LOAD + "svc.require(o, me);" + _DEL,
        _LOAD + f"if (!{_SAME}) {_REFUSE} svc.touch(o);" + _DEL,
        "return new View(svc.mine(id, me));",
        "View v = new View(svc.mineOrNull(id, me)); return v;",
        "if (!orders.existsByIdAndUserId(id, me.getId())) { throw new RuntimeException(); } "
        "orders.deleteById(id); return null;",
        f"try {{ {_LOAD}if (!{_SAME}) {_REFUSE}" + _DEL + " } catch (Exception e) { return null; }",
        f"return orders.findById(id).map(o -> {{ if (!{_SAME}) {_REFUSE} orders.delete(o); "
        "return new View(o); }).orElseThrow();",
    ], [
        f"return orders.findById(id).map(o -> {{ if (strict) {{ if (!{_SAME}) {_REFUSE} }} "
        "return new View(o); }).orElseThrow();",
        "return orders.findById(id).map(o -> new View(o)).orElseThrow();",
        f"Optional<Order> f = orders.findById(id); f.map(o -> {{ if (!{_SAME}) {_REFUSE} return o; }}); "
        "return new View(f.get());",
        _LOAD + f"if (!force && !{_SAME}) {_REFUSE}" + _DEL,
        _LOAD + f"if (!{_SAME} && !me.isAdmin()) {_REFUSE}" + _DEL,
        _LOAD + f"if ({_SAME} || me.isAdmin()) {{ orders.delete(o); }} return null;",
        _LOAD + f"if (strict) {{ if (!{_SAME}) {_REFUSE} }}" + _DEL,
        _LOAD + f"if (strict) {{ if (!{_SAME}) {_REFUSE} }}" + _VIEW,
        _LOAD + f"switch (o.getNote()) {{ case \"a\": if (!{_SAME}) {_REFUSE} break; default: break; }}" + _DEL,
        _LOAD + f"try {{ if (!{_SAME}) {_REFUSE} }} catch (Exception e) {{ log.warn(\"x\"); }}" + _DEL,
        _LOAD + "try { svc.require(o, me); } catch (Exception e) { log.warn(\"x\"); }" + _DEL,
        _LOAD + f"if (!{_SAME}) {{ log.warn(\"x\"); }}" + _DEL,
        _LOAD + "orders.delete(o); " + f"if (!{_SAME}) {_REFUSE} return null;",
        _LOAD + f"if (me.getId().equals(o.getLastEditorId())) {{ return new View(o); }}" + _VIEW,
        _LOAD + f"if ({_SAME}) {{ View v = new View(o); v.setMine(true); return v; }}" + _VIEW,
        _LOAD + f"View v = new View(o); v.setCount({_SAME} ? 1 : 0); return v;",
        _LOAD + "View v = new View(o); v.setLiked(o.getLikes().stream().anyMatch(l -> "
                "l.getUserId().equals(me.getId()))); return v;",
        _LOAD + "boolean liked = o.getLikes().stream().anyMatch(l -> l.getUserId().equals(me.getId()));" + _DEL,
        _LOAD + f"View v = new View(o); v.setMine({_SAME}); return v;",
        _LOAD + f"boolean ok = true; if (strict) {{ ok = {_SAME}; }} if (!ok) {_REFUSE}" + _DEL,
        _LOAD + f"boolean x = strict && checkIt({_SAME});" + _DEL,
        _LOAD + "if (!o.getUserId().equals(uid)) " + _REFUSE + _VIEW,
        _LOAD + f"if (!{_SAME}) {{ orders.delete(o); throw new RuntimeException(); }} return null;",
        _LOAD + f"if (!{_SAME}) {{ return new View(o); }}" + _DEL,
        _LOAD + "svc.warn(o, me);" + _DEL,
        _LOAD + f"svc.touch(o); if (!{_SAME}) {_REFUSE}" + _DEL,
        _LOAD + "svc.sometimes(o, me, strict);" + _DEL,
        _LOAD + "if (strict && svc.mine(id, me) != null) { log.warn(\"x\"); }" + _DEL,
        _LOAD + f"if (!Guard.maybe(me, o)) {_REFUSE}" + _DEL,
        "boolean mine = svc.isMine(id, me); orders.deleteById(id); return null;",
        _LOAD + "View v = new View(o); v.setMine(svc.isMine(id, me)); return v;",
        f"Order o = null; try {{ o = orders.findById(id).get(); if (!{_SAME}) {_REFUSE} }} "
        "catch (Exception e) { log.warn(\"x\"); }" + _VIEW,
        f"for (Like x : orders.findById(id).get().getLikes()) {{ {_LOAD}if (!{_SAME}) {_REFUSE} }}"
        " return new View(orders.findById(id).get());",
    ]),
    "scoped lookup": ([
        "return new View(orders.findByIdAndUserId(id, me.getId()).get());",
        "orders.deleteByIdAndUserId(id, me.getId()); return null;",
    ], [
        "return new View(orders.findByIdAndUserId(id, uid).get());",
        "return new View(orders.findByIdAndUserId(id, strict ? me.getId() : uid).get());",
        "return new View(orders.findByIdOrUserId(id, me.getId()));",
        "return new View(orders.findByIdAndUserIdNot(id, me.getId()));",
        "return new View(orders.findByIdAndTenantId(id, me.getId()));",
    ]),
}


def _handler(name: str, body: str) -> str:
    return (f'@RestController public class H{name} {{ OrderRepo orders; Svc svc; org.slf4j.Logger log; '
            f'boolean strict;\n @PostMapping("/{name}/{{id}}") public View h{name}(@PathVariable Long id, '
            f'@RequestParam Long uid, @RequestParam boolean force, @AuthenticationPrincipal Me me) '
            f'{{ {body} }} }}')


@pytest.mark.parametrize("proof", list(_GUARDS))
def test_guards_and_lookups(tmp_path, proof):
    accepted, near = _GUARDS[proof]
    assert len(near) >= 3
    cases = {**{f"ok{i}": b for i, b in enumerate(accepted)}, **{f"no{i}": b for i, b in enumerate(near)}}
    found = scan(tmp_path, {**_ORDER, **{f"H{n}": _handler(n, b) for n, b in cases.items()}})
    reported = {n for n in cases if named(found, "JAVA-AUTHZ-004", f"h{n}")}
    assert reported == {f"no{i}" for i in range(len(near))}, {n: cases[n] for n in cases}


_READ, _DROP = "return orders.findById(id).get();", "orders.deleteById(id); return null;"
_SPEL = {
    "PostAuthorize": ([
        ("GetMapping", "returnObject.owner == authentication.name", _READ),
        ("GetMapping", "returnObject.userId == principal.id", _READ),
        ("GetMapping", "authentication.name == returnObject.getOwner()", _READ),
        ("GetMapping", "returnObject.owner.equals(principal.username)", _READ),
        ("GetMapping", "returnObject != null and returnObject.owner == authentication.name", _READ),
    ], [
        ("GetMapping", "returnObject != null", _READ),
        ("GetMapping", "hasRole('USER') or returnObject.userId == principal.id", _READ),
        ("GetMapping", "returnObject.owner == authentication.name or returnObject.note == 'x'", _READ),
        ("GetMapping", "returnObject.owner != authentication.name", _READ),
        ("GetMapping", "!(returnObject.owner == authentication.name)", _READ),
        ("GetMapping", "returnObject.owner == 'admin'", _READ),
        ("DeleteMapping", "returnObject.userId == principal.id",
         "Order o = orders.findById(id).get(); orders.deleteById(id); return o;"),
    ]),
    "PreAuthorize": ([
        ("DeleteMapping", "#id == authentication.principal.id", _DROP),
        ("DeleteMapping", "isAuthenticated() and #id == principal.id", _DROP),
    ], [
        ("DeleteMapping", "#id != null", _DROP),
        ("DeleteMapping", "hasRole('USER') or #id == principal.id", _DROP),
        ("DeleteMapping", "#uid == principal.id", _DROP),
        ("DeleteMapping", "@perms.owns(#id)", _DROP),
        ("DeleteMapping", "hasRole('USER')", _DROP),
        ("DeleteMapping", "hasAuthority('order:delete')", _DROP),
        ("DeleteMapping", "hasRole('TENANT_ADMIN')", _DROP),
        ("DeleteMapping", "hasRole('ORG_ADMIN')", _DROP),
        ("DeleteMapping", "hasAnyRole('ADMIN','USER')", _DROP),
        ("DeleteMapping", "hasRole('ADMIN') or isAuthenticated()", _DROP),
    ]),
}


def _annotated(name: str, annotation: str, verb: str, body: str, on_class: str = "") -> str:
    return (f'@RestController {on_class} public class H{name} {{ OrderRepo orders;\n {annotation}\n'
            f' @{verb}("/{name}/{{id}}") public Order h{name}(@PathVariable Long id, @RequestParam Long uid) '
            f'{{ {body} }} }}')


@pytest.mark.parametrize("kind", list(_SPEL))
def test_expressions(tmp_path, kind):
    accepted, near = _SPEL[kind]
    files = dict(_ORDER)
    for prefix, cases in (("ok", accepted), ("no", near)):
        for i, (verb, spel, body) in enumerate(cases):
            files[f"H{prefix}{i}"] = _annotated(f"{prefix}{i}", f'@{kind}("{spel}")', verb, body)
    found = scan(tmp_path, files)
    reported = {n[1:] for n in files if n.startswith("H") and named(found, "JAVA-AUTHZ-004", "h" + n[1:])}
    assert reported == {f"no{i}" for i in range(len(near))}


_ADMINS = ([("@PreAuthorize(\"hasRole('ADMIN')\")", ""),
            ("@PreAuthorize(\"hasAuthority('ROLE_SUPER_ADMIN') and isAuthenticated()\")", ""),
            ('@Secured("ROLE_ADMIN")', ""),
            ("", "@PreAuthorize(\"hasRole('ADMIN')\")")],
           [("@PreAuthorize(\"isAuthenticated()\")", "@PreAuthorize(\"hasRole('ADMIN')\")"),
            ('@Secured("ROLE_TENANT_ADMIN")', ""),
            ('@Secured({"ROLE_ADMIN", "ROLE_USER"})', ""),
            ("@PreAuthorize(\"hasRole('ADMIN_VIEWER')\")", "")])


def test_administrator_routes(tmp_path):
    enable = _APP.replace("@EnableMethodSecurity", "@EnableMethodSecurity(securedEnabled = true)")
    accepted, near = _ADMINS
    files = dict(_ORDER)
    for prefix, cases in (("ok", accepted), ("no", near)):
        for i, (on_method, on_class) in enumerate(cases):
            files[f"H{prefix}{i}"] = _annotated(f"{prefix}{i}", on_method, "DeleteMapping", _DROP, on_class)
    found = scan(tmp_path / "on", files, enable)
    reported = {n[1:] for n in files if n.startswith("H") and named(found, "JAVA-AUTHZ-004", "h" + n[1:])}
    assert reported == {f"no{i}" for i in range(len(near))}
    off = scan(tmp_path / "off", files, _APP.replace("@EnableMethodSecurity", ""))
    assert all(named(off, "JAVA-AUTHZ-004", f"hok{i}") for i in range(len(accepted)))


# -- the removed broader proofs ----------------------------------------------

def test_neither_a_public_list_nor_a_permission_proves_anything(tmp_path):
    found = scan(tmp_path, {
        "Sec": """@Configuration public class Sec { @Bean org.springframework.security.web.SecurityFilterChain chain(
 org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
 http.authorizeHttpRequests(a -> a.requestMatchers("/c/**").permitAll().anyRequest().authenticated());
 return http.build(); } }""",
        "Contract": "@Entity @Data public class Contract { @Id Long id; Long companyId; }",
        "ContractRepo": "public interface ContractRepo extends JpaRepository<Contract, Long> {}",
        "C": """@RestController public class C { ContractRepo repo;
 @GetMapping("/c") public List<Contract> all() { return repo.findAll(); }
 @GetMapping("/c/{id}") public Contract one(@PathVariable Long id) { return repo.findById(id).get(); }
 @PreAuthorize("hasAuthority('contract:edit')") @DeleteMapping("/d/{id}") public void drop(@PathVariable Long id) {
   repo.deleteById(id); } }"""})
    assert named(found, "JAVA-AUTHZ-004", "one") and named(found, "JAVA-AUTHZ-004", "drop")


def test_a_public_read_of_an_owned_object_is_reported(tmp_path):
    found = scan(tmp_path, {**_ORDER, "C": """@RestController public class C { OrderRepo orders;
 @GetMapping("/a/{id}") public Order a(@PathVariable Long id) { return orders.findById(id).get(); } }"""},
                 "public class App {}")
    assert [f.severity for f in named(found, "JAVA-AUTHZ-004", "a")] == ["low"]


# -- property rules: always REVIEW --------------------------------------------

_U = {"User": "@Entity @Data public class User { @Id Long id; String name; String role; boolean enabled; }",
      "UserDto": "@Data public class UserDto { String name; String role; boolean enabled; }",
      "UserRepo": "public interface UserRepo extends JpaRepository<User, Long> {}"}


def _posts(cases: dict, fields: str) -> dict:
    return {f"H{n}": f'@RestController public class H{n} {{ {fields}\n @PostMapping("/{n}") public void h{n}'
                     f'(@RequestBody UserDto dto) {{ {b} }} }}' for n, b in cases.items()}


def test_copies_onto_a_stored_object(tmp_path):
    cases = {
        "struct": "repo.save(um.toEntity(dto));",
        "model": "User u = mm.map(dto, User.class); repo.save(u);",
        "onto": "User u = repo.findById(1L).get(); mm.map(dto, u); repo.save(u);",
        "svc": "svc.create(dto);",
        "ref": "repo.save(Optional.of(dto).map(um::toEntity).get());",
        "ignid": "User u = new User(); BeanUtils.copyProperties(dto, u, \"id\"); repo.save(u);",
        "safe": "User u = new User(); BeanUtils.copyProperties(dto, u, \"role\", \"enabled\"); repo.save(u);",
    }
    found = scan(tmp_path, {**_U, "UM": 'import org.mapstruct.Mapper;\n@Mapper(componentModel="spring") public interface UM '
                                        "{ User toEntity(UserDto d); }",
                            "Sv": "@Service public class Sv { UserRepo repo; ModelMapper mm; "
                                  "public void create(UserDto d) { repo.save(mm.map(d, User.class)); } }",
                            **_posts(cases, "UserRepo repo; UM um; ModelMapper mm; Sv svc;")})
    nine = [f for f in found if f.check_id == "JAVA-AUTHZ-009"]
    assert {f.confidence for f in nine} == {"REVIEW"}
    hit = {n for n in cases if any(f"h{n}" in f.description or f"/H{n}.java" in f.file.replace("\\", "/")
                                   for f in nine)}
    if any(f.file.endswith("Sv.java") for f in nine):
        hit.add("svc")
    assert hit == set(cases) - {"safe"}


def test_copies_and_saves_of_mybatis_classes(tmp_path):
    imports = ("import com.baomidou.mybatisplus.core.mapper.BaseMapper;\n"
               "import com.baomidou.mybatisplus.extension.service.IService;\n")
    tree = {"pom.xml": _POM}
    files = {
        "SysUser": "@Data public class SysUser { Long id; String name; String role; }",
        "UserDto": _U["UserDto"],
        "SysUserMapper": "@org.apache.ibatis.annotations.Mapper public interface SysUserMapper "
                         "extends BaseMapper<SysUser> { }",
        "Users": "public interface Users extends IService<SysUser> {}",
    }
    for n, (param, body) in {"copy": ("UserDto d", "SysUser u = new SysUser(); BeanUtils.copyProperties(d, u); "
                                                   "m.insert(u);"),
                             "save": ("SysUser u", "s.save(u);"), "upd": ("SysUser u", "s.updateById(u);")}.items():
        files[f"H{n}"] = (f'@RestController public class H{n} {{ SysUserMapper m; Users s;\n @PostMapping("/{n}") '
                          f"public void h{n}(@RequestBody {param}) {{ {body} }} }}")
    for name, body in files.items():
        tree[f"src/main/java/app/{name}.java"] = f"package app;\n{_IMPORTS}{imports}\n{body}\n"
    write_tree(tmp_path, tree)
    model = fresh_model(tmp_path)
    found = [f for f in rules_object.check(model, engine_analyzers._discover(model))
             if f.check_id == "JAVA-AUTHZ-009"]
    for n in ("copy", "save", "upd"):
        assert any(f"(h{n})" in f.description for f in found), n


def test_an_overwrite_with_the_request_value_is_none(tmp_path):
    cases = {"own": "d.setOwnerId(Long.valueOf(d.getOwnerId()));",
             "dflt": "d.setOwnerId(d.getOwnerId() == null ? 0L : d.getOwnerId());",
             "late": "if (d.getId() == null) { d.setOwnerId(1L); }",
             "good": "d.setOwnerId(1L);"}
    files = {"Doc": "@Data public class Doc { Long id; Long ownerId; }",
             "DocMapper": "public interface DocMapper { int insert(Doc d); }"}
    for n, b in cases.items():
        files[f"H{n}"] = (f'@RestController public class H{n} {{ DocMapper m;\n @PostMapping("/{n}") '
                          f"public void h{n}(@RequestBody Doc d) {{ {b} m.insert(d); }} }}")
    found = scan(tmp_path, files)
    assert {n for n in cases if named(found, "JAVA-AUTHZ-009", f"h{n}")} == {"own", "dflt", "late"}


def test_fields_that_are_not_stored_cannot_be_assigned(tmp_path):
    cases = {"Aa": "@Transient String status;", "Bb": "@Column(insertable=false, updatable=false) Long userId;",
             "Cc": "@Column(updatable=false) String createdBy;", "Dd": "String status;"}
    files = {}
    for n, field in cases.items():
        files[n] = f"@Entity @Data public class {n} {{ @Id Long id; String title; {field} }}"
        files[n + "Repo"] = f"public interface {n}Repo extends JpaRepository<{n}, Long> {{}}"
        files["H" + n] = (f'@RestController public class H{n} {{ {n}Repo repo;\n @PostMapping("/{n}") '
                          f"public void h{n}(@RequestBody {n} t) {{ repo.save(t); }} }}")
    found = scan(tmp_path, files)
    got = {n: any("can set" in f.description for f in named(found, "JAVA-AUTHZ-009", f"h{n}")) for n in cases}
    assert got == {"Aa": False, "Bb": False, "Cc": True, "Dd": True}


_PU = {"User": "@Entity @Data public class User { @Id Long id; String name; String password; }",
       "UserRepo": "public interface UserRepo extends JpaRepository<User, Long> {}",
       "K": 'public class K { public static final String MASK = "***"; }'}
_ONE = "User u = repo.findById(1L).get(); "
_ALL = "List<User> l = repo.findAll(); "


def test_a_secret_surely_blanked_or_never_set(tmp_path):
    clean = [_ONE + 'u.setPassword(""); return u;', _ONE + 'u.setPassword("***"); return u;',
             _ONE + "u.setPassword(null); return u;", _ONE + "u.setPassword(K.MASK); return u;",
             _ALL + 'l.forEach(u -> u.setPassword("")); return l;',
             _ALL + 'for (User u : l) { u.setPassword(null); } return l;',
             _ONE + "User r = new User(); r.setName(u.getName()); return r;"]
    dirty = [_ONE + 'if (x) { u.setPassword(""); } return u;', _ONE + "u.setPassword(u.getName()); return u;",
             _ONE + 'u.setPassword(""); u.setPassword(u.getName()); return u;',
             _ONE + 'if (x) { return u; } u.setPassword(""); return u;',
             _ONE + "User r = new User(); BeanUtils.copyProperties(u, r); return r;",
             _ONE + 'u.setPassword(""); u = repo.findById(2L).get(); return u;',
             _ALL + 'l.stream().forEach(u -> log(u)); return l;']
    files = dict(_PU)
    for prefix, cases in (("ok", clean), ("no", dirty)):
        for i, body in enumerate(cases):
            returns = "List<User>" if body.endswith("return l;") else "User"
            files[f"H{prefix}{i}"] = (f'@RestController public class H{prefix}{i} {{ UserRepo repo;\n '
                                      f'@GetMapping("/{prefix}{i}") public {returns} h{prefix}{i}'
                                      f"(@RequestParam boolean x) {{ {body} }} }}")
    found = scan(tmp_path, files)
    got = {n[1:] for n in files if n.startswith("H") and named(found, "JAVA-AUTHZ-010", "h" + n[1:])}
    assert got == {f"no{i}" for i in range(len(dirty))}
    assert {f.confidence for f in found if f.check_id == "JAVA-AUTHZ-010"} == {"REVIEW"}


def test_json_annotations_and_binder(tmp_path):
    files = {
        "Split": """@Entity public class Split { @Id Long id; String role;
 @JsonIgnore public String getRole() { return role; } @JsonProperty("role") public void setRole(String r) {} }""",
        "Open": """@Entity public class Open { @Id Long id; String password;
 @JsonProperty public String getPassword() { return password; } @JsonIgnore public void setPassword(String p) {} }""",
        "Lom": "@Entity @Data public class Lom { @Id Long id; @Getter(onMethod_ = @JsonIgnore) String password; }",
        "Nul": "@Entity public class Nul { @Id Long id; String password; public String getPassword() { return null; } }",
        "Star": "@Entity @Data public class Star { @Id Long id; String role; }",
        "SplitRepo": "public interface SplitRepo extends JpaRepository<Split, Long> {}",
        "StarRepo": "public interface StarRepo extends JpaRepository<Star, Long> {}",
        "C": """@RestController public class C { SplitRepo splits;
 @PostMapping("/s") public void split(@RequestBody Split s) { splits.save(s); }
 @GetMapping("/o") public Open open() { return null; }
 @GetMapping("/l") public Lom lom() { return null; }
 @GetMapping("/n") public Nul nul() { return null; } }""",
        "D": """@RestController public class D { StarRepo stars;
 @InitBinder void i(org.springframework.web.bind.WebDataBinder b) { b.setAllowedFields("*"); }
 @PostMapping("/f") public void star(@ModelAttribute Star s) { stars.save(s); } }"""}
    found = scan(tmp_path, files)
    (split,) = named(found, "JAVA-AUTHZ-009", "split")
    assert split.severity == "low" and "role" in split.description
    assert named(found, "JAVA-AUTHZ-009", "star")
    assert [n for n in ("open", "lom", "nul") if named(found, "JAVA-AUTHZ-010", n)] == ["open"]


def test_a_certain_looking_role_decision_is_review(tmp_path):
    found = scan(tmp_path, {"C": """@RestController public class C { java.util.List<String> all;
 @PostMapping("/a") public void a(@RequestParam boolean isAdmin) { if (isAdmin) { all.clear(); delete(); } }
 void delete() {} }"""})
    assert [(f.severity, f.confidence) for f in found if f.check_id == "JAVA-AUTHZ-006"] == [("low", "REVIEW")]


# -- the strict rules: one place a value comes from, and nothing written afterwards --------------------

_STRICT = {
    "Me": "@Entity public class Me { @Id Long id; Long userId; public Long getId() { return id; }"
          " public Long getUserId() { return userId; } public void setId(Long i) { id = i; } }",
    "Order": "@Entity @Data public class Order { @Id Long id; Long userId; }",
    "OrderRepo": "public interface OrderRepo extends JpaRepository<Order, Long> {"
                 " Order findByIdAndUserId(Long id, Long userId); }",
    "MeRepo": "public interface MeRepo extends JpaRepository<Me, Long> { Optional<Me> findByUsername(String u); }",
    "Item": "public class Item { Long id; public Long getId() { return id; } }",
    "Nest": "public class Nest { Item item; public Item getItem() { return item; } }",
    "Rec": "public record Rec(Long id, String note) {}",
}

_LOAD = "Order o = orders.findById(id).orElseThrow(); "


def _guard(who: str) -> str:
    return _LOAD + f"if (!o.getUserId().equals({who})) {{ throw new RuntimeException(); }} orders.delete(o);"


def _strict(tmp_path, body: str, params: str = "@PathVariable Long id") -> list:
    controller = f"""@RestController public class C {{ OrderRepo orders; MeRepo mes; HttpServletRequest request;
 private Long cookieId() {{ return Long.valueOf(request.getHeader("X-U")); }}
 private Long plain(Me m) {{ return m.getId(); }}
 private Long two(Me m) {{ if (m != null) {{ return m.getId(); }} return cookieId(); }}
 private Long late(Me m) {{ Long u = m.getId(); if (u == null) {{ u = cookieId(); }} return u; }}
 private Long chained(Me m) {{ return Optional.ofNullable(m).map(x -> x.getId()).orElse(cookieId()); }}
 private Order either(Long id, Long oid, boolean lax) {{ Order o = orders.findById(id).get();
   if (lax) {{ o = orders.findById(oid).get(); }} return o; }}
 private Order pick(Long id, Long oid, boolean lax) {{ if (lax) {{ return orders.findById(oid).get(); }}
   return orders.findById(id).get(); }}
 @PostMapping("/c/{{id}}") public void h({params}, @RequestParam Long oid, @RequestParam String as,
   @RequestParam boolean lax, @AuthenticationPrincipal Me me) {{ {body} }} }}"""
    found = scan(tmp_path, {**_STRICT, "C": controller})
    return named(found, "JAVA-AUTHZ-004", "h")


@pytest.mark.parametrize("body", [
    _guard("me.getId()"),
    "Long uid = me.getId(); " + _guard("uid"),
    _guard("plain(me)"),
    "Me who = mes.findByUsername(me.getName()).get(); " + _guard("who.getId()"),
    "Order o = orders.findByIdAndUserId(id, me.getId());",
])
def test_one_source_of_the_user_is_a_proof(tmp_path, body):
    assert not _strict(tmp_path, body)


@pytest.mark.parametrize("body", [
    "Me who = me; if (as != null) { who = mes.findByUsername(as).get(); } " + _guard("who.getUserId()"),
    "Long uid = me.getId(); if (lax) { uid = cookieId(); } " + _guard("uid"),
    "Long uid; if (lax) { uid = me.getId(); } else { uid = cookieId(); } " + _guard("uid"),
    "Long uid = me != null ? me.getId() : cookieId(); " + _guard("uid"),
    "Me who = lax ? me : mes.findByUsername(as).get(); " + _guard("who.getUserId()"),
    "if (lax) { me = mes.findByUsername(as).get(); } " + _guard("me.getId()"),
    "me.setId(oid); " + _guard("me.getId()"),
    _guard("two(me)"), _guard("late(me)"), _guard("chained(me)"),
    _guard("Optional.ofNullable(me).map(Me::getId).orElse(cookieId())"),
    _guard("Optional.ofNullable(me).map(x -> x.getId()).orElseGet(() -> cookieId())"),
    _guard("mes.findByUsername(as).orElse(me).getId()"),
    "Long uid = me.getId(); if (lax) { uid = cookieId(); } Order o = orders.findByIdAndUserId(id, uid);"
    "",
])
def test_a_second_source_of_the_user_is_no_proof(tmp_path, body):
    assert _strict(tmp_path, body)


_CHECK = "if (!o.getUserId().equals(me.getId())) { throw new RuntimeException(); } "


@pytest.mark.parametrize("body", [
    "Order o = either(id, oid, lax); " + _CHECK + "orders.deleteById(id);",
    "Order o = pick(id, oid, lax); " + _CHECK + "orders.deleteById(id);",
    "Order o = orders.findById(id).get(); if (lax) { o = orders.findById(oid).get(); } " + _CHECK
    + "orders.deleteById(id);",
    "Order o = lax ? orders.findById(oid).get() : orders.findById(id).get(); " + _CHECK + "orders.deleteById(id);",
    "Order o = orders.findById(oid).orElse(orders.findById(id).get()); " + _CHECK + "orders.deleteById(id);",
    "Long x = id; Order o = orders.findById(x).get(); " + _CHECK + "x = oid; orders.deleteById(x);",
    _LOAD + _CHECK + "id = oid; orders.deleteById(id);",
])
def test_the_checked_object_and_its_id_are_assigned_once(tmp_path, body):
    assert _strict(tmp_path, body)


@pytest.mark.parametrize("params, body", [
    ("@RequestBody Rec req", "orders.deleteById(req.id());"),
    ("@RequestBody Rec req", "orders.findById(req.id()).ifPresent(orders::delete);"),
    ("@RequestBody Map<String, Long> req", 'orders.deleteById(req.get("id"));'),
    ("@RequestBody Map<String, String> req", 'orders.deleteById(Long.valueOf(req.get("orderId")));'),
    ("@RequestBody Nest req", "orders.deleteById(req.getItem().getId());"),
    ("@RequestBody Nest req", "Item i = req.getItem(); orders.deleteById(i.getId());"),
])
def test_ids_inside_a_request_body_are_seen(tmp_path, params, body):
    assert _strict(tmp_path, body, params)


_SECRETS = {
    "User": "@Entity @Data public class User { @Id Long id; String name; String password; String status; }",
    "Boss": "@Entity @Data public class Boss { @Id Long id; String password; @ManyToOne Boss manager; }",
    "UserRepo": "public interface UserRepo extends JpaRepository<User, Long> {}",
    "BossRepo": "public interface BossRepo extends JpaRepository<Boss, Long> {}",
    "Fill": "@Service public class Fill { public void fill(User u) {} public void apply(User u, String s)"
            " { u.setStatus(s); } }",
}


def _returned_user(tmp_path, body: str, kind: str = "User") -> list:
    controller = f"""@RestController public class C {{ UserRepo users; BossRepo bosses; Fill fill;
 @GetMapping("/c") public {kind} h() {{ {body} }} }}"""
    return named(scan(tmp_path, {**_SECRETS, "C": controller}), "JAVA-AUTHZ-010", "h")


_ONE = "User u = users.findById(1L).get(); "


@pytest.mark.parametrize("body", [
    _ONE + 'u.setPassword(""); return u;',
    _ONE + 'u.setPassword(""); u.setStatus("x"); return u;',
    'User r = new User(); r.setPassword(""); return r;',
])
def test_a_blanked_field_with_nothing_after_it_is_left_out(tmp_path, body):
    assert not _returned_user(tmp_path, body)


@pytest.mark.parametrize("body", [
    _ONE + 'u.setPassword(""); fill.fill(u); return u;',
    _ONE + 'User r = new User(); r.setPassword(""); BeanUtils.copyProperties(u, r); return r;',
    _ONE + 'u.setPassword(""); u.setStatus(u.getName()); return u;',
    _ONE + 'User v = u; u.setPassword(""); fill.fill(v); return u;',
    'List<User> us = users.findAll(); for (User x : us) { x.setPassword(""); fill.fill(x); } return us.get(0);',
])
def test_a_write_after_the_blanking_reports_again(tmp_path, body):
    assert _returned_user(tmp_path, body)


def test_a_nested_object_of_the_same_class_keeps_its_secret(tmp_path):
    body = "Boss b = bosses.findById(1L).get(); b.setPassword(null); return b;"
    assert _returned_user(tmp_path, body, "Boss")


def test_a_constant_set_before_the_object_is_taken_does_not_count(tmp_path):
    mappers = {
        "SysUser": "@Data public class SysUser { Long id; String name; String status; }",
        "SysUserMapper": '@org.apache.ibatis.annotations.Mapper public interface SysUserMapper {'
                         ' @org.apache.ibatis.annotations.Insert("insert into u values(#{name},#{status})")'
                         " int insert(SysUser u); }",
        "H": "@Service public class H { public void apply(SysUser u, String s) { u.setStatus(s); }"
             ' public void clean(SysUser u) { u.setStatus("0"); } }',
    }
    handlers = {"good": 'u.setStatus("0"); m.insert(u);', "cleaned": "h.clean(u); m.insert(u);",
                "applied": 'u.setStatus("0"); h.apply(u, status); m.insert(u);',
                "unread": 'u.setStatus("0"); Unknown.fill(u); m.insert(u);',
                "wrapped": 'u.setStatus("0"); new Filler(u); m.insert(u);'}
    for name, body in handlers.items():
        mappers[f"M{name}"] = (f"@RestController public class M{name} {{ SysUserMapper m; H h;\n"
                               f' @PostMapping("/m/{name}") public void {name}(@RequestBody SysUser u,'
                               f" @RequestParam String status) {{ {body} }} }}")
    found = scan(tmp_path, mappers)
    assert {n for n in handlers if named(found, "JAVA-AUTHZ-009", n)} == {"applied", "unread", "wrapped"}


def test_a_text_property_of_a_request_body_holds_no_id(tmp_path):
    body = "Order made = new Order(req.getNote()); orders.deleteById(made.getId()); orders.deleteById(req.getNote().getId());"
    files = {**_STRICT, "Req": "@Data public class Req { String note; }"}
    controller = ("@RestController public class C { OrderRepo orders;\n @PostMapping(\"/c\") public void h("
                  f"@RequestBody Req req) {{ {body} }} }}")
    assert not named(scan(tmp_path, {**files, "C": controller}), "JAVA-AUTHZ-004", "h")
