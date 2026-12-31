"""JAVA-AUTHZ-004/006/009/010 (checks/javaengine/rules_object.py)."""
from checks.javaengine import rules_object
from checks.javaengine.findings import java_finding
from javaengine_util import fresh_model, write_tree
from languages.java import engine_analyzers, spring_combined

_POM = """<project><groupId>a</groupId><artifactId>a</artifactId><version>1</version><dependencies>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency>
</dependencies></project>"""

_IMPORTS = """import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.*;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.data.jpa.repository.JpaRepository;
import jakarta.persistence.*;
import java.security.Principal;
import java.util.*;
"""

_BASE = {
    "Order": "@Entity public class Order { @Id Long id; Long userId; String note;\n"
             " public Long getId() { return id; } public Long getUserId() { return userId; } }",
    "Product": "@Entity public class Product { @Id Long id; String name; public String getName() { return name; } }",
    "OrderRepo": "public interface OrderRepo extends JpaRepository<Order, Long> {\n"
                 " Optional<Order> findByIdAndUserId(Long id, Long userId); }",
    "ProductRepo": "public interface ProductRepo extends JpaRepository<Product, Long> {}",
    "Security": "@org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity\n"
                "@org.springframework.context.annotation.Configuration public class Security {}",
    "App": "@org.springframework.boot.autoconfigure.SpringBootApplication public class App {\n"
           " public static void main(String[] a) { org.springframework.boot.SpringApplication.run(App.class, a); } }",
    "Me": "public class Me { public Long getId() { return 1L; } public String getName() { return \"\"; } }",
}


def scan(root, files: dict[str, str], base: bool = True):
    tree = {"pom.xml": _POM}
    for name, body in {**(_BASE if base else {}), **files}.items():
        tree[f"src/main/java/app/{name}.java"] = f"package app;\n{_IMPORTS}\n{body}\n"
    write_tree(root, tree)
    model = fresh_model(root)
    routes = engine_analyzers._discover(model)
    engine_analyzers.rules_auth.check(model, routes)
    return rules_object.check(model, routes)


def controller(methods: str, fields: str = "OrderRepo orders; ProductRepo products; OrderService service;"):
    return f"@RestController public class C {{ {fields}\n{methods}\n}}"


def of(found, rule):
    return [f for f in found if f.check_id == rule]


_SERVICE = {"OrderService": "public interface OrderService { Order load(Long id); void cancel(Long id, Me me); }",
            "OrderServiceImpl": """@Service public class OrderServiceImpl implements OrderService { OrderRepo orders;
 public Order load(Long id) { return find(id); }
 Order find(Long id) { return orders.findById(id).orElseThrow(); }
 public void cancel(Long id, Me me) { Order o = load(id);
   if (!o.getUserId().equals(me.getId())) throw new RuntimeException(); orders.delete(o); } }"""}


# -- AUTHZ-004 --------------------------------------------------------------

def test_idor_through_service_and_implementation(tmp_path):
    found = of(scan(tmp_path, {**_SERVICE, "C": controller(
        '@GetMapping("/orders/{id}") public Order one(@PathVariable Long id) { return service.load(id); }')}),
        "JAVA-AUTHZ-004")
    (f,) = found
    assert f.confidence == "REVIEW" and f.route is not None
    assert f.severity == "medium"
    assert "findById" in f.description


def test_idor_severity_follows_the_kind_and_the_object(tmp_path):
    found = of(scan(tmp_path, {**_SERVICE, "C": controller("""
 @GetMapping("/products/{id}") public Object one(@PathVariable Long id) { return products.findById(id); }
 @DeleteMapping("/products/{id}") public void drop(@PathVariable Long id) { products.deleteById(id); }""")}),
        "JAVA-AUTHZ-004")
    assert sorted(f.severity for f in found) == ["low", "medium"]


def test_idor_ownership_checks_are_not_reported(tmp_path):
    found = of(scan(tmp_path, {**_SERVICE, "Guard": """public class Guard {
 public static boolean owns(Me me, Order o) { return me.getId().equals(o.getUserId()); } }""",
                               "C": controller("""
 @GetMapping("/a/{id}") public Order a(@PathVariable Long id, @AuthenticationPrincipal Me me) {
   Order o = orders.findById(id).orElseThrow();
   if (!o.getUserId().equals(me.getId())) { throw new RuntimeException(); } return o; }
 @GetMapping("/b/{id}") public Object b(@PathVariable Long id, @AuthenticationPrincipal Me me) {
   return orders.findByIdAndUserId(id, me.getId()); }
 @PreAuthorize("#id == authentication.principal.id")
 @GetMapping("/c/{id}") public Object c(@PathVariable Long id) { return orders.findById(id); }
 @PreAuthorize("hasRole('ADMIN')")
 @DeleteMapping("/d/{id}") public void d(@PathVariable Long id) { orders.deleteById(id); }
 @DeleteMapping("/e/{id}") public void e(@PathVariable Long id, @AuthenticationPrincipal Me me) { service.cancel(id, me); }
 @DeleteMapping("/g/{id}") public void g(@PathVariable Long id, @AuthenticationPrincipal Me me) {
   Order o = orders.findById(id).get(); if (!Guard.owns(me, o)) throw new RuntimeException(); orders.delete(o); }
 @GetMapping("/h/{userId}") public Object h(@PathVariable Long userId, Principal me) {
   if (!me.getName().equals(userId.toString())) throw new RuntimeException(); return orders.findById(userId); }""")}),
        "JAVA-AUTHZ-004")
    assert [f.route.handler_name for f in found] == []


def test_idor_checks_that_do_not_protect_are_reported(tmp_path):
    found = of(scan(tmp_path, {**_SERVICE, "C": controller("""
 @PreAuthorize("hasRole('USER')")
 @GetMapping("/a/{id}") public Object a(@PathVariable Long id) { return orders.findById(id); }
 @DeleteMapping("/b/{id}") public void b(@PathVariable Long id, @AuthenticationPrincipal Me me) {
   Order o = orders.findById(id).get(); orders.delete(o);
   if (!o.getUserId().equals(me.getId())) throw new RuntimeException(); }
 @DeleteMapping("/c/{userId}/{orderId}") public void c(@PathVariable Long userId, @PathVariable Long orderId,
     @AuthenticationPrincipal Me me) {
   if (!me.getId().equals(userId)) throw new RuntimeException(); orders.deleteById(orderId); }
 @GetMapping("/d/{id}") public Object d(@PathVariable Long id, @AuthenticationPrincipal Me me) {
   Order o = orders.findById(id).get(); if (o.getUserId().equals(me.getId())) { log(); } return o; }""")}),
        "JAVA-AUTHZ-004")
    text = " ".join(f.description for f in found)     # one finding per cause, every handler named
    assert [n for n in "abcd" if f"({n}):" in text] == ["a", "b", "c", "d"]


def test_idor_says_when_a_check_could_not_be_read(tmp_path):
    (f,) = of(scan(tmp_path, {**_SERVICE, "C": controller("""
 com.acme.Perms perms;
 @GetMapping("/a/{id}") public Object a(@PathVariable Long id, @AuthenticationPrincipal Me me) {
   perms.require(me, id); return orders.findById(id); }""")}), "JAVA-AUTHZ-004")
    assert f.confidence == "REVIEW" and "require" in f.description


def test_idor_one_finding_per_handler_and_old_idor_dropped_only_there(tmp_path):
    found = of(scan(tmp_path, {**_SERVICE, "C": controller(
        '@DeleteMapping({"/a/{id}", "/b/{id}"}) public void a(@PathVariable Long id) {\n'
        '  orders.findById(id); orders.deleteById(id); }')}), "JAVA-AUTHZ-004")
    (f,) = found
    assert spring_combined.SAME_FLAW["IDOR-001"] == "JAVA-AUTHZ-004"
    old = java_finding("JAVA-AUTHZ-004", "low", "t", "d", f.file, f.line)
    old.check_id, old.route = "IDOR-001", None
    other = java_finding("JAVA-AUTHZ-004", "low", "t", "d", f.file, f.line + 1)
    other.check_id = "IDOR-001"
    other.route = None
    assert spring_combined._carry([old, other], None, [f]) == [other]


# -- AUTHZ-006 --------------------------------------------------------------

_HTTP = "import jakarta.servlet.http.HttpServletRequest;\n"


def test_role_from_request_is_certain_when_it_guards_an_action(tmp_path):
    found = of(scan(tmp_path, {"C": controller("""
 @PostMapping("/a") public void a(jakarta.servlet.http.HttpServletRequest req) {
   if ("admin".equals(req.getParameter("role"))) { products.deleteAll(); } }
 @PostMapping("/b") public void b(@RequestHeader("X-User-Role") String role) {
   if (!role.equals("ADMIN")) throw new RuntimeException(); products.deleteAll(); }
 @PostMapping("/c") public void c(@RequestParam boolean isAdmin) { if (isAdmin) { products.deleteAll(); } }""")}),
        "JAVA-AUTHZ-006")
    assert [f.confidence for f in found] == ["REVIEW"] * 3


def test_role_from_the_server_is_not_reported(tmp_path):
    found = of(scan(tmp_path, {"C": controller("""
 @PostMapping("/a") public void a(jakarta.servlet.http.HttpServletRequest req, Principal p) {
   if ("admin".equals(req.getAttribute("role"))) { products.deleteAll(); }
   if (p.getName().equals("admin")) { products.deleteAll(); }
   if ("admin".equals(req.getParameter("username"))) { throw new RuntimeException(); }
   if ("csv".equals(req.getParameter("role"))) { products.deleteAll(); } }""")}), "JAVA-AUTHZ-006")
    assert found == []


def test_gateway_header_and_role_setter_are_review(tmp_path):
    found = of(scan(tmp_path, {"User": "public class User { public void setRole(String r) {} }",
                               "Dto": "public class Dto { String role; public String getRole() { return role; } }",
                               "C": controller("""
 @PostMapping("/a") public void a(@RequestHeader("X-Forwarded-Role") String role) {
   if ("admin".equals(role)) { products.deleteAll(); } }
 @PostMapping("/b") public void b(@RequestBody Dto dto) { User u = new User(); u.setRole(dto.getRole()); }
 @PreAuthorize("hasRole('ADMIN')")
 @PostMapping("/c") public void c(@RequestBody Dto dto) { User u = new User(); u.setRole(dto.getRole()); }""")}),
        "JAVA-AUTHZ-006")
    assert [f.confidence for f in found] == ["REVIEW", "REVIEW"]


# -- AUTHZ-009 --------------------------------------------------------------

_USER = """@Entity public class User { @Id Long id; String name; String role;
 public String getName() { return name; } public void setName(String n) { name = n; }
 public void setRole(String r) { role = r; } public String getRole() { return role; } }"""
_USERS = {"User": _USER, "UserRepo": "public interface UserRepo extends JpaRepository<User, Long> {}",
          "Dto": "public class Dto { public String name; public String role; }"}


def test_mass_assignment_certain_only_with_a_sensitive_saved_field(tmp_path):
    (f,) = of(scan(tmp_path, {**_USERS, "C": controller(
        '@PostMapping("/u") public void a(@RequestBody User user) { users.save(user); }', "UserRepo users;")}),
        "JAVA-AUTHZ-009")
    assert f.confidence == "REVIEW" and f.severity == "high" and "role" in f.description


def test_mass_assignment_safe_shapes(tmp_path):
    found = of(scan(tmp_path, {**_USERS, "Safe": """@Entity public class Safe { @Id Long id; String name;
 @com.fasterxml.jackson.annotation.JsonIgnore String role;
 public String getRole() { return role; } public void setRole(String r) {} }""",
                               "SafeRepo": "public interface SafeRepo extends JpaRepository<Safe, Long> {}",
                               "C": controller("""
 @PostMapping("/a") public void a(@RequestBody Dto dto) { User u = new User(); u.setName(dto.name); users.save(u); }
 @InitBinder void init(org.springframework.web.bind.WebDataBinder b) { b.setAllowedFields("name"); }
 @PostMapping("/b") public void b(@ModelAttribute User user) { users.save(user); }""", "UserRepo users;")}),
        "JAVA-AUTHZ-009")
    assert found == []


def test_mass_assignment_uncertain_shapes(tmp_path):
    found = of(scan(tmp_path, {**_USERS,
        "Safe": "@Entity public class Safe { @Id Long id; String name; public void setName(String n) {} }",
        "SafeRepo": "public interface SafeRepo extends JpaRepository<Safe, Long> {}",
        "Plain": "public class Plain { String name; String role; public void setRole(String r) {} }",
        "PlainMapper": "public interface PlainMapper { int insert(Plain p); }",
        "C": controller("""
 @PostMapping("/a") public void a(@RequestBody Safe safe) { safes.save(safe); }
 @PostMapping("/b") public void b(Plain p) { mapper.insert(p); }
 @PostMapping("/c") public void c(@RequestBody User user) { user.setRole("USER"); users.save(user); }
 @PostMapping("/d") public void d(@RequestBody Dto dto) { User u = users.findById(1L).get();
   org.springframework.beans.BeanUtils.copyProperties(dto, u); users.save(u); }""",
                        "UserRepo users; SafeRepo safes; PlainMapper mapper;")}), "JAVA-AUTHZ-009")
    assert [f.confidence for f in found] == ["REVIEW"] * 4


# -- AUTHZ-010 --------------------------------------------------------------

_ACCOUNT = {"Account": """@Entity public class Account { @Id Long id; String passwordHash;
 public String getPasswordHash() { return passwordHash; } public void setPasswordHash(String p) {} }""",
            "Hidden": """@Entity public class Hidden { @Id Long id;
 @com.fasterxml.jackson.annotation.JsonIgnore String password; public String getPassword() { return password; } }""",
            "Write": """@Entity public class Write { @Id Long id; String token;
 @com.fasterxml.jackson.annotation.JsonProperty(access = com.fasterxml.jackson.annotation.JsonProperty.Access.WRITE_ONLY)
 public String getToken() { return token; } }""",
            "AccountRepo": "public interface AccountRepo extends JpaRepository<Account, Long> {}"}


def test_exposure_certain_from_the_return_type(tmp_path):
    found = of(scan(tmp_path, {**_ACCOUNT, "C": controller("""
 @GetMapping("/a") public List<Account> a() { return accounts.findAll(); }
 @GetMapping("/b") public org.springframework.http.ResponseEntity<Account> b() { return null; }""",
                                                           "AccountRepo accounts;")}), "JAVA-AUTHZ-010")
    assert [(f.severity, f.confidence) for f in found] == [("high", "REVIEW")] * 2


def test_exposure_safe_shapes(tmp_path):
    found = of(scan(tmp_path, {**_ACCOUNT, "C": controller("""
 @GetMapping("/a") public Hidden a() { return null; }
 @GetMapping("/b") public Write b() { return null; }
 @GetMapping("/c") public String c() { return ""; }""", ""),
        "V": "@Controller public class V { @GetMapping(\"/v\") public Account v() { return null; } }"}),
        "JAVA-AUTHZ-010")
    assert found == []


def test_exposure_uncertain_shapes(tmp_path):
    found = of(scan(tmp_path, {**_ACCOUNT, "C": controller("""
 @GetMapping("/a") public Account a() { Account x = accounts.findById(1L).get(); x.setPasswordHash(x.toString()); return x; }
 @GetMapping("/b") public org.springframework.http.ResponseEntity<?> b() {
   return org.springframework.http.ResponseEntity.ok(accounts.findById(1L).get()); }""",
                                                           "AccountRepo accounts;")}), "JAVA-AUTHZ-010")
    assert [f.confidence for f in found] == ["REVIEW", "REVIEW"]


def test_a_role_id_on_a_link_row_is_no_role_decision(tmp_path):
    found = of(scan(tmp_path, {"Link": "public class Link { public void setRoleId(Long r) {} }",
                               "Dto": "public class Dto { Long roleId; public Long getRoleId() { return roleId; } }",
                               "C": controller("""
 @PostMapping("/a") public void a(@RequestBody Dto dto) { Link l = new Link(); l.setRoleId(dto.getRoleId()); }""")}),
        "JAVA-AUTHZ-006")
    assert found == []


def test_idor_helpers_are_not_objects_and_a_user_name_is_no_owner(tmp_path):
    found = of(scan(tmp_path, {"Util": """public class Util {
 static boolean a(Object o) { return b(o); } static boolean b(Object o) { return c(o); }
 static boolean c(Object o) { return d(o); } static boolean d(Object o) { return isNull(o); }
 static boolean isNull(Object o) { return o == null; } }""",
                               "C": controller("""
 @PostMapping("/a/{id}") public void a(@PathVariable Long id) { Util.a(id); }""")}), "JAVA-AUTHZ-004")
    assert found == []


def test_an_allow_list_with_a_sensitive_field_protects_nothing(tmp_path):
    (f,) = of(scan(tmp_path, {**_USERS, "C": controller("""
 @InitBinder void init(org.springframework.web.bind.WebDataBinder b) { b.setAllowedFields("name", "role"); }
 @PostMapping("/b") public void b(@ModelAttribute User user) { users.save(user); }""", "UserRepo users;")}),
        "JAVA-AUTHZ-009")
    assert f.severity == "high"


def test_a_role_used_only_to_filter_a_read_is_review(tmp_path):
    (f,) = of(scan(tmp_path, {"C": controller("""
 @GetMapping("/a") public Object a(@RequestParam String role) {
   if ("admin".equals(role)) { return products.findAll(); } return null; }""")}), "JAVA-AUTHZ-006")
    assert f.confidence == "REVIEW"
