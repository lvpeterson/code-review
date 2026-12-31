"""What the object rules may leave out, and only with a proof (checks/javaengine/object_proofs.py)."""
import re

from checks.javaengine import rules_object
from javaengine_util import fresh_model, write_tree
from checks.javaengine.findings import java_finding
from languages.java import engine_analyzers, spring_combined

_POM = """<project><groupId>a</groupId><artifactId>a</artifactId><version>1</version><dependencies>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency>
</dependencies></project>"""

_IMPORTS = """import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.*;
import org.springframework.context.annotation.*;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.data.jpa.repository.JpaRepository;
import org.apache.shiro.authz.annotation.RequiresPermissions;
import org.apache.shiro.spring.security.interceptor.AuthorizationAttributeSourceAdvisor;
import org.apache.ibatis.annotations.Mapper;
import jakarta.persistence.*;
import java.util.*;
"""


def app(enable: str = "@EnableMethodSecurity") -> str:
    return (f"@SpringBootApplication {enable} public class App {{\n"
            " public static void main(String[] a) { SpringApplication.run(App.class, a); } }")


def entity(name: str, fields: str) -> dict:
    return {name: f"@Entity public class {name} {{ @Id Long id; {fields}\n public Long getId() {{ return id; }} }}",
            f"{name}Repo": f"public interface {name}Repo extends JpaRepository<{name}, Long> {{}}"}


def shiro(extra: str = "@EnableAspectJAutoProxy", on_bean: str = "") -> dict:
    return {"App": app(""), "ShiroConfig": f"""@Configuration {extra} public class ShiroConfig {{
 @Bean {on_bean} public AuthorizationAttributeSourceAdvisor advisor() {{ return new AuthorizationAttributeSourceAdvisor(); }} }}"""}


def controller(methods: str, fields: str = "ThingRepo things;", name: str = "C"):
    return f"@RestController public class {name} {{ {fields}\n{methods}\n}}"


def scan(root, files: dict[str, str], resources: dict[str, str] | None = None):
    tree = {"pom.xml": _POM}
    for name, body in files.items():
        tree[f"src/main/java/app/{name}.java"] = f"package app;\n{_IMPORTS}\n{body}\n"
    for name, body in (resources or {}).items():
        tree[f"src/main/resources/{name}"] = body
    write_tree(root, tree)
    model = fresh_model(root)
    routes = engine_analyzers._discover(model)
    engine_analyzers.rules_auth.check(model, routes)
    before = list(model.notes)
    found = rules_object.check(model, routes)
    return found, [n for n in model.notes if n not in before]


def of(found, rule):
    return [f for f in found[0] if f.check_id == rule]


def notes(found, rule):
    return " ".join(n for n in found[1] if rule in n)


_THING = entity("Thing", "String label; String status;")
_PERM = '@PreAuthorize("hasAuthority(\'thing:edit\')")\n'
_GET = '@GetMapping("/things/{id}") public Object one(@PathVariable Long id) { return things.findById(id); }'


# -- tenant-wide data behind an enforced permission --------------------------

def test_tenant_wide_object_behind_a_permission_is_noted_not_reported(tmp_path):
    found = scan(tmp_path, {"App": app(), **_THING, "C": controller(_PERM + _GET)})
    assert of(found, "JAVA-AUTHZ-004") == []
    assert "C.one" in notes(found, "JAVA-AUTHZ-004") and "permission" in notes(found, "JAVA-AUTHZ-004")


def test_permission_that_is_not_shown_to_be_enforced_proves_nothing(tmp_path):
    found = scan(tmp_path, {"App": app(""), **_THING, "C": controller(_PERM + _GET)})
    assert len(of(found, "JAVA-AUTHZ-004")) == 1 and notes(found, "JAVA-AUTHZ-004") == ""


def test_a_role_or_an_alternative_is_not_a_specific_permission(tmp_path):
    for i, spel in enumerate(["hasRole('USER')", "hasAuthority('ROLE_USER')", "isAuthenticated()",
                              "hasAuthority('a:b') or isAuthenticated()", "!hasAuthority('a:b')",
                              "@perms.has('a:b')"]):
        found = scan(tmp_path / str(i), {"App": app(), **_THING,
                                         "C": controller(f'@PreAuthorize("{spel}")\n' + _GET)})
        assert len(of(found, "JAVA-AUTHZ-004")) == 1, spel


def test_personal_objects_stay_behind_a_permission(tmp_path):
    for i, (name, fields) in enumerate([
            ("Thing", "Long userId;"), ("Thing", "Long createdBy;"), ("Thing", "String ownerName;"),
            ("Thing", "String email;"), ("Thing", "String password;"), ("UserThing", "String label;"),
            ("Thing", "Invoice invoice;"), ("record", "")]):
        made = entity(name, fields) if name != "record" else {
            "record": "", **entity("Thing", "Part part;"), "Part": "public record Part(Long id, Long userId) {}"}
        name = "Thing" if name == "record" else name
        made.pop("record", None)
        files = {"App": app(), **made, "Invoice": "public class Invoice { Long customerId; }",
                 "C": controller(_PERM + _GET.replace("things", "repo"), f"{name}Repo repo;")}
        found = scan(tmp_path / str(i), files)
        assert len(of(found, "JAVA-AUTHZ-004")) == 1, (name, fields)


def test_an_object_that_a_user_holds_is_personal(tmp_path):
    found = scan(tmp_path, {"App": app(), **_THING,
                            "Holder": "@Entity public class Holder { @Id Long id; Long userId; List<Thing> things; }",
                            "C": controller(_PERM + _GET)})
    assert len(of(found, "JAVA-AUTHZ-004")) == 1


def test_create_by_text_keeps_the_finding_at_low(tmp_path):
    change = '@DeleteMapping("/things/{id}") public void drop(@PathVariable Long id) { things.deleteById(id); }'
    found = scan(tmp_path, {"App": app(), **entity("Thing", "String createBy;"), "C": controller(_PERM + change)})
    (f,) = of(found, "JAVA-AUTHZ-004")
    assert f.severity == "low" and "createBy" in f.description


def test_a_check_call_on_the_same_object_elsewhere_keeps_it(tmp_path):
    found = scan(tmp_path, {"App": app(), **_THING, "Scope": "public interface Scope { void checkScope(Long id); }",
                            "C": controller(_PERM + _GET + "\n" + _PERM + """
 @GetMapping("/b/{id}") public Object b(@PathVariable Long id) { scope.checkScope(id); return things.findById(id); }""",
                                            "ThingRepo things; Scope scope;")})
    assert of(found, "JAVA-AUTHZ-004") and notes(found, "JAVA-AUTHZ-004") == ""


_REQ = '@RequiresPermissions("thing:edit")\n'


def test_shiro_permission_with_its_interceptor(tmp_path):
    found = scan(tmp_path, {**shiro(), **_THING, "C": controller(_REQ + _GET.replace("public", "public", 1))})
    assert of(found, "JAVA-AUTHZ-004") == [] and "C.one" in notes(found, "JAVA-AUTHZ-004")


def test_shiro_permission_without_a_proven_interceptor_stays(tmp_path):
    cases = [{"App": app("")}, shiro(extra=""), shiro(on_bean='@Profile("x")')]
    for i, case in enumerate(cases):
        found = scan(tmp_path / str(i), {**case, **_THING, "C": controller(_REQ + _GET)})
        assert len(of(found, "JAVA-AUTHZ-004")) == 1, i


def test_at_most_twenty_names_in_a_note(tmp_path):
    methods = "\n".join(_PERM + f'@GetMapping("/t{i}/{{id}}") public Object m{i}(@PathVariable Long id) '
                        "{ return things.findById(id); }" for i in range(23))
    found = scan(tmp_path, {"App": app(), **_THING, "C": controller(methods)})
    text = notes(found, "JAVA-AUTHZ-004")
    assert "23 handler" in text and "and 3 more" in text


# -- public read-only content -------------------------------------------------

_SEC = """@Configuration public class Sec { @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
 http.authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.GET, "/things/**").permitAll().anyRequest().authenticated());
 return http.build(); } }"""
_LIST = '@GetMapping("/things") public List<Thing> all() { return things.findAll(); }\n'
_ONE = '@GetMapping("/things/{id}") public Thing one(@PathVariable Long id) { return things.findById(id).get(); }'


def _public(fields: str = "String label; Long userId;", methods: str = _LIST + _ONE, name: str = "Thing"):
    return {"App": app(""), "Sec": _SEC, **entity(name, fields),
            "C": controller(methods.replace("Thing", name), f"{name}Repo things;")}


def test_object_that_is_listed_without_login_is_public(tmp_path):
    found = scan(tmp_path, _public())
    assert of(found, "JAVA-AUTHZ-004") == []
    assert "C.one" in notes(found, "JAVA-AUTHZ-004") and "public" in notes(found, "JAVA-AUTHZ-004")


def test_public_object_with_the_creator_it_names(tmp_path):
    one = ('@GetMapping("/things/{id}") public View one(@PathVariable Long id) {\n'
           ' Thing t = things.findById(id).get(); Person p = people.findById(t.getBy()).get(); return new View(); }')
    files = {"App": app(""), "Sec": _SEC, "View": "public class View {}",
             **entity("Thing", "Long by; public Long getBy() { return by; }"), **entity("Person", "String password;"),
             "C": controller('@GetMapping("/things") public List<View> all() { things.findAll(); return mapped(things.findAll()); }\n'
                             ' List<View> mapped(List<Thing> in) { return in.stream().map(x -> new View()).toList(); }\n'
                             + one, "ThingRepo things; PersonRepo people;")}
    found = scan(tmp_path, files)
    assert of(found, "JAVA-AUTHZ-004") == [] and "C.one" in notes(found, "JAVA-AUTHZ-004")


def test_public_read_needs_every_part_of_the_proof(tmp_path):
    hidden_list = _LIST.replace('"/things"', '"/mine"')
    cases = {
        "list needs login": _public(methods=hidden_list + _ONE),
        "no list": _public(methods=_ONE),
        "has a visibility flag": _public("boolean published;"),
        "holds a secret": _public("public String password;"),
        "a user": _public(name="User"),
        "a delete": _public(methods=_LIST + '@DeleteMapping("/things/{id}") public void d(@PathVariable Long id) '
                                             "{ things.deleteById(id); }"),
        "list is of the user": _public(methods='@GetMapping("/things") public List<Thing> all(java.security.Principal me) '
                                               "{ return things.findByName(me.getName()); }\n" + _ONE),
        "list returns less": _public(methods='@GetMapping("/things") public List<String> all() '
                                             "{ things.findAll(); return List.of(); }\n" + _ONE),
    }
    for i, (why, files) in enumerate(cases.items()):
        found = scan(tmp_path / str(i), files)
        assert len(of(found, "JAVA-AUTHZ-004")) == 1, why


# -- mass assignment ----------------------------------------------------------

_ITEM = ("public class Item { Long id; String label; String status; String createBy;\n"
         " public void setId(Long v) {} public Long getId() { return id; } public void setLabel(String v) {}\n"
         " public void setStatus(String v) {} public String getStatus() { return status; }\n"
         " public void setCreateBy(String v) {} public String getCreateBy() { return createBy; } }")
_ITEM_MAPPER = ("@Mapper public interface ItemMapper { Item byId(Long id); int insert(Item i); int update(Item i);\n"
                " int log(String s); }")


def _xml(update: str = "label = #{label}", insert: str = "#{label}") -> dict:
    return {"mapper/ItemMapper.xml": f"""<mapper namespace="app.ItemMapper">
 <sql id="cols">{update}</sql>
 <select id="byId" resultType="Item">select * from item where id = #{{id}}</select>
 <insert id="insert">insert into item values ({insert})</insert>
 <update id="update">update item <set><include refid="cols"/></set> where id = #{{id}}</update>
 <insert id="log">insert into log values (#{{s}})</insert>
</mapper>"""}


def _items(body: str, extra: str = "") -> dict:
    return {"App": app(""), "Item": _ITEM, "ItemMapper": _ITEM_MAPPER,
            "Audit": "public interface Audit { void record(Item i); }",
            "C": controller(f'@PostMapping("/items/add") public void add(Item item) {{ {body} }}\n{extra}',
                            "ItemMapper mapper; Audit audit;")}


def test_fields_the_statement_does_not_write_are_safe(tmp_path):
    found = scan(tmp_path, _items("mapper.update(item);"), _xml())
    assert of(found, "JAVA-AUTHZ-009") == []
    assert "C.add" in notes(found, "JAVA-AUTHZ-009")


def test_only_the_written_fields_are_named(tmp_path):
    found = scan(tmp_path, _items("mapper.update(item);"), _xml("label = #{label}, status = #{status}"))
    (f,) = of(found, "JAVA-AUTHZ-009")
    assert "status" in f.description and "createBy" not in f.description


def test_unwritten_is_not_proven(tmp_path):
    cases = {
        "no statement": (_items("mapper.update(item);"), None),
        "whole object": (_items("mapper.update(item);"), _xml("data = #{_parameter}")),
        "missing include": (_items("mapper.update(item);"),
                            {"mapper/ItemMapper.xml": '<mapper namespace="app.ItemMapper">'
                                                      '<update id="update"><include refid="gone"/></update></mapper>'}),
        "passed elsewhere": (_items("audit.record(item); mapper.update(item);"), _xml()),
        "value copied out": (_items("mapper.log(item.getStatus()); mapper.log(item.getCreateBy()); "
                                    "mapper.update(item);"), _xml()),
    }
    for i, (why, (files, xml)) in enumerate(cases.items()):
        found = scan(tmp_path / str(i), files, xml)
        assert len(of(found, "JAVA-AUTHZ-009")) == 1, why


def test_overwritten_on_every_path_before_saving(tmp_path):
    both = 'item.setStatus("0"); item.setCreateBy("me");'
    xml = _xml("status = #{status}, create_by = #{createBy}")
    found = scan(tmp_path / "ok", _items(both + " mapper.update(item);"), xml)
    assert of(found, "JAVA-AUTHZ-009") == [] and "C.add" in notes(found, "JAVA-AUTHZ-009")
    for i, body in enumerate(["mapper.update(item); " + both,
                              "if (item.getId() == null) { " + both + " } mapper.update(item);",
                              "for (int i = 0; i < 0; i++) { " + both + " } mapper.update(item);"]):
        found = scan(tmp_path / str(i), _items(body), xml)
        assert len(of(found, "JAVA-AUTHZ-009")) == 1, body


def test_status_on_a_lookup_table_behind_a_permission(tmp_path):
    save = '@PreAuthorize("hasAuthority(\'item:add\')")\n@PostMapping("/i") public void i(Item item) { mapper.insert(item); }'
    for i, (cls, expected) in enumerate([(_ITEM, "low"), (_ITEM.replace("String createBy;", "").replace(
            "return createBy;", "return null;"), None)]):
        files = {**_items("", save), "App": app(), "Item": cls}
        files["C"] = controller(save, "ItemMapper mapper;")
        found = scan(tmp_path / str(i), files, _xml(insert="#{status}"))
        assert [f.severity for f in of(found, "JAVA-AUTHZ-009")] == ([expected] if expected else [])
        assert bool(notes(found, "JAVA-AUTHZ-009")) == (expected is None)


# -- one finding for one cause in a class -------------------------------------

def test_same_cause_in_one_class_is_one_finding_naming_every_handler(tmp_path):
    found = scan(tmp_path, {"App": app(""), **entity("Thing", "String label;"), "C": controller("""
 @GetMapping("/a/{id}") public Object a(@PathVariable Long id) { return things.findById(id); }
 @GetMapping("/b/{id}") public Object b(@PathVariable Long id) { return things.findById(id); }
 @DeleteMapping("/c/{id}") public void c(@PathVariable Long id) { things.deleteById(id); }""")})
    both = of(found, "JAVA-AUTHZ-004")
    assert len(both) == 2
    (one,) = [f for f in both if "2 handlers" in f.description]
    assert "/a/{id}" in one.description and "/b/{id}" in one.description
    assert len(re.findall(r"C\.java:\d+ GET ", one.description)) == 2
    old = []
    for file, line in [*one.places, (one.file, one.line + 100)]:
        f = java_finding("JAVA-AUTHZ-004", "low", "t", "d", file, line)
        f.check_id = "IDOR-001"
        old.append(f)
    assert spring_combined._carry(old, None, [one]) == old[-1:]


def test_an_id_field_links_to_another_class_not_to_its_own_key(tmp_path):
    files = {"App": app(), **entity("Thing", "Long thingId; String label;"),
             "AppThing": "public class AppThing { Long userId; }",
             "Read": "public class Read { Long thingId; Long userId; }",     # who has read it: owns nothing
             "C": controller(_PERM + _GET)}
    assert of(scan(tmp_path, files), "JAVA-AUTHZ-004") == []
    files["UserAccount"] = "public class UserAccount { List<Long> thingIds; }"
    assert len(of(scan(tmp_path / "held", files), "JAVA-AUTHZ-004")) == 1
