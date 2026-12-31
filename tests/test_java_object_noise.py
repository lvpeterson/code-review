"""AUTHZ-009 fields that need no finding, and one finding for one cause in a class."""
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
