from javaengine_util import write_tree, fresh_model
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

def test_fields_params_and_constants():
    f = lower_file("A.java", '''package p;
class C<T> extends B<T> {
    private final java.util.List<String> a = null, b;
    @A(X.Y) @M void m(String... rest) {}
    C(int z) {}
}''')
    t = f.types[0]
    assert [(x.name, x.type, x.init is None) for x in t.fields] == [
        ("a", "java.util.List<String>", False), ("b", "java.util.List<String>", True)]
    assert t.fields[0].modifiers == {"private", "final"}
    m = next(m for m in t.methods if m.name == "m")
    assert m.body == [] and m.return_type == "void"
    assert m.annotations[0].args["value"]["k"] == "field"
    assert m.annotations[1].args == {}
    assert m.params[0].varargs and m.params[0].type == "String"
    ctor = next(m for m in t.methods if m.is_constructor)
    assert ctor.return_type is None and ctor.params[0].type == "int"

def test_broken_source_reports_error_regions():
    f = lower_file("A.java", "class A { void m( { } \n")
    assert f.parsed and f.error_regions

def test_interface_constants_are_fields():
    f = lower_file("A.java", 'interface I { String KEY = "abc"; int X = 1; }')
    t = f.types[0]
    assert [x.name for x in t.fields] == ["KEY", "X"]
    assert t.fields[0].init["v"] == "abc"
    assert all(x.modifiers >= {"public", "static", "final"} for x in t.fields)

def test_damaged_member_not_lowered():
    f = lower_file("A.java", "class A { void ( ) {} }")
    assert all(m.name for m in f.types[0].methods)
    assert f.error_regions

def test_enum_constants_and_bodies():
    f = lower_file("A.java", "package p; enum E { A { void f(){} }, B; }")
    t = f.types[0]
    assert [x.name for x in t.fields] == ["A", "B"]
    a = t.inner[0]
    assert (a.name, a.kind, a.qualified, a.extends) == ("A", "class", "p.E.A", ["E"])
    assert [m.name for m in a.methods] == ["f"]


def test_supertypes_keep_their_written_qualifier(tmp_path):
    src = ("package p; class C extends x.y.B<String> implements O.I, java.io.Serializable { "
           "Object o() { return new x.K() {}; } } interface J extends O.I {}")
    write_tree(tmp_path, {"C.java": src})
    c, j = fresh_model(tmp_path).files[0].types
    assert c.extends == ["x.y.B"] and c.implements == ["O.I", "java.io.Serializable"]
    assert j.extends == ["O.I"] and c.inner[0].extends == ["x.K"]

