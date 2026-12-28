"""JAVA-INJ-001: JDBC and template sinks, JPA, MyBatis `${}` and Spring Data `@Query` SpEL."""
from __future__ import annotations

from checks.javaengine import rules_taint
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"
XML = "src/main/resources/mapper/UserMapper.xml"
HEAD = ("package com.example;\nimport java.sql.*;\nimport java.util.*;\n"
        "import org.apache.ibatis.annotations.*;\n"
        "import org.springframework.jdbc.core.JdbcTemplate;\n"
        "import org.springframework.data.jpa.repository.Query;\n"
        "import org.springframework.data.repository.query.Param;\n"
        "import org.springframework.web.bind.annotation.*;\n")


def cls(text):
    return HEAD + text + "\n"


def controller(body, fields="  Statement st;\n  Connection db;\n  JdbcTemplate jdbc;\n  UserMapper users;\n"):
    return HEAD.replace("import org.springframework.data.repository.query.Param;\n", "") + (
        "@RestController\npublic class C {\n" + fields + body + "\n}\n")


def handler(body, params="@RequestParam String q"):
    return f'  @GetMapping("/a") void a({params}) throws Exception {{\n    {body}\n  }}'


def mapper_xml(statements, namespace="com.example.UserMapper"):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">\n'
            f'<mapper namespace="{namespace}">\n{statements}\n</mapper>\n')


def check(tmp_path, java, xml=None):
    files = {SRC + k: v for k, v in java.items()}
    if xml is not None:
        files[XML] = xml
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    found = rules_taint.check(model, E._discover(model))
    return [f for f in found if f.check_id == "JAVA-INJ-001"], model


def line_of(text, needle):
    return next(i for i, x in enumerate(text.splitlines(), 1) if needle in x)


def brief(findings):
    return [(f.line, f.confidence) for f in findings]


def test_jdbc_concat(tmp_path):
    text = controller(handler('st.executeQuery("select " + q);\n    db.prepareStatement("select " + q);'))
    found, _ = check(tmp_path, {"C.java": text})
    assert brief(found) == [(line_of(text, "executeQuery"), None), (line_of(text, "prepareStatement"), None)]
    assert [f.title for f in found] == ["SQL injection via Statement.executeQuery",
                                        "SQL injection via Connection.prepareStatement"]


def test_jdbctemplate_query_concat_but_args_bound(tmp_path):
    text = controller(handler('jdbc.queryForList("select ?", q);\n'
                              '    jdbc.queryForList("select " + q, 1);'))
    found, _ = check(tmp_path, {"C.java": text})
    assert brief(found) == [(line_of(text, '"select " + q'), None)]


def test_bound_and_concat_same_statement(tmp_path):
    text = controller(handler('PreparedStatement ok = db.prepareStatement("select ?");\n    ok.setString(1, q);\n'
                              '    ok.executeQuery();\n'
                              '    jdbc.queryForList("select " + col + " where a = ?", q);',
                              "@RequestParam String q, @RequestParam String col"))
    found, _ = check(tmp_path, {"C.java": text})
    assert brief(found) == [(line_of(text, "queryForList"), None)]
    assert "request parameter col" in found[0].description
    assert "request parameter q " not in found[0].description
    assert "Request parameter col reaches" in found[0].description


def test_jpa_native_query(tmp_path):
    text = controller(handler('em.createNativeQuery("select " + q);\n'
                              '    em.createQuery("from U u where u.n = :n").setParameter("n", q);'),
                      "  jakarta.persistence.EntityManager em;\n")
    found, _ = check(tmp_path, {"C.java": text})
    assert brief(found) == [(line_of(text, "createNativeQuery"), None)]
    assert found[0].title == "SQL injection via EntityManager.createNativeQuery"


def test_jooq_string_template_only(tmp_path):
    text = ("package com.example;\nimport org.jooq.Field;\nimport org.jooq.impl.DSL;\n"
            "import org.springframework.web.bind.annotation.*;\n"
            "@RestController\npublic class C {\n" + handler(
                'Field<Object> safe = DSL.field(q.length() > 0 ? "a" : "b");\n'
                '    org.jooq.Name n = DSL.name(q);\n'
                '    DSL.field(n);\n'
                '    DSL.condition("a = " + q);') + "\n}\n")
    found, _ = check(tmp_path, {"C.java": text})
    assert brief(found) == [(line_of(text, "DSL.condition"), None)]


MAPPER = cls('@Mapper\npublic interface UserMapper {\n'
             '  @Select("select * from u where n = \'${name}\'")\n'
             '  List<String> byName(@Param("name") String n);\n'
             '  @Update({"update u", "set a = #{a}", "order by ${col}"})\n'
             '  int sort(@Param("a") String a, @Param("col") String col);\n'
             '  List<String> search(String term);\n'
             '  List<String> filtered(Form form, @Param("x") String x);\n'
             '}')
STATEMENTS = ('  <sql id="order">\n    order by ${term}\n  </sql>\n'
              '  <select id="search">\n    select * from u\n    <where>\n      <if test="term != null">\n'
              '        n like <include refid="order"/>\n      </if>\n    </where>\n  </select>\n'
              '  <select id="filtered">\n    <![CDATA[ select * from u where a = #{x} ]]>\n'
              '    and b in <foreach collection="form.ids" item="id" open="(" close=")">${id}</foreach>\n'
              '  </select>')
FORM = cls("public class Form { private List<String> ids; public List<String> getIds() { return ids; } }")


def test_mybatis_dollar_annotation_and_xml(tmp_path):
    text = controller(handler('users.byName(q);\n    users.sort("x", q);\n    users.search(q);\n'
                              '    users.filtered(form, "1");', "@RequestParam String q, Form form"))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": MAPPER, "Form.java": FORM},
                     mapper_xml(STATEMENTS))
    assert brief(found) == [(line_of(text, n), None) for n in ("byName", "sort", "search", "filtered")]
    assert found[0].title == "SQL injection via MyBatis ${} in UserMapper.byName"
    assert found[0].severity == "high"
    assert f"{XML}:5" in found[2].description
    assert "${term}" in found[2].description


def test_mybatis_hash_is_safe(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n'
                 '  @Select("select * from u where n = #{name}")\n'
                 '  String byName(String name);\n'
                 '  String search(String term);\n'
                 '  @Select("select ${col} from u where n = #{n}")\n'
                 '  String pick(@Param("col") String col, @Param("n") String n);\n'
                 '}')
    text = controller(handler('st.executeQuery(users.byName(q));\n    st.executeQuery(users.search(q));\n'
                              '    users.pick("a", q);'))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper},
                     mapper_xml('  <select id="search">select * from u where t = #{term}</select>'))
    assert found == []      # database results are clean, so no REVIEW noise either


def test_mybatis_call_in_service_and_recognition(tmp_path):
    mapper = cls('public interface UserMapper {\n  String search(String term);\n}')
    service = cls('public class S {\n  UserMapper users;\n  void run(String s) {\n    users.search(s);\n  }\n}')
    text = controller(handler('svc.run(q);'), "  S svc;\n")
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper, "S.java": service},
                     mapper_xml('  <select id="search">select ${term}</select>'))
    assert [(f.file.rsplit("/", 1)[-1], f.line, f.confidence) for f in found] == [
        ("S.java", line_of(service, "users.search"), None)]


def test_mybatis_unknown_name_is_review_on_every_parameter(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n'
                 '  @Select("select ${prefix} from u where a = #{a}")\n'
                 '  String get(@Param("a") String a, @Param("b") String b);\n}')
    text = controller(handler('users.get("x", q);'))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper})
    assert brief(found) == [(line_of(text, "users.get"), "REVIEW")]


def test_mybatis_provider_is_review(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n'
                 '  @SelectProvider(type = Sql.class, method = "find")\n  String find(String name);\n}')
    text = controller(handler('users.find(q);\n    users.find("const");'))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper})
    assert brief(found) == [(line_of(text, "users.find(q)"), "REVIEW")]
    assert "SelectProvider" in found[0].description


def test_mybatis_unreadable_xml_is_noted_and_annotations_still_apply(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n'
                 '  @Select("select ${name}")\n  String byName(String name);\n  String search(String term);\n}')
    text = controller(handler('users.byName(q);\n    st.executeQuery(users.search(q));'))
    found, model = check(tmp_path, {"C.java": text, "UserMapper.java": mapper},
                         '<mapper namespace="com.example.UserMapper"><select id="search">')
    assert brief(found) == [(line_of(text, "byName"), None), (line_of(text, "search"), "REVIEW")]
    assert any(XML in n for n in model.notes)


def test_mybatis_statement_nothing_calls_by_method_is_noted(tmp_path):
    text = controller(handler('st.execute("x");'))
    _, model = check(tmp_path, {"C.java": text},
                     mapper_xml('  <select id="find">select ${name}</select>', "legacy.Users"))
    assert any("legacy.Users.find" in n for n in model.notes)


def test_spring_data_query_spel_concat(tmp_path):
    repo = cls('public interface Users {\n'
               '  @Query(value = "select * from u where n like ?#{\'%\' + #name + \'%\'} and a = ?2", nativeQuery = true)\n'
               '  List<String> like(String name, String a);\n'
               '  @Query("from U u where u.n = :#{[0] + \'x\'}")\n'
               '  List<String> jpql(String name);\n'
               '  @Query(value = "select * from u where n = ?1 and b = :b and c = :#{#c}", nativeQuery = true)\n'
               '  String bound(String name, @Param("b") String b, String c);\n'
               '}')
    text = controller(handler('users.like(q, "1");\n    users.like("1", q);\n    users.jpql(q);\n'
                              '    st.executeQuery(users.bound(q, q, q));'), "  Users users;\n  Statement st;\n")
    found, _ = check(tmp_path, {"C.java": text, "Users.java": repo})
    assert brief(found) == [(line_of(text, "users.like(q"), None), (line_of(text, "users.jpql"), None)]
    assert found[0].title == "SQL injection via native @Query SpEL in Users.like"
    assert found[1].title == "SQL injection via JPQL @Query SpEL in Users.jpql"


def test_other_interface_without_implementation_stays_review(tmp_path):
    other = cls('public interface Cleaner {\n  String scrub(String v);\n}')
    text = controller(handler('st.executeQuery(cleaner.scrub(q));'), "  Cleaner cleaner;\n  Statement st;\n")
    found, _ = check(tmp_path, {"C.java": text, "Cleaner.java": other})
    assert brief(found) == [(line_of(text, "scrub"), "REVIEW")]


def test_mapper_of_unknown_receiver_type_is_review(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n  @Select("select ${a}")\n  String one(String a);\n}')
    text = controller(handler('var m = session.getMapper(UserMapper.class);\n    m.one(q);'),
                      "  org.apache.ibatis.session.SqlSession session;\n")
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper})
    assert brief(found) == [(line_of(text, "m.one"), "REVIEW")]


def test_mybatis_text_that_cannot_be_read_is_review(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n  @Select("select " + other.Cols.ALL)\n'
                 '  String one(String a);\n  String two(String a);\n}')
    text = controller(handler('users.one(q);\n    users.two(q);'))
    found, model = check(tmp_path, {"C.java": text, "UserMapper.java": mapper},
                         mapper_xml('  <select id="two">select <include refid="gone.cols"/></select>'))
    assert brief(found) == [(line_of(text, "users.one"), "REVIEW"), (line_of(text, "users.two"), "REVIEW")]
    assert any("gone.cols" in n for n in model.notes)
