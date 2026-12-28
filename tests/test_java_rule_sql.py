"""JAVA-INJ-001: JDBC and template sinks, JPA and MyBatis `${}`."""
from __future__ import annotations

import time

import pytest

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


@pytest.mark.parametrize("params, expression, expected", [
    ('@Param("a") String a, @Param("b") String b', "${prefix}", []),
    ("String a", "${prefix}", ["REVIEW"]),
    ('@Param("a") String a', "${schema}", ["REVIEW"]),
    ("String a", "${@com.example.T@NAME}", []),
    ('@Param("a") String a, @Param("b") String b', "${@com.example.T@NAME}", []),
    ("String a", "${_parameter}", [None]),
    ('@Param("a") String a, @Param("b") String b', "${@com.example.T@quote(b)}", ["REVIEW"]),
    ("String a", "${@com.example.T@quote(a)}", ["REVIEW"]),
])
def test_mybatis_names_that_are_not_parameters(tmp_path, params, expression, expected):
    mapper = cls('@Mapper\npublic interface UserMapper {\n'
                 f'  @Select("select {expression} from u")\n  String get({params});\n}}')
    args = '"x", q' if "," in params else "q"
    text = controller(handler(f"users.get({args});"))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper})
    assert [f.confidence for f in found] == expected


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


def test_spring_data_query_spel_is_bound(tmp_path):
    repo = cls('public interface Users {\n'
               '  @Query(value = "select * from u where n like ?#{\'%\' + #name + \'%\'} and a = ?2", nativeQuery = true)\n'
               '  List<String> like(String name, String a);\n'
               '  @Query("from U u where u.n = :#{[0] + \'x\'}")\n'
               '  List<String> jpql(String name);\n'
               '}')
    text = controller(handler('users.like(q, "1");\n    st.executeQuery(users.jpql(q));'),
                      "  Users users;\n  Statement st;\n")
    found, _ = check(tmp_path, {"C.java": text, "Users.java": repo})
    assert found == []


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


# -- statement ids named as strings ------------------------------------

FIND = '  <select id="find">select * from u order by ${name}</select>'
IFACE = cls('public interface UserMapper {\n  String find(String name);\n}')
SESSION = "  org.apache.ibatis.session.SqlSession session;\n"


@pytest.mark.parametrize("interface", [True, False])
def test_sqlsession_full_statement_id(tmp_path, interface):
    text = controller(handler('session.selectList("com.example.UserMapper.find", q);\n'
                              '    session.selectOne("com.example.UserMapper.find", "const");\n'
                              '    session.selectList("com.example.UserMapper.other", q);'), SESSION)
    java = {"C.java": text, **({"UserMapper.java": IFACE} if interface else {})}
    found, _ = check(tmp_path, java, mapper_xml(FIND))
    assert brief(found) == [(line_of(text, "selectList"), None)]
    assert "${name}" in found[0].description


@pytest.mark.parametrize("call", ["selectOne", "selectList", "selectMap", "selectCursor", "select", "insert",
                                  "update", "delete"])
def test_sqlsession_methods(tmp_path, call):
    text = controller(handler(f'session.{call}("users.find", q, "k");'), SESSION)
    found, _ = check(tmp_path, {"C.java": text}, mapper_xml(FIND, "users"))
    assert brief(found) == [(line_of(text, "users.find"), None)]


def test_sqlsession_template_dao(tmp_path):
    dao = cls('public class UserDao {\n  org.mybatis.spring.SqlSessionTemplate s;\n'
              '  public Object findUsers(String n) { return s.selectList("users.find", n); }\n}')
    text = controller(handler('dao.findUsers(q);'), "  UserDao dao;\n")
    found, _ = check(tmp_path, {"C.java": text, "UserDao.java": dao}, mapper_xml(FIND, "users"))
    assert [(f.file.rsplit("/", 1)[-1], f.confidence) for f in found] == [("UserDao.java", None)]


def test_sqlsession_dao_support(tmp_path):
    dao = cls('public class UserDao extends org.mybatis.spring.support.SqlSessionDaoSupport {\n'
              '  public Object findUsers(String n) { return getSqlSession().selectList("users.find", n); }\n}')
    text = controller(handler('dao.findUsers(q);'), "  UserDao dao;\n")
    found, _ = check(tmp_path, {"C.java": text, "UserDao.java": dao}, mapper_xml(FIND, "users"))
    assert [(f.file.rsplit("/", 1)[-1], f.confidence) for f in found] == [("UserDao.java", None)]


def test_sqlsession_annotation_statement_by_id(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n  @Select("select ${a}")\n  String one(String a);\n}')
    text = controller(handler('session.selectOne("com.example.UserMapper.one", q);'), SESSION)
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper})
    assert brief(found) == [(line_of(text, "selectOne"), None)]


@pytest.mark.parametrize("fields, body", [
    (SESSION, 'session.selectList("find", q);'),
    ("  SqlSessionFactory factory;\n", 'var s = factory.openSession();\n    s.selectList("users.find", q);'),
    ("  SqlSessionFactory factory;\n", 'var s = factory.openSession();\n    s.delete("users.find", q);'),
    (SESSION, 'session.selectList(q.length() > 1 ? pick() : "x", q);'),
    (SESSION + "  String id;\n", 'session.selectList(id, q);'),
])
def test_sqlsession_uncertain_statement_is_review(tmp_path, fields, body):
    text = controller(handler(body), fields)
    found, _ = check(tmp_path, {"C.java": text}, mapper_xml(FIND, "users"))
    assert [f.confidence for f in found] == ["REVIEW"]


def test_sqlsession_without_splices_or_taint_is_quiet(tmp_path):
    text = controller(handler('session.selectList(id, q);\n    session.selectList("users.find", q);'),
                      SESSION + "  String id;\n")
    found, _ = check(tmp_path, {"C.java": text},
                     mapper_xml('  <select id="find">select #{name}</select>', "users"))
    assert found == []


def test_mapper_list_on_unknown_receiver_is_review(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n  String list(String n);\n}')
    service = cls('public class S extends com.baomidou.ServiceImpl<UserMapper, Object> {\n'
                  '  void run(String s) {\n    baseMapper.list(s);\n  }\n}')
    text = controller(handler('svc.run(q);'), "  S svc;\n")
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper, "S.java": service},
                     mapper_xml('  <select id="list">select ${n}</select>'))
    assert [(f.line, f.confidence) for f in found] == [(line_of(service, "baseMapper.list"), "REVIEW")]


def test_base_mapper_receiver_takes_child_statement(tmp_path):
    base = cls('public interface BaseMapper {\n  String find(String n);\n}')
    child = cls('@Mapper\npublic interface UserMapper extends BaseMapper {\n}')
    text = controller(handler('base.find(q);'), "  BaseMapper base;\n")
    found, _ = check(tmp_path, {"C.java": text, "BaseMapper.java": base, "UserMapper.java": child},
                     mapper_xml('  <select id="find">select ${n}</select>'))
    assert brief(found) == [(line_of(text, "base.find"), "REVIEW")]


def _one_mapper():
    return cls('@Mapper\npublic interface UserMapper {\n  String find(String n);\n  String ok(String n);\n}')


def test_deeply_nested_statement_is_review_and_others_survive(tmp_path):
    xml = mapper_xml('<select id="find">' + '<if test="1">' * 2000 + '${n}' + '</if>' * 2000 + '</select>\n'
                     '<select id="ok">select ${n}</select>')
    text = controller(handler('users.find(q);\n    users.ok(q);'))
    found, model = check(tmp_path, {"C.java": text, "UserMapper.java": _one_mapper()}, xml)
    assert brief(found) == [(line_of(text, "users.find"), "REVIEW"), (line_of(text, "users.ok"), None)]
    assert any("UserMapper.find" in n for n in model.notes)


def test_doubling_include_chain_is_capped(tmp_path):
    chain = "".join(f'<sql id="s{i}"><include refid="s{i + 1}"/><include refid="s{i + 1}"/></sql>\n'
                    for i in range(40))
    xml = mapper_xml(chain + '<sql id="s40">x</sql>\n<select id="find"><include refid="s0"/></select>')
    text = controller(handler('users.find(q);'))
    start = time.monotonic()
    found, model = check(tmp_path, {"C.java": text, "UserMapper.java": _one_mapper()}, xml)
    assert time.monotonic() - start < 2
    assert brief(found) == [(line_of(text, "users.find"), "REVIEW")]
    assert any("UserMapper.find" in n for n in model.notes)


def test_statement_that_fails_does_not_drop_the_others(tmp_path, monkeypatch):
    from checks.javaengine import mybatis

    real = mybatis._Loader.expand

    def broken(self, el, *args):
        if el["attrs"].get("id") == "find":
            raise RecursionError("boom")
        return real(self, el, *args)

    monkeypatch.setattr(mybatis._Loader, "expand", broken)
    text = controller(handler('users.find(q);\n    users.ok(q);'))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": _one_mapper()},
                     mapper_xml('<select id="find">x</select>\n<select id="ok">select ${n}</select>'))
    assert brief(found) == [(line_of(text, "users.find"), "REVIEW"), (line_of(text, "users.ok"), None)]


def test_foreach_item_does_not_hide_a_parameter(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n'
                 '  String find(@Param("ids") List<String> ids, @Param("id") String id);\n}')
    text = controller(handler('users.find(null, q);'))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper}, mapper_xml(
        '<select id="find">select <foreach collection="ids" item="id">#{id}</foreach> order by ${id}</select>'))
    assert brief(found) == [(line_of(text, "users.find"), None)]


def test_selectkey_is_read(tmp_path):
    mapper = cls('@Mapper\npublic interface UserMapper {\n  @Insert("insert into u values (1)")\n'
                 '  @SelectKey(statement = "select ${a}", keyProperty = "id", before = true, resultType = int.class)\n'
                 '  int add(String a);\n}')
    text = controller(handler('users.add(q);'))
    found, _ = check(tmp_path, {"C.java": text, "UserMapper.java": mapper})
    assert brief(found) == [(line_of(text, "users.add"), None)]
