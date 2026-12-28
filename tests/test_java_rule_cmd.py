"""JAVA-INJ-003: command sinks and the severity split."""
from __future__ import annotations

import pytest

from checks.javaengine import rules_taint
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"
HEAD = ("package com.example;\nimport java.util.*;\nimport java.util.Arrays;\n"
        "import org.apache.commons.exec.CommandLine;\n"
        "import org.springframework.web.bind.annotation.*;\n")


def controller(body, fields=""):
    return (HEAD + "@RestController\npublic class C {\n" + fields +
            '  @GetMapping("/a") void a(@RequestParam String q) throws Exception {\n    '
            + body + "\n  }\n}\n")


def check(tmp_path, body, fields="", extra=None):
    files = {SRC + "C.java": controller(body, fields)}
    files.update({SRC + k: v for k, v in (extra or {}).items()})
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    return [f for f in rules_taint.check(model, E._discover(model)) if f.check_id == "JAVA-INJ-003"]


def one(tmp_path, body, severity, title, **kw):
    found = check(tmp_path, body, **kw)
    assert [(f.severity, f.title, f.confidence) for f in found] == [(severity, title, None)]


@pytest.mark.parametrize("body", [
    'Runtime.getRuntime().exec("ping " + q);',
    'String c = "ping " + q; Runtime.getRuntime().exec(c);',
])
def test_runtime_exec_string_high(tmp_path, body):
    one(tmp_path, body, "high", "Command injection via Runtime.exec")


@pytest.mark.parametrize("body", [
    'Runtime.getRuntime().exec(new String[] {"ping", q});',
    'String[] c = {"ping", q}; Runtime.getRuntime().exec(c);',
    'Runtime.getRuntime().exec(new String[] {"sh", "script.sh", q});',
    'Runtime.getRuntime().exec(new String[] {"grep", "-c", q});',
])
def test_array_without_shell_medium(tmp_path, body):
    one(tmp_path, body, "medium", "Command injection via Runtime.exec")


@pytest.mark.parametrize("body", [
    'Runtime.getRuntime().exec(new String[] {"sh", "-c", q});',
    'String[] c = {"cmd.exe", "/c", "dir " + q}; Runtime.getRuntime().exec(c);',
    'String[] c = new String[] {"/bin/bash", "-c", q}; Runtime.getRuntime().exec(c);',
    'var c = new String[] {"pwsh", "-Command", q}; Runtime.getRuntime().exec(c);',
])
def test_sh_c_array_high(tmp_path, body):
    one(tmp_path, body, "high", "Command injection via Runtime.exec")


@pytest.mark.parametrize("body,severity", [
    ("new ProcessBuilder(q).start();", "high"),
    ('new ProcessBuilder("ping " + q).start();', "high"),
    ('new ProcessBuilder("ping", "-n", q).start();', "medium"),
    ('new ProcessBuilder("sh", "-c", q).start();', "high"),
    ('new ProcessBuilder(SHELL, "-c", q).start();', "high"),
    ('new ProcessBuilder(List.of("sh", "-c", q)).start();', "high"),
    ('List<String> c = Arrays.asList("zsh", "-c", q); new ProcessBuilder(c).start();', "high"),
    ('List<String> c = new ArrayList<>(); c.add("ping"); c.add(q); new ProcessBuilder(c).start();', "medium"),
])
def test_process_builder_severity(tmp_path, body, severity):
    one(tmp_path, body, severity, "Command injection via new ProcessBuilder",
        fields='  private static final String SHELL = "/bin/sh";\n')


@pytest.mark.parametrize("body,severity", [
    ('new ProcessBuilder().command("ping", q).start();', "medium"),
    ('new ProcessBuilder().command("cmd", "/C", q).start();', "high"),
    ('new ProcessBuilder().command(List.of("powershell.exe", "-Command", q)).start();', "high"),
])
def test_process_builder_command_severity(tmp_path, body, severity):
    one(tmp_path, body, severity, "Command injection via ProcessBuilder.command")


@pytest.mark.parametrize("body,severity,title", [
    ('CommandLine.parse("ping " + q);', "high", "Command injection via CommandLine.parse"),
    ('new CommandLine("ping").addArgument(q);', "medium", "Command injection via CommandLine.addArgument"),
    ('new CommandLine("sh").addArgument("-c").addArgument(q, false);', "high",
     "Command injection via CommandLine.addArgument"),
    ('CommandLine c = new CommandLine("/bin/sh"); c.addArgument("-c"); c.addArgument(q, false);', "high",
     "Command injection via CommandLine.addArgument"),
])
def test_commons_exec(tmp_path, body, severity, title):
    one(tmp_path, body, severity, title)


@pytest.mark.parametrize("body", [
    'Runtime.getRuntime().exec("ping " + Integer.parseInt(q));',
    'new ProcessBuilder("sh", "-c", "uptime").start();',
])
def test_clean_command(tmp_path, body):
    assert check(tmp_path, body) == []


# -- review fixes ----------------------------------------------------------

EXEC = "Runtime.getRuntime().exec(c);"


@pytest.mark.parametrize("body", [
    'String sh = "/bin/sh"; Runtime.getRuntime().exec(new String[] {sh, "-c", q});',
    'String sh = "sh", f = "-c"; Runtime.getRuntime().exec(new String[] {sh, f, q});',
    'String[] c; if (q.isEmpty()) c = new String[] {"sh", "-c", q}; else c = new String[] {"ping", q}; ' + EXEC,
    'String[] c; if (q.isEmpty()) c = new String[] {"ping", q}; else c = new String[] {"sh", "-c", q}; ' + EXEC,
    'String[] c = {"sh", "-c", q}; if (q.isEmpty()) { c = new String[] {"ping", q}; } ' + EXEC,
    'String[] c = null; switch (q) { case "a" -> c = new String[] {"sh", "-c", q}; '
    'default -> c = new String[] {"ping", q}; } ' + EXEC,
    'Runtime.getRuntime().exec(new String[] {q});',
    'String[] c = {q, "-v"}; ' + EXEC,
    'Runtime.getRuntime().exec(new String[] {"/bin/bash", "-lc", q});',
    'Runtime.getRuntime().exec(new String[] {"/usr/bin/bash", "-c", q});',
    'String[] c = new String[3]; c[0] = "sh"; c[1] = "-c"; c[2] = q; ' + EXEC,
])
def test_exec_review_high(tmp_path, body):
    one(tmp_path, body, "high", "Command injection via Runtime.exec")


@pytest.mark.parametrize("body", [
    'String sh = "/bin/sh"; sh = "ping"; Runtime.getRuntime().exec(new String[] {sh, "-c", q});',
    'List<String> l = new ArrayList<>(); l.add("ping"); l.add(q); '
    'Runtime.getRuntime().exec(l.toArray(new String[0]));',
    'List<String> l = new ArrayList<>(); l.add("ping"); l.add(q); String[] c = l.toArray(new String[0]); ' + EXEC,
    'Runtime.getRuntime().exec(q.split(" "));',
    'String[] c = new String[2]; c[0] = "ping"; c[1] = q; ' + EXEC,
])
def test_exec_review_medium(tmp_path, body):
    one(tmp_path, body, "medium", "Command injection via Runtime.exec")


@pytest.mark.parametrize("body,severity", [
    ('new ProcessBuilder(q, "-v").start();', "high"),
    ('new ProcessBuilder("/opt/bin/" + q, "-v").start();', "high"),
    ('new ProcessBuilder(new ArrayList<>(List.of("sh", "-c", q))).start();', "high"),
    ('List<String> c = new ArrayList<>(); c.add("sh"); c.add("-c"); c.add(q); new ProcessBuilder(c).start();', "high"),
    ('List<String> c = new ArrayList<>(); c.add(q); c.add("-v"); new ProcessBuilder(c).start();', "high"),
    ('List<String> c = new ArrayList<>(); fill(c); c.add(q); new ProcessBuilder(c).start();', "medium"),
    ('List<String> c = new ArrayList<>(); Collections.addAll(c, "ping"); c.add(q); '
     'new ProcessBuilder(c).start();', "medium"),
    ('List<String> c = new ArrayList<>(); c.add(q); c.add(0, "ping"); new ProcessBuilder(c).start();', "medium"),
])
def test_process_builder_review_severity(tmp_path, body, severity):
    write_tree(tmp_path, {SRC + "C.java": controller(body).replace(
        "public class C {\n", 'public class C {\n  void fill(List<String> l) { l.add("ping"); }\n')})
    model = fresh_model(tmp_path)
    found = [f for f in rules_taint.check(model, E._discover(model)) if f.check_id == "JAVA-INJ-003"]
    assert [(f.severity, f.title, f.confidence) for f in found] == [
        (severity, "Command injection via new ProcessBuilder", None)]


@pytest.mark.parametrize("body,severity", [
    ('ProcessBuilder pb = new ProcessBuilder("ping"); pb.command().add(q); pb.start();', "medium"),
    ('ProcessBuilder pb = new ProcessBuilder("sh", "-c"); pb.command().add(q); pb.start();', "high"),
    ('ProcessBuilder pb = new ProcessBuilder(); pb.command().add(q); pb.start();', "high"),
    ('ProcessBuilder pb = new ProcessBuilder("ping"); pb.command().addAll(List.of("-n", q)); pb.start();', "medium"),
    ('ProcessBuilder pb = new ProcessBuilder("sh", "-c"); List<String> c = pb.command(); c.add(q); pb.start();',
     "high"),
    ('ProcessBuilder pb = new ProcessBuilder("sh").directory(null); pb.command().add("-c"); '
     'pb.command().add(q); pb.start();', "high"),
])
def test_command_list_mutated(tmp_path, body, severity):
    one(tmp_path, body, severity, "Command injection via ProcessBuilder.command")


RUN = "  void run(String prog, String arg) throws Exception { new ProcessBuilder(prog, arg).start(); }\n"
OUTER = "  void outer(String p, String a) throws Exception { run(p, a); }\n"


@pytest.mark.parametrize("call,severity", [
    ('run("ping", q);', "medium"),
    ('run(q, "-v");', "high"),
    ('outer("ping", q);', "medium"),
    ('outer(q, "-v");', "high"),
])
def test_program_given_to_a_helper(tmp_path, call, severity):
    write_tree(tmp_path, {SRC + "C.java": controller(call).replace("public class C {\n",
                                                                  "public class C {\n" + RUN + OUTER)})
    model = fresh_model(tmp_path)
    found = [f for f in rules_taint.check(model, E._discover(model)) if f.check_id == "JAVA-INJ-003"]
    assert [f.severity for f in found] == [severity]


def test_configured_program_field_is_medium(tmp_path):
    write_tree(tmp_path, {SRC + "C.java": controller('new ProcessBuilder(tool, q).start();',
                                                     '  private String tool;\n  C() { this.tool = "ping"; }\n')})
    model = fresh_model(tmp_path)
    found = [f for f in rules_taint.check(model, E._discover(model)) if f.check_id == "JAVA-INJ-003"]
    assert [f.severity for f in found] == ["medium"]
