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
