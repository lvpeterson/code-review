"""The data-flow tables: well-formed, and the entries that decide whether safe code stays quiet."""
import re

from checks.jsengine import taint_tables as tt
from core.owasp_web import RULES

_SYMBOL = re.compile(r"(npm:(@[\w.-]+/)?[\w.-]+(/[\w.-]+)*#|node:[\w/]+#|global:)[\w$]+(\.[\w$*]+|\*\.[\w$]+)*$|"
                     r"(npm:(@[\w.-]+/)?[\w.-]+(/[\w.-]+)*#|node:[\w/]+#)\*(\.[\w$*]+)+$")
_KINDS = {"sql", "nosql", "command", "code", "template", "options", "xpath", "ldap"}


def _sinks(symbol):
    return [s for s in tt.SINKS if s.symbol == symbol]


def test_every_symbol_is_well_formed():
    for entry in (*tt.SINKS, *tt.SANITIZERS, *tt.MODELS):
        assert _SYMBOL.match(entry.symbol), entry.symbol


def test_every_sink_has_a_known_kind_and_rule():
    for s in tt.SINKS:
        assert s.kind in _KINDS and s.rule in RULES, s
    assert {s.rule for s in tt.SINKS} == {f"JS-INJ-00{n}" for n in (1, 2, 3, 4, 5, 7)}
    assert len(tt.SINKS) == len(set(tt.SINKS))


def test_parameters_of_a_query_are_not_a_sink():
    assert [s.args for s in _sinks("npm:pg#*.query")] == [(0,)]
    assert [s.args for s in _sinks("npm:knex#*.raw")] == [(0,)]
    assert [s.args for s in _sinks("npm:pg#Pool.query")] == [(0,)]


def test_tagged_prisma_queries_are_not_sinks():
    assert not _sinks("npm:@prisma/client#*.$queryRaw")
    assert _sinks("npm:@prisma/client#*.$queryRawUnsafe")


def test_exec_file_arguments_matter_only_with_a_shell_or_through_the_rule():
    found = _sinks("node:child_process#execFile")
    assert {(s.args, s.when and s.when[0]) for s in found} == {((0,), None), ((1,), None), ((0, 1), "shell")}
    assert ((0, 1), ("shell", True)) in {(s.args, s.when) for s in found}


def test_a_value_is_clean_only_for_its_kind():
    kinds = {s.symbol: s.kinds for s in tt.SANITIZERS}
    assert kinds["node:path#join"] == ("nosql",)
    assert "global:encodeURIComponent" not in kinds and "global:JSON.stringify" not in kinds
    assert kinds["global:Number"] == ("*",)
    assert kinds["npm:mysql2#*.escape"] == ("sql",)
    assert kinds["npm:shell-quote#quote"] == ("command",)
    assert len(kinds) == len(tt.SANITIZERS)


def test_functions_that_strip_characters_are_not_modelled_as_clean():
    listed = {s.symbol for s in tt.SANITIZERS}
    assert not listed & {"npm:lodash#escape", "npm:validator#escape", "npm:escape-html#default",
                         "node:querystring#escape"}


def test_no_model_turns_text_into_objects_without_doubt():
    listed = {m.symbol for m in tt.MODELS}
    assert not listed & {"global:JSON.parse", "npm:qs#parse", "node:querystring#parse"}
