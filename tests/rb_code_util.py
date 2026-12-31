"""Run the Ruby code rules on a few files."""
from enumerator import enumerate_target
from tests.rb_config_util import build, write

from languages.ruby.engine.rules_code import code_findings


def found(root, files, rule, routes=()):
    """[(line, "certain" | "review")] of `rule`."""
    got = code_findings(build(root, files), list(routes))
    return sorted((f.line, "review" if f.confidence == "REVIEW" else "certain") for f in got if f.check_id == rule)


def levels(root, files, rule):
    return [lv for _, lv in found(root, files, rule)]


def scan(root, files, rule):
    """[(framework, file, line, level)] through the whole scan."""
    write(root, files)
    return sorted((r.framework, f.file, f.line, "review" if f.confidence == "REVIEW" else "certain")
                  for r in enumerate_target(root, force_language="ruby") for f in r.findings if f.check_id == rule)


def klass(body, name="Thing", parent=""):
    head = f"class {name} < {parent}" if parent else f"class {name}"
    return f"{head}\n{body}\nend\n"


def method(body, name="run", args=""):
    """A method that something calls: in a method nothing calls, no finding is certain."""
    return klass(f"  def {name}({args})\n{body}\n  end") + f"Thing.new.{name}\n"
