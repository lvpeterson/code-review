"""The `config` result through the whole scan."""
from enumerator import enumerate_target
from core.html_report import _render_finding_snippet
from core.models import Finding
from tests.rb_config_util import CLEAN, app, ini, prod, write

HEX = "4f1c2a9d8e7b6a5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c"
SK = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"


def scan(root, files, force=None):
    write(root, files)
    return {r.framework: r for r in enumerate_target(root, force_framework=force, force_language="ruby")}


def test_findings_appear_once_in_the_config_result(tmp_path):
    res = scan(tmp_path, {**CLEAN, "config/environments/production.rb": prod("  config.force_ssl = false"),
                          "Gemfile": "gem 'rails'\ngem 'sinatra'\ngem 'grape'\n"})
    found = [(fw, f.check_id) for fw, r in res.items() for f in r.findings if f.check_id == "RB-CRY-004"]
    assert found == [("config", "RB-CRY-004")]
    assert res["config"].routes == []
    assert res["config"].findings[0].owasp["2025"].startswith("A04")


def test_project_without_a_web_app(tmp_path):
    res = scan(tmp_path, {"Gemfile": "gem 'rake'\n", "lib/tool.rb": f"KEY = '{SK}'\n", "lib/broken.rb": "def x(\n",
                          "config/initializers/x.rb": ini("Rails.application.config.force_ssl = false")})
    assert list(res) == ["unsupported", "config", "deps"]
    assert [f.check_id for f in res["config"].findings] == ["RB-SEC-001"]
    assert any(g[0] == "lib/broken.rb" for g in res["config"].analysis_gaps)


def test_api_app_gets_api_tags(tmp_path):
    res = scan(tmp_path, {**CLEAN, "config/application.rb": app("    config.api_only = true"),
                          "config/routes.rb": "Rails.application.routes.draw do\n  resources :a\nend\n",
                          "app/controllers/a_controller.rb":
                              "class AController < ActionController::API\n  def index\n  end\nend\n",
                          "config/environments/production.rb": prod("  config.force_ssl = false")})
    (f,) = res["config"].findings
    assert f.owasp["api2023"].startswith("API8")


def test_secret_value_is_not_quoted_in_the_html_report(tmp_path):
    write(tmp_path, {"config/initializers/x.rb": f"KEY = '{HEX}'\n"})
    f = Finding("RB-SEC-001", "high", "t", "d", "config/initializers/x.rb", 1)
    assert HEX not in _render_finding_snippet(f, tmp_path, "ruby")


def test_key_file_is_reported_once_with_infra(tmp_path):
    write(tmp_path, {**CLEAN, "config/master.key": HEX[:32], "script/run.sh": "echo hi\n"})
    res = enumerate_target(tmp_path)
    got = [f.check_id for r in res for f in r.findings if f.file == "config/master.key"]
    assert got == ["RB-SEC-001"]
