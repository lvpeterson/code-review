from languages.ruby.engine import deps
from languages.ruby.engine.project import get_project, reset_cache


def _w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _gemfile(tmp_path, text, rel="Gemfile", **files):
    _w(tmp_path, rel, text)
    for name, body in files.items():
        _w(tmp_path, name, body)
    reset_cache()
    project = get_project(tmp_path)
    return project, deps.read_gemfile(project, rel)


def _by_name(gf):
    return {g.name: g for g in gf.gems}


def test_gems_requirements_options_and_groups(tmp_path):
    project, gf = _gemfile(tmp_path, '''source "https://rubygems.org"
ruby "3.1.2"
git_source(:github) { |repo| "https://github.com/#{repo}.git" }
gem "a", "~> 1.2", :require => false
gem "b", ">= 1", "< 2", group: %i[test development]
group :test do
  gem("c")
end
gem "d", github: "o/d", ref: "abc"
gem "e", git: "http://x.test/e.git", branch: "main"
gem "f", path: "local/f"
platforms :mri do
  gem "g", ["= 1.0"]
end
if ENV["X"]
  gem "h"
end
''')
    gems = _by_name(gf)
    assert gems["a"].reqs == ["~> 1.2"] and gems["a"].groups == set()
    assert gems["b"].reqs == [">= 1", "< 2"] and gems["b"].groups == {"test", "development"}
    assert gems["c"].groups == {"test"} and gems["c"].line == 7
    assert gems["d"].git and gems["d"].ref
    assert gems["e"].git == "http://x.test/e.git" and not gems["e"].ref
    assert gems["f"].path == "local/f"
    assert gems["g"].reqs == ["= 1.0"]
    assert gems["h"].conditional and not gems["a"].conditional
    assert [(s.url, s.block) for s in gf.sources] == [("https://rubygems.org", False)]
    assert gf.ruby == ["3.1.2"] and not gf.unread and project.gaps == []


def test_source_and_git_blocks(tmp_path):
    _, gf = _gemfile(tmp_path, '''source "https://a.test" do
  gem "x"
end
git "git://h.test/r.git", tag: "v1" do
  gem "y"
end
gemspec
''')
    assert gf.sources[0].block and gf.gemspec
    gems = _by_name(gf)
    assert gems["y"].git == "git://h.test/r.git" and gems["y"].ref


def test_code_that_cannot_be_followed_is_a_gap(tmp_path):
    for text in ('%w[a b].each { |g| gem g }\n', 'gem name\n', 'gem "a", VERSION\n', 'instance_eval(File.read("x"))\n',
                 'load_extra_gems\n', 'eval_gemfile ENV["F"]\n', 'gem "a", **opts\n', 'gem "a" do\n', 'source base\n'):
        project, gf = _gemfile(tmp_path, text)
        assert gf.unread and project.gaps, text


def test_harmless_statements_are_no_gap(tmp_path):
    project, gf = _gemfile(tmp_path, '''require "json"
x = ENV.fetch("A", "b")
ruby File.read(".ruby-version").strip
plugin "p"
def helper; end
''')
    assert not gf.unread and project.gaps == [] and gf.ruby is None


def test_eval_gemfile_is_followed_inside_the_project_only(tmp_path):
    project, gf = _gemfile(tmp_path, 'eval_gemfile "gemfiles/common"\n', **{"gemfiles/common": 'gem "z"\n'})
    assert _by_name(gf)["z"].file == "gemfiles/common" and not gf.unread
    project, gf = _gemfile(tmp_path, 'eval_gemfile "../outside"\n')
    assert gf.unread and project.gaps


def test_application_gemfiles_only(tmp_path):
    for rel in ("Gemfile", "api/gems.rb", "spec/dummy/Gemfile", "test/Gemfile", "examples/x/Gemfile",
                "vendor/g/Gemfile", "lib/generators/templates/Gemfile", "engines/e/Gemfile", "engines/e/e.gemspec"):
        _w(tmp_path, rel, "")
    assert [(a.gemfile, a.lockfile) for a in deps.applications(tmp_path)] == [("Gemfile", None), ("api/gems.rb", None)]


def test_read_lock(tmp_path):
    _w(tmp_path, "Gemfile.lock", '''GIT
  remote: http://x.test/e.git
  revision: abc123
  specs:
    e (0.1.0)

PATH
  remote: local/f
  specs:
    f (0.2.0)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.4-x86_64-linux)
      racc (~> 1.4)
    nokogiri (1.15.4-java)
    racc (1.7.1)
    rails (7.1.0.beta1)

PLATFORMS
  java
  x86_64-linux

DEPENDENCIES
  e!
  nokogiri (~> 1.15)

RUBY VERSION
   ruby 3.1.2p20

BUNDLED WITH
   2.4.1
''')
    lock = deps.read_lock(tmp_path, "Gemfile.lock")
    assert [(s.version, s.platform) for s in lock.specs["nokogiri"]] == [("1.15.4", "x86_64-linux"), ("1.15.4", "java")]
    assert lock.specs["nokogiri"][0].line == 15 and lock.specs["nokogiri"][0].deps == ["racc"]
    assert lock.specs["rails"][0].version == "7.1.0.beta1"
    assert lock.specs["e"][0].section == "GIT" and lock.specs["f"][0].section == "PATH"
    assert [(r.kind, r.url, r.revision) for r in lock.remotes][0] == ("GIT", "http://x.test/e.git", "abc123")
    assert set(lock.dependencies) == {"e", "nokogiri"}
    assert lock.ruby[0] == "3.1.2"


def test_absent_or_damaged_lock(tmp_path):
    assert deps.read_lock(tmp_path, "Gemfile.lock") is None
    _w(tmp_path, "Gemfile.lock", "<<<<<<< HEAD\nrubbish\n")
    assert deps.read_lock(tmp_path, "Gemfile.lock").specs == {}
