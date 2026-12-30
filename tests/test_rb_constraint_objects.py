"""Route constraint objects that provably ignore identity do not make a route unknown."""
import pytest

from languages.ruby.engine.auth import PROTECTED, UNKNOWN, UNPROTECTED, resolve_rails
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.rails_routes import rails_routes, resolve_action
from tests.test_rb_auth_rails import IDX, setup


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


AUTHN = "  before_action :authenticate_user!"
ROUTES_NEW = "constraints SubdomainConstraint.new do\n  resources :posts\nend"


def klass(body, name="SubdomainConstraint", head="class"):
    return {"app/constraints/c.rb": f"{head} {name}\n{body}\nend\n"}


def run(root, files, routes=ROUTES_NEW, app=""):
    p = setup(root, app=app, ctrl=IDX, routes=routes, extra_files=files)
    r = [x for x in rails_routes(p) if x.action == "index"][0]
    return resolve_rails(p, r, resolve_action(p, r))


API = '  def matches?(request)\n    request.subdomain == "api"\n  end'


def test_identity_free_instance_follows_callbacks(tmp_path):
    a = run(tmp_path, klass(API), app=AUTHN)
    assert a.state == PROTECTED
    assert "constraint" not in a.source
    assert any("does not inspect identity" in n for n in a.as_meta()["notes"])
    reset_cache()
    assert run(tmp_path / "o", klass(API)).state == UNPROTECTED


def test_bare_constant_singleton(tmp_path):
    f = klass("  def self.matches?(req)\n    req.format == :json\n  end")
    routes = "constraints SubdomainConstraint do\n  resources :posts\nend"
    assert run(tmp_path, f, routes, app=AUTHN).state == PROTECTED
    reset_cache()
    assert run(tmp_path / "o", f, routes).state == UNPROTECTED


def test_instance_method_ignored_for_bare_constant(tmp_path):
    routes = "constraints SubdomainConstraint do\n  resources :posts\nend"
    assert run(tmp_path, klass(API), routes).state == UNKNOWN


@pytest.mark.parametrize("body", [
    '  def matches?(r)\n    r.session[:user_id].present?\n  end',
    '  def matches?(r)\n    r.env["warden"].authenticated?\n  end',
    '  def matches?(r)\n    r.headers["Authorization"].present?\n  end',
    '  def matches?(r)\n    allowed?(r)\n  end\n  def allowed?(r)\n    r.cookies[:a].present?\n  end',
    '  def matches?(r)\n    mystery_helper(r)\n  end',
    '  def matches?(r)\n    r.send(:foo)\n  end',
])
def test_identity_or_unresolved_stays_unknown(tmp_path, body):
    a = run(tmp_path, klass(body))
    assert a.state == UNKNOWN
    assert any("route constraint SubdomainConstraint" in r and "constraint" in r for r in a.reasons), a.reasons


def test_class_not_in_project(tmp_path):
    assert run(tmp_path, {}).state == UNKNOWN


def test_callbacks_unknown_stays_unknown(tmp_path):
    # an unresolved callback with something auth-like about it keeps the route unknown
    assert run(tmp_path, klass(API), app="  before_action :mystery_gem_authenticate").state == UNKNOWN


def test_unresolved_callback_with_nothing_auth_like_is_assumed_not_to_authenticate(tmp_path):
    # callback rule: the identity-free constraint object and a soft callback leave the route unprotected
    assert run(tmp_path, klass(API), app="  before_action :mystery_gem_method").state == UNPROTECTED


def test_partial_class_unknown(tmp_path):
    assert run(tmp_path, klass('  def matches?(request)\n    request.subdomain == (\n  end')).state == UNKNOWN


# -- reads with a key the engine cannot see, and constructor arguments ----------------------------------------------
KEYED = '  KEY = "HTTP_AUTHORIZATION"\n  def matches?(r)\n    %s\n  end'


@pytest.mark.parametrize("body", [
    "r.get_header(KEY)", "r.env.fetch(KEY)", "r.headers[KEY]", "r.fetch_header(KEY)", "r.headers.dig(KEY)",
    "r.has_header?(KEY)", "r.key?(KEY)", "h = r\n    h[KEY]", "r.get_header('HTTP_' + KEY)", "r.values_at(KEY)"])
def test_header_read_with_non_literal_key_stays_unknown(tmp_path, body):
    assert run(tmp_path, klass(KEYED % body)).state == UNKNOWN


@pytest.mark.parametrize("body", [
    'r.headers["X-Region"] == "eu"', 'r.get_header("HTTP_X_REGION") == "eu"'])
def test_literal_harmless_header_still_follows_callbacks(tmp_path, body):
    assert run(tmp_path, klass('  def matches?(r)\n    %s\n  end' % body)).state == UNPROTECTED


ARGS = "constraints SubdomainConstraint.new(%s) do\n  resources :posts\nend"
LAMBDA = "->(r) { r.session[:u] }"


@pytest.mark.parametrize("body,arg", [
    ('  def initialize(check)\n    @check = check\n  end\n  def matches?(r)\n    @check.call(r)\n  end', LAMBDA),
    ('  def initialize(check:)\n    @check = check\n  end\n  def matches?(r)\n    ok?(r)\n  end\n'
     '  def ok?(r)\n    @check.call(r)\n  end', "check: " + LAMBDA),
    ('  attr_reader :check\n  def initialize(check)\n    @check = check\n  end\n'
     '  def matches?(r)\n    self.check.call(r)\n  end', LAMBDA),
    ('  def initialize(&check)\n    @@check = check\n  end\n  def matches?(r)\n    @@check.call(r)\n  end', "&CHECK"),
])
def test_lambda_passed_to_new_and_called_stays_unknown(tmp_path, body, arg):
    a = run(tmp_path, klass(body), ARGS % arg)
    assert a.state == UNKNOWN
    assert any("route constraint SubdomainConstraint" in r for r in a.reasons), a.reasons
    assert any("auth state unknown" in g.reason for g in get_project(tmp_path).gaps)


def test_constraints_option_with_args_read_by_matches_stays_unknown(tmp_path):
    body = '  def initialize(c)\n    @c = c\n  end\n  def matches?(r)\n    @c.call(r)\n  end'
    routes = "scope constraints: SubdomainConstraint.new(%s) do\n  resources :posts\nend" % LAMBDA
    assert run(tmp_path, klass(body), routes).state == UNKNOWN


def test_new_with_args_not_read_by_matches_still_follows_callbacks(tmp_path):
    body = '  def initialize(name)\n    @name = name\n  end\n' + API
    assert run(tmp_path, klass(body), ARGS % '"api"').state == UNPROTECTED


# -- the request handed to code the engine does not follow ----------------------------------------------------------
def _m(body, extra=""):
    return extra + "  def matches?(r)\n    %s\n  end" % body


GATE = {"app/lib/gate.rb": "class Gate\n  def self.ok?(r)\n    r.session[:u].present?\n  end\nend\n"}


@pytest.mark.parametrize("body", [
    _m("$check.call(r)"),
    _m("CHECK.call(r)"),
    _m("CHECK.(r)"),
    _m("@@check.call(r)"),
    _m("r.then(&CHECK)"),
    _m("r.instance_exec(&$check)"),
    _m("Gate.ok?(r)"),
    _m("Gate.new(r).ok?"),
    _m("Rails.configuration.x.gate.call(r)"),
    _m("self.class.check.call(r)"),
    _m("c = CHECK\n    c.call(r)"),
    _m("Gate.ok?(r.subdomain)"),
    _m("Gate.ok?(req: r)"),
    _m("Gate.ok?(r => 1)"),
    _m("Gate.ok?([r])"),
    _m("[r].map(&CHECK).any?"),
    _m("Gate.run { r.subdomain }"),
    _m("r.env['gate'].allow?(r)"),
    _m("CHECK === r"),
    _m("case r\n    when CHECK then true\n    end"),
    _m("Current.request = r\n    Gate.ok?"),
    _m("$req = r\n    Gate.ok?"),
    _m("check(CHECK, r)", "  def check(c, q)\n    c.allow?(q.subdomain)\n  end\n"),
    _m("check(r)", "  def check(q)\n    Gate.ok?(q)\n  end\n"),
    _m("$r, x = r, 1\n    Gate.ok?"),
    _m("$r, = r\n    Gate.ok?"),
    _m("@@r, x = r, 1\n    Gate.ok?"),
    _m("Current.req, x = r, 1\n    Gate.ok?"),
    _m("x, *$r = 1, r\n    Gate.ok?"),
    _m("(x, $r), y = [1, r], 2\n    Gate.ok?"),
    _m("@check.call(r)", "  def initialize\n    @check = Rails.configuration.x.gate\n  end\n"),
])
def test_request_passed_to_unfollowed_code_stays_unknown(tmp_path, body):
    a = run(tmp_path, {**klass(body), **GATE})
    assert a.state == UNKNOWN, a.reasons
    assert any("route constraint SubdomainConstraint" in r for r in a.reasons), a.reasons
    assert any("auth state unknown" in g.reason for g in get_project(tmp_path).gaps)


def test_class_level_ivar_called_with_the_request_stays_unknown(tmp_path):
    body = "  class << self\n    attr_accessor :check\n  end\n  def self.matches?(r)\n    @check.call(r)\n  end"
    routes = "constraints SubdomainConstraint do\n  resources :posts\nend"
    assert run(tmp_path, klass(body), routes).state == UNKNOWN


@pytest.mark.parametrize("body", [
    _m('r.subdomain == "api" && !r.xhr?'),
    _m('%w[api www].include?(r.subdomain)'),
    _m('"api" == r.subdomain'),
    _m('/^api/.match?(r.host)'),
    _m('r.subdomain.split(".").any? { |s| s.start_with?("a") }'),
    _m('h = r.host\n    h.end_with?(".test")'),
    _m('case r.subdomain\n    when "a" then true\n    end'),
    _m('ok?(r)', "  def ok?(q)\n    q.subdomain == 'a'\n  end\n"),
])
def test_plain_request_tests_still_follow_callbacks(tmp_path, body):
    a = run(tmp_path, klass(body))
    assert a.state == UNPROTECTED, a.reasons
