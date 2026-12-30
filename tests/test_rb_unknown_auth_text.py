"""The readable `unknown`: what login check was seen, and the one or two reasons that decide it."""
import json

import pytest

from core.html_report import render_html
from core.models import Route, ScanResult
from core.report import print_console, write_json
from core.unknown_auth import route_text, summary_lines
from enumerator import enumerate_target
from languages.ruby.engine.explain import why_unknown

UNSAFE_WORDS = ("protected", "likely", "probably", "safe", "secure", "covered", "fine")


def _cb(name, file="app/controllers/x_controller.rb", line=3, macro="before_action"):
    return f"{macro} {name} ({file}:{line})"


def _scan(tmp_path, controllers: dict[str, str], routes: str, gemfile="gem 'rails'\ngem 'devise'\n"):
    (tmp_path / "config").mkdir()
    (tmp_path / "app" / "controllers").mkdir(parents=True)
    (tmp_path / "Gemfile").write_text(gemfile, encoding="utf-8")
    (tmp_path / "config" / "routes.rb").write_text(
        f"Rails.application.routes.draw do\n{routes}\nend\n", encoding="utf-8")
    for name, body in controllers.items():
        (tmp_path / "app" / "controllers" / name).write_text(body, encoding="utf-8")
    return enumerate_target(tmp_path, force_language="ruby")


# -- which login check was seen ------------------------------------------------------------------------------------
@pytest.mark.parametrize("reason,name", [
    (f"{_cb('authenticate_user!')}: not trusted, an earlier callback may establish identity from client input (x)",
     "authenticate_user!"),
    (f"callback authenticator {_cb('authenticate_user!')} not trusted: ancestor A::B is not in the project: x",
     "authenticate_user!"),
    (f"authenticator form not on the proven list: {_cb('require_login')}", "require_login"),
    (f"{_cb('require_logged_in_user')}: app/a.rb:51 conditional deny: redirect_to", "require_logged_in_user"),
    (f"{_cb('redirect_to_signin')}: if: / unless: option", "redirect_to_signin"),
])
def test_the_login_check_is_named_with_file_and_line(reason, name):
    got = why_unknown([reason])["check_found"]
    assert got == {"name": name, "file": "app/controllers/x_controller.rb", "line": 3}


@pytest.mark.parametrize("reason", [
    f"{_cb('set_topic')}: app/a.rb:25 unresolved call redirect_back",
    f"{_cb('require_no_user_or_redirect')}: app/a.rb:186 conditional deny: redirect_to",       # turns users away
    f"{_cb('redirect_if_signed_in')}: app/a.rb:186 conditional deny: redirect_to",
    f"{_cb('authenticate_user')}: app/a.rb:17 unresolved call user",                            # loads, never denies
    f"{_cb('check_for_read_only_mode')}: app/a.rb:65 conditional deny: redirect_to",
    "route target x#show not found",
])
def test_other_callbacks_are_not_called_a_login_check(reason):
    assert why_unknown([reason])["check_found"] is None


@pytest.mark.parametrize("name", [
    "redirect_authenticated_user", "redirect_logged_in", "redirect_logged_in_users", "redirect_when_signed_in",
    "prevent_logged_in", "block_authenticated", "reject_signed_in", "forbid_signed_in", "disallow_logged_in"])
def test_a_callback_that_turns_signed_in_users_away_is_not_a_login_check(name):
    assert why_unknown([f"{_cb(name)}: app/a.rb:9 conditional deny: redirect_to"])["check_found"] is None


@pytest.mark.parametrize("name", ["redirect_to_signin", "redirect_to_login", "redirect_unless_logged_in",
                                  "reject_unless_signed_in"])
def test_a_callback_that_sends_visitors_to_the_login_is_one(name):
    assert why_unknown([f"{_cb(name)}: app/a.rb:9 conditional deny: redirect_to"])["check_found"]["name"] == name


@pytest.mark.parametrize("source,name,file,line", [
    ("inline app.rb:6", "check inside the action", "app.rb", 6),
    ("before filter (app.rb:5)", "before filter", "app.rb", 5),
    ("route authenticate :user (config/routes.rb:9)", "route authenticate :user", "config/routes.rb", 9),
    ("http_basic (api/v1.rb:7)", "http_basic", "api/v1.rb", 7),
])
def test_a_recognised_check_that_is_no_callback_is_named(source, name, file, line):
    want = {"name": name, "file": file, "line": line}
    assert why_unknown([f"authenticator form not on the proven list: {source}"])["check_found"] == want
    assert why_unknown(["identity analysis stopped at the solver limit"], source)["check_found"] == want


@pytest.mark.parametrize("reason", [
    "route authenticate :user (config/routes.rb:9): not trusted, earlier code may establish identity (x: y)",
    "before filter (app.rb:5): not trusted, earlier code may establish identity from client input (x: y)",
    "inline guard app.rb:6 not trusted: earlier code may establish identity from client input (x)",
])
def test_an_untrusted_check_that_is_no_callback_is_named(reason):
    got = why_unknown([reason])
    assert got["check_found"] and got["causes"][0]["key"] == "earlier-code"


@pytest.mark.parametrize("reason", [
    f"{_cb('require_login')}: app/a.rb:9 callback require_login is not trusted: a default value may set the identity (x)",
    "before filter (app.rb:5): not trusted, a default value may set the identity (x)",
    "inline guard app.rb:6 not trusted: default value for parameter u (line 3) that is not a literal or a pure read",
])
def test_a_default_value_is_its_own_cause(reason):
    cause = why_unknown([reason])["causes"][0]
    assert cause["key"] == "default-value" and "default value" in cause["text"]


def test_a_plain_sinatra_guard_is_named_in_a_scan(tmp_path):
    (tmp_path / "Gemfile").write_text("gem 'sinatra'\ngem 'warden'\n", encoding="utf-8")
    (tmp_path / "app.rb").write_text("require 'sinatra'\nbefore do\n  halt 401 unless current_user\nend\n"
                                     "get '/x' do\n  'x'\nend\n", encoding="utf-8")
    routes = [r for res in enumerate_target(tmp_path, force_language="ruby") for r in res.routes]
    auth = routes[0].meta["auth"]
    assert auth["state"] == "unknown"
    assert auth["why_unknown"]["check_found"] == {"name": "before filter", "file": "app.rb", "line": 2}


def test_a_check_the_engine_itself_recognised_wins_over_a_name():
    got = why_unknown([f"{_cb('redirect_to_signin', line=9)}: if: / unless: option",
                       f"{_cb('authenticate_user!', line=4)}: not trusted, an earlier callback may establish identity "
                       "from client input (x)"])
    assert got["check_found"]["name"] == "authenticate_user!"


def test_a_check_set_aside_by_a_later_gate_is_still_named():
    got = why_unknown(["identity analysis stopped at the solver limit"], _cb("authenticate_user!"))
    assert got["check_found"]["name"] == "authenticate_user!" and got["causes"][0]["key"] == "scan-limit"


# -- the deciding reasons ------------------------------------------------------------------------------------------
def test_at_most_two_causes_the_deciding_one_first():
    got = why_unknown([
        "config/a.rb:57 prepend of a module that may declare or skip callbacks, outside the class body",
        "config/b.rb:70 prepend of a module that may declare or skip callbacks, outside the class body",
        f"{_cb('set_tag_x', line=8)}: app/a.rb:55 unresolved call set_tag",
        f"{_cb('authenticate_user!')}: not trusted, an earlier callback may establish identity from client input "
        f"({_cb('from_token', 'app/controllers/application_controller.rb', 8)}: from_token line 32: identity setter "
        "sign_in)",
        "ancestor A::B is not in the project: its callbacks and skips are not visible"])
    keys = [c["key"] for c in got["causes"]]
    assert keys == ["earlier-code", "library-not-read:A::B"]
    first = got["causes"][0]
    assert (first["file"], first["line"]) == ("app/controllers/application_controller.rb", 8)
    assert "from_token" in first["text"]


def test_the_same_callback_is_not_given_as_two_causes():
    loader = _cb("authenticate_user_from_token!", line=8)
    got = why_unknown([f"{loader}: app/a.rb:32 unresolved call sign_in",
                       f"{_cb('authenticate_user!', line=9)}: not trusted, an earlier callback may establish identity from "
                       f"client input ({loader}: x line 32: identity setter sign_in)"])
    assert [c["key"] for c in got["causes"]] == ["earlier-code"] and got["check_found"]["line"] == 9


@pytest.mark.parametrize("reason,key", [
    ("identity analysis stopped at the solver limit", "scan-limit"),
    ("route target notices#show not found", "target-not-found"),
    ("controller class could not be resolved", "target-not-found"),
    ("mounted Rack app: authentication is not modelled (no authenticating route context)", "mounted-app"),
    ("route constraint Constraints::Admin (config/routes.rb:383) inspects identity or is not understood (x)",
     "route-constraint"),
    ("framework entry point overridden: X#process_action (a.rb:3)", "framework-changed"),
    (f"authenticator form not on the proven list: {_cb('require_login')}", "check-form"),
    (f"{_cb('redirect_to_signin')}: if: / unless: option", "conditional-check"),
    (f"{_cb('set_x')}: app/a.rb:55 unresolved call foo", "callback-not-followed"),
    ("app/a.rb:14 before_action with a lambda / proc / block / non-literal callback", "callback-not-followed"),
    ("class X is dynamic (method_missing / define_method)", "class-not-readable"),
    ("ValueError: boom", "other"),
])
def test_every_known_reason_has_a_cause(reason, key):
    assert why_unknown([reason])["causes"][0]["key"] == key


def test_no_reason_at_all_still_explains_itself():
    got = why_unknown([])
    assert got["check_found"] is None and got["causes"][0]["key"] == "other" and got["causes"][0]["text"]


def test_a_reason_without_a_place_has_no_invented_place():
    c = why_unknown(["route target notices#show not found"])["causes"][0]
    assert c["file"] is None and c["line"] is None


# -- wording -------------------------------------------------------------------------------------------------------
def _route(why, state="unknown", path="/x"):
    return Route(path=path, methods=["GET"], handler_name="x#show", file="config/routes.rb", line=2,
                 meta={"auth": {"state": state, "source": "none", "reasons": ["r"], "notes": [], "authorization": [],
                                **({"why_unknown": why} if why else {})}})


def _why(key="k", text="cause text", check=None):
    return {"check_found": check, "causes": [{"key": key, "text": text, "file": "a.rb", "line": 5}]}


def test_route_text_with_and_without_a_check():
    seen = route_text(_why(check={"name": "authenticate_user!", "file": "app/x.rb", "line": 12}))
    assert seen == ("login NOT CONFIRMED. Login check seen: authenticate_user! (app/x.rb:12), but the scanner could not "
                    "confirm that it stops visitors who are not logged in. Because: cause text (a.rb:5)")
    assert route_text(_why()) == "login NOT CONFIRMED. No login check found. Because: cause text (a.rb:5)"


def test_a_cause_without_a_place_gets_no_brackets():
    why = {"check_found": None, "causes": [{"key": "k", "text": "cause text", "file": None, "line": None}]}
    assert route_text(why).endswith("Because: cause text")
    assert summary_lines([_route(why)])[1] == "  1 route: cause text"


def test_nothing_reads_as_safe():
    texts = []
    for r in ("identity analysis stopped at the solver limit", "route target a#b not found", "ValueError: boom",
              f"{_cb('authenticate_user!')}: not trusted, an earlier callback may establish identity from client input (x)",
              f"authenticator form not on the proven list: {_cb('require_login')}",
              "ancestor A::B is not in the project: x", f"{_cb('a')}: b.rb:1 unresolved call c"):
        why = why_unknown([r])
        texts += [route_text(why), *summary_lines([_route(why)])]
    for t in texts:
        assert not [w for w in UNSAFE_WORDS if w in t.lower()], t


def test_summary_counts_each_route_once_and_adds_up():
    routes = [_route(_why("a", "cause A"))] * 3 + [_route(_why("b", "cause B"))] + [_route(None, "protected")]
    lines = summary_lines(routes)
    assert lines[0] == ("Login check not confirmed on 4 of 5 routes. These are not cleared: check each by hand.")
    assert lines[1:] == ["  3 routes: cause A (a.rb:5)", "  1 route: cause B (a.rb:5)"]


def test_a_place_is_only_shown_when_every_route_of_the_line_shares_it():
    other = _why("a", "cause A")
    other["causes"][0]["line"] = 9
    assert summary_lines([_route(_why("a", "cause A")), _route(other)])[1:] == ["  2 routes: cause A"]


def test_summary_is_short_and_says_what_it_leaves_out():
    routes = [_route(_why(f"k{i}", f"cause {i}")) for i in range(14)]
    lines = summary_lines(routes)
    assert len(lines) == 12 and lines[-1] == "  4 routes: 4 other causes (listed per route)"


def test_unknown_routes_without_an_explanation_are_still_counted():
    lines = summary_lines([_route(None), _route(_why("a", "cause A"))])
    assert "2 of 2 routes" in lines[0] and "  1 route: no short reason available" in lines


def test_no_summary_without_a_readable_unknown():
    """Languages that do not fill the field keep their report unchanged."""
    assert summary_lines([_route(None), _route(None, "protected")]) == []
    assert summary_lines([]) == []


def test_console_prints_the_summary_above_the_routes(capsys):
    print_console([ScanResult(language="ruby", framework="rails", routes=[_route(_why("a", "cause A"))], findings=[])])
    out = capsys.readouterr().out
    assert out.index("Login check not confirmed on 1 of 1 route.") < out.index("1 route: cause A") < out.index("[GET] /x")


def test_html_shows_the_summary_and_the_reason_escaped(tmp_path):
    why = _why("a", "cause <b>A</b>", {"name": "require_login", "file": "app/x.rb", "line": 12})
    html = render_html([ScanResult(language="ruby", framework="rails", routes=[_route(why)], findings=[])], tmp_path)
    assert "Login check not confirmed on 1 of 1 route." in html and "Login check seen: require_login" in html
    assert "cause &lt;b&gt;A&lt;/b&gt;" in html and "cause <b>A</b>" not in html


# -- a whole scan --------------------------------------------------------------------------------------------------
APP = """class ApplicationController < ActionController::Base
  before_action :from_token
  before_action :authenticate_user!
  def from_token
    user = params[:t] && User.find_by(authentication_token: params[:t])
    sign_in user, store: false if user
  end
end
"""
THINGS = "class ThingsController < ApplicationController\n  def show; render plain: 'x'; end\nend\n"


def test_scan_explains_an_unknown_route_and_keeps_every_reason(tmp_path):
    res = _scan(tmp_path, {"application_controller.rb": APP, "things_controller.rb": THINGS},
                "  get '/things/:id', to: 'things#show'\n  get '/gone', to: 'gone#show'")
    rails = next(r for r in res if r.framework == "rails")
    by = {r.path: r for r in rails.routes}
    auth = by["/things/:id"].meta["auth"]
    assert auth["state"] == "unknown" and len(auth["reasons"]) >= 2
    why = auth["why_unknown"]
    assert why["check_found"] == {"name": "authenticate_user!", "file": "app/controllers/application_controller.rb",
                                  "line": 3}
    assert why["causes"][0]["key"] == "earlier-code"
    f = next(f for f in rails.findings if f.check_id == "RB-AUTHN-002" and f.route is by["/things/:id"])
    assert "Login check seen: authenticate_user!" in f.description and "NOT CONFIRMED" in f.description
    out = tmp_path / "r.json"
    write_json(res, out)
    dumped = json.loads(out.read_text(encoding="utf-8"))
    route = next(r for d in dumped for r in d["routes"] if r["path"] == "/things/:id")
    assert route["meta"]["auth"]["reasons"] == auth["reasons"]


def test_only_unknown_routes_get_the_field(tmp_path):
    plain = "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n"
    res = _scan(tmp_path, {"application_controller.rb": plain, "things_controller.rb": THINGS},
                "  get '/things/:id', to: 'things#show'")
    auth = next(r for r in res if r.framework == "rails").routes[0].meta["auth"]
    assert auth["state"] == "protected" and "why_unknown" not in auth
