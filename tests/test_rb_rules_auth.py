import pytest

from core.models import Route
from core.owasp_web import owasp_for
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.rules_auth import auth_findings, csrf_findings


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def project(root, files=None):
    for rel, t in (files or {}).items():
        w(root, rel, t)
    reset_cache()
    return get_project(root)


def route(path="/posts", methods=("GET",), controller="posts", action="index", state="unprotected", *,
          kind="action", mount=None, devise=False, devise_project=False, auth=True, source="none", reasons=None, authz=None,
          framework="rails"):
    meta = {"controller": controller, "action": action, "kind": kind, "mount": mount, "framework": framework}
    if devise:
        meta["devise_stock"] = True
        meta["devise"] = True
    if devise_project:
        meta["devise"] = True   # devise_for routed to a project controller
    if auth:
        meta["auth"] = {"state": state, "source": source, "reasons": reasons or [], "notes": [],
                        "authorization": authz or []}
    return Route(path=path, methods=list(methods), handler_name=f"{controller}#{action}", file="config/routes.rb",
                 line=3, meta=meta)


def ids(fs, cid=None):
    return [f.check_id for f in fs if cid is None or f.check_id == cid]


@pytest.fixture
def empty(tmp_path):
    return project(tmp_path)


# -- AUTHN-001 ---------------------------------------------------------------
def test_authn001_severity_by_verb(empty):
    fs = auth_findings(empty, [route(methods=("POST",)), route("/a", ("GET",)), route("/b", ("ANY",))])
    assert [(f.check_id, f.severity) for f in fs] == [("RB-AUTHN-001", "high"), ("RB-AUTHN-001", "medium"),
                                                      ("RB-AUTHN-001", "high")]


def test_authn001_skips_by_design_devise_redirect(empty):
    rs = [route("/login", ("POST",), "sessions", "create"), route("/x", ("POST",), "x", "signup"),
          route("/a/token", ("POST",), "x", "other"), route("/d", devise=True), route("/r", kind="redirect"),
          route("/Reset_password", ("POST",), "x", "new_thing")]
    assert auth_findings(empty, rs) == []


def test_authn001_by_design_is_exact_names_not_prefix(empty):
    # ruling P: whole-name match, `-` read as `_`; look-alike state-changing names are NOT skipped
    for path, act in (("/pay/confirm_payment", "confirm_payment"), ("/ops/reset_all", "reset_all"),
                      ("/cards/tokenize_card", "tokenize_card"), ("/x/callback_admin", "callback_admin"),
                      ("/users/refresh_all", "bulk"), ("/users/:id/logins", "bulk"), ("/users/:id", "bulk")):
        assert ids(auth_findings(empty, [route(path, ("POST",), "u", act)])) == ["RB-AUTHN-001"], path
    for path, act in (("/sign-in", "other"), ("/x", "sign_in"), ("/users/password_reset", "other"),
                      ("/users/passwords", "other"), ("/u/omniauth_callback", "other"), ("/x", "Confirm-Email"),
                      ("/x", "unlocks")):
        assert ids(auth_findings(empty, [route(path, ("POST",), "u", act)])) == [], (path, act)


def test_unrecognised_auth_state_is_unknown(empty):
    fs = auth_findings(empty, [route(state="weird")])
    assert ids(fs) == ["RB-AUTHN-002"] and fs[0].confidence == "REVIEW"
    assert "unrecognised auth state weird" in fs[0].description


# -- AUTHN-002 ---------------------------------------------------------------
def test_authn002_unknown_and_unresolved(empty):
    fs = auth_findings(empty, [route(state="unknown", reasons=["lambda callback", "dynamic class"]),
                               route("/n", auth=False)])
    assert ids(fs) == ["RB-AUTHN-002", "RB-AUTHN-002"]
    assert all(f.severity == "medium" and f.confidence == "REVIEW" for f in fs)
    assert "lambda callback" in fs[0].description and "dynamic class" in fs[0].description


def test_authn002_routes_file_without_routes(tmp_path):
    p = project(tmp_path, {"config/routes.rb": "# nothing parseable here\nfoo bar\n"})
    fs = auth_findings(p, [])
    assert len(fs) == 1
    f = fs[0]
    assert (f.check_id, f.severity, f.confidence, f.file, f.line, f.title) == (
        "RB-AUTHN-002", "medium", "REVIEW", "config/routes.rb", 1, "Rails routes could not be resolved")


def test_authn002_not_emitted_when_routes_resolve_or_file_missing_or_blank(tmp_path):
    p = project(tmp_path, {"config/routes.rb": "Rails.application.routes.draw do\n  get 'a', to: 'a#b'\nend\n"})
    assert auth_findings(p, []) == []
    reset_cache()
    assert auth_findings(project(tmp_path / "none"), []) == []
    assert auth_findings(project(tmp_path / "blank", {"config/routes.rb": "  \n"}), []) == []


# -- AUTHZ-001 ---------------------------------------------------------------
def test_authz001_anonymous_state_changing_or_sensitive(empty):
    rs = [route("/posts", ("POST",), state="anonymous"),
          route("/posts/1", ("GET",), "posts", "destroy", state="anonymous"),
          route("/admin/stats", ("GET",), "admin/stats", "index", state="anonymous"),
          route("/posts", ("GET",), state="anonymous"),
          route("/login", ("POST",), "sessions", "create", state="anonymous")]
    fs = auth_findings(empty, rs)
    assert ids(fs) == ["RB-AUTHZ-001"] * 3 and {(f.severity, f.confidence) for f in fs} == {("medium", "REVIEW")}
    assert [f.route.path for f in fs] == ["/posts", "/posts/1", "/admin/stats"]


def test_authz001_not_for_stock_devise_routes(empty):
    # Devise's own flows are anonymous by design, not a skipped authenticator.
    rs = [route("/users", ("POST",), "registrations", "create", state="anonymous", devise=True),
          route("/users/password", ("PATCH",), "passwords", "update", state="anonymous", devise=True)]
    assert auth_findings(empty, rs) == []


def test_authz001_devise_routed_to_project_controller_still_reported(empty):
    rs = [route("/users", ("POST",), "users/registrations", "create", state="anonymous", devise_project=True)]
    assert ids(auth_findings(empty, rs)) == ["RB-AUTHZ-001"]


# -- AUTHZ-002 ---------------------------------------------------------------
def test_authz002_protected_sensitive_without_authorization(empty):
    rs = [route("/admin/users", ("GET",), "admin/users", "index", state="protected"),
          route("/posts/1", ("DELETE",), "posts", "destroy", state="protected"),
          route("/posts/1/approve", ("POST",), "posts", "approve", state="protected"),
          route("/settings", ("GET",), "settings", "show", state="protected", authz=["role-check admin?"]),
          route("/posts", ("GET",), "posts", "index", state="protected")]
    fs = auth_findings(empty, rs)
    assert ids(fs) == ["RB-AUTHZ-002"] * 2
    assert all(f.severity == "medium" and f.confidence == "REVIEW" for f in fs)
    assert [f.route.path for f in fs] == ["/admin/users", "/posts/1/approve"]


# -- AUTHZ-003 ---------------------------------------------------------------
CTRL = "class PostsController < ApplicationController\n{body}\nend\n"
APPC = "class ApplicationController < ActionController::Base\nend\n"
APPP = "class ApplicationController < ActionController::Base\n  include Pundit::Authorization\nend\n"


def authz3(tmp_path, gemfile, body, app=APPC):
    p = project(tmp_path, {"Gemfile": gemfile, "app/controllers/application_controller.rb": app,
                           "app/controllers/posts_controller.rb": CTRL.format(body=body)})
    return [f for f in auth_findings(p, [route(state="protected", authz=["x"])]) if f.check_id == "RB-AUTHZ-003"]


def test_authz003_pundit_missing_verify(tmp_path):
    fs = authz3(tmp_path, "gem 'pundit'\n", "  def index\n  end", APPP)
    assert [(f.severity, f.confidence) for f in fs] == [("low", "REVIEW")]
    assert (fs[0].file, fs[0].line) == ("app/controllers/posts_controller.rb", 1)


def test_authz003_pundit_verify_present_ok(tmp_path):
    assert authz3(tmp_path, "gem 'pundit'\n", "  after_action :verify_authorized", APPP) == []


def test_authz003_gem_alone_without_pundit_in_ancestry_is_not_reported(tmp_path):
    assert authz3(tmp_path, "gem 'pundit'\n", "  def index\n  end") == []


def test_authz003_non_literal_skip_after_is_review(tmp_path):
    app = "class ApplicationController < ActionController::Base\n  include Pundit::Authorization\n  after_action :verify_authorized\nend\n"
    fs = authz3(tmp_path, "gem 'pundit'\n", "  skip_after_action NAMES", app)
    assert len(fs) == 1 and fs[0].confidence == "REVIEW"


def test_authz003_pundit_verify_skipped(tmp_path):
    app = "class ApplicationController < ActionController::Base\n  include Pundit::Authorization\n  after_action :verify_authorized\nend\n"
    fs = authz3(tmp_path, "gem 'pundit'\n", "  skip_after_action :verify_authorized", app)
    assert len(fs) == 1 and "skipped" in fs[0].description


def test_authz003_pundit_by_include_without_gemfile(tmp_path):
    fs = authz3(tmp_path, "", "  def index\n  end",
                "class ApplicationController < ActionController::Base\n  include Pundit::Authorization\nend\n")
    assert len(fs) == 1


def pundit_app(tmp_path, app, bodies):
    files = {"Gemfile": "gem 'pundit'\n", "app/controllers/application_controller.rb": app}
    files |= {f"app/controllers/{n}_controller.rb": f"class {n.title()}Controller < {sup}\n{body}\nend\n"
              for n, (sup, body) in bodies.items()}
    p = project(tmp_path, files)
    return [f for f in auth_findings(p, [route(f"/{n}", controller=n, state="protected", authz=["x"]) for n in bodies])
            if f.check_id == "RB-AUTHZ-003"]


def test_authz003_one_pundit_finding_per_app_lists_every_controller(tmp_path):
    app = "\n" + APPP   # the shared class is declared on line 2
    fs = pundit_app(tmp_path, app, {
        "posts": ("ApplicationController", ""), "books": ("ApplicationController", ""),
        "pages": ("ApplicationController", "  after_action :verify_authorized, only: [:index]"),
        "users": ("ApplicationController", "  after_action :verify_authorized"),
        "files": ("ApplicationController", "  after_action :verify_authorized\n  skip_after_action :verify_authorized"),
        "teams": ("ApplicationController", "  after_action :verify_authorized\n  skip_after_action NAMES")})
    assert [(f.severity, f.confidence, f.file, f.line) for f in fs] == [
        ("low", "REVIEW", "app/controllers/application_controller.rb", 2)]
    d = fs[0].description
    assert "5 controllers" in d and "UsersController" not in d
    assert "no after_action verify_authorized or verify_policy_scoped: BooksController, PostsController;" in d
    assert "is skipped: FilesController" in d
    assert "only conditionally or nested: PagesController" in d
    assert "non-literal callback that may skip verify_authorized: TeamsController" in d


def test_authz003_pundit_controllers_without_a_shared_class(tmp_path):
    inc = "  include Pundit::Authorization"
    fs = pundit_app(tmp_path, APPC, {"posts": ("ActionController::Base", inc), "books": ("ActionController::Base", inc)})
    assert [(f.file, f.line) for f in fs] == [("app/controllers/books_controller.rb", 1)]
    assert "BooksController, PostsController" in fs[0].description


def test_authz003_pundit_points_at_the_shared_class_that_has_pundit(tmp_path):
    # Both inherit ApplicationController, but Pundit is added below it: that class is not the place to look.
    inc = "  include Pundit::Authorization"
    fs = pundit_app(tmp_path, APPC, {"posts": ("ApplicationController", inc), "books": ("ApplicationController", inc)})
    assert [(f.file, f.line) for f in fs] == [("app/controllers/books_controller.rb", 1)]


def test_authz003_cancancan(tmp_path):
    fs = authz3(tmp_path, "gem 'cancancan'\n", "  load_and_authorize_resource")
    assert [(f.severity, f.confidence) for f in fs] == [("low", "REVIEW")]
    assert authz3(tmp_path, "gem 'cancancan'\n", "  def index\n  end") == []   # not a CanCan user
    assert authz3(tmp_path, "gem 'cancancan'\n", "  check_authorization") == []
    assert len(authz3(tmp_path, "gem 'cancancan'\n", "  check_authorization\n  skip_authorization_check")) == 1


def test_authz003_only_controllers_with_routes(tmp_path):
    p = project(tmp_path, {"Gemfile": "gem 'pundit'\n", "app/controllers/application_controller.rb": APPC,
                           "app/controllers/posts_controller.rb": CTRL.format(body="")})
    assert [f for f in auth_findings(p, []) if f.check_id == "RB-AUTHZ-003"] == []


# -- AUTHZ-004 ---------------------------------------------------------------
def test_authz004_mounted_admin_app(empty):
    unp = route("/sidekiq", ("ANY",), None, None, "unprotected", kind="mounted-app", mount="Sidekiq::Web")
    unk = route("/pghero", ("ANY",), None, None, "unknown", kind="mounted-app", mount="PgHero::Engine",
                reasons=["constraint lambda"])
    ok = route("/s2", ("ANY",), None, None, "protected", kind="mounted-app", mount="Sidekiq::Web")
    dev = route("/gql", ("ANY",), None, None, "unprotected", kind="mounted-app", mount="GraphiQL::Rails::Engine")
    fs = [f for f in auth_findings(empty, [unp, unk, ok, dev]) if f.check_id == "RB-AUTHZ-004"]
    assert [(f.severity, f.confidence) for f in fs] == [("high", None), ("medium", "REVIEW")]


# -- CSRF --------------------------------------------------------------------
def csrf(tmp_path, body, app=APPC, rs=None, gemfile="gem 'rails', '6.1.0'\n", load_defaults=None):
    if load_defaults is not None and not (tmp_path / "config" / "application.rb").exists():
        w(tmp_path, "config/application.rb",
          f"module A\n  class Application\n    config.load_defaults {load_defaults}\n  end\nend\n")
    p = project(tmp_path, {"Gemfile": gemfile, "app/controllers/application_controller.rb": app,
                           "app/controllers/posts_controller.rb": CTRL.format(body=body)})
    return csrf_findings(p, rs or [route("/posts", ("POST",), "posts", "create", state="protected"),
                                    route("/posts", ("GET",), "posts", "index", state="protected")])


PFG = "class ApplicationController < ActionController::Base\n  protect_from_forgery with: :exception\nend\n"


def test_csrf_skip_forgery_protection_for_post(tmp_path):
    fs = csrf(tmp_path, "  skip_forgery_protection", PFG)
    assert [(f.check_id, f.severity, f.confidence, f.line) for f in fs] == [("RB-CSRF-001", "medium", "REVIEW", 1)]


def test_csrf_skip_verify_token_only_get_action_ok(tmp_path):
    assert csrf(tmp_path, "  skip_before_action :verify_authenticity_token, only: [:index]", PFG) == []
    fs = csrf(tmp_path, "  skip_before_action :verify_authenticity_token, only: [:create]", PFG)
    assert len(fs) == 1 and fs[0].severity == "medium"


def test_csrf_conditional_skip_is_review(tmp_path):
    fs = csrf(tmp_path, "  skip_before_action :verify_authenticity_token, if: :json?", PFG)
    assert len(fs) == 1 and fs[0].confidence == "REVIEW"


def test_csrf_api_controller_exempt(tmp_path):
    assert csrf(tmp_path, "  skip_forgery_protection", "class ApplicationController < ActionController::API\nend\n") == []


def test_csrf_null_session_on_session_auth(tmp_path):
    app = "class ApplicationController < ActionController::Base\n  protect_from_forgery with: :null_session\nend\n"
    rs = [route("/posts", ("POST",), "posts", "create", "protected", source="before_action authenticate_user! (a:1)")]
    fs = csrf(tmp_path, "", app, rs)
    assert [(f.severity, f.confidence) for f in fs] == [("medium", "REVIEW")] and "null_session" in fs[0].title
    reset_cache()
    rs = [route("/posts", ("POST",), "posts", "create", "protected", source="before_action authenticate_token (a:1)")]
    assert csrf(tmp_path, "", app, rs) == []


def test_csrf_no_pfg_old_rails_medium(tmp_path):
    fs = csrf(tmp_path, "", gemfile="gem 'rails', '5.0.0'\n")
    assert [(f.severity, f.confidence) for f in fs] == [("medium", "REVIEW")]


def test_csrf_no_pfg_new_rails_needs_load_defaults(tmp_path):
    # Rails >= 5.2 without config.load_defaults: default protection is not confirmed (REVIEW, never clean).
    fs = csrf(tmp_path, "", gemfile="gem 'rails', '7.0.0'\n", load_defaults=None)
    assert [(f.severity, f.confidence) for f in fs] == [("low", "REVIEW")]
    assert "default" in fs[0].description.lower()
    reset_cache()
    w(tmp_path, "config/application.rb", "module A\n  class Application\n    config.load_defaults 7.0\n  end\nend\n")
    assert csrf(tmp_path, "", gemfile="gem 'rails', '7.0.0'\n") == []
    reset_cache()
    w(tmp_path, "config/application.rb", "module A\n  class Application\n    config.load_defaults 5.0\n  end\nend\n")
    fs = csrf(tmp_path, "", gemfile="gem 'rails', '7.0.0'\n")
    assert [f.severity for f in fs] == ["medium"]


def test_csrf_default_protect_from_forgery_set_true_in_initializer_is_clean(tmp_path):
    w(tmp_path, "config/initializers/new_framework_defaults_5_2.rb",
      "Rails.application.config.action_controller.default_protect_from_forgery = true\n")
    assert csrf(tmp_path, "", gemfile="gem 'rails', '6.1.0'\n") == []


def test_csrf_default_protect_from_forgery_false_is_a_finding(tmp_path):
    w(tmp_path, "config/application.rb", "module A\n  class Application\n    config.load_defaults 7.0\n  end\nend\n")
    w(tmp_path, "config/initializers/forgery.rb",
      "Rails.application.config.action_controller.default_protect_from_forgery = false\n")
    fs = csrf(tmp_path, "", gemfile="gem 'rails', '7.0.0'\n")
    assert [(f.severity, f.confidence) for f in fs] == [("medium", "REVIEW")]
    assert "default_protect_from_forgery" in fs[0].description


def test_csrf_no_pfg_unknown_version_low_review(tmp_path):
    fs = csrf(tmp_path, "", gemfile="")
    assert [(f.severity, f.confidence) for f in fs] == [("low", "REVIEW")]


def test_csrf_pfg_in_ancestor_ok(tmp_path):
    assert csrf(tmp_path, "", PFG, gemfile="gem 'rails', '4.2.0'\n") == []


def test_csrf_one_finding_per_controller_per_reason(tmp_path):
    fs = csrf(tmp_path, "  skip_forgery_protection\n  skip_before_action :verify_authenticity_token", load_defaults="6.1")
    assert len(fs) == 1 and "disabled" in fs[0].title


def test_csrf_get_state_changing(tmp_path):
    rs = [route("/posts/delete", ("GET",), "posts", "destroy", "protected"),
          route("/x", ("GET",), "posts", "index", "protected"),
          route("/s", ("POST",), "posts", "destroy", "protected")]
    fs = csrf(tmp_path, "", PFG, rs)
    assert [(f.title, f.severity, f.confidence) for f in fs] == [("State-changing action reachable by GET", "low", "REVIEW")]


def test_csrf_sinatra_sessions_without_token(tmp_path):
    src = "class App < Sinatra::Base\n  enable :sessions\n  get '/a' do\n    'x'\n  end\nend\n"
    p = project(tmp_path, {"app.rb": src, "Gemfile": "gem 'sinatra'\n"})
    fs = csrf_findings(p, [])
    assert [(f.check_id, f.severity, f.confidence, f.line) for f in fs] == [("RB-CSRF-001", "low", "REVIEW", 1)]


def test_csrf_sinatra_protected_or_no_sessions(tmp_path):
    ok = "class App < Sinatra::Base\n  enable :sessions\n  use Rack::Protection::AuthenticityToken\n  get '/a' do\n  end\nend\n"
    assert csrf_findings(project(tmp_path / "a", {"app.rb": ok, "Gemfile": "gem 'sinatra'\n"}), []) == []
    ns = "class App < Sinatra::Base\n  get '/a' do\n  end\nend\n"
    assert csrf_findings(project(tmp_path / "b", {"app.rb": ns, "Gemfile": "gem 'sinatra'\n"}), []) == []


# -- OWASP -------------------------------------------------------------------
def test_owasp_mappings():
    o = owasp_for("RB-AUTHN-001", api_surface=True)
    assert o["api2023"] == "API5:2023 Broken Function Level Authorization"
    assert o["2025"].startswith("A01:2025") and o["2021"].startswith("A01:2021")
    assert "api2023" not in owasp_for("RB-CSRF-001", True)
    for i in ("RB-AUTHN-002", "RB-AUTHZ-001", "RB-AUTHZ-002", "RB-AUTHZ-003", "RB-AUTHZ-004", "RB-CSRF-001"):
        assert owasp_for(i)["2025"].startswith("A01:2025")


# -- fix round 1 -------------------------------------------------------------
def test_anonymous_any_and_get_check_any(empty):
    fs = auth_findings(empty, [route("/m", ("ANY",), "m", "show", state="anonymous")])
    assert ids(fs) == ["RB-AUTHZ-001"]
    got = csrf_findings(empty, [route("/x", ("ANY",), "posts", "destroy", "protected")])
    assert [f.title for f in got if "GET" in f.title] == ["State-changing action reachable by GET"]


def test_protected_admin_mount_without_authorization(empty):
    r = route("/sidekiq", ("ANY",), None, None, "protected", kind="mounted-app", mount="Sidekiq::Web")
    fs = auth_findings(empty, [r])
    assert [(f.check_id, f.confidence) for f in fs] == [("RB-AUTHZ-002", "REVIEW")]


def test_csrf_unresolved_controller_once_per_ref(tmp_path):
    p = project(tmp_path, {"app/controllers/application_controller.rb": APPC})
    rs = [route("/g", ("POST",), "ghosts", "create", "protected"), route("/g/1", ("GET",), "ghosts", "show", "protected"),
          route("/h", ("GET",), "haunts", "index", "protected")]
    fs = csrf_findings(p, rs)
    assert [(f.title, f.severity, f.confidence, f.line) for f in fs] == [
        ("Controller not resolved; CSRF protection not verified", "low", "REVIEW", 3)] * 2
    assert any("ghosts" in f.description for f in fs)
    assert any("GhostsController" in g.reason for g in p.gaps)


COND_PFG = ["  protect_from_forgery with: :exception, if: :web?", "  protect_from_forgery only: [:create]",
            "  protect_from_forgery except: [:create]", "  if foo\n    protect_from_forgery\n  end"]


@pytest.mark.parametrize("body", COND_PFG)
def test_csrf_conditional_pfg_not_confirmed(tmp_path, body):
    fs = csrf(tmp_path, body, gemfile="gem 'rails', '5.0.0'\n")
    assert [(f.severity, f.confidence, f.title) for f in fs] == [
        ("medium", "REVIEW", "protect_from_forgery is conditional or scoped")]
    reset_cache()
    assert csrf(tmp_path, body, gemfile="gem 'rails', '6.1.0'\n", load_defaults="6.1") == []
    reset_cache()
    (tmp_path / "config" / "application.rb").unlink()
    fs = csrf(tmp_path, body, gemfile="")
    assert [f.title for f in fs] == ["protect_from_forgery is conditional or scoped"]


def test_csrf_null_session_uses_effective_last_pfg(tmp_path):
    app = "class ApplicationController < ActionController::Base\n  protect_from_forgery with: :null_session\nend\n"
    rs = [route("/posts", ("POST",), "posts", "create", "protected", source="before_action authenticate_user! (a:1)")]
    assert csrf(tmp_path, "  protect_from_forgery with: :exception", app, rs) == []
    reset_cache()
    fs = csrf(tmp_path, "  protect_from_forgery with: :null_session", PFG, rs)
    assert len(fs) == 1 and "null_session" in fs[0].title
    reset_cache()
    fs = csrf(tmp_path, "  protect_from_forgery with: :null_session, if: :api?", PFG, rs)
    assert any("null_session" in f.title for f in fs)


def test_csrf_api_controller_with_forgery_module_and_no_pfg(tmp_path):
    app = "class ApplicationController < ActionController::API\n  include ActionController::RequestForgeryProtection\nend\n"
    fs = csrf(tmp_path, "", app)
    assert [f.check_id for f in fs] == ["RB-CSRF-001"]


def test_load_defaults_quoted(tmp_path):
    w(tmp_path, "config/application.rb", 'module A\n  class Application\n    config.load_defaults "5.0"\n  end\nend\n')
    assert project(tmp_path).versions.load_defaults == "5.0"


@pytest.mark.parametrize("body", ["  after_action :verify_authorized, if: :x",
                                  "  after_action :verify_authorized, except: [:index]",
                                  "  if foo\n    after_action :verify_authorized\n  end"])
def test_authz003_conditional_verify_is_review(tmp_path, body):
    fs = authz3(tmp_path, "gem 'pundit'\n", body, APPP)
    assert [(f.severity, f.confidence) for f in fs] == [("low", "REVIEW")]


PUNDIT_APP = "class ApplicationController < ActionController::Base\n  include Pundit::Authorization\n  after_action :verify_authorized\nend\n"


def test_authz003_skip_callback_after_literal(tmp_path):
    fs = authz3(tmp_path, "gem 'pundit'\n", "  skip_callback :process_action, :after, :verify_authorized", PUNDIT_APP)
    assert len(fs) == 1 and "skipped" in fs[0].description


def test_authz003_skip_callback_after_non_literal_is_review(tmp_path):
    fs = authz3(tmp_path, "gem 'pundit'\n", "  skip_callback :process_action, :after, NAME", PUNDIT_APP)
    assert len(fs) == 1 and fs[0].confidence == "REVIEW"


def test_authz003_skip_callback_before_is_not_an_after_skip(tmp_path):
    assert authz3(tmp_path, "gem 'pundit'\n", "  skip_callback :process_action, :before, :verify_authorized", PUNDIT_APP) == []
