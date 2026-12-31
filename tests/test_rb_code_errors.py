"""RB-ERR-001..004, RB-LOG-002, RB-LOG-004."""
import pytest

from tests.rb_code_util import found, klass, levels

C = "app/controllers/things_controller.rb"


def ctl(body):
    return {C: klass(body, "ThingsController", "ApplicationController")}


def action(body, name="create"):
    return ctl(f"  def {name}\n{body}\n  end")


def guard(body, name="require_admin"):
    return ctl(f"  before_action :{name}\n\n  def {name}\n{body}\n  end")


@pytest.mark.parametrize("body", [
    "    begin\n      verify!(x)\n    rescue\n    end",
    "    begin\n      check_quota\n    rescue Exception => e\n      @x = 1\n    end",
    "    authorize! :x, @y rescue nil",
])
def test_swallowed(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-ERR-001") == ["review"]


@pytest.mark.parametrize("body", [
    "    begin\n      JSON.parse(params[:x])\n    rescue\n    end",
    "    @at = Time.parse(params[:at]) rescue nil",
    "    begin\n      File.delete(path)\n    rescue\n    end",
    "    begin\n      verify!\n    rescue Exception => e\n      raise\n    end",
    "    begin\n      save!\n    rescue\n    end",
    "    @record.save! rescue nil",
    "    begin\n      save!\n    rescue => e\n      render json: {}, status: 500\n    end",
])
def test_swallow_harmless(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-ERR-001") == []


def test_swallow_outside_a_request_is_not_reported(tmp_path):
    body = klass("  def run\n    begin\n      x!\n    rescue\n    end\n  end", "Importer")
    assert levels(tmp_path, {"app/services/importer.rb": body}, "RB-ERR-001") == []


@pytest.mark.parametrize("body,level", [
    ("    begin\n      work\n    rescue => e\n      render json: { error: e.message }, status: 500\n    end", "review"),
    ("    work\n  rescue StandardError => e\n    render plain: e.backtrace.join, status: 500", "review"),
    ("    work\n  rescue => e\n    render json: e.inspect", "review"),
    ("    work\n  rescue PaymentGateway::Error => e\n    render json: { error: e.message }", "review"),
    ("    work\n  rescue => e\n    redirect_to root_path, alert: e.message", "review"),
    ("    work\n  rescue => e\n    render json: { error: e.message } if params[:debug]", "review"),
])
def test_detail_sent(tmp_path, body, level):
    assert levels(tmp_path, action(body), "RB-ERR-002") == [level]


@pytest.mark.parametrize("body", [
    "    work\n  rescue ActiveRecord::RecordInvalid => e\n    render json: { error: e.message }",
    "    work\n  rescue ArgumentError => e\n    render json: { error: e.message }",
    "    work\n  rescue => e\n    logger.error(e.message)\n    render json: { error: 'failed' }",
    "    work\n  rescue => e\n    render json: { error: e.message } if Rails.env.development?",
])
def test_detail_harmless(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-ERR-002") == []


def test_detail_in_rescue_from_and_sinatra_and_grape(tmp_path):
    files = {
        C: klass("  rescue_from StandardError, with: :oops\n\n  private\n\n  def oops(err)\n"
                 "    render json: { error: err.message }, status: 500\n  end", "ThingsController",
                 "ApplicationController"),
        "app.rb": "require 'sinatra'\nerror do\n  env['sinatra.error'].message\nend\n",
        "api.rb": "class Api < Grape::API\n  rescue_from :all do |e|\n    error!(e.backtrace, 500)\n  end\nend\n",
    }
    assert found(tmp_path, files, "RB-ERR-002") == [(3, "review"), (3, "review"), (7, "review")]


@pytest.mark.parametrize("files", [
    guard("    redirect_to root_path unless current_user.admin?\n  rescue => e\n    true"),
    guard("    head :forbidden unless current_user.admin?\n  rescue StandardError => e\n    logger.error(e)"),
    guard("    begin\n      verify!\n    rescue\n      true\n    end", "authenticate_token"),
])
def test_fail_open_in_a_callback(tmp_path, files):
    assert levels(tmp_path, files, "RB-ERR-003") == ["review"]


@pytest.mark.parametrize("files", [
    ctl("  def authorized?(x)\n    check!(x)\n  rescue => e\n    true\n  end"),
    ctl("  def valid_coupon?(x)\n    check!(x)\n  rescue => e\n    true\n  end"),
    guard("    head :forbidden unless ok\n  rescue Timeout::Error\n    true"),
    ctl("  def authenticate_key(x)\n    find!(x)\n  rescue => e\n    :guest\n  end"),
    guard("    head :forbidden unless ok\n  rescue => e\n    false"),       # before Rails 5 this halted
])
def test_fail_open_review(tmp_path, files):
    assert levels(tmp_path, files, "RB-ERR-003") == ["review"]


@pytest.mark.parametrize("files", [
    guard("    head :forbidden unless ok\n  rescue => e\n    head :unauthorized"),
    guard("    head :forbidden unless ok\n  rescue => e\n    raise AccessError"),
    ctl("  def authorized?(x)\n    check!(x)\n  rescue => e\n    false\n  end"),
    ctl("  def authorized?(x)\n    check!(x)\n  rescue => e\n    nil\n  end"),
    ctl("  def index\n    work\n  rescue => e\n    true\n  end"),
    guard("    @thing = load_thing\n  rescue => e\n    logger.warn(e)", "set_thing"),
])
def test_fail_open_harmless(tmp_path, files):
    assert levels(tmp_path, files, "RB-ERR-003") == []


@pytest.mark.parametrize("body,level", [
    ("  rescue_from StandardError do |e|\n    render json: { ok: false }\n  end", "review"),
    ("  rescue_from Exception, with: :oops\n  def oops\n    head :ok\n  end", "review"),
    ("  rescue_from StandardError, with: :oops\n  def oops\n    render 'errors/500'\n  end", "review"),
    ("  rescue_from StandardError, with: :oops\n  def oops(e)\n    logger.error(e)\n  end", "review"),
    ("  rescue_from StandardError do |e|\n    render json: {}, status: code_for(e)\n  end", "review"),
])
def test_success_status(tmp_path, body, level):
    assert levels(tmp_path, ctl(body), "RB-ERR-004") == [level]


@pytest.mark.parametrize("body", [
    "  rescue_from StandardError do |e|\n    render json: {}, status: 500\n  end",
    "  rescue_from StandardError, with: :oops\n  def oops(e)\n    head :internal_server_error\n  end",
    "  rescue_from StandardError do |e|\n    raise e\n  end",
    "  rescue_from ActiveRecord::RecordNotFound do\n    head :ok\n  end",
    "  rescue_from StandardError, with: :oops\n  def oops(e)\n    redirect_to root_path\n  end",
])
def test_success_status_harmless(tmp_path, body):
    assert levels(tmp_path, ctl(body), "RB-ERR-004") == []


@pytest.mark.parametrize("body,level", [
    ("    logger.info(params)", "review"),
    ("    Rails.logger.info \"got #{params.inspect}\"", "review"),
    ("    Rails.logger.warn request.headers.to_h", "review"),
    ("    logger.error(\"env: #{request.env}\")", "review"),
    ("    logger.debug(params)", "review"),
    ("    logger.info(\"login #{password}\")", "review"),
    ("    Rails.logger.info(params[:token])", "review"),
    ("    logger.info(params.except(:password))", "review"),
])
def test_logged(tmp_path, body, level):
    assert levels(tmp_path, action(body), "RB-LOG-002") == [level]


@pytest.mark.parametrize("body", [
    "    logger.info(params[:id])",
    "    logger.info(\"user #{user.id} #{token.expires_at}\")",
    "    logger.info(\"has password: #{password.present?}\")",
    "    logger.info(request.headers['User-Agent'])",
    "    logger.info(params.to_h.keys)",
    "    logger.info(request.env['PATH_INFO'])",
    "    log_it(params)",
    "    logger.info(params) if Rails.env.development?",
])
def test_logged_harmless(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-LOG-002") == []


def test_auth_failures_not_logged_is_one_finding(tmp_path):
    files = {
        C: klass("  rescue_from Pundit::NotAuthorizedError, with: :no\n  private\n  def no\n    head :forbidden\n  end",
                 "ThingsController", "ApplicationController"),
        "app/controllers/b_controller.rb": klass("  rescue_from CanCan::AccessDenied do\n    redirect_to '/'\n  end",
                                                 "BController", "ApplicationController"),
    }
    from languages.ruby.engine.rules_code import code_findings
    from tests.rb_config_util import build
    (f,) = [f for f in code_findings(build(tmp_path, files), []) if f.check_id == "RB-LOG-004"]
    assert f.confidence == "REVIEW" and "b_controller.rb:2" in f.description and "things_controller.rb:2" in f.description


@pytest.mark.parametrize("body", [
    "  rescue_from Pundit::NotAuthorizedError, with: :no\n  def no\n    logger.warn('denied')\n    head :forbidden\n  end",
    "  rescue_from CanCan::AccessDenied do |e|\n    Sentry.capture_exception(e)\n    head :forbidden\n  end",
    "  rescue_from ActiveRecord::RecordNotFound do\n    head :not_found\n  end",
])
def test_auth_failures_logged(tmp_path, body):
    assert levels(tmp_path, ctl(body), "RB-LOG-004") == []
