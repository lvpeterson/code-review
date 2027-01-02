"""What OmniAuth leaves in `env`: where the visitor came from and asked for is request data; what the provider says is
another service's answer."""
import pytest

from test_rb_rules_taint import rails, verdicts

GO = "    redirect_to {}, allow_other_host: true"


@pytest.mark.parametrize("value", [
    'request.env["omniauth.origin"]', 'request.env["omniauth.params"]', 'request.env["omniauth.params"]["next"]',
    'request.env.fetch("omniauth.origin", "/")', 'env["omniauth.origin"]', 'request.env["omniauth.origin"] || "/"',
    'request.env["omniauth.params"].fetch("next")', 'request.env["omniauth.params"]&.dig("to", "url")',
])
def test_origin_and_params_are_request_data(tmp_path, value):
    assert verdicts(rails(tmp_path, GO.format(value))) == [("RB-REDIR-001", None)]


def test_through_a_local_and_into_other_sinks(tmp_path):
    body = '    sent = request.env["omniauth.params"]\n    system(sent["cmd"])'
    assert verdicts(rails(tmp_path, body)) == [("RB-INJ-002", None)]


@pytest.mark.parametrize("line", [
    GO.format('request.env["omniauth.strategy"]'),
    GO.format('request.env["omniauth.error"]'),
    GO.format('"/next?from=#{request.env["omniauth.origin"]}"'),
    '    system("ls", request.env["omniauth.origin"].to_i.to_s)',
])
def test_the_look_alikes_are_quiet(tmp_path, line):
    assert rails(tmp_path, line) == []


@pytest.mark.parametrize("value", [
    'request.env["omniauth.auth"]["info"]["url"]', 'request.env["omniauth.auth"].info.url',
])
def test_the_providers_answer_is_another_services_data(tmp_path, value):
    assert verdicts(rails(tmp_path, GO.format(value))) == [("RB-CONSUME-001", "REVIEW")]


def test_the_providers_answer_where_it_is_no_risk(tmp_path):
    body = ('    auth = request.env["omniauth.auth"]\n    Post.find_by(uid: auth["uid"])\n'
            '    Post.where("a = ?", auth.info.email)')
    assert rails(tmp_path, body) == []
