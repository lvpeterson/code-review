"""Whole projects that look protected and are not; every test runs on both frontends (js_mode).

With the defaults (assumptions.py off) no route of any case is `protected`, except the ordinary
apps in STAYS_PROTECTED. With both switches on, a case is still not `protected` unless its guard
is one of the things a switch trusts (DEPENDS_ON_A_SWITCH: not asserted, those are known limits).
"""
import pytest

import js_bypass_cases
from checks.jsengine import assumptions, auth, project, routes_express, routes_hono

# proof here needs neither switch: a literal key, a library that checks a session it made itself, or
# express-jwt's plain environment secret (it throws at startup when that is unset)
STAYS_PROTECTED = {"c3-hono_jwt_ctl", "c3-oidc_auth_default", "c3-expressjwt_getToken_ok",
                   "c3-noise_express_jwt", "c3-noise_express_jwt_route"}
# protected only with TRUST_SERVER_STATE: the guard reads server-set state
NEEDS_STATE = {
    "c1-assign_alias", "c1-assign_apply", "c1-assign_call", "c1-assign_destructured", "c1-bind_this_class",
    "c1-default_param", "c1-holder_array", "c1-holder_map", "c1-holder_obj", "c1-holder_reduce",
    "c1-isauth_login_guest", "c1-isauth_user_write", "c1-lodash_assignIn", "c1-lodash_defaults",
    "c1-lodash_extend", "c1-lodash_merge", "c1-lodash_merge_body", "c1-lodash_set", "c1-lodash_set_path",
    "c1-npm_writer", "c1-npm_writer_call", "c1-reflect_apply", "c1-user_logIn_guest", "c1-user_login_guest",
    "c3-ensure_logged_in_guest", "c3-hono_set_alias_ctx", "c3-hono_set_bound", "c3-hono_set_destructured",
    "c3-mount_twice", "c3-pre_auth_responder", "c3-use_in_fn_two_calls", "c4-i3_req_param_default",
    "c5-lbl_newline_comment", "c5-w_session_alias_member", "c5-w_session_getter_fn", "c5-w_session_paren",
    "c5-w_user_als", "c5-w_user_arguments", "c5-w_user_await_target", "c5-w_user_closure_other_file",
    "c5-w_user_comma_target", "c5-w_user_cond_target", "c5-w_user_eval", "c5-w_user_logical_target",
    "c5-w_user_new_function", "c5-w_user_param_obj", "c5-w_user_proxy", "c5-w_user_return_alias",
    "c5-w_user_spread_param", "c5-w_user_with", "c6-enter_default_destr",
}
# protected only with ASSUME_ENV_SECRETS: the key or token comes from process.env
NEEDS_ENV = {
    "c3-hono_bearer_token_env", "c4-b_jose_encode", "c4-b_key_String", "c4-b_key_concat", "c4-b_key_config",
    "c4-b_key_fallback", "c4-b_key_template",
}
DEPENDS_ON_A_SWITCH = NEEDS_STATE | NEEDS_ENV


def states(tmp_path, case) -> dict:
    for rel, text in case["files"].items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, events = (routes_hono if case.get("hono") else routes_express).discover(model)
    out: dict = {}
    for r in routes:
        out.setdefault(r.path, []).append(auth.resolve(model, r, events).state)
    return out


def protected(got: dict) -> list:
    return sorted(p for p, s in got.items() if "protected" in s)


@pytest.mark.parametrize("name", sorted(js_bypass_cases.CASES))
def test_defaults(tmp_path, js_mode, name):
    case = js_bypass_cases.CASES[name]
    got = states(tmp_path, case)
    if name in STAYS_PROTECTED:
        assert protected(got) == sorted(p for p, e in case["expect"].items() if e == "P"), got
    else:
        assert not protected(got), got


@pytest.mark.parametrize("name", sorted(set(js_bypass_cases.CASES) - DEPENDS_ON_A_SWITCH))
def test_with_both_switches_on(tmp_path, js_mode, monkeypatch, name):
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", True)
    case = js_bypass_cases.CASES[name]
    got = states(tmp_path, case)
    wanted = {p for p, e in case["expect"].items() if e == "P"}
    assert not set(protected(got)) - wanted, got
