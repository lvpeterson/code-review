"""flow.run: the path-sensitive proof interpreter behind the auth classifier.

Every test runs on both frontends (js_mode). Cases are table-driven: one project per table and
frontend, one function per case. `P` cases must reach every sink only with proof of
authentication, `U` cases must report an unproven sink, `N` cases have no sink at all.
`@D` expands to a deny response and `@T` to a token read from the request.
"""
import re

import pytest

import js_switch_cases
from checks.jsengine import assumptions, flow, project

_MODELS: dict = {}

PRE = """\
import jwt from 'jsonwebtoken';
import { jwtVerify } from 'jose';
import { verify as honoVerify } from 'hono/jwt';
import { verifyToken } from '@clerk/backend';
import admin from 'firebase-admin';
import { getAuth } from 'firebase-admin/auth';
import { OAuth2Client } from 'google-auth-library';
import { CognitoJwtVerifier } from 'aws-jwt-verify';
import crypto from 'crypto';
import argon2 from 'argon2';
import bcrypt from 'bcrypt';
import bcryptjs from 'bcryptjs';
import createError from 'http-errors';
import createHttpError from 'http-errors';
import httpErrors from 'http-errors';
import { getSession } from 'next-auth/react';
import { getOpts } from './opts';
const K = 'secret';
const secret = new TextEncoder().encode('s');
async function readUserA(t) { try { return await jwtVerify(t, secret) } catch (e) { return null } }
function readUser(t) { try { return jwt.verify(t, K) } catch (e) { return null } }
function readUserE(t) { try { return jwt.verify(t, K) } catch (e) { return { error: e } } }
function isAuthed(req) { try { jwt.verify(req.headers.authorization, K); return true } catch (e) { return false } }
function getU(req) { return req.user }
function getU2(req) { if (!req.user) return null; return req.user }
function checkReq(r) { if (!r.user) return false; return true }
function alwaysTrue(t) { return true }
function readDecoded(t) { return jwt.decode(t) }
function fixedUser() { try { return jwt.verify('a.b.c', K) } catch (e) { return null } }
function verifyReq(req) { const t = req.headers.authorization; jwt.verify(t, K); }
function needTok(req) { if (!req.headers.authorization) throw new Error('missing'); }
function onlyDecode(req) { jwt.decode(req.headers.authorization); }
async function verifyA(req) { await jwtVerify(req.headers.authorization, secret); }
function pingA(req) { return pingB(req); }
function pingB(req) { return pingA(req); }
function d1(req) { return d2(req); }
function d2(req) { return d3(req); }
function d3(req) { return d4(req); }
function d4(req) { jwt.verify(req.headers.authorization, K); }
"""


def _model(js_mode, factory, name, files):
    key = (js_mode, name)
    if key not in _MODELS:
        root = factory.mktemp(f"flow_{name}_{js_mode}")
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        _MODELS[key] = project.get_model(root)
    return _MODELS[key]


def _expand(body: str) -> str:
    return body.replace("@D", "res.status(401).end()").replace("@T", "const token = req.headers.authorization;")


def _src(cases, sig="req, res, next") -> str:
    out = []
    for name, body, _ in cases:
        s = sig
        if isinstance(body, tuple):
            s, body = body
        out.append(f"{'async ' if 'await ' in body else ''}function {name}({s}) {{\n{_expand(body)}\n}}\n")
    return PRE + "\n".join(out)


def _find(model, name, rel="app.js"):
    return next(f for f in model.ir[rel].functions if f.name == name)


_SWITCH: list = []  # [(switch name, monkeypatch)] while a test listed in js_switch_cases runs


def switch_key(node_name: str) -> str:
    return re.sub(r"\[(helper|degraded)\]$", "", re.sub(r"\[(helper|degraded)-", "[", node_name))


@pytest.fixture(autouse=True)
def _switched(request, monkeypatch):
    name = js_switch_cases.FLOW.get(switch_key(request.node.name))
    _SWITCH[:] = [(name, monkeypatch)] if name else []
    yield
    _SWITCH.clear()


def _run(model, name, *, rel="app.js", sinks=("next",), env=None, proven=False):
    def go():
        model.cache.clear()
        return flow.run(model, rel, _find(model, name, rel), sinks=frozenset(sinks), env=env or flow.Env(),
                        proven=proven)

    if not _SWITCH:
        return go()
    switch, monkeypatch = _SWITCH[0]
    var = "TRUST_SERVER_STATE" if switch == "state" else "ASSUME_ENV_SECRETS"
    with monkeypatch.context() as m:  # the defaults: no completion is proven by the dependency
        m.setattr(assumptions, var, False)
        r = go()
        assert proven or r.sinks == 0 or r.unproven or r.unproven_completion or r.term_completion or r.falsy_completion, \
            f"{name}: proven with the {switch} switch off: {r}"
    monkeypatch.setattr(assumptions, var, True)
    return go()


def _check(r, expect, name):
    if expect == "P":
        assert r.sinks >= 1 and not r.unproven, f"{name}: want proven, got sinks={r.sinks} unproven={r.unproven}"
    elif expect == "U":
        assert r.sinks >= 1 and r.unproven, f"{name}: want unproven, got sinks={r.sinks} unproven={r.unproven}"
    else:
        assert r.sinks == 0 and not r.unproven, f"{name}: want no sink, got sinks={r.sinks} unproven={r.unproven}"


# -- statements ------------------------------------------------------------------------------

STATEMENTS = [
    ("ret_guard", "if (!req.user) return @D; next();", "P"),
    ("ret_guard_braces", "if (!req.user) { @D; return; } next();", "P"),
    ("throw_guard", "if (!req.user) throw new Error('no'); next();", "P"),
    ("if_else", "if (req.user) { next(); } else { @D; }", "P"),
    ("if_no_else", "if (req.user) { next(); }", "P"),
    ("else_if_chain", "if (!req.user) { return @D; } else if (req.q) { next(); } else { next(); }", "P"),
    ("both_branches_prove",
     "if (req.q) { if (!req.user) return @D; } else { if (!req.session.userId) return @D; } next();", "P"),
    ("dead_branch_false", "if (false) { next(); } else { if (!req.user) return @D; next(); }", "P"),
    ("dead_else_true", "if (true) { if (!req.user) return @D; next(); } else { next(); }", "P"),
    ("loop_body_guard", "for (const x of req.xs) { if (!req.user) return @D; next(); }", "P"),
    ("switch_case_guard", "switch (req.m) { case 'a': if (!req.user) return @D; next(); break; default: return @D; }", "P"),
    ("try_verified", "@T try { jwt.verify(token, K); next(); } catch (e) { return @D; }", "P"),
    ("try_catch_returns", "@T try { jwt.verify(token, K); } catch (e) { return @D; } next();", "P"),
    ("try_finally_after", "@T try { jwt.verify(token, K); } catch (e) { return @D; } finally { log(); } next();", "P"),
    ("try_no_catch", "@T try { jwt.verify(token, K); } finally { log(); } next();", "P"),
    ("block_nested", "{ { if (!req.user) return @D; } } next();", "P"),
    ("label_inside", "a: { if (req.q) break a; if (!req.user) return @D; next(); }", "U"),  # a function with a labelled jump proves nothing
    ("label_after_proof", "if (!req.user) return @D;\na: { if (req.q) break a; }\nnext();", "U"),  # a function with a labelled jump proves nothing
    ("proof_stays", "if (!req.user) return @D; log(); if (req.q) { log(); } next();", "P"),
    ("no_guard", "next();", "U"),
    ("label_break_tab", "a: { if (req.q) break\ta; if (!req.user) return @D; }\nnext();", "U"),
    ("label_break_comment", "a: { if (req.q) break/**/a; if (!req.user) return @D; }\nnext();", "U"),
    ("label_in_callback", "const ok = () => { a: { if (req.q) break\ta; if (!req.user) return false; } return true };\nif (!ok()) return @D; next();", "U"),
    ("unlabelled_break_is_fine", "for (const x of req.xs) { if (x) break; }\nif (!req.user) return @D; next();", "P"),
    ("branch_only", "if (req.q) { next(); }", "U"),
    ("guard_in_one_branch", "if (req.q) { if (!req.user) return @D; } next();", "U"),
    ("loop_after", "for (const x of req.xs) { if (!req.user) return @D; } next();", "U"),
    ("loop_head_sink", "while (next()) { log(); }", "U"),
    ("switch_after", "switch (req.m) { case 'a': if (!req.user) return @D; break; default: break; } next();", "U"),
    ("switch_fallthrough", "switch (req.m) { case 'a': if (!req.user) return @D; case 'b': next(); }", "U"),
    ("switch_test_sink", "switch (req.m) { case next(): break; }", "U"),
    ("try_body_starts_before", "try { next(); } catch (e) { @D; }", "U"),
    ("try_catch_falls", "@T try { jwt.verify(token, K); } catch (e) { console.log(e); } next();", "U"),
    ("try_finally_sink", "@T try { jwt.verify(token, K); } finally { next(); }", "U"),
    ("try_catch_sink", "@T try { jwt.verify(token, K); } catch (e) { next(); }", "U"),
    ("label_break_skips", "a: { if (req.q) break a; if (!req.user) return @D; }\nnext();", "U"),
    ("label_continue_skips", "for (const x of req.xs) {\n b: { if (x) continue b; if (!req.user) return @D; }\n next(); }", "U"),
    ("guard_after_sink", "next(); if (!req.user) return @D;", "U"),
    ("guard_in_loop_then_sink", "do { if (!req.user) return @D; } while (req.q); next();", "U"),
    ("finally_proof_ignored", "try { log(); } finally { if (!req.user) return @D; } next();", "U"),
]


def _make(table_name, cases, sig="req, res, next", env=None, sinks=("next",), isolate=False):
    """One parametrized test per case; one project per table and frontend (per case with `isolate`:
    a case that writes request state would otherwise poison it for the others)."""
    ids = [c[0] for c in cases]

    def test(js_mode, tmp_path_factory, name):
        mine = [c for c in cases if c[0] == name] if isolate else cases
        model = _model(js_mode, tmp_path_factory, f"{table_name}_{name}" if isolate else table_name,
                       {"app.js": _src(mine, sig)})
        expect = {c[0]: c[2] for c in cases}[name]
        _check(_run(model, name, env=env, sinks=sinks), expect, name)

    return pytest.mark.parametrize("name", ids)(test)


test_statements = _make("statements", STATEMENTS)

# -- expressions -----------------------------------------------------------------------------

EXPRESSIONS = [
    ("ternary_guard", "req.user ? next() : @D;", "P"),
    ("ternary_neg", "!req.user ? @D : next();", "P"),
    ("and_guard", "req.user && next();", "P"),
    ("or_guard", "!req.user || next();", "P"),
    ("nested_fn_after", "if (!req.user) return @D; setTimeout(() => next(), 0);", "P"),
    ("alias_after", "if (!req.user) return @D; const n = next; n();", "P"),
    ("passed_after", "if (!req.user) return @D; setImmediate(next);", "P"),
    ("bound_after", "if (!req.user) return @D; next.call(null);", "P"),
    ("ternary_wrong", "req.q ? next() : @D;", "U"),
    ("ternary_swapped", "req.user ? @D : next();", "U"),
    ("and_wrong", "req.q && next();", "U"),
    ("or_wrong", "req.user || next();", "U"),
    ("nullish", "req.user ?? next();", "U"),
    ("nested_fn", "setTimeout(() => next(), 0);", "U"),
    ("nested_before_check", "const cb = () => next(); if (!req.user) return @D; cb();", "U"),
    ("hoisted_decl", "go(); if (!req.user) return @D;\nfunction go() { next(); }", "U"),
    ("hoisted_dead", "go(); return @D;\nfunction go() { next(); }", "U"),
    ("alias", "const n = next; n();", "U"),
    ("passed", "setImmediate(next);", "U"),
    ("bound", "next.bind(null)();", "U"),
    ("called", "next.call(null);", "U"),
    ("applied", "next.apply(null, []);", "U"),
    ("void_ref", "void next;", "U"),
    ("as_callback", "[1].forEach(next);", "U"),
    ("in_object", "const o = { n: next }; o.n();", "U"),
    ("in_template", "log(`${next}`);", "U"),
    ("in_seq", "(log(), next());", "U"),
    ("class_method", "class K { go() { next(); } }", "U"),
    ("default_param_ref", "[1].map((x = next) => x);", "U"),
    ("default_param_ref_after", "if (!req.user) return @D; [1].map((x = next) => x);", "P"),
    ("default_destructured_ref", "[{}].map(({ a = next }) => a);", "U"),
    ("class_field_ref", "class K { f = next; }", "U"),
    ("class_static_block", "class K { static { next(); } }", "U"),
    ("class_decorator_ref", "@dec(next) class K {}", "U"),
    ("class_after_guard", "if (!req.user) return @D;\nclass K { go() { next(); } }", "P"),
    ("object_method", "const o = { go() { next(); } }; o.go();", "U"),
    ("shadow_param", "[1].forEach((next) => next());", "N"),
    ("shadow_block_let", "{\n const next = 5;\n}\nnext();", "U"),
    ("shadow_nested_var", "function inner() {\n var next = 1;\n next();\n}\ninner();", "N"),
    ("shadow_nested_block_let", "const inner = () => {\n { let next = 1; }\n next();\n};\ninner();", "U"),
    ("arguments_use", "if (!req.user) return @D; arguments[2](); next();", "U"),
    ("arguments_nested", "if (!req.user) return @D; const f = () => arguments[2]; next();", "U"),
]
test_expressions = _make("expressions", EXPRESSIONS)

# -- error arguments -------------------------------------------------------------------------

ERRORS = [
    ("err_new", "next(new Error('x'));", "N"),
    ("err_new_type", "next(new HttpError(401));", "N"),
    ("err_call_name", "next(makeError('x'));", "U"),  # round 4: a name ending in Error is no longer enough
    ("err_create_error", "next(createError(401));", "N"),
    ("err_create_http", "next(createHttpError(401));", "N"),
    ("err_http_errors", "next(httpErrors.Unauthorized());", "N"),
    ("err_catch", "try { work(); } catch (err) { next(err); }", "U"),
    ("err_catch_assigned", "try { work(); } catch (err) { err = undefined; next(err); }", "U"),
    ("err_catch_assigned_in_closure", "try { work(); } catch (err) { const f = () => { err = null; }; f(); next(err); }", "U"),
    ("err_http_errors_member_call", "next(httpErrors.createError(401));", "N"),
    ("err_first_party_call", "next(handleErr(req));", "U"),
    ("err_new_in_two_param_function", ("req, next", "next(new Error('x'));"), "U"),
    ("err_other_var", "const e = req.err; next(e);", "U"),
    ("err_route", "next('route');", "U"),
    ("err_router", "next('router');", "U"),
    ("err_undefined", "next(undefined);", "U"),
    ("err_null", "next(null);", "U"),
    ("err_spread", "next(...args);", "U"),
    ("err_two_args", "next(new Error('x'), 1);", "U"),
    ("err_param_outside_catch", "try { work(); } catch (err) { } next(err);", "U"),
    ("err_catch_shadowed", "try { work(); } catch (err) {\n const f = (err) => next(err);\n f(1);\n}", "U"),
    ("err_arg_unproven_sink", "next(new Error(next()));", "U"),
]
test_errors = _make("errors", ERRORS)

# -- parameters that are assigned (round 4, Ruling 25) --------------------------------------------------------

ASSIGNED = [
    ("as_req", "req = { user: 1 }; if (!req.user) return @D; next();", "U"),
    ("as_req_after", "if (!req.user) return @D; req = {}; next();", "U"),
    ("as_req_closure", "const f = () => { req = {}; }; f(); if (!req.user) return @D; next();", "U"),
    ("as_req_pattern", "[req] = [{ user: 1 }]; if (!req.user) return @D; next();", "U"),
    ("as_req_compound", "req ||= {}; if (!req.user) return @D; next();", "U"),
    ("as_req_incremented", "req++; if (!req.user) return @D; next();", "U"),
    ("as_res", "res = {}; if (!res.locals.user) return @D; next();", "U"),
    ("as_next", "if (!req.user) return @D; next = () => {}; next();", "U"),
    ("as_next_closure", "if (!req.user) return @D; const f = () => { next = null; }; f(); next();", "U"),
    ("as_other_variable", "let other = 1; other = 2; if (!req.user) return @D; next();", "P"),
    ("as_property_only", "const o = {}; o.user = 1; if (!req.user) return @D; next();", "P"),
    ("as_callback_err", "@T jwt.verify(token, K, (err, d) => { err = null; if (err) return @D; next(); });", "U"),
    ("as_callback_err_closure", "@T jwt.verify(token, K, (err, d) => { const c = () => { err = null; }; c(); if (err) return @D; next(); });", "U"),
    ("as_callback_decoded", "@T jwt.verify(token, K, (err, d) => { d = {}; if (!d) return @D; next(); });", "U"),
    ("as_callback_untouched", "@T jwt.verify(token, K, (err, d) => { if (err) return @D; next(); });", "P"),
]
test_assigned = _make("assigned", ASSIGNED)


def test_error_next_only_in_three_parameter_functions(js_mode, tmp_path_factory):
    src = "function two(req, next) { next(new Error('x')); }\n"
    model = _model(js_mode, tmp_path_factory, "err2", {"app.js": src})
    r = _run(model, "two")
    assert r.sinks == 1 and r.unproven


def test_error_next_not_in_context_style(js_mode, tmp_path_factory):
    src = "async function cx(c, next) { await next(new Error('x')); }\n"
    model = _model(js_mode, tmp_path_factory, "errcx", {"app.js": src})
    r = _run(model, "cx", env=flow.Env(style="context", req=frozenset({"c"}), res=frozenset()))
    assert r.sinks == 1 and r.unproven


# -- delegation and verifier callbacks ----------------------------------------------------------

def _stub(call, fn):
    """A stand-in for the classifier hook: calling a call expression's result is protective."""
    return (2,) if (call.get("callee") or {}).get("k") == "call" else ()


DELEGATION = [
    ("deleg_direct", "passport.authenticate('jwt')(req, res, next);", "P"),
    ("deleg_return", "return passport.authenticate('jwt')(req, res, next);", "P"),
    ("deleg_cb_ok", "passport.authenticate('jwt')(req, res, (err) => { if (err) return @D; next(); });", "P"),
    ("deleg_cb_forwards_err", "passport.authenticate('jwt')(req, res, (err) => next(err));", "P"),
    ("deleg_cb_ignores_err", "passport.authenticate('jwt')(req, res, (err) => { next(); });", "U"),
    ("deleg_cb_noparam", "passport.authenticate('jwt')(req, res, () => next());", "U"),
    ("deleg_cb_other_param", "passport.authenticate('jwt')(req, res, (err, x) => { if (x) next(); });", "U"),
    ("deleg_no_request", "passport.authenticate('jwt')(other, res, next);", "U"),
    ("deleg_wrong_index", "passport.authenticate('jwt')(req, next, res);", "U"),
    ("deleg_state_unchanged", "passport.authenticate('jwt')(req, res, next); next();", "U"),
    ("deleg_in_branch", "if (req.q) { passport.authenticate('jwt')(req, res, next); } else { next(); }", "U"),
    ("deleg_extra_next", "passport.authenticate('jwt')(req, res, next); setImmediate(next);", "U"),
    ("deleg_not_a_call_result", "passport.authenticate(req, res, next);", "U"),
]
_DELEG_ENV = flow.Env(delegate=_stub)
test_delegation = _make("delegation", DELEGATION, env=_DELEG_ENV)


def test_delegation_needs_the_hook(js_mode, tmp_path_factory):
    model = _model(js_mode, tmp_path_factory, "delegation", {"app.js": _src(DELEGATION)})
    r = _run(model, "deleg_direct")
    assert r.sinks == 1 and r.unproven


CALLBACKS = [
    ("cb_ok", "@T jwt.verify(token, K, (err, decoded) => { if (err) return @D; req.user = decoded; next(); });", "P"),
    ("cb_return", "@T return jwt.verify(token, K, (err, decoded) => { if (err) return @D; next(); });", "P"),
    ("cb_single_param", "@T jwt.verify(token, K, (err) => { if (err) return @D; next(); });", "P"),
    ("cb_with_options", "@T jwt.verify(token, K, { algorithms: ['HS256'] }, (err, d) => { if (err) return @D; next(); });", "P"),
    ("cb_decoded_term", "@T jwt.verify(token, K, (err, d) => { if (!d) return @D; next(); });", "P"),
    ("cb_err_eq_null", "@T jwt.verify(token, K, (err, d) => { if (err == null) next(); });", "P"),
    ("cb_err_ne_null", "@T jwt.verify(token, K, (err, d) => { if (err != null) return @D; next(); });", "P"),
    ("cb_not_err", "@T jwt.verify(token, K, (err, d) => { if (!err) { next(); } });", "P"),
    ("cb_no_err_check", "@T jwt.verify(token, K, (err, d) => { next(); });", "U"),
    ("cb_wrong_param", "@T jwt.verify(token, K, (err, d) => { if (d.x) next(); });", "U"),
    ("cb_strict_null", "@T jwt.verify(token, K, (err, d) => { if (err === null) next(); });", "U"),
    ("cb_const_token", "jwt.verify('a.b.c', K, (err, d) => { if (err) return @D; next(); });", "U"),
    ("cb_missing_key", "@T jwt.verify(token, undefined, (err, d) => { if (err) return @D; next(); });", "U"),
    ("cb_state_unchanged", "@T jwt.verify(token, K, (err, d) => { log(); }); next();", "U"),
    ("cb_in_var_init", "@T const r = jwt.verify(token, K, (err, d) => { if (err) return @D; next(); });", "U"),
    ("cb_ignore_expiration", "@T jwt.verify(token, K, { ignoreExpiration: true }, (err, d) => { if (err) return @D; next(); });", "U"),
    ("cb_named_function", "@T jwt.verify(token, K, handle); next();", "U"),
    ("cb_shadowed_err", "@T jwt.verify(token, K, (err, d) => { const err2 = 0; { const err = 0; if (err) return; } next(); });", "U"),
    ("cb_decode", "@T jwt.decode(token, (err, d) => { if (err) return @D; next(); });", "U"),
]
test_callbacks = _make("callbacks", CALLBACKS)

# -- terms --------------------------------------------------------------------------------------

_SESSION_S = ["user", "userId", "user_id", "uid", "accountId", "authenticated", "isAuthenticated", "loggedIn",
              "isLoggedIn"]


def _g(cond):  # a guard that denies when `cond` is falsy
    return f"if (!({cond})) return @D; next();"


TERMS = (
    [("t_user", _g("req.user"), "P")]
    + [(f"t_session_{s}", _g(f"req.session.{s}"), "P") for s in _SESSION_S]
    + [
        ("t_passport", _g("req.session.passport.user"), "P"),
        ("t_auth_sub", _g("req.auth.sub"), "P"),
        ("t_auth_userId", _g("req.auth.userId"), "P"),
        ("t_auth_id", _g("req.auth.id"), "P"),
        ("t_auth_user", _g("req.auth.user"), "P"),
        ("t_locals_user", _g("res.locals.user"), "P"),
        ("t_locals_userId", _g("res.locals.userId"), "P"),
        ("t_locals_session_user", _g("res.locals.session.user"), "P"),
        ("t_is_auth", _g("req.isAuthenticated()"), "P"),
        ("t_is_auth_neg_form", "if (req.isAuthenticated()) return next(); @D;", "P"),
        ("t_below", _g("req.user.profile.name"), "P"),
        ("t_below_method", _g("req.user.hasRole('x')"), "P"),
        ("t_optional", _g("req.user?.id"), "P"),
        ("t_optional_session", _g("req.session?.userId"), "P"),
        ("t_or_guard", "if (!req.session || !req.session.userId) return @D; next();", "P"),
        ("t_computed_literal", "if (!req.session['userId']) return @D; next();", "P"),
        ("t_session_alone", _g("req.session"), "U"),
        ("t_locals_alone", _g("res.locals"), "U"),
        ("t_auth_alone", _g("req.auth"), "U"),
        ("t_auth_other", _g("req.auth.scope"), "U"),
        ("t_is_auth_ref", _g("req.isAuthenticated"), "U"),
        ("t_session_other", _g("req.session.cart"), "U"),
        ("t_session_passport_other", _g("req.session.passport.foo"), "U"),
        ("t_locals_other", _g("res.locals.theme"), "U"),
        ("t_header", _g("req.headers.authorization"), "U"),
        ("t_cookie", _g("req.cookies.session"), "U"),
        ("t_query", _g("req.query.token"), "U"),
        ("t_body", _g("req.body.user"), "U"),
        ("t_params", _g("req.params.id"), "U"),
        ("t_get_header", _g("req.get('Authorization')"), "U"),
        ("t_header_call", _g("req.header('x-user')"), "U"),
        ("t_unresolved_name", _g("user"), "U"),
        ("t_config", _g("config.user"), "U"),
        ("t_env", _g("process.env.USER"), "U"),
        ("t_computed_key", _g("req.session[key]"), "U"),
        ("t_lookup", "const u = await User.findById(req.params.id); if (!u) return @D; next();", "U"),
        ("t_nested_shadow", "[{}].forEach((req) => { if (req.user) next(); });", "U"),
        ("t_block_shadow", "{ const req = { user: 1 }; if (req.user) next(); }", "U"),
        ("t_param_shadow", "const f = function (req) { return req.user; };\nif (!f({ user: 1 })) return @D; next();", "U"),
    ]
)
test_terms = _make("terms", TERMS)

LOCALS = [
    ("l_const", "const u = req.user; if (!u) return @D; next();", "P"),
    ("l_destructure", "const { user } = req; if (!user) return @D; next();", "P"),
    ("l_destructure_nested", "const { session: { userId } } = req; if (!userId) return @D; next();", "P"),
    ("l_destructure_session", "const { userId } = req.session; if (!userId) return @D; next();", "P"),
    ("l_await", "const u = await req.user; if (!u) return @D; next();", "P"),
    ("l_not_not", "const ok = !!req.user; if (!ok) return @D; next();", "P"),
    ("l_chain", "const a = req.user; const b = a; if (!b) return @D; next();", "P"),
    ("l_and", "const u = req.q && req.user; if (!u) return @D; next();", "P"),
    ("l_or_both", "const u = req.user || req.session.userId; if (!u) return @D; next();", "P"),
    ("l_assign_once", "let u; u = req.user; if (!u) return @D; next();", "P"),
    ("l_paren", "const u = (req.user); if (!u) return @D; next();", "P"),
    ("l_default", "const { user = {} } = req; if (!user) return @D; next();", "U"),
    ("l_or_empty", "const u = req.user || {}; if (!u) return @D; next();", "U"),
    ("l_nullish_empty", "const u = req.user ?? {}; if (!u) return @D; next();", "U"),
    ("l_or_default_var", "const d = { id: 0 }; const u = req.user || d; if (!u) return @D; next();", "U"),
    ("l_reassigned", "let u = req.user; u = {}; if (!u) return @D; next();", "U"),
    ("l_written_after", "let u = req.user; if (!u) return @D; next(); u = null;", "U"),
    ("l_written_in_closure", "let u = req.user; const f = () => { u = {}; };\nf(); if (!u) return @D; next();", "U"),
    ("l_incremented", "let u = req.user; u++; if (!u) return @D; next();", "U"),
    ("l_compound", "let u = req.user; u += 1; if (!u) return @D; next();", "U"),
    ("l_destructured_write", "let u = req.user; ({ u } = req.body); if (!u) return @D; next();", "U"),
    ("l_array_destructured_write", "let u = req.user; [u] = req.body; if (!u) return @D; next();", "U"),
    ("l_two_decls", "var u = req.user;\nvar u = req.body;\nif (!u) return @D; next();", "U"),
    ("l_not_a_term", "const u = req.headers.authorization; if (!u) return @D; next();", "U"),
    ("l_loop_written", "let u = req.user; for (u of req.xs) { log(); }\nif (!u) return @D; next();", "U"),
    ("l_array_item", "const [u] = [req.user]; if (!u) return @D; next();", "U"),
    ("l_and_not_term", "const u = req.q && req.x; if (!u) return @D; next();", "U"),
]
test_locals = _make("locals", LOCALS)

COMBOS = [
    ("k_not_and", "if (!(req.user && req.q)) return @D; next();", "P"),
    ("k_not_or_both", "if (!req.user && !req.session.userId) return @D; next();", "P"),
    ("k_or_neg_rhs", "if (!req.user || req.q) return @D; next();", "P"),
    ("k_or_pos_both", "if (req.user || req.session.userId) next();", "P"),
    ("k_and_pos", "if (req.q && req.user) next();", "P"),
    ("k_and_neg_one", "if (!req.user && req.q) return @D; next();", "U"),
    ("k_or_pos_one", "if (req.user || req.q) next();", "U"),
    ("k_and_neg_other", "if (!req.q || !req.x) return @D; next();", "U"),
    ("k_not_not", "if (!!req.user) next();", "P"),
]
test_combos = _make("combos", COMBOS)

# -- conditions -----------------------------------------------------------------------------------

CONDITIONS = [
    ("c_neq_null", "if (req.user != null) { next(); }", "P"),
    ("c_eq_null", "if (req.user == null) return @D; next();", "P"),
    ("c_null_left", "if (null != req.user) { next(); }", "P"),
    ("c_strict_neq_null", "if (req.user !== null) { next(); }", "U"),
    ("c_strict_eq_null", "if (req.user === null) return @D; next();", "U"),
    ("c_strict_undefined", "if (req.user !== undefined) { next(); }", "U"),
    ("c_strict_eq_undefined", "if (req.user === undefined) return @D; next();", "U"),
    ("c_call_null", "if (req.isAuthenticated() != null) { next(); }", "U"),
    ("c_call_eq_null", "if (req.isAuthenticated() == null) return @D; next();", "U"),
    ("c_prop_eq", "if (req.user.role === 'admin') next();", "P"),
    ("c_prop_loose_eq", "if (req.user.role == 'admin') next();", "P"),
    ("c_prop_neq_deny", "if (req.user.role !== 'admin') return @D; next();", "P"),
    ("c_prop_loose_neq_deny", "if (req.user.role != 'admin') return @D; next();", "P"),
    ("c_prop_num", "if (req.user.level === 3) next();", "P"),
    ("c_prop_true", "if (req.user.admin === true) next();", "P"),
    ("c_prop_literal_left", "if ('admin' === req.user.role) next();", "P"),
    ("c_state_strict_eq", "if (req.session.userId === '5') next();", "P"),
    ("c_state_loose_eq", "if (req.session.userId == '0') next();", "U"),
    ("c_prop_empty", "if (req.user.role === '') next();", "U"),
    ("c_prop_zero", "if (req.user.level === 0) next();", "U"),
    ("c_prop_false", "if (req.user.admin === false) next();", "U"),
    ("c_prop_undefined", "if (req.user.role === undefined) next();", "U"),
    ("c_prop_null", "if (req.user.role === null) next();", "U"),
    ("c_prop_neq_empty", "if (req.user.role !== '') return @D; next();", "U"),
    ("c_prop_neq_undefined", "if (req.user.role !== undefined) return @D; next();", "U"),
    ("c_call_true", "if (req.isAuthenticated() === true) next();", "P"),
    ("c_call_loose_true", "if (req.isAuthenticated() == true) next();", "P"),
    ("c_call_string", "if (req.isAuthenticated() === 'yes') next();", "U"),
    ("c_typeof", "if (typeof req.user === 'object') next();", "U"),
    ("c_instanceof", "if (req.user instanceof User) next();", "U"),
    ("c_in", "if ('user' in req) next();", "U"),
    ("c_unknown_call", "if (isAdmin(req.user)) next();", "U"),
    ("c_starts_with_other", "if (req.query.admin.startsWith('a')) next();", "U"),
    ("c_length_other", "if (req.query.q.length) next();", "U"),
    ("c_method_below", "if (req.user.name.startsWith('a')) next();", "P"),
    ("c_neg_literal", "if (req.user.role !== 'admin') return @D; next();", "P"),
]
test_conditions = _make("conditions", CONDITIONS)

SECRETS = [
    ("s_env_neq", "if (req.headers['x-api-key'] !== process.env.API_KEY) return @D; next();", "P"),
    ("s_env_eq", "if (req.headers['x-api-key'] === process.env.API_KEY) next();", "P"),
    ("s_env_loose", "if (req.headers['x-api-key'] == process.env.API_KEY) next();", "P"),
    ("s_env_left", "if (process.env.API_KEY !== req.headers['x-api-key']) return @D; next();", "P"),
    ("s_local_key", "const key = req.headers['x-api-key']; if (key !== process.env.API_KEY) return @D; next();", "P"),
    ("s_local_env", "const want = process.env.API_KEY; if (req.query.token !== want) return @D; next();", "P"),  # round 4: `key` alone is not a credential name
    ("s_template", "if (req.headers.authorization !== `Bearer ${process.env.API_TOKEN}`) return @D; next();", "P"),
    ("s_concat", "if (req.headers.authorization !== 'Bearer ' + process.env.API_TOKEN) return @D; next();", "P"),
    ("s_get", "if (req.get('x-api-key') !== process.env.SERVICE_SECRET) return @D; next();", "P"),
    ("s_timing_safe",
     "if (!crypto.timingSafeEqual(Buffer.from(req.headers['x-api-key'] || ''), Buffer.from(process.env.API_KEY))) return @D; next();", "P"),
    ("s_timing_safe_plain",
     "const a = Buffer.from(req.headers['x-api-key'] || ''); const b = Buffer.from(process.env.API_KEY);\nif (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return @D; next();", "P"),
    ("s_query_key_not_a_credential", "if (req.query.key !== process.env.API_KEY) return @D; next();", "U"),
    ("s_host_header", "if (req.headers.host !== process.env.API_KEY) return @D; next();", "U"),
    ("s_hostname", "if (req.hostname === process.env.API_SECRET) next();", "U"),
    ("s_env_public", "if (req.headers['x-api-key'] === process.env.NEXT_PUBLIC_API_KEY) next();", "U"),
    ("s_env_not_secret", "if (req.headers['x-api-key'] === process.env.API_HOST) next();", "U"),
    ("s_credential_split", "if (req.headers.authorization.split(' ')[1] !== process.env.API_TOKEN) return @D; next();", "P"),
    ("s_credential_string", "if (String(req.body.password) !== process.env.ADMIN_PASSWORD) return @D; next();", "P"),
    ("s_config", "if (req.headers['x-api-key'] !== config.apiKey) return @D; next();", "U"),
    ("s_both_request", "if (req.headers.a !== req.headers.b) return @D; next();", "U"),
    ("s_literal_only", "if (req.headers['x-api-key'] !== 'letmein') return @D; next();", "U"),
    ("s_proto", "if (req.headers['x-forwarded-proto'] === 'https') next();", "U"),
    ("s_path", "if (req.path === '/login') next();", "U"),
    ("s_method", "if (req.method === 'GET') next();", "U"),
    ("s_origin_env", "if (req.headers.origin === process.env.ALLOWED_ORIGIN) next();", "U"),
    ("s_env_only", "if (process.env.A === process.env.B) next();", "U"),
    ("s_seq_constant", "if (((req.q, process.env.API_KEY)) === process.env.API_KEY) next();", "U"),
    ("s_cond_constant", "if ((req.q ? process.env.API_KEY : process.env.API_KEY) === process.env.API_KEY) next();", "U"),
    ("s_fallback_constant", "if ((req.headers.k || process.env.API_KEY) === process.env.API_KEY) next();", "U"),
    ("s_timing_safe_both_request", "if (crypto.timingSafeEqual(Buffer.from(req.headers.a), Buffer.from(req.headers.b))) next();", "U"),
    ("s_timing_safe_config", "if (crypto.timingSafeEqual(Buffer.from(req.headers.a), Buffer.from(config.k))) next();", "U"),
    ("s_other_call", "if (safeEqual(req.headers.a, process.env.API_KEY)) next();", "U"),
]
test_secrets = _make("secrets", SECRETS)

# -- first-party calls ------------------------------------------------------------------------------

HELPERS = [
    ("h_try_null", "const u = readUser(req.headers.authorization); if (!u) return @D; next();", "P"),
    ("h_bool", "if (!isAuthed(req)) return @D; next();", "P"),
    ("h_value_term", "if (!getU(req)) return @D; next();", "P"),
    ("h_guarded", "if (!getU2(req)) return @D; next();", "P"),
    ("h_async_awaited", "const u = await readUserA(req.headers.authorization); if (!u) return @D; next();", "P"),
    ("h_req_param", "if (!checkReq(req)) return @D; next();", "P"),
    ("h_not_awaited", "const u = readUserA(req.headers.authorization); if (!u) return @D; next();", "U"),
    ("h_error_object", "const u = readUserE(req.headers.authorization); if (!u) return @D; next();", "U"),
    ("h_always_true", "if (!alwaysTrue(req.headers.authorization)) return @D; next();", "U"),
    ("h_decode", "if (!readDecoded(req.headers.authorization)) return @D; next();", "U"),
    ("h_constant_token_inside", "if (!fixedUser()) return @D; next();", "U"),
    ("h_constant_argument", "if (!readUser('a.b.c')) return @D; next();", "U"),
    ("h_unrelated_argument", "if (!readUser(someGlobal)) return @D; next();", "U"),
    ("h_awaited_sync", "const u = await readUser(req.headers.authorization); if (!u) return @D; next();", "U"),
    ("h_unknown", "if (!lookup(req)) return @D; next();", "U"),
    ("h_cycle", "if (!pingA(req)) return @D; next();", "U"),
    ("v_helper", "verifyReq(req); next();", "P"),
    ("v_helper_async", "await verifyA(req); next();", "P"),
    ("v_helper_deep", "d1(req); next();", "U"),
    ("v_helper_not_awaited", "verifyA(req); next();", "U"),
    ("v_helper_decode", "onlyDecode(req); next();", "U"),
    ("v_helper_throws_missing", "needTok(req); next();", "U"),
    ("v_helper_returns_false", "isAuthed(req); next();", "U"),
    ("v_helper_value_term", "getU(req); next();", "U"),
    ("v_helper_conditional", "if (req.q) verifyReq(req); next();", "U"),
    ("v_helper_constant", "readUser('a.b.c'); next();", "U"),
    ("v_helper_unrelated_arg", "verifyReq(other); next();", "U"),
]
test_helpers = _make("helpers", HELPERS)

# -- verification ---------------------------------------------------------------------------------------

VERIFY = [
    ("v_sync", "@T jwt.verify(token, K); next();", "P"),
    ("v_sync_options", "@T jwt.verify(token, K, { algorithms: ['HS256'] }); next();", "P"),
    ("v_sync_ignore_false", "@T jwt.verify(token, K, { ignoreExpiration: false }); next();", "U"),  # round 4: options are an allowlist
    ("v_sync_var", "@T const payload = jwt.verify(token, K); next();", "P"),
    ("v_sync_assign", "@T req.user = jwt.verify(token, K); next();", "P"),
    ("v_sync_local_token", "const t = req.headers.authorization.split(' ')[1]; jwt.verify(t, K); next();", "P"),
    ("v_sync_query_token", "jwt.verify(req.query.token, K); next();", "P"),
    ("v_sync_stays", "@T jwt.verify(token, K); log(); next();", "P"),
    ("v_sync_awaited", "@T await jwt.verify(token, K); next();", "P"),
    ("v_jose", "@T await jwtVerify(token, secret); next();", "P"),
    ("v_hono", "@T await honoVerify(token, K); next();", "P"),
    ("v_clerk", "@T await verifyToken(token, { secretKey: K }); next();", "U"),  # round 4: `secretKey` is not an allowed option
    ("v_firebase", "@T await admin.auth().verifyIdToken(token); next();", "P"),
    ("v_firebase_get_auth", "@T await getAuth().verifyIdToken(token); next();", "P"),
    ("v_firebase_local", "@T const auth = getAuth(); await auth.verifyIdToken(token); next();", "P"),
    ("v_google", "@T const client = new OAuth2Client('id'); await client.verifyIdToken({ idToken: token, audience: 'id' }); next();", "P"),
    ("v_cognito", "@T const verifier = CognitoJwtVerifier.create({ userPoolId: 'p', tokenUse: 'access', clientId: 'c' });\nawait verifier.verify(token); next();", "P"),
    ("v_not_awaited", "@T jwtVerify(token, secret); next();", "U"),
    ("v_then", "@T jwtVerify(token, secret).then(() => next());", "U"),
    ("v_catch_chain", "@T await jwtVerify(token, secret).catch(() => null); next();", "U"),
    ("v_optional", "@T jwt?.verify(token, K); next();", "U"),
    ("v_decode", "@T jwt.decode(token); next();", "U"),
    ("v_get_user", "@T await supabase.auth.getUser(token); next();", "U"),
    ("v_get_session", "@T await getSession({ req }); next();", "U"),
    ("v_argon2", "await argon2.verify(hash, req.body.pw); next();", "U"),
    ("v_totp", "totp.verify(req.body.code); next();", "U"),
    ("v_authenticate", "await authenticate(req); next();", "U"),
    ("v_authorize", "await authorize(req); next();", "U"),
    ("v_const_token", "jwt.verify('a.b.c', K); next();", "U"),
    ("v_const_local", "const t = 'a.b.c'; jwt.verify(t, K); next();", "U"),
    ("v_env_token", "jwt.verify(process.env.TOKEN, K); next();", "U"),
    ("v_seq_token", "jwt.verify((req, 'a.b.c'), K); next();", "U"),
    ("v_or_const_token", "jwt.verify(req.headers.authorization || 'a.b.c', K); next();", "U"),
    ("v_cond_const_token", "jwt.verify(req.q ? req.headers.a : 'a.b.c', K); next();", "U"),
    ("v_google_const_token", "const client = new OAuth2Client('id'); await client.verifyIdToken({ idToken: 'x', audience: req.q }); next();", "U"),
    ("v_empty_key", "@T jwt.verify(token, ''); next();", "U"),
    ("v_null_key", "@T jwt.verify(token, null); next();", "U"),
    ("v_undefined_key", "@T jwt.verify(token, undefined); next();", "U"),
    ("v_false_key", "@T jwt.verify(token, false); next();", "U"),
    ("v_missing_key", "@T jwt.verify(token); next();", "U"),
    ("v_request_key", "@T jwt.verify(token, req.headers.key); next();", "U"),
    ("v_ignore_expiration", "@T jwt.verify(token, K, { ignoreExpiration: true }); next();", "U"),
    ("v_alg_none", "@T jwt.verify(token, K, { algorithms: ['none'] }); next();", "U"),
    ("v_alg_none_case", "@T jwt.verify(token, K, { algorithms: ['HS256', 'NONE'] }); next();", "U"),
    ("v_alg_unreadable", "@T jwt.verify(token, K, { algorithms: getOpts() }); next();", "U"),
    ("v_options_call", "@T jwt.verify(token, K, getOpts()); next();", "U"),
    ("v_conditional", "@T if (req.q) jwt.verify(token, K); next();", "U"),
    ("v_short_circuit", "@T req.q && jwt.verify(token, K); next();", "U"),
    ("v_swallowed", "@T try { jwt.verify(token, K); } catch (e) { } next();", "U"),
    ("v_nested_function", "@T const f = () => { jwt.verify(token, K); }; f(); next();", "U"),
    ("v_in_loop", "@T for (const x of req.xs) { jwt.verify(token, K); } next();", "U"),
    ("v_in_condition", "@T if (jwt.verify(token, K)) { next(); }", "U"),
    ("v_after_sink", "@T next(); jwt.verify(token, K);", "U"),
    # round 4 (Ruling 22): token fallbacks, request-derived keys, the option allowlist, key resolvers
    ("v_token_or_empty", "const t = req.headers.authorization || ''; jwt.verify(t, K); next();", "P"),
    ("v_token_nullish_empty", "jwt.verify(req.headers.authorization ?? '', K); next();", "P"),
    ("v_token_or_constant", "const t = req.headers.authorization || 'x'; jwt.verify(t, K); next();", "U"),
    ("v_key_local_from_request", "@T const s = req.headers.k; jwt.verify(token, s); next();", "U"),
    ("v_key_local_chain", "@T const a = req.query.k; const b = a; jwt.verify(token, b); next();", "U"),
    ("v_key_two_definitions", "@T let s = K; if (req.q) { s = req.query.k; } jwt.verify(token, s); next();", "U"),
    ("v_key_constant_local", "@T const s = process.env.SECRET; jwt.verify(token, s); next();", "P"),
    ("v_option_allowed", "@T jwt.verify(token, K, { algorithms: ['HS256'], issuer: 'me', maxAge: '1h' }); next();", "P"),
    ("v_option_clock_tolerance", "@T jwt.verify(token, K, { clockTolerance: 1e9 }); next();", "U"),
    ("v_option_ignore_not_before", "@T jwt.verify(token, K, { ignoreNotBefore: true }); next();", "U"),
    ("v_option_empty_algorithms", "@T jwt.verify(token, K, { algorithms: [] }); next();", "U"),
    ("v_option_algorithm_none", "@T jwt.verify(token, K, { algorithm: 'none' }); next();", "U"),
    ("v_resolver_literal", "@T jwt.verify(token, (h, cb) => cb(null, K), {}, (err, d) => { if (err) return @D; next(); });", "U"),
    ("v_resolver_closure", "@T jwt.verify(token, (h, cb) => cb(null, req.headers.k), {}, (err, d) => { if (err) return @D; next(); });", "U"),
    ("v_resolver_without_callback", "@T jwt.verify(token, (h, cb) => cb(null, K)); next();", "U"),
]
test_verify = _make("verify", VERIFY)

CONTEXT = [
    ("x_get_user", "if (!c.get('user')) return c.json({}, 401); await next();", "P"),
    ("x_get_jwt", "const p = c.get('jwtPayload'); if (!p) return c.json({}, 401); await next();", "P"),
    ("x_get_userid", "if (!c.get('userId')) return c.json({}, 401); await next();", "P"),
    ("x_var_user", "if (!c.var.user) return c.json({}, 401); await next();", "P"),
    ("x_state_user", ("ctx, next", "if (!ctx.state.user) { ctx.status = 401; return; } await next();"), "P"),
    ("x_session", ("ctx, next", "if (!ctx.session.userId) { ctx.status = 401; return; } await next();"), "P"),
    ("x_passport", ("ctx, next", "if (!ctx.session.passport.user) { ctx.status = 401; return; } await next();"), "P"),
    ("x_is_auth", ("ctx, next", "if (!ctx.isAuthenticated()) { ctx.status = 401; return; } await next();"), "P"),
    ("x_verify", "const token = c.req.header('Authorization'); await jwtVerify(token, secret); await next();", "P"),
    ("x_get_other", "if (!c.get('theme')) return c.json({}, 401); await next();", "U"),
    ("x_get_computed", "if (!c.get(key)) return c.json({}, 401); await next();", "U"),
    ("x_header", "if (!c.req.header('Authorization')) return c.json({}, 401); await next();", "U"),
    ("x_query", "if (!c.req.query('t')) return c.json({}, 401); await next();", "U"),
    ("x_req_style_name", "if (!c.user) return c.json({}, 401); await next();", "U"),
    ("x_session_alone", ("ctx, next", "if (!ctx.session) { ctx.status = 401; return; } await next();"), "U"),
    ("x_state_other", ("ctx, next", "if (!ctx.state.theme) { ctx.status = 401; return; } await next();"), "U"),
    ("x_nested_shadow", "[{}].forEach((c) => { if (c.get('user')) next(); });", "U"),
]


_CTX_ENV = flow.Env(style="context", req=frozenset({"c", "ctx"}), res=frozenset())
test_context_style = _make("context", CONTEXT, sig="c, next", env=_CTX_ENV)


# -- state written by the project -------------------------------------------------------------------------

_GUARD = ("function guard(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n"
          "function guardSession(req, res, next) { if (!req.session.userId) return res.status(401).end(); next(); }\n")
_CXGUARD = "async function cxguard(c, next) { if (!c.get('user')) return c.json({}, 401); await next(); }\n"
_OTHER = "export function setter(req, res, next) {\n  %s\n  next();\n}\n"

POISON = {
    "decode": "req.user = JSON.parse(atob(req.headers.authorization.split('.')[1]));",
    "header": "req.user = req.headers['x-user'];",
    "body": "req.user = req.body.user;",
    "query_lookup": "req.user = await load(req.query.id);",
    "local": "const p = JSON.parse(req.headers.x); req.user = p;",
    "object_assign": "Object.assign(req, { user: req.body });",
    "object_assign_dynamic": "Object.assign(req, req.body);",
    "session_prefix": "req.session = JSON.parse(req.cookies.s);",
    "computed": "req[req.query.k] = req.body.v;",
    "alias": "const r = req; r.user = req.cookies.u;",
    "define": "Object.defineProperty(req, 'user', { value: req.body.u });",
    "parse_call": "req.user = parseToken(req.headers.authorization);",
    "guest_object": "req.user = {};",
    "guest_default": "req.user = req.user || { role: 'guest' };",
    "guest_local": "const g = { id: 0 }; req.user = g;",
    "guest_flag": "req.session.userId = true;",
    "guest_in_branch": "if (req.query.debug) { req.user = { role: 'admin' }; }",
    "lookup": "req.user = lookup(1);",  # round 4 (Ruling 20): a call is never a trusted value
}
NOT_POISON = {
    "verified": "req.user = jwt.verify(req.headers.authorization, K);",
    "after_verify": "jwt.verify(req.headers.authorization, K); req.user = req.body.user;",
    "other_key": "req.profile = JSON.parse(req.headers.x);",
    "proven_position": "if (req.session.userId) { req.user = req.body.user; }",
    "below": "req.user.role = req.body.role;",
    "not_a_parameter": "const o = {}; o.user = JSON.parse(req.headers.x);",
    "constant_after_proof": "if (req.session.userId) { req.user = { id: 1 }; }",
    "falsy_constant": "req.user = null;",
}


def _poison_model(js_mode, factory, name, other, rel="other.js", guard=_GUARD):
    files = {"app.js": PRE + guard + "function placeholder() {}\n",
             rel: "import jwt from 'jsonwebtoken';\nconst K = 'k';\n" + (_OTHER % other).replace("export function", "export async function")}
    return _model(js_mode, factory, name, files)


@pytest.mark.parametrize("key", sorted(POISON))
def test_poisoned_state_is_not_a_term(js_mode, tmp_path_factory, key):
    model = _poison_model(js_mode, tmp_path_factory, f"poison_{key}", POISON[key])
    r = _run(model, "guardSession" if key in ("session_prefix", "guest_flag") else "guard")
    assert r.sinks == 1 and r.unproven, f"{key}: {r}"


@pytest.mark.parametrize("key", sorted(NOT_POISON))
def test_unpoisoned_writes_keep_the_term(js_mode, tmp_path_factory, key):
    model = _poison_model(js_mode, tmp_path_factory, f"clean_{key}", NOT_POISON[key])
    r = _run(model, "guard")
    assert r.sinks == 1 and not r.unproven, f"{key}: {r}"


def test_poison_in_a_test_file_is_ignored(js_mode, tmp_path_factory):
    model = _poison_model(js_mode, tmp_path_factory, "poison_in_test", POISON["decode"], rel="setter.test.js")
    assert not _run(model, "guard").unproven
    model = _poison_model(js_mode, tmp_path_factory, "poison_in_tests_dir", POISON["decode"], rel="__tests__/setter.js")
    assert not _run(model, "guard").unproven


def test_poisoned_context_state(js_mode, tmp_path_factory):
    src = ("export async function setter(c, next) {\n  c.set('user', JSON.parse(c.req.header('x')));\n  await next();\n}\n")
    model = _model(js_mode, tmp_path_factory, "poison_ctx", {"app.js": PRE + _CXGUARD, "other.js": src})
    env = flow.Env(style="context", req=frozenset({"c"}), res=frozenset())
    assert _run(model, "cxguard", env=env).unproven
    clean = _model(js_mode, tmp_path_factory, "poison_ctx_clean", {"app.js": PRE + _CXGUARD, "other.js": src.replace("'user'", "'theme'")})
    assert not _run(clean, "cxguard", env=env).unproven


REMOVALS = [
    ("rm_assign_obj", "req.user = { id: 1 }; if (!req.user) return @D; next();", "U"),
    ("rm_assign_null", "req.user = null; if (!req.user) return @D; next();", "P"),  # round 4: null is a trusted write
    ("rm_prefix", "req.session = {}; if (!req.session.userId) return @D; next();", "U"),
    ("rm_nested", "const f = () => { req.user = { id: 1 }; };\nf(); if (!req.user) return @D; next();", "U"),
    ("rm_alias", "const r = req; r.user = { id: 1 }; if (!req.user) return @D; next();", "U"),
    ("rm_object_assign", "Object.assign(req, { user: { id: 1 } }); if (!req.user) return @D; next();", "U"),
    ("rm_after_guard_proven", "if (req.session.userId) { req.user = await load(req.session.userId); }\nif (!req.user) return @D; next();", "P"),
    ("rm_verified_value", "@T try { req.user = jwt.verify(token, K); } catch (e) { }\nif (!req.user) return @D; next();", "P"),
    ("rm_value_is_term", "req.user = req.session.user; if (!req.user) return @D; next();", "U"),  # round 4: the write is its own source
    ("rm_below", "req.user.role = 'x'; if (!req.user) return @D; next();", "P"),
    ("rm_unrelated", "req.other = {}; if (!req.user) return @D; next();", "P"),
]
test_removals = _make("removals", REMOVALS, isolate=True)

# -- password checks are never proof ---------------------------------------------------------------------

_FIND = "const user = await User.findOne({ email: req.body.email }); "
PASSWORD = [
    ("pw_awaited_local", _FIND + "const ok = await bcrypt.compare(req.body.password, user.passwordHash); if (!ok) return @D; next();", "U"),
    ("pw_awaited_inline", _FIND + "if (!(await bcrypt.compare(req.body.password, user.passwordHash))) return @D; next();", "U"),
    ("pw_one_line", _FIND + "if (!user || !(await bcrypt.compare(req.body.password, user.passwordHash))) return @D; next();", "U"),
    ("pw_and_branch", _FIND + "if (user && await bcrypt.compare(req.body.password, user.passwordHash)) { next(); } else { return @D; }", "U"),
    ("pw_ternary", _FIND + "return (await bcrypt.compare(req.body.password, user.passwordHash)) ? next() : @D;", "U"),
    ("pw_sync", _FIND + "if (!bcrypt.compareSync(req.body.password, user.passwordHash)) return @D; next();", "U"),
    ("pw_bcryptjs", _FIND + "if (!(await bcryptjs.compare(req.body.password, user.passwordHash))) return @D; next();", "U"),
    ("pw_argon2", _FIND + "if (!(await argon2.verify(user.passwordHash, req.body.password))) return @D; next();", "U"),
    ("pw_strict_true", _FIND + "if ((await bcrypt.compare(req.body.password, user.passwordHash)) !== true) return @D; next();", "U"),
    ("pw_destructured_hash", "const { passwordHash } = await User.findOne({ email: req.body.email }); if (!(await bcrypt.compare(req.body.password, passwordHash))) return @D; next();", "U"),
    ("pw_optional_chain_hash", _FIND + "if (!(await bcrypt.compare(req.body.password, user?.passwordHash))) return @D; next();", "U"),
    ("pw_hash_plain_call", "const user = User.findOneSync({ email: req.body.email }); if (!bcrypt.compareSync(req.body.password, user.hash)) return @D; next();", "U"),
    ("pw_input_local", _FIND + "const pw = req.body.password; if (!(await bcrypt.compare(pw, user.passwordHash))) return @D; next();", "U"),
    ("pw_not_awaited", _FIND + "if (!bcrypt.compare(req.body.password, user.passwordHash)) return @D; next();", "U"),
    ("pw_not_awaited_local", _FIND + "const ok = bcrypt.compare(req.body.password, user.passwordHash); if (!ok) return @D; next();", "U"),
    ("pw_argon2_not_awaited", _FIND + "if (!argon2.verify(user.passwordHash, req.body.password)) return @D; next();", "U"),
    ("pw_wrong_branch", _FIND + "if (await bcrypt.compare(req.body.password, user.passwordHash)) return @D; next();", "U"),
    ("pw_hash_from_body", _FIND + "if (!(await bcrypt.compare(req.body.password, req.body.hash))) return @D; next();", "U"),
    ("pw_hash_from_body_local", _FIND + "const hash = req.body.hash; if (!(await bcrypt.compare(req.body.password, hash))) return @D; next();", "U"),
    ("pw_hash_from_header", _FIND + "if (!(await bcrypt.compare(req.body.password, req.headers['x-hash']))) return @D; next();", "U"),
    ("pw_hash_parsed_request", "const u = JSON.parse(req.body.user); if (!(await bcrypt.compare(req.body.password, u.passwordHash))) return @D; next();", "U"),
    ("pw_hash_literal", _FIND + "if (!(await bcrypt.compare(req.body.password, '$2b$10$x'))) return @D; next();", "U"),
    ("pw_hash_fallback", _FIND + "if (!(await bcrypt.compare(req.body.password, user?.hash || req.body.h))) return @D; next();", "U"),
    ("pw_hash_two_definitions", "let user = await User.findOne({}); user = req.body.user; if (!(await bcrypt.compare(req.body.password, user.passwordHash))) return @D; next();", "U"),
    ("pw_input_constant", _FIND + "if (!(await bcrypt.compare('x', user.passwordHash))) return @D; next();", "U"),
    ("pw_callback_form", _FIND + "bcrypt.compare(req.body.password, user.passwordHash, (err, ok) => { if (ok) next(); });", "U"),
    ("pw_then_form", _FIND + "bcrypt.compare(req.body.password, user.passwordHash).then((ok) => { if (ok) next(); });", "U"),
    ("pw_result_reassigned", _FIND + "let ok = await bcrypt.compare(req.body.password, user.passwordHash); ok = true; if (!ok) return @D; next();", "U"),
    ("pw_result_from_body", "const ok = req.body.ok; if (!ok) return @D; next();", "U"),
    ("pw_argon2_swapped", _FIND + "if (!(await argon2.verify(req.body.password, user.passwordHash))) return @D; next();", "U"),
    ("pw_hash_helper_param", ("req, res, next, hash", "if (!(await bcrypt.compare(req.body.password, hash))) return @D; next();"), "U"),
    ("pw_other_function", _FIND + "if (!(await bcrypt.hash(req.body.password, 10))) return @D; next();", "U"),
]
test_password = _make("password", PASSWORD)

# -- results -----------------------------------------------------------------------------------------------

COMPLETION = [
    ("c_value", "return 1;"),
    ("c_nothing", "log();"),
    ("c_throw", "throw new Error('x');"),
    ("c_guarded", "if (!req.user) return null; return 1;"),
    ("c_unguarded", "if (req.q) return false; return 2;"),
    ("c_value_term", "return req.user;"),
    ("c_falsy_only", "if (req.q) return null; return undefined;"),
    ("c_verified_return", "return jwt.verify(req.headers.authorization, K);"),
    ("c_false_after_verify", "jwt.verify(req.headers.authorization, K); return false;"),
]
# name -> (completes, unproven_completion)
COMPLETION_WANT = {
    "c_value": (True, True), "c_nothing": (True, False), "c_throw": (False, False),
    "c_guarded": (True, False), "c_unguarded": (True, True), "c_value_term": (True, False),
    "c_falsy_only": (True, False), "c_verified_return": (True, False), "c_false_after_verify": (True, False),
}


@pytest.mark.parametrize("name", [c[0] for c in COMPLETION])
def test_completion_flags(js_mode, tmp_path_factory, name):
    src = PRE + "\n".join(f"function {n}(req) {{\n{b}\n}}\n" for n, b in COMPLETION)
    model = _model(js_mode, tmp_path_factory, "completion", {"app.js": src})
    r = _run(model, name, sinks=())
    assert (r.completes, r.unproven_completion) == COMPLETION_WANT[name], r


def test_any_sink_name_and_start_state(js_mode, tmp_path_factory):
    src = ("function a(req) { if (!req.user) return; sensitive(); }\n"
           "function b(req) { sensitive(); }\n"
           "function c(req) { other(); }\n")
    model = _model(js_mode, tmp_path_factory, "sinks", {"app.js": src})
    sink = ("sensitive",)
    assert _run(model, "a", sinks=sink).sinks == 1 and not _run(model, "a", sinks=sink).unproven
    rb = _run(model, "b", sinks=sink)
    assert rb.sinks == 1 and rb.unproven and rb.unproven[0][0] == 2
    assert _run(model, "c", sinks=sink).sinks == 0
    assert not _run(model, "b", sinks=sink, proven=True).unproven


def test_unproven_entries_carry_line_and_reason(js_mode, tmp_path_factory):
    src = "function f(req, res, next) {\n  log();\n  next();\n}\n"
    model = _model(js_mode, tmp_path_factory, "lines", {"app.js": src})
    r = _run(model, "f")
    assert r.unproven and r.unproven[0][0] == 3 and isinstance(r.unproven[0][1], str)


def test_files_lists_the_files_considered(js_mode, tmp_path_factory):
    files = {"app.js": "import { chk } from './h';\nfunction f(req, res, next) { if (!chk(req)) return; next(); }\n",
             "h.js": "import jwt from 'jsonwebtoken';\nexport function chk(req) { try { jwt.verify(req.headers.authorization, 'k'); return true } catch (e) { return false } }\n"}
    model = _model(js_mode, tmp_path_factory, "files", files)
    r = _run(model, "f")
    assert not r.unproven and set(r.files) == {"app.js", "h.js"}


def test_destructured_next_parameter_cannot_be_tracked(js_mode, tmp_path_factory):
    src = "function d(req, res, { next }) {\n  if (!req.user) return;\n  next();\n}\n"
    model = _model(js_mode, tmp_path_factory, "destructured", {"app.js": src})
    r = _run(model, "d")
    assert r.unproven and any("cannot be tracked" in why for _, why in r.unproven)


def test_recursion_terminates(js_mode, tmp_path_factory):
    src = "function r(req, res, next) { r(req, res, next); if (!r(req)) return; next(); }\n"
    model = _model(js_mode, tmp_path_factory, "recursion", {"app.js": src})
    assert _run(model, "r").unproven


def test_labelled_jumps_are_their_own_node(js_mode, tmp_path_factory):
    src = ("function f(a) {\n  x: for (;;) { if (a) break\tx; if (a) continue/**/x; break; }\n}\n")
    model = _model(js_mode, tmp_path_factory, "jump_nodes", {"app.js": src})
    jumps = [n for n in flow.tree(model.ir["app.js"], _find(model, "f")) if n.get("k") == "jump"]
    assert sorted(n["label"] for n in jumps) == ["x", "x"]
