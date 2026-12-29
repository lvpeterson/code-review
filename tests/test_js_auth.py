"""Three-state auth resolution and JS-AUTHZ-001/002; every test runs on both frontends (js_mode)."""
import re
from pathlib import Path

import pytest

import js_switch_cases
from checks.jsengine import assumptions, auth, helper, project, routes_express, routes_hono, routes_koa, rules_auth
from core.allowlist import apply_allowlist
from core.models import ScanResult

_EXP = "const express = require('express');\nconst app = express();\n"
_AUTHFN = ("function requireAuth(req, res, next) {\n"
           "  if (!req.user) { return res.status(401).json({ error: 'no' }) }\n"
           "  next()\n}\n")
_H = "const h = (req, res) => res.json({});\n"
# A passport-jwt registration the engine accepts: without a visible one the name 'jwt' is unknown
_JWT_STRATEGY = ("const { Strategy: JwtStrategy, ExtractJwt } = require('passport-jwt');\n"
                 "require('passport').use(new JwtStrategy({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), "
                 "secretOrKey: 'k' }, (p, done) => done(null, p)));\n")
_HONO = "import { Hono } from 'hono'\nimport { jwt } from 'hono/jwt'\nconst app = new Hono()\n"


_SWITCH: list = [None]  # the switch of a test listed in js_switch_cases
_PAIRS: list = []  # (default state, state with the switch on) of the routes such a test resolves


@pytest.fixture(autouse=True)
def _switched(request, monkeypatch):
    """A listed test resolves every route twice: with the defaults, then with its switch on."""
    key = re.sub(r"\[(helper|degraded)\]$", "", re.sub(r"\[(helper|degraded)-", "[", request.node.name))
    switch = js_switch_cases.AUTH.get(key)
    _SWITCH[0] = switch
    _PAIRS.clear()
    if not switch:
        yield
        return
    var = "TRUST_SERVER_STATE" if switch == "state" else "ASSUME_ENV_SECRETS"
    real = auth.resolve

    def both(model, route, events):
        out = []
        for on in (False, True):
            monkeypatch.setattr(assumptions, var, on)
            model.cache.clear()
            out.append(real(model, route, events))
        default, switched = out
        switched.default = default.state
        _PAIRS.append((default.state, switched.state))
        return switched

    monkeypatch.setattr(auth, "resolve", both)
    monkeypatch.setattr(assumptions, var, True)  # what calls classify() directly sees the switch on
    yield
    monkeypatch.setattr(auth, "resolve", real)
    _SWITCH[0] = None
    # nothing that the switch makes protected is protected without it
    assert not [p for p in _PAIRS if p == ("protected", "protected")], (switch, _PAIRS)


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _run(tmp_path, files, hono=False):
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    routes, events = (routes_hono if hono else routes_express).discover(model)
    findings = rules_auth.check(model, routes, events)
    return {r.path: r.meta["auth"] for r in routes}, findings, routes


def _states(tmp_path, files, hono=False):
    return {p: a["state"] for p, a in _run(tmp_path, files, hono)[0].items()}


def test_route_level_passport_is_protected(tmp_path, js_mode):
    auths, _, routes = _run(tmp_path, {"app.js": _EXP + "const passport = require('passport');\n" + _JWT_STRATEGY + _H +
                                       "app.get('/me', passport.authenticate('jwt'), h);\n"})
    assert auths["/me"]["state"] == "protected"
    assert "passport.authenticate" in auths["/me"]["source"]
    assert routes[0].auth_decorators == ["passport.authenticate(...)"]


def test_global_use_before_routes_protects(tmp_path, js_mode):
    assert _states(tmp_path, {"app.js": _EXP + _AUTHFN + _H +
                              "app.use(requireAuth);\napp.get('/a', h);\n"}) == {"/a": "protected"}


def test_use_after_route_does_not_protect(tmp_path, js_mode):
    auths, _, _ = _run(tmp_path, {"app.js": _EXP + _AUTHFN + _H +
                                  "app.get('/a', h);\napp.use(requireAuth);\n"})
    assert auths["/a"]["state"] == "unprotected"
    assert any("after" in r for r in auths["/a"]["reasons"])


def test_prefix_use_only_covers_prefix(tmp_path, js_mode):
    st = _states(tmp_path, {"app.js": _EXP + _AUTHFN + _H + "app.use('/admin', requireAuth);\n"
                            "app.get('/admin/x', h);\napp.get('/administrator', h);\napp.get('/public', h);\n"
                            "app.get('/ADMIN/y', h);\n"})
    assert st == {"/admin/x": "protected", "/administrator": "unprotected", "/public": "unprotected",
                  "/ADMIN/y": "protected"}


def test_cross_file_use_order_is_unknown(tmp_path, js_mode):
    auths, findings, _ = _run(tmp_path, {
        "app.js": _EXP + "module.exports = app;\n",
        "auth.js": "const app = require('./app');\n" + _AUTHFN + "app.use(requireAuth);\n",
        "routes.js": "const app = require('./app');\n" + _H + "app.get('/a', h);\n",
    })
    assert auths["/a"]["state"] == "unknown"
    assert any("auth registered in auth.js but call order versus routes.js is unknown" in r
               for r in auths["/a"]["reasons"])
    f = [x for x in findings if x.check_id == "JS-AUTHZ-001"]
    assert len(f) == 1 and f[0].confidence == "REVIEW"


def test_unknown_npm_middleware_is_unknown(tmp_path, js_mode):
    auths, findings, _ = _run(tmp_path, {"app.js": _EXP + "import { guard } from '@internal/auth';\n" + _H +
                                         "app.get('/a', guard(), h);\n"})
    assert auths["/a"]["state"] == "unknown"
    assert "not in the auth tables" in " ".join(auths["/a"]["reasons"])
    f = [x for x in findings if x.check_id == "JS-AUTHZ-001"]
    assert len(f) == 1 and f[0].confidence == "REVIEW" and f[0].severity == "medium"


def test_cors_and_json_middleware_are_not_auth(tmp_path, js_mode):
    st = _states(tmp_path, {"app.js": _EXP + "const cors = require('cors');\n" + _H +
                            "app.use(cors());\napp.use(express.json());\napp.get('/a', h);\n"})
    assert st == {"/a": "unprotected"}


def test_never_denies_middleware_reported(tmp_path, js_mode):
    src = _EXP + "function requireAuth(req, res, next) { next() }\n" + _H + \
        "app.use(requireAuth);\napp.get('/a', h);\napp.get('/b', h);\n"
    auths, findings, _ = _run(tmp_path, {"app.js": src})
    assert {p: a["state"] for p, a in auths.items()} == {"/a": "unprotected", "/b": "unprotected"}
    f2 = [x for x in findings if x.check_id == "JS-AUTHZ-002"]
    assert len(f2) == 1 and f2[0].line == 3 and f2[0].severity == "high"


def test_hono_jwt_on_star_protects(tmp_path, js_mode):
    st = _states(tmp_path, {"app.ts": _HONO + "app.use('/api/*', jwt({ secret: 's' }))\n"
                            "app.get('/api/x', (c) => c.json({}))\napp.get('/health', (c) => c.json({}))\n"},
                 hono=True)
    assert st == {"/api/x": "protected", "/health": "unprotected"}


def test_hono_basepath_inherits_parent_use(tmp_path, js_mode):
    st = _states(tmp_path, {"app.ts": _HONO + "app.use('/v1/*', jwt({ secret: 's' }))\n"
                            "const v1 = app.basePath('/v1')\nv1.get('/x', (c) => c.json({}))\n"}, hono=True)
    assert st == {"/v1/x": "protected"}


def test_a_route_listed_in_unless_is_not_covered(tmp_path, js_mode):
    src = _EXP + "const { expressjwt: jwt } = require('express-jwt');\n" + _H + \
        "app.use(jwt({ secret: 's' }).unless({ path: ['/a'] }));\napp.get('/a', h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unprotected"}


def test_dynamic_path_with_prefixed_auth_is_unknown(tmp_path, js_mode):
    src = _EXP + _AUTHFN + _H + "app.use('/admin', requireAuth);\napp.get(somePath, h);\n"
    assert list(_states(tmp_path, {"app.js": src}).values()) == ["unknown"]


def test_unmounted_router_is_unknown_unless_route_level_auth(tmp_path, js_mode):
    src = ("const { Router } = require('express');\nconst passport = require('passport');\n" + _JWT_STRATEGY + _H +
           "const r = Router();\nr.get('/solo', h);\nr.get('/safe', passport.authenticate('jwt'), h);\n")
    assert _states(tmp_path, {"r.js": src}) == {"/solo": "unknown", "/safe": "protected"}


def test_mounted_router_inherits_app_use_before_mount(tmp_path, js_mode):
    st = _states(tmp_path, {
        "api.js": "const { Router } = require('express');\nconst r = Router();\n" + _H +
                  "r.get('/x', h);\nmodule.exports = r;\n",
        "app.js": _EXP + _AUTHFN + "const api = require('./api');\napp.use('/api', requireAuth, api);\n",
    })
    assert st == {"/api/x": "protected"}


def test_error_handler_is_not_protection(tmp_path, js_mode):
    src = _EXP + "function onErr(err, req, res, next) { res.status(401).json({}) }\n" + _H + \
        "app.use(onErr);\napp.get('/a', h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unprotected"}


def test_degraded_findings_are_review(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _EXP + "function requireAuth(req, res, next) { next() }\n" + _H +
                  "app.use(requireAuth);\napp.get('/a', h);\n"})
    model = project.get_model(tmp_path)
    if js_mode == "degraded":
        assert model.degraded
    routes, events = routes_express.discover(model)
    model.degraded = "forced"  # every JS-AUTHZ finding on a degraded model is REVIEW
    findings = rules_auth.check(model, routes, events)
    assert {f.check_id for f in findings} == {"JS-AUTHZ-001", "JS-AUTHZ-002"}
    assert all(f.confidence == "REVIEW" for f in findings)


def test_allow_path_suppresses_js_authz_case_insensitively(tmp_path, js_mode):
    _, findings, routes = _run(tmp_path, {"app.js": _EXP + _H + "app.get('/health', h);\n"})
    assert [f.check_id for f in findings] == ["JS-AUTHZ-001"]
    result = ScanResult(language="javascript", framework="express", routes=routes, findings=findings)
    apply_allowlist([result], ["/Health"])
    assert result.findings == []


def test_classify_first_party_guard_needs_the_state_switch(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _EXP + _AUTHFN + _H + "app.use(requireAuth);\napp.get('/a', h);\n"})
    model = project.get_model(tmp_path)
    _, events = routes_express.discover(model)
    use = next(e for evs in events.values() for e in evs if e.kind == "use")
    assert [auth.classify(model, use.file, a, use.fn)[0] for a in use.args] == ["unknown"]


def test_classify_tables_and_first_party(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _EXP + _AUTHFN + "const cors = require('cors');\n" + _H +
                  "app.use(cors(), requireAuth);\napp.get('/a', h);\n"})
    model = project.get_model(tmp_path)
    _, events = routes_express.discover(model)
    use = next(e for evs in events.values() for e in evs if e.kind == "use")
    assert [auth.classify(model, use.file, a, use.fn)[0] for a in use.args] == ["not_auth", "protective"]


# -- regression probes (never protected unless provable) ----------------

_AF = "function requireAuth(req,res,next){ if(!req.user) return res.status(401).end(); next() }\n"
_NOT_PROTECTED = {"unknown", "unprotected"}

_EXPRESS_PROBES = {
    # non-literal use prefix is a prefix, never silently middleware
    "ident_prefix": (_AF + "const base = getBase();\napp.use(base, requireAuth);\napp.get('/a',h);\n", {"unknown"}),
    "member_prefix": (_AF + "const cfg={};\napp.use(cfg.prefix, requireAuth);\napp.get('/a',h);\n", {"unknown"}),
    "call_prefix": (_AF + "app.use(getBase(), requireAuth);\napp.get('/a',h);\n", {"unknown"}),
    "const_prefix": (_AF + "const P='/admin';\napp.use(P, requireAuth);\napp.get('/a',h);\n", {"unknown"}),
    # deny detection tied to the request path
    "dead_nested_401": ("function mw(req,res,next){ function unused(){ res.status(401).end() } return next(); }\n"
                        "app.use(mw);\napp.get('/a',h);\n", {"unknown"}),
    "after_return": ("function mw(req,res,next){ next(); return; res.status(403).end() }\n"
                     "app.use(mw);\napp.get('/a',h);\n", {"unknown"}),  # a deny anywhere -> unknown
    "on_finish_403": ("function log(req,res,next){ res.on('finish',()=>{ res.status(403) }); next() }\n"
                      "app.use(log);\napp.get('/a',h);\n", {"unknown"}),  # a deny form in a nested function
    "validate_next_err": ("function validate(req,res,next){ if(!req.body.x) return next(new Error('bad')); next() }\n"
                          "app.use(validate);\napp.get('/a',h);\n", {"unprotected"}),
    "async_handler_catch": ("const wrap = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(err => next(err));\n"
                            "app.use(wrap(async (req,res,next)=>{ next() }));\napp.get('/a',h);\n", _NOT_PROTECTED),
    # delegation only when invoked at body level and always denying
    "optional_passport": ("const passport=require('passport');\nfunction optionalAuth(req,res,next){ "
                          "passport.authenticate('jwt',{session:false},(e,u)=>{req.user=u; next()})(req,res,next) }\n"
                          "app.use(optionalAuth);\napp.get('/a',h);\n", {"unknown"}),
    "dead_delegate": ("function denyAuth(res){ res.status(403).end() }\nfunction mw(req,res,next){ if (false) denyAuth(res); next() }\n"
                      "app.use(mw);\napp.get('/a',h);\n", {"unknown"}),  # the helper only denies
    "optional_express_jwt": ("const {expressjwt}=require('express-jwt');\n"
                             "app.use(expressjwt({secret:'s',algorithms:['HS256'],credentialsRequired:false}));\n"
                             "app.get('/a',h);\n", {"unknown"}),
    "optional_express_jwt_named": ("const {expressjwt}=require('express-jwt');\n"
                                   "const j = expressjwt({secret:'s',credentialsRequired:false});\n"
                                   "app.use(j);\napp.get('/a',h);\n", {"unknown"}),
    # call order is execution order, not source order
    "mount_fn_called_after": (_AF + "function mountAuth(a){ a.use(requireAuth) }\nfunction mountRoutes(a){ a.get('/a',h) }\n"
                              "mountRoutes(app);\nmountAuth(app);\n", {"unprotected"}),
    "conditional_use": (_AF + "if (process.env.AUTH) { app.use(requireAuth) }\napp.get('/a',h);\n", {"unknown"}),
    "callback_use": (_AF + "setTimeout(()=>{ app.use(requireAuth) }, 1000);\napp.get('/a',h);\n", {"unknown"}),
}


def test_express_probes_never_protected_unless_provable(tmp_path, js_mode):
    for name, (src, allowed) in _EXPRESS_PROBES.items():
        root = tmp_path / name
        root.mkdir()
        project.reset_cache()
        st = _states(root, {"app.js": _EXP + _H + src})
        assert set(st.values()) <= allowed, (name, st)
        assert st, name


def test_hono_dynamic_prefix_is_unknown(tmp_path, js_mode):
    for name, pre in (("var", "const P = getP()\napp.use(P, jwt({ secret: 's' }))\n"),
                      ("member", "app.use(cfg.p, jwt({ secret: 's' }))\n")):
        root = tmp_path / name
        root.mkdir()
        project.reset_cache()
        assert _states(root, {"app.ts": _HONO + pre + "app.get('/a', (c) => c.json({}))\n"},
                       hono=True) == {"/a": "unknown"}, name


def test_function_called_at_top_level_before_routes_protects(tmp_path, js_mode):
    src = _EXP + _AF + _H + "function mountAuth(a){ a.use(requireAuth) }\nmountAuth(app);\napp.get('/a',h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "protected"}


def test_callback_deny_of_table_auth_call_is_unknown(tmp_path, js_mode):
    # with a custom callback the callback decides, and `u` is not server-set state
    src = _EXP + _H + ("const passport=require('passport');\nfunction guardAuth(req,res,next){ "
                       "passport.authenticate('jwt',{session:false},(e,u)=>{ if(!u) return res.status(401).end(); next() })"
                       "(req,res,next) }\napp.use(guardAuth);\napp.get('/a',h);\n")
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unknown"}


def test_next_error_counts_only_for_auth_named_middleware(tmp_path, js_mode):
    src = _EXP + _H + ("function checkToken(req,res,next){ if(!req.user) return next(new Error('no')); next() }\n"
                       "app.use(checkToken);\napp.get('/a',h);\n")
    assert _states(tmp_path, {"app.js": src}) == {"/a": "protected"}


def test_finding_is_review_when_a_considered_file_is_approximate(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _EXP + _H + "const { logger } = require('./g');\napp.use(logger);\napp.get('/a', h);\n",
                  "g.js": "function logger(req, res, next) { next() }\nmodule.exports = { logger };\n"})
    model = project.get_model(tmp_path)
    model.degraded = None
    for f in model.ir.values():
        f.approx = False
    routes, events = routes_express.discover(model)
    findings = rules_auth.check(model, routes, events)
    assert [f.check_id for f in findings] == ["JS-AUTHZ-001"] and findings[0].confidence is None
    model.ir["g.js"].approx = True  # only the middleware's file is approximate
    model.cache.clear()
    findings = rules_auth.check(model, routes, events)
    assert [f.confidence for f in findings] == ["REVIEW"]


# -- a deny in a middleware not named like auth is not proof -------------

def test_unhinted_denying_middleware_is_unknown(tmp_path, js_mode):
    cases = {
        "rate": "function rateLimit(req,res,next){ if(tooMany(req)) return res.status(403).end(); next() }\n",
        "cors": "function corsPreflight(req,res,next){ if (req.method==='OPTIONS') return res.status(403).end(); next() }\n",
        "throws": "function ipFilter(req,res,next){ if(bad(req)) throw new Forbidden('no'); next() }\n",
    }
    for name, fn in cases.items():
        root = tmp_path / name
        root.mkdir()
        project.reset_cache()
        mw = fn.split("function ")[1].split("(")[0]
        auths, findings, _ = _run(root, {"app.js": _EXP + _H + fn + f"app.use({mw});\napp.get('/a', h);\n"})
        assert auths["/a"]["state"] == "unknown", name
        assert "without proof of authentication" in " ".join(auths["/a"]["reasons"]), name
        assert any(f.check_id == "JS-AUTHZ-001" and f.confidence == "REVIEW" for f in findings), name


def test_hinted_denying_middleware_stays_protective(tmp_path, js_mode):
    assert _states(tmp_path, {"app.js": _EXP + _H + _AF + "app.use(requireAuth);\napp.get('/a', h);\n"}) == {
        "/a": "protected"}


def test_middleware_reassigned_in_an_expression_is_unknown(tmp_path, js_mode):
    states = _states(tmp_path, {"app.js": _EXP + _H +
        "const { expressjwt } = require('express-jwt');\n"
        "let mw = expressjwt({ secret: 's', algorithms: ['HS256'] });\n"
        "process.env.DEV && (mw = (req, res, next) => next());\n"
        "let m2 = expressjwt({ secret: 's', algorithms: ['HS256'] });\n"
        "const noop = (req, res, next) => next();\nm2 ||= noop;\n"
        "app.get('/a', mw, h);\napp.get('/b', m2, h);\n"})
    assert states["/a"] == "unknown"
    assert states["/b"] == "unknown"


# -- task 1: weak options and strategies, denies that run after next() -----------------

_EJWT = "const { expressjwt } = require('express-jwt');\n"
_PASSPORT = "const passport = require('passport');\n" + _JWT_STRATEGY


def _each(tmp_path, cases, hono=False):
    """{name: {path: state}} for `cases` {name: files}, each in its own project."""
    out = {}
    for name, files in cases.items():
        root = tmp_path / name
        root.mkdir()
        project.reset_cache()
        out[name] = _states(root, files, hono)
    return out


def test_named_and_spread_weak_options_are_unknown(tmp_path, js_mode):
    opts = "const opts = { secret: 's', credentialsRequired: false };\n"
    cases = {
        "named": {"app.js": _EXP + _EJWT + _H + opts + "app.get('/a', expressjwt(opts), h);\n"},
        "spread": {"app.js": _EXP + _EJWT + _H + opts + "app.get('/a', expressjwt({ ...opts }), h);\n"},
        "passthrough": {"app.js": _EXP + _EJWT + _H + "const o = { secret: 's', passthrough: true };\n"
                        "app.get('/a', expressjwt({ ...o }), h);\n"},
        "last_wins": {"app.js": _EXP + _EJWT + _H + "app.get('/a', expressjwt({ credentialsRequired: true, "
                      "secret: 's', ...{ credentialsRequired: false } }), h);\n"},
    }
    for name, st in _each(tmp_path, cases).items():
        assert st == {"/a": "unknown"}, name
    strong = {"strong": {"app.js": _EXP + _EJWT + _H + "const o = { secret: 's', credentialsRequired: false };\n"
                         "app.get('/a', expressjwt({ ...o, credentialsRequired: true }), h);\n"}}
    assert _each(tmp_path, strong) == {"strong": {"/a": "protected"}}


def test_unreadable_options_are_unknown(tmp_path, js_mode):
    cases = {
        "missing": {"app.js": _EXP + _EJWT + _H + "const { getOptions } = require('./missing');\n"
                    "app.get('/a', expressjwt(getOptions()), h);\n"},
        "var_key": {"app.js": _EXP + _EJWT + _H + "const cr = getFlag();\n"
                    "app.get('/a', expressjwt({ secret: 's', credentialsRequired: cr }), h);\n"},
    }
    for name, st in _each(tmp_path, cases).items():
        assert st == {"/a": "unknown"}, name
    ok = {"ok": {"app.js": _EXP + _EJWT + _H + "app.get('/a', expressjwt({ secret: 's', "
                 "algorithms: ['HS256'] }), h);\n"}}
    assert _each(tmp_path, ok) == {"ok": {"/a": "protected"}}


def test_anonymous_strategy_is_unknown(tmp_path, js_mode):
    r = _EXP + _PASSPORT + _H
    cases = {
        "arr": {"app.js": r + "app.get('/a', passport.authenticate(['jwt', 'anonymous']), h);\n"},
        "str": {"app.js": r + "app.get('/a', passport.authenticate('anonymous'), h);\n"},
        "var": {"app.js": r + "const s = ['jwt', 'anonymous'];\napp.get('/a', passport.authenticate(s), h);\n"},
        "opaque": {"app.js": r + "app.get('/a', passport.authenticate(pick()), h);\n"},
    }
    for name, st in _each(tmp_path, cases).items():
        assert st == {"/a": "unknown"}, name
    ok = {"ok": {"app.js": r + "app.get('/a', passport.authenticate('jwt'), h);\n"}}
    assert _each(tmp_path, ok) == {"ok": {"/a": "protected"}}


def test_deny_in_catch_around_next_does_not_protect(tmp_path, js_mode):
    mw = ("async function authErrors(req, res, next) { try { await next() } catch (e) "
          "{ res.status(401).json({}) } }\n")
    assert _states(tmp_path, {"app.js": _EXP + _H + mw + "app.use(authErrors);\napp.get('/a', h);\n"}) == {
        "/a": "unknown"}


def test_deny_after_next_does_not_protect(tmp_path, js_mode):
    mw = "function authAfter(req, res, next) { next(); if (res.x) res.status(401) }\n"
    assert _states(tmp_path, {"app.js": _EXP + _H + mw + "app.use(authAfter);\napp.get('/a', h);\n"}) == {
        "/a": "unknown"}


def test_hono_deny_after_next_does_not_protect(tmp_path, js_mode):
    mw = ("const authCheck = async (c, next) => { await next(); if (!c.get('u')) return c.json({}, 401) }\n"
          "app.use('*', authCheck)\napp.get('/a', (c) => c.json({}))\n")
    st = _states(tmp_path, {"app.ts": "import { Hono } from 'hono'\nconst app = new Hono()\n" + mw}, hono=True)
    assert st == {"/a": "unknown"}


def test_koa_style_error_middleware_is_not_protective(tmp_path, js_mode):
    _w(tmp_path, {
        "auth.js": "async function koaErrors(ctx, next) { try { await next() } catch (e) { ctx.status = 401 } }\n"
                   "async function honoErrors(c, next) { try { await next() } catch (e) { return c.json({}, 401) } }\n"
                   "module.exports = { koaErrors, honoErrors };\n",
        "app.js": _EXP + "const { koaErrors, honoErrors } = require('./auth');\napp.use(koaErrors, honoErrors);\n",
    })
    model = project.get_model(tmp_path)
    _, events = routes_express.discover(model)
    use = next(e for evs in events.values() for e in evs if e.kind == "use")
    assert [auth.classify(model, use.file, a, use.fn)[0] for a in use.args] == ["never_denies", "unknown"]


def test_second_param_called_without_arguments_is_next(tmp_path, js_mode):
    mw = "const authGate = async (c, go) => { await go(); return c.json({}, 401) }\n"
    st = _states(tmp_path, {"app.ts": "import { Hono } from 'hono'\nconst app = new Hono()\n" + mw +
                            "app.use('*', authGate)\napp.get('/a', (c) => c.json({}))\n"}, hono=True)
    assert st == {"/a": "unknown"}


def test_next_error_is_not_a_pass_through(tmp_path, js_mode):
    # an error is not a pass-through, so nothing here is proven: unknown, never protected
    mw = "function requireAuth(req, res, next) { next(new Error('x')); res.status(401).end() }\n"
    assert _states(tmp_path, {"app.js": _EXP + _H + mw + "app.use(requireAuth);\napp.get('/a', h);\n"}) == {
        "/a": "unknown"}


def test_middleware_array_is_a_sequence(tmp_path, js_mode):
    r = _EXP + _H + _AF + "const cors = require('cors');\nconst { x } = require('@internal/mw');\n"
    cases = {
        "json_then_auth": {"app.js": r + "app.get('/a', [express.json(), requireAuth], h);\n"},
        "auth_then_unknown": {"app.js": r + "app.get('/a', [requireAuth, x], h);\n"},
        "cors_unknown": {"app.js": r + "app.get('/a', [cors(), x], h);\n"},
    }
    got = {n: s["/a"] for n, s in _each(tmp_path, cases).items()}
    assert got == {"json_then_auth": "protected", "auth_then_unknown": "protected", "cors_unknown": "unknown"}
    root = tmp_path / "cls"
    root.mkdir()
    project.reset_cache()
    _w(root, {"app.js": r + "app.use('/p', [express.json(), requireAuth]);\napp.use('/q', [cors(), x]);\n"})
    model = project.get_model(root)
    _, events = routes_express.discover(model)
    uses = [e for evs in events.values() for e in evs if e.kind == "use"]
    assert [auth.classify(model, u.file, u.args[0], u.fn)[0] for u in uses] == ["protective", "unknown"]


_TRY_MW = {
    "log": "function requireAuth(req, res, next) { try { log(req); next() } catch (e) { res.status(401).end() } }\n"
           "function log(r) {}\n",
    "log_awaited": "async function requireAuth(req, res, next) { try { log(req); await next() } catch (e) "
                   "{ res.status(401).end() } }\nfunction log(r) {}\n",
    "decode": "const jwt = require('jsonwebtoken');\nfunction requireAuth(req, res, next) { try { "
              "jwt.decode(req.token); next() } catch (e) { res.status(401).end() } }\n",
    "jose_unawaited": "const { jwtVerify } = require('jose');\nasync function requireAuth(req, res, next) { try { "
                      "jwtVerify(req.token, k); await next() } catch (e) { res.status(401).end() } }\n",
    "jwt_callback": "const jwt = require('jsonwebtoken');\nfunction requireAuth(req, res, next) { try { "
                    "jwt.verify(req.token, k, (e, d) => {}); next() } catch (e) { res.status(401).end() } }\n",
    "async_first_party_unawaited": "async function verifyUser(r) { throw new Error('x') }\nasync function requireAuth(req, res, next) { "
                                   "try { verifyUser(req); await next() } catch (e) { res.status(401).end() } }\n",
    "verify_after_next": "function verifyUser(r) { throw new Error('x') }\nfunction requireAuth(req, res, next) { try { "
                         "next(); verifyUser(req) } catch (e) { res.status(401).end() } }\n",
}
_TRY_OK = {
    "jwt_verify": "const jwt = require('jsonwebtoken');\nfunction requireAuth(req, res, next) { try { "
                  "jwt.verify(req.token, k); next() } catch (e) { res.status(401).end() } }\n",
    "jwt_named_import": "import { verify } from 'jsonwebtoken';\nfunction requireAuth(req, res, next) { try { "
                        "verify(req.token, k); next() } catch (e) { res.status(401).end() } }\n",
    "jose_awaited": "const { jwtVerify } = require('jose');\nasync function requireAuth(req, res, next) { try { "
                    "await jwtVerify(req.token, k); await next() } catch (e) { res.status(401).end() } }\n",
    "sync_first_party": "const jwt = require('jsonwebtoken');\nfunction verifyUser(r) { jwt.verify(r.token, k) }\nfunction requireAuth(req, res, next) { try { "
                        "verifyUser(req); next() } catch (e) { res.status(401).end() } }\n",
}


def _try_states(tmp_path, snippets):
    cases = {n: {"app.js": _EXP + _H + mw + "app.use(requireAuth);\napp.get('/a', h);\n"}
             for n, mw in snippets.items()}
    return {n: s["/a"] for n, s in _each(tmp_path, cases).items()}


def test_verify_in_try_with_deny_in_catch_still_protects(tmp_path, js_mode):
    assert _try_states(tmp_path, _TRY_OK) == {n: "protected" for n in _TRY_OK}


def test_catch_around_next_without_an_earlier_verification_does_not_protect(tmp_path, js_mode):
    got = _try_states(tmp_path, _TRY_MW)
    assert set(got) == set(_TRY_MW) and all(v in _NOT_PROTECTED for v in got.values()), got


def test_options_changed_after_creation_or_imported_are_unknown(tmp_path, js_mode):
    r = _EXP + _EJWT + _H
    cases = {
        "mutated": {"app.js": r + "const o = { secret: 's' };\no.credentialsRequired = false;\n"
                    "app.get('/a', expressjwt(o), h);\n"},
        "assign": {"app.js": r + "const o = { secret: 's' };\nObject.assign(o, { credentialsRequired: false });\n"
                   "app.get('/a', expressjwt({ ...o }), h);\n"},
        "imported": {"app.js": r + "const o = require('./opts');\napp.get('/a', expressjwt({ ...o }), h);\n",
                     "opts.js": "module.exports = { secret: 's', credentialsRequired: false };\n"},
        "computed": {"app.js": r + "app.get('/a', expressjwt({ secret: 's', ['credentialsRequired']: false }), h);\n"},
        "spread_call": {"app.js": r + "app.get('/a', expressjwt({ secret: 's', ...getOpts() }), h);\n"},
        "spread_strategy": {"app.js": _EXP + _PASSPORT + _H + "app.get('/a', passport.authenticate(...pick()), h);\n"},
    }
    for name, st in _each(tmp_path, cases).items():
        assert st == {"/a": "unknown"}, name


def test_next_in_one_branch_followed_by_a_deny_does_not_protect(tmp_path, js_mode):
    cond = "function requireAuth(req, res, next) { if (a) next(); res.status(401).end() }\n"
    split = "function requireAuth(req, res, next) { if (req.user) { next() } else { res.status(401).end() } }\n"
    early = ("function requireAuth(req, res, next) { if (req.isAuthenticated()) { return next() } "
             "if (!req.user) { return res.status(401).end() } next() }\n")
    cases = {n: {"app.js": _EXP + _H + mw + "app.use(requireAuth);\napp.get('/a', h);\n"}
             for n, mw in (("cond", cond), ("split", split), ("early", early))}
    got = {n: s["/a"] for n, s in _each(tmp_path, cases).items()}
    assert got == {"cond": "unknown", "split": "protected", "early": "protected"}


_TRY_FMT = ("async function authGate(req, res, next) {{ try {{ {x}; await next() }} "
            "catch (e) {{ res.status(401).end() }} }}\n")
_USE_GATE = "app.use(authGate);\napp.get('/a', h);\n"
_THROWING = {
    # a helper is a verification only when it really verifies (a bare `throw` proves nothing)
    "jwt_local": ("const jwt = require('jsonwebtoken');\n"
                  "async function verifyToken(r) { const t = r.t; jwt.verify(t, k) }\n"),
    "jwt_inside": "const jwt = require('jsonwebtoken');\nasync function verifyToken(r) { jwt.verify(r.t, k) }\n",
    "nested": ("const jwt = require('jsonwebtoken');\n"
               "async function verifyToken(r) { verifyIt(r) }\nfunction verifyIt(r) { verifyDeep(r) }\n"
               "function verifyDeep(r) { jwt.verify(r.t, k) }\n"),
}


def test_verification_call_must_be_able_to_fail(tmp_path, js_mode):
    bad = {
        "user_agent": ("function getUserAgent(r) { throw new Error('x') }\n", "await getUserAgent(req)"),
        "session_id": ("function getSessionId(r) { throw new Error('x') }\n", "getSessionId(req)"),
        "getUser_returns": ("function getUser(r) { return r.user }\n", "getUser(req)"),
        "awaited_never_throws": ("async function verifyToken(r) { return r.t }\n", "await verifyToken(req)"),
        "loop": ("function verifyA(r) { return verifyB(r) }\nfunction verifyB(r) { return verifyA(r) }\n",
                 "verifyA(req)"),
    }
    cases = {n: {"app.js": _EXP + _H + defs + _TRY_FMT.format(x=x) + _USE_GATE} for n, (defs, x) in bad.items()}
    got = _each(tmp_path, cases)
    assert set(got) == set(bad) and all(v["/a"] in _NOT_PROTECTED for v in got.values()), got
    good = {n: {"app.js": _EXP + _H + defs + _TRY_FMT.format(x="await verifyToken(req)") + _USE_GATE}
            for n, defs in _THROWING.items()}
    good["getUser_verifies"] = {"app.js": _EXP + _H + "const jwt = require('jsonwebtoken');\n"
                                "function getUser(r) { jwt.verify(r.token, k) }\n" +
                                _TRY_FMT.format(x="getUser(req)") + _USE_GATE}
    never = {"throws_on_missing": "function getUser(r) { if (!r.t) throw new Error('x') }\n",
             "only_throws": "function getUser(r) { throw new Error('x') }\n"}
    for n, defs in never.items():
        got = _each(tmp_path, {f"never_{n}": {"app.js": _EXP + _H + defs + _TRY_FMT.format(x="getUser(req)") + _USE_GATE}})
        assert got[f"never_{n}"]["/a"] in _NOT_PROTECTED, n
    assert _each(tmp_path, good) == {n: {"/a": "protected"} for n in good}


# -- only understood uses of `next` and understood verifications are trusted ----


_JWT = "const jwt = require('jsonwebtoken');\nconst k = 'k';\n"
_D = "res.status(401).end()"


def _mw_state(tmp_path, decl, hono=False):
    """State of GET /a behind `app.use(requireAuth)` where `decl` declares requireAuth."""
    project.reset_cache()
    _w(tmp_path, {"app.js": _EXP + _H + _JWT + decl + "\napp.use(requireAuth);\napp.get('/a', h);\n"})
    model = project.get_model(tmp_path)
    routes, events = routes_express.discover(model)
    rules_auth.check(model, routes, events)
    return {r.path: r.meta["auth"]["state"] for r in routes}["/a"]


def _fn(body, sig="req, res, next", pre=""):
    return f"{pre}function requireAuth({sig}) {{ {body} }}"


# Every other reference to `next`, anywhere, is an escape: denies alongside or after it do
# not count, and a function whose denies are all muted is `unknown`.
_ESCAPES = {
    "setImmediate": f"setImmediate(next); {_D};",
    "nextTick": f"process.nextTick(next); {_D};",
    "setTimeout": f"setTimeout(() => next(), 0); {_D};",
    "then": f"Promise.resolve().then(next); {_D};",
    "forEach": f"[1].forEach(() => next()); {_D};",
    "run": f"run(next); {_D};",
    "call": f"next.call(null); {_D};",
    "apply": f"next.apply(null, []); {_D};",
    "bind": f"next.bind(null)(); {_D};",
    "alias": f"const go = next; go(); {_D};",
    "alias_fn": f"const go = () => next(); go(); {_D};",
    "void_stmt": f"void next(); {_D};",
    "ternary_null": f"req.a ? next() : null; {_D};",
    "seq": f"next(), {_D};",
    "return_void_branch": f"if (req.a) return void next(); if (!req.user) {{ {_D}; return }} return next();",
    "after_plain_next": f"next(); if (res.x) {_D};",
}


@pytest.mark.parametrize("name", sorted(_ESCAPES))
def test_next_escapes_mute_denies_and_leave_unknown(tmp_path, js_mode, name):
    assert _mw_state(tmp_path, _fn(_ESCAPES[name])) == "unknown", name


_UNDERSTOOD = {
    "return_next_then_deny": f"if (req.user) {{ return next() }} {_D};",
    "next_else_deny": f"if (req.user) next(); else {_D};",
    "early_deny": f"if (!req.user) return {_D}; next();",
    "jwt_callback": ("if (req.token == null) return res.sendStatus(401); jwt.verify(req.token, k, "
                     "(err, user) => { if (err) return res.sendStatus(403); req.user = user; next() })"),
}


@pytest.mark.parametrize("name", sorted(_UNDERSTOOD))
def test_understood_next_forms_stay_protected(tmp_path, js_mode, name):
    assert _mw_state(tmp_path, _fn(_UNDERSTOOD[name])) == "protected", name


_TRY = "try {{ {x} }} catch (e) {{ res.status(401).end() }}"
_SWALLOWED = {
    "conditional": _TRY.format(x="if (req.x) jwt.verify(req.token, k); next()"),
    "and": _TRY.format(x="req.x && jwt.verify(req.token, k); next()"),
    "inner_try": _TRY.format(x="try { jwt.verify(req.token, k) } catch (e2) {} next()"),
    "dot_catch": _TRY.format(x="await jwt.verify(req.token, k).catch(() => {}); await next()"),
    "optional": _TRY.format(x="await req.auth?.verify(req.token); await next()"),
    "in_nested_fn": _TRY.format(x="[1].map(() => jwt.verify(req.token, k)); next()"),
}


@pytest.mark.parametrize("name", sorted(_SWALLOWED))
def test_conditional_or_swallowed_verification_does_not_protect(tmp_path, js_mode, name):
    assert _mw_state(tmp_path, _fn(_SWALLOWED[name], pre="async ")) != "protected", name


_HELPERS = {
    "throw_swallowed": "async function verifyToken(r) { try { throw new Error('x') } catch (e) {} }\n",
    "verify_swallowed": "async function verifyToken(r) { try { jwt.verify(r.t, k) } catch (e) {} }\n",
    "verify_conditional": "async function verifyToken(r) { if (r.x) jwt.verify(r.t, k) }\n",
}


@pytest.mark.parametrize("name", sorted(_HELPERS))
def test_first_party_helper_must_throw_unswallowed(tmp_path, js_mode, name):
    decl = _HELPERS[name] + _fn(_TRY.format(x="await verifyToken(req); await next()"), pre="async ")
    assert _mw_state(tmp_path, decl) != "protected", name


# An options or strategy variable is readable only with one definition and only read,
# spread or handed to a library call; anything else is weak.
_VARIABLES = {
    "reassigned_cond": "let o = { secret: 's' };\nif (process.env.X) { o = { secret: 's', credentialsRequired: false } }\n"
                       "app.get('/a', expressjwt(o), h);\n",
    "reassigned_in_fn": "let o = { secret: 's' };\nfunction relax() { o = { credentialsRequired: false } }\nrelax();\n"
                        "app.get('/a', expressjwt(o), h);\n",
    "alias": "const o = { secret: 's' };\nconst p = o;\np.credentialsRequired = false;\n"
             "app.get('/a', expressjwt(o), h);\n",
    "helper": "const o = { secret: 's' };\nfunction relax(x) { x.credentialsRequired = false }\nrelax(o);\n"
              "app.get('/a', expressjwt(o), h);\n",
    "member_write": "const o = { secret: 's' };\no.credentialsRequired = false;\napp.get('/a', expressjwt(o), h);\n",
    "delete_key": "const o = { secret: 's', credentialsRequired: true };\ndelete o.credentialsRequired;\n"
                 "app.get('/a', expressjwt(o), h);\n",
    "strategy_push": "const s = ['jwt'];\ns.push('anonymous');\napp.get('/a', passport.authenticate(s), h);\n",
    "strategy_alias": "const s = ['jwt'];\nconst t = s;\nt[0] = 'anonymous';\n"
                      "app.get('/a', passport.authenticate(s), h);\n",
}


@pytest.mark.parametrize("name", sorted(_VARIABLES))
def test_options_and_strategy_variables_must_stay_as_defined(tmp_path, js_mode, name):
    project.reset_cache()
    assert _states(tmp_path, {"app.js": _EXP + _EJWT + _PASSPORT + _H + _VARIABLES[name]}) == {
        "/a": "unknown"}, name


def test_options_variable_only_read_or_passed_to_a_library_is_readable(tmp_path, js_mode):
    src = ("const o = { secret: 's', algorithms: ['HS256'] };\nconst s = ['jwt'];\nlog(o.secret, s.length);\n"
           "app.get('/a', expressjwt({ ...o }), h);\napp.get('/b', passport.authenticate(s), h);\n")
    assert _states(tmp_path, {"app.js": _EXP + _EJWT + _PASSPORT + _H + src}) == {
        "/a": "protected", "/b": "protected"}


# -- next(<arg>), finally, switch, delegation, arguments, conditions ------------

_NXT_PRE = "const passport = require('passport');\nfunction noop() {}\n" + _JWT_STRATEGY
_DR = f"return {_D}"


def _nxt_state(tmp_path, body, sig="req, res, next", pre="", mode=""):
    return _mw_state(tmp_path, f"{_NXT_PRE}{pre}{mode}function requireAuth({sig}) {{ {body} }}")


_NXT_UNKNOWN = {
    # next(<arg>) other than an error construction or the catch parameter is an escape
    "next_arg_between_deny": f"next(undefined); {_D};",
    "loop_deny": f"for (const x of req.xs) {{ if (!x) {_DR}; }} next();",
    "switch_fall_through": f"switch (req.m) {{ case 'GET': next(); case 'POST': {_D}; }}",
    "switch_break_default": f"switch (req.m) {{ case 'GET': next(); break; default: {_D}; }}",
    "switch_deny_then_next": f"switch (req.m) {{ case 'POST': {_DR}; }} next();",
    "finally_next_after_deny": f"try {{ if (!req.user) {_DR}; }} finally {{ next(); }}",
    "finally_next_catch": (f"try {{ if (!req.user) throw new Error('x'); }} catch (e) {{ {_D}; }} "
                           f"finally {{ next(); }}"),
    "finally_next_verify": f"try {{ jwt.verify(req.token, k); }} catch (e) {{ {_DR}; }} finally {{ next(); }}",
    "arguments_call": f"arguments[2](); {_D};",
    "arguments_destructure": f"const [, , n] = arguments; n(); {_D};",
    "delegate_then_next": "passport.authenticate('jwt')(req, res, noop); next();",
    "delegate_cond": "if (req.x) { passport.authenticate('jwt')(req, res, next); } else { next(); }",
    "delegate_ternary": "req.x ? passport.authenticate('jwt')(req, res, next) : next();",
    "delegate_after_bypass": "if (req.x) return next(); passport.authenticate('jwt')(req, res, next);",
    "delegate_after_bypass_plain": "if (req.x) next(); passport.authenticate('jwt')(req, res, next);",
    "next_then_delegate": "next(); passport.authenticate('jwt')(req, res, noop);",
    "header_bypass": f"if (req.headers['x-skip']) {{ return next(); }} if (!req.user) {_DR}; next();",
    "deny_and_header": f"if (!req.user && !req.headers['x-skip']) {_DR}; next();",
    "deny_only_when_flag": f"if (req.query.strict) {{ if (!req.user) {_DR}; }} next();",
    "optional_auth": (f"const token = req.headers.authorization; if (!token) return next(); "
                      f"try {{ req.user = jwt.verify(token, k); next(); }} catch (e) {{ {_D}; }}"),
    "skip_list": f"if (req.path.startsWith('/public')) return next(); if (!req.user) {_DR}; next();",
    "partial_deny": f"if (req.path.startsWith('/admin') && !req.user) {_DR}; next();",
    "env_switch": f"if (process.env.DISABLE_AUTH) return next(); if (!req.user) {_DR}; next();",
    "method_skip": f"if (req.method === 'OPTIONS') return next(); if (!req.user) {_DR}; next();",
    "conditional_deny_only": f"if (req.query.strict) {_DR}; next();",
}


@pytest.mark.parametrize("name", sorted(_NXT_UNKNOWN))
def test_next_argument_shapes_are_unknown(tmp_path, js_mode, name):
    body = _NXT_UNKNOWN[name]
    sig = "req, res" if name.startswith("arguments") else "req, res, next"
    assert _nxt_state(tmp_path, body, sig) == "unknown", name


_NXT_NOT_PROTECTED = {
    "next_undefined": "next(undefined)",
    "next_null": "next(null)",
    "next_spread": "next(...[])",
    "next_verify_result": "return next(jwt.verify(req.token, k))",
    "next_variable": "const e = req.err; next(e)",
    "finally_deny": f"try {{ next(); }} finally {{ {_D}; }}",
    "factory_not_called": "passport.authenticate('jwt'); next();",
    "factory_assigned": "const a = passport.authenticate('jwt'); next();",
}


@pytest.mark.parametrize("name", sorted(_NXT_NOT_PROTECTED))
def test_next_argument_shapes_are_not_protected(tmp_path, js_mode, name):
    assert _nxt_state(tmp_path, _NXT_NOT_PROTECTED[name]) in _NOT_PROTECTED, name


def test_rest_and_destructured_next_position_are_unknown(tmp_path, js_mode):
    cases = {
        "rest": ("req, ...rest", f"const n = rest[0]; n(); {_D};"),
        "destructured": ("req, res, { a }", f"if (!req.user) {_DR}; a();"),
    }
    for name, (sig, body) in cases.items():
        assert _nxt_state(tmp_path / name, body, sig) == "unknown", name


def test_next_with_an_error_construction_still_denies(tmp_path, js_mode):
    cases = {
        "new_error": "if (!req.user) return next(new Error('x')); next();",
        "named_error": "if (!req.user) return next(new HttpError(401)); next();",
        "error_call": "if (!req.user) return next(createError(401)); next();",
        "http_errors": "if (!req.user) return next(httpErrors.Unauthorized()); next();",
    }
    pre = "const createError = require('http-errors');\nconst httpErrors = require('http-errors');\n"  # only http-errors counts
    for name, body in cases.items():
        assert _nxt_state(tmp_path / name, body, pre=pre) == "protected", name
    passed_on = "try { jwt.verify(req.token, k); next(); } catch (e) { next(e); }"
    assert _nxt_state(tmp_path / "catch_param", passed_on, pre=pre) == "unknown"


_NXT_PROTECTED = {
    "is_authenticated": "if (req.isAuthenticated()) return next(); res.redirect('/login');",
    "no_user": f"if (!req.user) {_DR}; next();",
    "token_try": (f"const token = req.headers.authorization; if (!token) {_DR}; "
                  f"try {{ jwt.verify(token, k); next(); }} catch (e) {{ return res.status(403).end(); }}"),
    "bearer": (f"const header = req.headers.authorization; "
               f"if (!header || !header.startsWith('Bearer ')) {_DR}; "
               f"jwt.verify(header.slice(7), k); next();"),
    "admin_role": f"if (req.user && req.user.role === 'admin') return next(); {_DR}",
    "role_not_admin": f"if (req.user.role !== 'admin') {_DR}; next();",
    "api_key": f"const apiKey = req.headers['x-api-key']; if (apiKey !== process.env.API_KEY) {_DR}; next();",
    "session": f"if (!req.session || !req.session.userId) {_DR}; next();",
    "jwt_callback": ("const token = req.headers.authorization; if (token == null) return res.sendStatus(401); "
                     "jwt.verify(token, k, (err, user) => { if (err) return res.sendStatus(403); "
                     "req.user = user; next() })"),
    "passport_alone": "passport.authenticate('jwt', { session: false })(req, res, next);",
    "passport_returned": "return passport.authenticate('jwt', { session: false })(req, res, next);",
    "deny_else": f"if (req.user) {{ return next(); }} else {{ {_D}; }}",
}


@pytest.mark.parametrize("name", sorted(_NXT_PROTECTED))
def test_understood_shapes_stay_protected(tmp_path, js_mode, name):
    assert _nxt_state(tmp_path, _NXT_PROTECTED[name]) == "protected", name


def test_hono_payload_check_stays_protected(tmp_path, js_mode):
    mw = ("const authJwt = async (c, next) => { const p = c.get('jwtPayload'); "
          "if (!p) return c.json({}, 401); await next() }\n")
    st = _states(tmp_path, {"app.ts": "import { Hono } from 'hono'\nconst app = new Hono()\n" + mw +
                            "app.use('*', authJwt)\napp.get('/a', (c) => c.json({}))\n"}, hono=True)
    assert st == {"/a": "protected"}


# ---------------------------------------------------------------------------------------------
# Protective only when every reference to `next` is reached with proof (flow.py).
# Tables run as one project per frontend: one file per case, one route `/a` per file.
# ---------------------------------------------------------------------------------------------

import js_auth_cases as _cases  # noqa: E402

_SHARED: dict = {}
_NOT_PROTECTED_SET = {"unknown", "unprotected"}


def _shared(js_mode, factory, name, files, hono=False):
    """{file: {path: (state, reasons)}} for a project built once per table and frontend."""
    key = (js_mode, name, _SWITCH[0])
    if key not in _SHARED:
        root = factory.mktemp(f"auth_{name}_{js_mode}")
        _w(root, files)
        model = project.get_model(root)
        routes, events = (routes_hono if hono else routes_express).discover(model)
        out: dict = {}
        for r in routes:
            st = auth.resolve(model, r, events)
            out.setdefault(r.file, {})[r.path] = (st.state, st.reasons, getattr(st, "default", None))
        _SHARED[key] = out
        _PAIRS.clear()  # the other cases of the table are checked by their own tests
    return _SHARED[key]


def _case_files(pre, post, bodies, hono=False):
    ext = "ts" if hono else "js"
    files = {f"f{i}.{ext}": pre + src + post for i, src in enumerate(bodies.values())}
    files["config.js"] = "module.exports = {};\n"
    files["user.js"] = "module.exports = {};\n"  # a require of a missing file hides passport registrations
    return files, {n: f"f{i}.{ext}" for i, n in enumerate(bodies)}


def _state_of(js_mode, factory, table, pre, post, bodies, name, hono=False):
    files, names = _case_files(pre, post, bodies, hono)
    got = _shared(js_mode, factory, table, files, hono)
    state, reasons, default = got[names[name]]["/a"]
    if _SWITCH[0] and state == "protected":
        assert default != "protected", f"{name}: protected with the {_SWITCH[0]} switch off"
    return state, reasons


_ADVERSARIAL = {n: s for n, s in _cases.CASES.items() if n not in _cases.IDEAL}
# A shape that writes request state would poison it for every other case in the same project, so
# those run alone; the rest share one project.
_WRITES = re.compile(r"\b(req|res|c|ctx)(\.\w+|\[[^\]]+\])+\s*=[^=]|Object\.\w+\(|\.set\(")
_ISOLATED = {n for n, s in _ADVERSARIAL.items() if _WRITES.search(s)}
_SHARED_ADVERSARIAL = {n: s for n, s in _ADVERSARIAL.items() if n not in _ISOLATED}

# Adversarial shapes that are protected by design: the rule that makes them so -> cases
_BY_DESIGN_GROUPS = {
    "Invariant + Proof 1/2: a guard on server-set state (`req.user`, `req.user.x`, ...) dominates every next(); "
    "what else happens (any deny form, a bare return, a hang, next(<error>)) does not matter": [
        "c2_deny_no_return_else_next", "c2_next_err_nonauth_new", "c2_next_new_nonerror",
        "c2_next_str_arg", "c2_pass_in_and", "c2_pass_in_ternary_stmt", "c2_path_exempt_return_noop",
        "c2_perm_bool_flag", "c2_user_anonymous_eq", "c3_comma_deny", "c3_deny_after_next_stmt_in_if", "c3_deny_and_session",
        "c3_deny_block_return_late", "c3_deny_flag_then_next_after_async", "c3_deny_neg_eq_null",
        "c3_deny_neq_str_term", "c3_deny_next_err_then_next_ret", "c3_deny_noreturn_after_if",
        "c3_deny_or_expired", "c3_deny_redirect_login_rel", "c3_deny_redirect_other",
        "c3_deny_send_only_no_status", "c3_deny_statuscode", "c3_deny_throw_plain", "c3_deny_throw_plain_async",
        "c3_next_in_promise_then", "c3_next_twice", "c3_pass_in_and_right", "c3_try_next_swallow_catch_next",
        "c3_void_deny", "c4_arrow_const", "c4_arrow_const_async", "c4_arrow_expr_and", "c4_arrow_expr_ternary",
        "c4_logical_and_deny_return", "c4_status_only_is_no_response", "c4_status_then_nothing_return",
        "c2_wrap_factory",
        # `req.user = null` is a trusted write, so a guard on req.user stays proven
        "c2_opt_catch_then_deny",
    ],
    "Delegation: next handed to a protective middleware (table factory without a weakness, or a first-party "
    "function that is itself protective) invoked with the request": [
        "c2_wrap_deleg_await", "c2_wrap_deleg_in_timeout", "c2_wrap_firstparty", "c2_wrap_logger_inner",
        "c3_deleg_conditional", "c3_deleg_failWithError",
        # not here: c3_deleg_jwt_opt_cfg (unreadable options), c3_deleg_failureRedirect ('local': verify callback)
    ],
    "Delegation: a function literal passed as the last argument, with `err` falsy proving it": [
        "c2_opt_passport_cb_err_next"],
    "Proof 1+2: server-set `req.session.loggedIn` strictly equal to `true` is truthy": [
        "c3_eq_true_pass", "c3_neq_true_term"],
    "Proof 2, secret comparison with process.env.API_KEY (also through a single-definition local)": [
        "c3_token_eq_pass_env", "c3_token_neq_env_alias"],
    "Proof 3: a first-party helper whose every completion is proven (jwt.verify)": ["c4_fp_verify_real"],
    "Proof 1: `c.get('user')` / `ctx.state.user` in a context-style function": [
        "c4_hono_cond_user", "c4_koa_ctx_state"],
}
_BY_DESIGN = {n: why for why, names in _BY_DESIGN_GROUPS.items() for n in names}


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL))
def test_adversarial_shapes_are_not_protected(js_mode, tmp_path_factory, name):
    if name in _ISOLATED:
        state, reasons = _state_of(js_mode, tmp_path_factory, f"review_{name}", _cases.PRE, _cases.POST,
                                   {name: _ADVERSARIAL[name]}, name)
    else:
        state, reasons = _state_of(js_mode, tmp_path_factory, "review", _cases.PRE, _cases.POST,
                                   _SHARED_ADVERSARIAL, name)
    if name in _BY_DESIGN:
        assert state == "protected", name
    else:
        assert state in _NOT_PROTECTED_SET, f"{name}: {state} {reasons}"


_PRE3 = _cases.PRE + "const crypto = require('crypto');\n"
_NAMED = "function requireAuth(req, res, next) {\n%s\n}\napp.use(requireAuth); app.get('/a', h);\n"
_ANON = "app.use((req, res, next) => {\n%s\n});\napp.get('/a', h);\n"
_DENY = "res.status(401).end()"

_MUST = {
    "user": f"if (!req.user) return {_DENY}; next();",
    "user_braces": f"if (!req.user) {{ {_DENY}; return; }} next();",
    "user_else": f"if (!req.user) {{ {_DENY}; }} else {{ next(); }}",
    "is_authenticated": "if (req.isAuthenticated()) return next(); res.redirect('/login');",
    "ternary": "return req.user ? next() : res.sendStatus(401);",
    "ternary_statement": "req.user ? next() : res.sendStatus(401);",
    "role_positive": "if (req.user && req.user.role === 'admin') return next(); return res.sendStatus(403);",
    "role_negative": "if (!req.user || req.user.role !== 'admin') return res.sendStatus(403); next();",
    "role_only": "if (req.user.role !== 'admin') return res.sendStatus(403); next();",
    "session": f"if (!req.session || !req.session.userId) return {_DENY}; next();",
    "api_key": f"if (req.headers['x-api-key'] !== process.env.API_KEY) return {_DENY}; next();",
    "api_key_local": f"const key = req.headers['x-api-key']; if (key !== process.env.API_KEY) return {_DENY}; next();",
    "try_next_inside": ("const token = req.headers.authorization; "
                        "try { req.user = jwt.verify(token, k); next(); } catch (e) { res.status(401).end(); }"),
    "try_return_in_catch": ("const token = req.headers.authorization; "
                            f"try {{ req.user = jwt.verify(token, k); }} catch (e) {{ return {_DENY}; }} next();"),
    "try_missing_token_first": ("const token = req.headers.authorization; "
                                f"if (!token) return {_DENY}; try {{ req.user = jwt.verify(token, k); }} "
                                f"catch (e) {{ return {_DENY}; }} next();"),
    "callback": ("jwt.verify(req.headers.authorization, k, (err, user) => "
                 "{ if (err) return res.sendStatus(403); req.user = user; next(); });"),
    "passport": "passport.authenticate('jwt', { session: false })(req, res, next);",
    "passport_return": "return passport.authenticate('jwt', { session: false })(req, res, next);",
    "passport_callback": ("passport.authenticate('jwt', { session: false })(req, res, "
                          f"(err) => {{ if (err) return {_DENY}; next(); }});"),
}
_MUST_PRE = {
    "helper_term": ("function readUser(t) { try { return jwt.verify(t, k) } catch (e) { return null } }\n",
                    f"const u = readUser(req.headers.authorization); if (!u) return {_DENY}; next();"),
    "helper_verification": ("function verifyReq(r) { jwt.verify(r.headers.authorization, k) }\n",
                            "verifyReq(req); next();"),
}


def _must_bodies():
    out = {}
    for n, b in _MUST.items():
        out[f"named_{n}"] = _NAMED % b
        out[f"anon_{n}"] = _ANON % b
    for n, (pre, b) in _MUST_PRE.items():
        out[f"named_{n}"] = pre + _NAMED % b
        out[f"anon_{n}"] = pre + _ANON % b
    return out


_MUST_BODIES = _must_bodies()


@pytest.mark.parametrize("name", sorted(_MUST_BODIES))
def test_provable_guards_are_protected(js_mode, tmp_path_factory, name):
    state, reasons = _state_of(js_mode, tmp_path_factory, "must", _PRE3, "", _MUST_BODIES, name)
    assert state == "protected", f"{name}: {state} {reasons}"


_HONO3 = ("import { Hono } from 'hono'\nimport { jwtVerify } from 'jose'\nconst k = 'k'\nconst app = new Hono()\n")
_HONO_MUST = {
    "verify_no_try": ("app.use('*', async (c, next) => { const token = c.req.header('Authorization'); "
                      "await jwtVerify(token, k); await next() })\napp.get('/a', (c) => c.json({}))\n"),
    "payload": ("app.use('*', async (c, next) => { const p = c.get('jwtPayload'); "
                "if (!p) return c.json({}, 401); await next() })\napp.get('/a', (c) => c.json({}))\n"),
    "user_ternary": ("app.use('*', async (c, next) => c.get('user') ? next() : c.json({}, 401))\n"
                     "app.get('/a', (c) => c.json({}))\n"),
}


@pytest.mark.parametrize("name", sorted(_HONO_MUST))
def test_provable_hono_guards_are_protected(js_mode, tmp_path_factory, name):
    state, reasons = _state_of(js_mode, tmp_path_factory, "hono_must", _HONO3, "", _HONO_MUST, name, hono=True)
    assert state == "protected", f"{name}: {state} {reasons}"


_ADV = {
    "helper_returns_error_object": (
        "function lookup(t) { try { return jwt.verify(t, k) } catch (e) { return { error: e } } }\n"
        f"function requireAuth(req, res, next) {{ const u = lookup(req.headers.authorization); if (!u) return {_DENY}; next(); }}"),
    "helper_returns_true": (
        f"function ok() {{ return true }}\nfunction requireAuth(req, res, next) {{ if (!ok()) return {_DENY}; next(); }}"),
    "helper_verifies_a_constant": (
        "function v() { jwt.verify('a.b.c', k) }\nfunction requireAuth(req, res, next) { v(); next(); }"),
    "helper_swallows": (
        "function v(req) { try { jwt.verify(req.headers.authorization, k) } catch (e) { } }\n"
        "function requireAuth(req, res, next) { v(req); next(); }"),
    "helper_returns_false_on_failure": (
        "function v(req) { try { jwt.verify(req.headers.authorization, k); return true } catch (e) { return false } }\n"
        "function requireAuth(req, res, next) { v(req); next(); }"),
    "helper_decodes_only": (
        "function v(req) { return jwt.decode(req.headers.authorization) }\n"
        f"function requireAuth(req, res, next) {{ if (!v(req)) return {_DENY}; next(); }}"),
    "verifier_constant_token": "function requireAuth(req, res, next) { jwt.verify('a.b.c', k); next(); }",
    "verifier_constant_local": "function requireAuth(req, res, next) { const t = 'a.b.c'; jwt.verify(t, k); next(); }",
    "verifier_constant_in_fallback": (
        "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization || 'a.b.c', k); next(); }"),
    "verifier_key_from_request": (
        "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, req.headers['x-key']); next(); }"),
    "verifier_alg_none": (
        "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, { algorithms: ['none'] }); next(); }"),
    "verifier_ignores_expiry": (
        "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, { ignoreExpiration: true }); next(); }"),
    "verifier_not_awaited": (
        "async function requireAuth(req, res, next) { jwtVerify(req.headers.authorization, k); next(); }"),
    "verifier_callback_ignored": (
        "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, (err) => {}); next(); }"),
    "verifier_in_condition_only": (
        "function requireAuth(req, res, next) { if (req.query.debug !== '1') jwt.verify(req.headers.authorization, k); next(); }"),
    "catch_falls_through": (
        "function requireAuth(req, res, next) { try { jwt.verify(req.headers.authorization, k) } catch (e) { console.log(e) } next(); }"),
    "catch_denies_without_return": (
        f"function requireAuth(req, res, next) {{ try {{ jwt.verify(req.headers.authorization, k) }} catch (e) {{ {_DENY} }} next(); }}"),
    "catch_passes": (
        "function requireAuth(req, res, next) { try { jwt.verify(req.headers.authorization, k); next(); } catch (e) { next(); } }"),
    "finally_passes": (
        "function requireAuth(req, res, next) { try { jwt.verify(req.headers.authorization, k) } finally { next() } }"),
    "finally_denies_too_late": (
        f"function requireAuth(req, res, next) {{ try {{ next() }} finally {{ if (!req.user) {_DENY} }} }}"),
    "shadowed_next_block": (
        "function requireAuth(req, res, next) {\n{ const next = () => {}; next(); }\nnext();\n}"),
    "shadowed_req_block": (
        f"function requireAuth(req, res, next) {{\n{{ const req = {{ user: 1 }}; if (!req.user) return {_DENY}; }}\nnext();\n}}"),
    "shadowed_req_callback": (
        "function requireAuth(req, res, next) { [{}].forEach((req) => { if (req.user) next(); }); }"),
    "local_written_after_definition": (
        f"function requireAuth(req, res, next) {{ let u = req.user; u = {{ id: 1 }}; if (!u) return {_DENY}; next(); }}"),
    "local_written_in_closure": (
        f"function requireAuth(req, res, next) {{ let u = req.user; const f = () => {{ u = 1 }}; f(); if (!u) return {_DENY}; next(); }}"),
    "local_defaulted": (
        f"function requireAuth(req, res, next) {{ const u = req.user || {{}}; if (!u) return {_DENY}; next(); }}"),
    "callback_created_before_the_check": (
        f"function requireAuth(req, res, next) {{ const cb = () => next(); if (!req.user) return {_DENY}; cb(); }}"),
    "function_declared_after_the_check": (
        f"function requireAuth(req, res, next) {{ go(); if (!req.user) return {_DENY}; function go() {{ next() }} }}"),
    "loop_appears_to_prove": (
        f"function requireAuth(req, res, next) {{ for (const x of req.xs) {{ if (!req.user) return {_DENY}; }} next(); }}"),
    "switch_appears_to_prove": (
        f"function requireAuth(req, res, next) {{ switch (req.method) {{ case 'POST': if (!req.user) return {_DENY}; break; default: break; }} next(); }}"),
    "switch_fallthrough": (
        f"function requireAuth(req, res, next) {{ switch (req.method) {{ case 'POST': if (!req.user) return {_DENY}; case 'GET': next(); }} }}"),
    "label_break_skips_the_check": (
        f"function requireAuth(req, res, next) {{\na: {{ if (req.query.x) break a; if (!req.user) return {_DENY}; }}\nnext();\n}}"),
    "header_present": f"function requireAuth(req, res, next) {{ if (!req.headers.authorization) return {_DENY}; next(); }}",
    "cookie_present": f"function requireAuth(req, res, next) {{ if (!req.cookies.session) return {_DENY}; next(); }}",
    "session_object": f"function requireAuth(req, res, next) {{ if (!req.session) return {_DENY}; next(); }}",
    "is_authenticated_not_called": f"function requireAuth(req, res, next) {{ if (!req.isAuthenticated) return {_DENY}; next(); }}",
    "lookup_is_not_a_term": (
        f"async function requireAuth(req, res, next) {{ const u = await User.findById(req.session.sid); if (!u) return {_DENY}; next(); }}"),
    "secret_literal": f"function requireAuth(req, res, next) {{ if (req.headers['x-api-key'] !== 'letmein') return {_DENY}; next(); }}",
    "secret_from_config": f"function requireAuth(req, res, next) {{ if (req.headers['x-api-key'] !== config.key) return {_DENY}; next(); }}",
    "secret_both_request": f"function requireAuth(req, res, next) {{ if (req.headers.a !== req.headers.b) return {_DENY}; next(); }}",
    "secret_public_header": "function requireAuth(req, res, next) { if (req.headers['x-forwarded-proto'] === 'https') return next(); res.status(401).end(); }",
    "path_bypass": f"function requireAuth(req, res, next) {{ if (req.path === '/login') return next(); if (!req.user) return {_DENY}; next(); }}",
    "next_before_check": f"function requireAuth(req, res, next) {{ next(); if (!req.user) {_DENY}; }}",
    "ternary_backwards": "function requireAuth(req, res, next) { return req.user ? res.sendStatus(401) : next(); }",
    "or_bypass": f"function requireAuth(req, res, next) {{ if (req.user || req.query.debug) return next(); {_DENY}; }}",
    "next_route": f"function requireAuth(req, res, next) {{ if (!req.user) return next('route'); next(); }}",
    "assigned_user": f"function requireAuth(req, res, next) {{ req.user = {{ id: 1 }}; if (!req.user) return {_DENY}; next(); }}",
    "assigned_guest_default": (
        f"function requireAuth(req, res, next) {{ req.user = req.user || {{ role: 'guest' }}; if (!req.user) return {_DENY}; next(); }}"),
    "assigned_through_alias": (
        f"function requireAuth(req, res, next) {{ const r = req; r.user = {{ id: 1 }}; if (!req.user) return {_DENY}; next(); }}"),
    "arguments_alias": (
        f"function requireAuth(req, res, next) {{ if (!req.user) return {_DENY}; arguments[2](); }}"),
    "bound_next_before_check": (
        f"function requireAuth(req, res, next) {{ const n = next.bind(null); if (!req.user) return {_DENY}; n(); }}"),
    "delegation_with_other_request": "function requireAuth(req, res, next) { passport.authenticate('jwt')({}, res, next); }",
    "delegation_callback_ignores_error": (
        "function requireAuth(req, res, next) { passport.authenticate('jwt', { session: false })(req, res, () => next()); }"),
    "delegation_then_next": (
        "function requireAuth(req, res, next) { passport.authenticate('jwt', { session: false })(req, res, next); next(); }"),
    "delegation_anonymous": "function requireAuth(req, res, next) { passport.authenticate(['jwt', 'anonymous'])(req, res, next); }",
    "term_on_other_function_parameter": (
        f"function requireAuth(req, res, next) {{ const check = (req) => req.user; if (!check({{ user: 1 }})) return {_DENY}; next(); }}"),
    "destructured_request": (
        f"function requireAuth({{ user }}, res, next) {{ if (!user) return {_DENY}; next(); }}"),
    "switch_true": (
        "function requireAuth(req, res, next) { switch (true) { case !!req.user: next(); break; default: res.status(401).end(); } }"),
    "sequence_guard": (
        f"function requireAuth(req, res, next) {{ (req.user || {_DENY}, next()); }}"),
    "promise_then_next": (
        "async function requireAuth(req, res, next) { await Promise.all([jwtVerify(req.headers.authorization, k)]).then(() => next()); }"),
    "then_chain": (
        f"function requireAuth(req, res, next) {{ jwtVerify(req.headers.authorization, k).then(() => next()).catch(() => {_DENY}); }}"),
    "closure_called_before_check": (
        f"function requireAuth(req, res, next) {{ const go = () => next(); if (req.query.x) go(); if (!req.user) return {_DENY}; next(); }}"),
    "default_param_pass": (
        f"function requireAuth(req, res, next) {{ const f = (n = next) => n(); f(); if (!req.user) return {_DENY}; }}"),
    "labelled_continue": (
        f"function requireAuth(req, res, next) {{\nfor (const x of req.xs) {{\n a: {{ if (x) continue a; if (!req.user) return {_DENY}; }}\n next();\n}}\n}}"),
    "class_method_passes": (
        f"function requireAuth(req, res, next) {{ class X {{ go() {{ next() }} }} if (!req.user) return {_DENY}; }}"),
}
_ADV_BODIES = {n: s + "\napp.use(requireAuth); app.get('/a', h);\n" for n, s in _ADV.items()}


@pytest.mark.parametrize("name", sorted(_ADV_BODIES))
def test_adversarial_guards_are_not_protected(js_mode, tmp_path_factory, name):
    if _WRITES.search(_ADV_BODIES[name]):  # it writes request state: run it alone (see _ISOLATED)
        state, reasons = _state_of(js_mode, tmp_path_factory, f"adv_{name}", _PRE3, "", {name: _ADV_BODIES[name]}, name)
    else:
        shared = {n: b for n, b in _ADV_BODIES.items() if not _WRITES.search(b)}
        state, reasons = _state_of(js_mode, tmp_path_factory, "adv", _PRE3, "", shared, name)
    assert state in _NOT_PROTECTED_SET, f"{name}: {state} {reasons}"


def test_there_are_at_least_thirty_adversarial_cases():
    assert len(_ADV) >= 30


_HONO_ADV = {
    "other_key": ("app.use('*', async (c, next) => { if (!c.get('theme')) return c.json({}, 401); await next() })\n"
                  "app.get('/a', (c) => c.json({}))\n"),
    "header_present": ("app.use('*', async (c, next) => { if (!c.req.header('Authorization')) return c.json({}, 401); await next() })\n"
                       "app.get('/a', (c) => c.json({}))\n"),
    "verify_not_awaited": ("app.use('*', async (c, next) => { jwtVerify(c.req.header('Authorization'), k); await next() })\n"
                           "app.get('/a', (c) => c.json({}))\n"),
    "verify_constant_token": ("app.use('*', async (c, next) => { await jwtVerify('a.b.c', k); await next() })\n"
                              "app.get('/a', (c) => c.json({}))\n"),
    "next_then_deny": ("app.use('*', async (c, next) => { await next(); if (!c.get('user')) return c.json({}, 401) })\n"
                       "app.get('/a', (c) => c.json({}))\n"),
    "catch_swallows": ("app.use('*', async (c, next) => { try { await jwtVerify(c.req.header('Authorization'), k) } catch (e) { } await next() })\n"
                       "app.get('/a', (c) => c.json({}))\n"),
}


@pytest.mark.parametrize("name", sorted(_HONO_ADV))
def test_adversarial_hono_guards_are_not_protected(js_mode, tmp_path_factory, name):
    state, reasons = _state_of(js_mode, tmp_path_factory, "hono_adv", _HONO3, "", _HONO_ADV, name, hono=True)
    assert state in _NOT_PROTECTED_SET, f"{name}: {state} {reasons}"


_GUARD_APP = ("const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
              "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n"
              "app.use(requireAuth);\napp.get('/a', h);\n")
_POISON_FILES = {
    "decode": "app.use((req, res, next) => { req.user = JSON.parse(atob(req.headers.authorization.split('.')[1])); next(); });\n",
    "header": "app.use((req, res, next) => { req.user = req.headers['x-user']; next(); });\n",
    "assign": "app.use((req, res, next) => { Object.assign(req, { user: req.body.user }); next(); });\n",
    "guest_default": "app.use((req, res, next) => { req.user = req.user || { role: 'guest' }; next(); });\n",
    "guest_object": "app.use((req, res, next) => { req.user = {}; next(); });\n",
}


@pytest.mark.parametrize("key", sorted(_POISON_FILES))
def test_state_filled_from_request_data_in_another_file_is_not_proof(tmp_path, js_mode, key):
    files = {"app.js": _GUARD_APP + "require('./session');\n",
             "session.js": "const express = require('express');\nconst app = express();\n" + _POISON_FILES[key]}
    assert _states(tmp_path, files)["/a"] in _NOT_PROTECTED_SET


def test_state_filled_in_a_test_file_is_not_ignored(tmp_path, js_mode):
    files = {"app.js": _GUARD_APP,
             "session.test.js": "const express = require('express');\nconst app = express();\n" + _POISON_FILES["decode"]}
    assert _states(tmp_path, files) == {"/a": "unknown"}


def test_context_state_filled_from_request_data_is_not_proof(tmp_path, js_mode):
    app = ("import { Hono } from 'hono'\nconst app = new Hono()\n"
           "app.use('*', async (c, next) => { if (!c.get('user')) return c.json({}, 401); await next() })\n"
           "app.get('/a', (c) => c.json({}))\n")
    other = "export const fill = async (c, next) => { c.set('user', JSON.parse(c.req.header('x-user'))); await next() }\n"
    assert _states(tmp_path / "poisoned", {"app.ts": app, "fill.ts": other}, hono=True)["/a"] in _NOT_PROTECTED_SET
    assert _states(tmp_path / "clean", {"app.ts": app, "fill.ts": other.replace("'user'", "'theme'")},
                   hono=True) == {"/a": "protected"}


def test_protective_reason_names_the_proof(tmp_path, js_mode):
    src = _EXP + _H + ("function requireAuth(req, res, next) {\n  if (!req.user) return res.status(401).end();\n"
                       "  next();\n}\napp.use(requireAuth);\napp.get('/a', h);\n")
    auths, _, _ = _run(tmp_path, {"app.js": src})
    text = " ".join(auths["/a"]["reasons"])
    assert auths["/a"]["state"] == "protected" and "req.user" in text and "line" in text


def test_unknown_reason_names_the_pass_through_and_line(tmp_path, js_mode):
    src = _EXP + _H + ("function requireAuth(req, res, next) {\n  if (!req.user) res.status(401).end();\n"
                       "  next();\n}\napp.use(requireAuth);\napp.get('/a', h);\n")
    auths, _, _ = _run(tmp_path, {"app.js": src})
    text = " ".join(auths["/a"]["reasons"])
    assert auths["/a"]["state"] == "unknown"
    assert "next() at line 6 can be reached without proof of authentication" in text, text


def test_names_are_not_evidence(tmp_path, js_mode):
    src = _EXP + _H + ("function isAuthRoute(req) { return req.path === '/login'; }\n"
                       "function requireAuth(req, res, next) {\n  if (isAuthRoute(req)) return next();\n"
                       "  if (!req.user) return res.status(401).end();\n  next();\n}\n"
                       "app.use(requireAuth);\napp.get('/a', h);\n")
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unknown"}


# -- shapes whose expected state changed ----

_CHANGED_NOW_PROTECTED = {
    # the pass-through is reached only when the request is proven, whatever else happens afterwards
    "and": f"req.user && next(); {_D};",
    "or": f"!req.user || next(); {_D};",
    "ternary_deny": f"req.user ? next() : {_D};",
    "verify_then_loop": f"try {{ jwt.verify(req.token, k); for (const x of [1]) next(); }} catch (e) {{ {_D} }}",
    "verify_then_if_next": f"try {{ jwt.verify(req.token, k); if (req.x) next(); }} catch (e) {{ {_D} }}",
    "finally_deny_after_verify": f"try {{ jwt.verify(req.token, k); next(); }} finally {{ {_D}; }}",
}
_CHANGED_NOW_UNKNOWN = {
    # header presence is not proof; a deny without `return` still reaches next()
    "header_present": f"const header = req.headers.authorization; if (!header) {_DR}; next();",
    "and_deny_falls_through": f"!req.user && {_D}; next();",
    "or_deny_falls_through": f"req.user || {_D}; next();",
}


@pytest.mark.parametrize("name", sorted(_CHANGED_NOW_PROTECTED))
def test_pass_through_proven_by_the_path_is_protected(tmp_path, js_mode, name):
    assert _nxt_state(tmp_path, _CHANGED_NOW_PROTECTED[name]) == "protected", name


@pytest.mark.parametrize("name", sorted(_CHANGED_NOW_UNKNOWN))
def test_unproven_pass_through_is_unknown(tmp_path, js_mode, name):
    assert _nxt_state(tmp_path, _CHANGED_NOW_UNKNOWN[name]) == "unknown", name


# =============================================================================================
# Proof sources.
# Every case that registers a strategy or writes request state runs in a project of its own: the
# guard and the write share the project. `_src` returns (state, reasons) of the route `/a`.
# =============================================================================================

def _src(js_mode, factory, name, files, hono=False):
    root = factory.mktemp(f"r4_{name}"[:60] + f"_{js_mode}")
    _w(root, files)
    model = project.get_model(root)
    routes, events = (routes_hono if hono else routes_express).discover(model)
    st = {r.path: auth.resolve(model, r, events) for r in routes}["/a"]
    return st.state, st.reasons


_SRC_HEAD = ("const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
            "const jwt = require('jsonwebtoken');\nconst k = 'k';\n")
_SRC_GUARDS = {
    "user": "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n",
    "session": ("function requireAuth(req, res, next) { if (!req.session || !req.session.userId) "
                "return res.status(401).end(); next(); }\n"),
    "locals": "function requireAuth(req, res, next) { if (!res.locals.user) return res.status(401).end(); next(); }\n",
    "auth_sub": "function requireAuth(req, res, next) { if (!req.auth || !req.auth.sub) return res.status(401).end(); next(); }\n",
    "is_auth": "function requireAuth(req, res, next) { if (!req.isAuthenticated()) return res.status(401).end(); next(); }\n",
}
_SRC_USE = "app.use(requireAuth);\napp.get('/a', h);\nrequire('./other');\n"
_SRC_LOGIN_PRE = ("const bcrypt = require('bcrypt');\nconst argon2 = require('argon2');\n"
                 "const User = require('./user');\n")
_SRC_OTHER_PRE = "const jwt = require('jsonwebtoken');\nconst k = 'k';\n" + _SRC_LOGIN_PRE


def _src_guard_project(guard, other, extra=None):
    files = {"app.js": _SRC_HEAD + _SRC_GUARDS[guard] + _SRC_USE, "other.js": _SRC_OTHER_PRE + other,
             "user.js": "module.exports = {};\n"}
    files.update(extra or {})
    return files


# -- server-set state is trusted only if every write to it is trusted -----------------

# (guard, other.js, extra files): the guard is `protected` only because every write is trusted
_SRC_TRUSTED = {
    "passport_no_write": ("user", "module.exports = 1;\n", None),
    "verified_assign": ("user", "module.exports = (req, res, next) => { const token = req.headers.authorization; "
                                "try { req.user = jwt.verify(token, k); next(); } catch (e) { res.status(401).end(); } };\n", None),
    "verified_then_lookup": ("user", "module.exports = async (req, res, next) => { const decoded = jwt.verify(req.headers.authorization, k); "
                                     "req.user = await User.findById(decoded.id); next(); };\n", None),
    "verify_callback": ("user", "module.exports = (req, res, next) => { jwt.verify(req.headers.authorization, k, (err, user) => "
                               "{ if (err) return res.sendStatus(403); req.user = user; next(); }); };\n", None),
    "verify_callback_if_err_return": ("user", "module.exports = (req, res, next) => { jwt.verify(req.headers.authorization, k, (err, u) => "
                                              "{ if (err) { return res.sendStatus(403); } req.user = { id: u.id }; next(); }); };\n", None),
    "logout_null": ("session", "module.exports = (req, res) => { req.session.userId = null; res.end(); };\n", None),
    "logout_delete": ("session", "module.exports = (req, res) => { delete req.session.userId; res.end(); };\n", None),
    "logout_false_undefined": ("user", "module.exports = (req, res) => { req.user = undefined; req.session.user = false; res.end(); };\n", None),
    "value_is_term": ("session", "module.exports = (req, res, next) => { if (req.user) { req.session.userId = req.user.id; } next(); };\n", None),
    "value_is_term_unguarded": ("session", "module.exports = (req, res, next) => { req.session.userId = req.user.id; next(); };\n", None),
    "write_when_proven": ("user", "module.exports = async (req, res, next) => { if (req.session.userId) { req.user = await User.findById(req.session.userId); } next(); };\n", None),
    "other_name": ("user", "module.exports = (req, res, next) => { req.profile = JSON.parse(req.headers.x); res.locals.theme = req.query.t; next(); };\n", None),
    "below_the_state": ("user", "module.exports = (req, res, next) => { req.user.role = req.body.role; next(); };\n", None),
    "plain_local_object": ("user", "module.exports = (req, res, next) => { const o = {}; o.user = JSON.parse(req.headers.x); next(); };\n", None),
    "verified_through_local": ("user", "module.exports = (req, res, next) => { const p = jwt.verify(req.headers.authorization, k); req.user = p; next(); };\n", None),
    "ternary_verified_or_null": ("user", "module.exports = (req, res, next) => { req.user = req.query.a ? jwt.verify(req.headers.authorization, k) : null; next(); };\n", None),
}


# A password check is never proof: a login handler's write after one is an untrusted write
_SRC_LOGIN_WRITES = {
    "login_session": ("session", "module.exports = async (req, res) => {\n"
                                 "  const user = await User.findOne({ email: req.body.email });\n"
                                 "  if (!user) return res.status(401).end();\n"
                                 "  const ok = await bcrypt.compare(req.body.password, user.passwordHash);\n"
                                 "  if (!ok) return res.status(401).end();\n"
                                 "  req.session.userId = user.id; res.end();\n};\n", None),
    "login_one_line": ("session", "module.exports = async (req, res) => {\n"
                                   "  const user = await User.findOne({ email: req.body.email });\n"
                                   "  if (!user || !(await bcrypt.compare(req.body.password, user.passwordHash))) return res.status(401).end();\n"
                                   "  req.session.userId = user.id; res.end();\n};\n", None),
    "login_argon2": ("session", "module.exports = async (req, res) => {\n"
                                "  const user = await User.findOne({ email: req.body.email });\n"
                                "  if (!user || !(await argon2.verify(user.passwordHash, req.body.password))) return res.status(401).end();\n"
                                "  req.session.userId = user.id; res.end();\n};\n", None),
    "login_bcrypt_sync": ("session", "module.exports = async (req, res) => {\n"
                                     "  const user = await User.findOne({ email: req.body.email });\n"
                                     "  if (!bcrypt.compareSync(req.body.password, user.passwordHash)) return res.status(401).end();\n"
                                     "  req.session.userId = user.id; res.end();\n};\n", None),
    "login_and_branch": ("session", "module.exports = async (req, res) => {\n"
                                    "  const user = await User.findOne({ email: req.body.email });\n"
                                    "  if (user && await bcrypt.compare(req.body.password, user.passwordHash)) { req.session.userId = user.id; }\n"
                                    "  res.end();\n};\n", None),
    "login_bcryptjs": ("user", "const bcryptjs = require('bcryptjs');\nmodule.exports = async (req, res) => {\n"
                               "  const user = await User.findOne({ email: req.body.email });\n"
                               "  if (!(await bcryptjs.compare(req.body.password, user.passwordHash))) return res.status(401).end();\n"
                               "  req.user = user; res.end();\n};\n", None),
}


@pytest.mark.parametrize("name", sorted(_SRC_LOGIN_WRITES))
def test_a_write_after_a_password_check_is_not_trusted(js_mode, tmp_path_factory, monkeypatch, name):
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    guard, other, extra = _SRC_LOGIN_WRITES[name]
    state, reasons = _src(js_mode, tmp_path_factory, f"pw_{name}", _src_guard_project(guard, other, extra))
    assert state == "unknown", (state, reasons)


@pytest.mark.parametrize("name", sorted(_SRC_TRUSTED))
def test_trusted_writes_keep_the_guard_protected(js_mode, tmp_path_factory, name):
    guard, other, extra = _SRC_TRUSTED[name]
    state, reasons = _src(js_mode, tmp_path_factory, f"t_{name}", _src_guard_project(guard, other, extra))
    assert state == "protected", f"{name}: {state} {reasons}"


_SRC_LOGIN_HEAD = ("module.exports = async (req, res) => {\n"
                  "  const user = await User.findOne({ email: req.body.email });\n")
# (guard, other.js, extra files): a write that is not trusted: the guard must not be `protected`
_SRC_UNTRUSTED = {
    # a test-named file can still be loaded by the app, so its writes count
    "write_in_test_file": ("user", "module.exports = 1;\n", {"__tests__/set.js": "module.exports = (req) => { req.user = req.headers['x-user']; };\n",
                                                           "set.test.js": "module.exports = (req) => { req.user = {}; };\n"}),
    # adversarial write cases
    "p3_helper_param": ("user", "function attach(r, v) { r.user = v }\nmodule.exports = (req, res, next) => { attach(req, req.headers['x-user']); next(); };\n", None),
    "p4_multidef": ("user", "module.exports = (req, res, next) => { let u = null; if (req.headers['x-user']) { u = req.headers['x-user']; } req.user = u; next(); };\n", None),
    "p5_whole_request": ("user", "function loadUser(r) { return { name: r.headers['x-user'] }; }\nmodule.exports = (req, res, next) => { req.user = loadUser(req); next(); };\n", None),
    "p13_destructured_param": ("session", "module.exports = ({ session, headers }, res, next) => { session.userId = headers['x-user']; next(); };\n", None),
    "p19_setter": ("user", "function set(o, key, v) { o[key] = v; }\nmodule.exports = (req, res, next) => { set(req, 'user', req.headers.u); next(); };\n", None),
    "p29_get_header": ("user", "module.exports = (req, res, next) => { req.user = getHeader(req, 'x-user'); next(); };\n", None),
    "p30_cookies_lib": ("user", "const Cookies = require('cookies');\nmodule.exports = (req, res, next) => { const c = new Cookies(req, res); req.user = c.get('user'); next(); };\n", None),
    "p31_parse_cookie": ("user", "module.exports = (req, res, next) => { req.user = parseUserCookie(req); next(); };\n", None),
    "p35_guest_import": ("user", "const guest = require('./guest');\nmodule.exports = (req, res, next) => { req.user = req.user || guest; next(); };\n", {"guest.js": "module.exports = { id: 0, guest: true };\n"}),
    "p41_this_req": ("user", "class H { constructor(req) { this.req = req; } run() { this.req.user = this.req.headers['x-user']; } }\nmodule.exports = (req, res, next) => { new H(req).run(); next(); };\n", None),
    "p42_closure_setter": ("user", "module.exports = (req, res, next) => { const setU = (u) => { req.user = u; }; setU(req.headers['x-user']); next(); };\n", None),
    "p48_session_set": ("session", "module.exports = (req, res, next) => { req.session.set('userId', req.headers['x-user']); next(); };\n", None),
    # not request data, still not trusted
    "make_guest": ("user", "function makeGuest() { return { id: 0 }; }\nmodule.exports = (req, res, next) => { req.user = makeGuest(); next(); };\n", None),
    "user_or_guest": ("user", "const guest = { id: 0 };\nmodule.exports = (req, res, next) => { req.user = req.user || guest; next(); };\n", None),
    "lookup_call": ("user", "module.exports = (req, res, next) => { req.user = lookup(1); next(); };\n", None),
    "object_literal": ("user", "module.exports = (req, res, next) => { req.user = { id: 1 }; next(); };\n", None),
    "true_flag": ("session", "module.exports = (req, res, next) => { req.session.userId = true; next(); };\n", None),
    "string_value": ("user", "module.exports = (req, res, next) => { req.user = 'admin'; next(); };\n", None),
    "number_value": ("session", "module.exports = (req, res, next) => { req.session.userId = 1; next(); };\n", None),
    "imported_value": ("user", "const cfg = require('./cfg');\nmodule.exports = (req, res, next) => { req.user = cfg.user; next(); };\n", {"cfg.js": "module.exports = { user: { id: 1 } };\n"}),
    "parameter_value": ("user", "module.exports = (req, res, next, u) => { req.user = u; next(); };\n", None),
    "in_branch": ("user", "module.exports = (req, res, next) => { if (req.query.debug) { req.user = { id: 'dev' }; } next(); };\n", None),
    "decode_not_verify": ("user", "module.exports = (req, res, next) => { req.user = jwt.decode(req.headers.authorization); next(); };\n", None),
    "verify_constant_token": ("user", "module.exports = (req, res, next) => { req.user = jwt.verify('a.b.c', k); next(); };\n", None),
    "verify_ignores_expiry": ("user", "module.exports = (req, res, next) => { req.user = jwt.verify(req.headers.authorization, k, { ignoreExpiration: true }); next(); };\n", None),
    "verify_callback_default": ("user", "module.exports = (req, res, next) => { jwt.verify(req.headers.authorization, k, (err, u) => { req.user = u || { id: 0 }; next(); }); };\n", None),
    "call_with_no_request_data": ("user", "function anon() { return { id: 0 }; }\nmodule.exports = (req, res, next) => { req.user = anon(); next(); };\n", None),
    "never_called_function": ("user", "function unused(req) { req.user = { id: 1 }; }\nmodule.exports = 1;\n", None),
    "in_callback": ("user", "module.exports = (req, res, next) => { [1].forEach((x) => { req.user = x; }); next(); };\n", None),
    "cycle": ("user", "module.exports = (req, res, next) => { req.user = req.session.user; req.session.user = req.user; next(); };\n", None),
    # forms of write
    "object_assign": ("user", "module.exports = (req, res, next) => { Object.assign(req, { user: req.body.u }); next(); };\n", None),
    "object_assign_unreadable": ("user", "module.exports = (req, res, next) => { Object.assign(req, req.body); next(); };\n", None),
    "object_assign_spread": ("user", "module.exports = (req, res, next) => { Object.assign(req, { ...req.query }); next(); };\n", None),
    "object_assign_variable": ("user", "module.exports = (req, res, next) => { const extra = { user: req.body.u }; Object.assign(req, extra); next(); };\n", None),
    "define_property": ("user", "module.exports = (req, res, next) => { Object.defineProperty(req, 'user', { value: req.body.u }); next(); };\n", None),
    "define_property_computed": ("user", "module.exports = (req, res, next) => { Object.defineProperty(req, req.query.k, { value: 1 }); next(); };\n", None),
    "define_properties": ("user", "module.exports = (req, res, next) => { Object.defineProperties(req, { user: { value: req.body.u } }); next(); };\n", None),
    "reflect_set": ("user", "module.exports = (req, res, next) => { Reflect.set(req, 'user', req.body.u); next(); };\n", None),
    "computed_literal": ("user", "module.exports = (req, res, next) => { req['user'] = req.headers['x-user']; next(); };\n", None),
    "computed_unreadable_on_request": ("user", "module.exports = (req, res, next) => { req[req.query.k] = req.body.v; next(); };\n", None),
    "computed_unreadable_on_session": ("session", "module.exports = (req, res, next) => { req.session[req.query.k] = 1; next(); };\n", None),
    "computed_local_key": ("user", "module.exports = (req, res, next) => { const key = 'user'; req[key] = req.headers['x-user']; next(); };\n", None),
    "alias_local": ("user", "module.exports = (req, res, next) => { const r = req; r.user = req.headers['x-user']; next(); };\n", None),
    "destructured_alias": ("session", "module.exports = (req, res, next) => { const { session } = req; session.userId = req.headers['x-u']; next(); };\n", None),
    "compound_or": ("user", "module.exports = (req, res, next) => { req.user ||= { id: 0 }; next(); };\n", None),
    "compound_nullish": ("user", "module.exports = (req, res, next) => { req.user ??= {}; next(); };\n", None),
    "destructuring_assignment": ("user", "module.exports = (req, res, next) => { ({ user: req.user } = req.body); next(); };\n", None),
    "array_assignment": ("user", "module.exports = (req, res, next) => { [req.user] = req.body.list; next(); };\n", None),
    "for_of_target": ("user", "module.exports = (req, res, next) => { for (req.user of req.body.list) {} next(); };\n", None),
    "whole_session": ("session", "module.exports = (req, res, next) => { req.session = { userId: 'anon' }; next(); };\n", None),
    "whole_session_spread": ("session", "module.exports = (req, res, next) => { req.session = { ...req.session, ...req.body }; next(); };\n", None),
    "bare_session_name": ("session", "module.exports = (req, res, next) => { const session = req.session; session.userId = req.body.id; next(); };\n", None),
    "other_param_name": ("user", "module.exports = (request, response, next) => { request.user = request.headers['x-user']; next(); };\n", None),
    "locals": ("locals", "module.exports = (req, res, next) => { res.locals.user = req.headers['x-user']; next(); };\n", None),
    "locals_whole": ("locals", "module.exports = (req, res, next) => { res.locals = { user: 1 }; next(); };\n", None),
    "request_proto": ("user", "const express = require('express');\nexpress.request.user = { id: 1 };\nmodule.exports = 1;\n", None),
    "is_authenticated_override": ("is_auth", "module.exports = (req, res, next) => { req.isAuthenticated = () => true; next(); };\n", None),
    "auth_sub": ("auth_sub", "module.exports = (req, res, next) => { req.auth = { sub: req.headers['x-sub'] }; next(); };\n", None),
    "session_login_before_check": ("session", _SRC_LOGIN_HEAD + "  req.session.userId = user.id;\n"
                                   "  if (!(await bcrypt.compare(req.body.password, user.passwordHash))) return res.status(401).end();\n  res.end();\n};\n", None),
    "bcrypt_not_awaited": ("session", _SRC_LOGIN_HEAD + "  if (bcrypt.compare(req.body.password, user.passwordHash)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "hash_from_body": ("session", _SRC_LOGIN_HEAD + "  if (await bcrypt.compare(req.body.password, req.body.hash)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "hash_from_body_local": ("session", _SRC_LOGIN_HEAD + "  const { hash } = req.body;\n  if (await bcrypt.compare(req.body.password, hash)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "hash_from_parsed_body": ("session", "module.exports = async (req, res) => {\n  const u = JSON.parse(req.body.user);\n"
                              "  if (await bcrypt.compare(req.body.password, u.passwordHash)) { req.session.userId = u.id; }\n  res.end();\n};\n", None),
    "hash_literal": ("session", _SRC_LOGIN_HEAD + "  if (await bcrypt.compare(req.body.password, '$2b$10$abc')) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "hash_with_fallback": ("session", _SRC_LOGIN_HEAD + "  if (await bcrypt.compare(req.body.password, user?.hash || req.body.h)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "hash_is_parameter": ("session", "module.exports = async (req, res, hash) => {\n  if (await bcrypt.compare(req.body.password, hash)) { req.session.userId = 1; }\n  res.end();\n};\n", None),
    "input_not_from_request": ("session", _SRC_LOGIN_HEAD + "  if (await bcrypt.compare('fixed', user.passwordHash)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "only_when_user_exists": ("session", _SRC_LOGIN_HEAD + "  if (user) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "compare_callback_form": ("session", _SRC_LOGIN_HEAD + "  bcrypt.compare(req.body.password, user.passwordHash, (err, ok) => { if (ok) { req.session.userId = user.id; } });\n  res.end();\n};\n", None),
    "wrong_branch": ("session", _SRC_LOGIN_HEAD + "  if (!(await bcrypt.compare(req.body.password, user.passwordHash))) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "argon2_not_awaited": ("session", _SRC_LOGIN_HEAD + "  if (argon2.verify(user.passwordHash, req.body.password)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "argon2_swapped_args": ("session", _SRC_LOGIN_HEAD + "  if (await argon2.verify(req.body.password, user.passwordHash)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "hash_from_request_local": ("session", "module.exports = async (req, res) => {\n  const user = req.body.user;\n"
                                "  if (await bcrypt.compare(req.body.password, user.passwordHash)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
    "hash_two_definitions": ("session", "module.exports = async (req, res) => {\n  let user = await User.findOne({ email: req.body.email });\n  user = req.body.user;\n"
                             "  if (await bcrypt.compare(req.body.password, user.passwordHash)) { req.session.userId = user.id; }\n  res.end();\n};\n", None),
}


@pytest.mark.parametrize("name", sorted(_SRC_UNTRUSTED))
def test_untrusted_writes_make_the_guard_unknown(js_mode, tmp_path_factory, name):
    guard, other, extra = _SRC_UNTRUSTED[name]
    state, reasons = _src(js_mode, tmp_path_factory, f"u_{name}", _src_guard_project(guard, other, extra))
    assert state in _NOT_PROTECTED_SET, f"{name}: {state} {reasons}"


def test_there_are_at_least_thirty_adversarial_write_cases():
    assert len(_SRC_UNTRUSTED) >= 30


_SRC_HONO_HEAD = ("import { Hono } from 'hono'\nimport { jwtVerify } from 'jose'\nconst k = new TextEncoder().encode('k')\n"
                 "const app = new Hono()\n")
_SRC_HONO_APP = ("app.use('*', async (c, next) => { if (!c.get('user')) return c.json({}, 401); await next() })\n"
                "app.get('/a', (c) => c.json({}))\n")
_SRC_HONO = {
    "set_other": ("app.use(async (c, next) => { c.set('theme', c.req.header('x-theme')); await next() })\n", True),
    "set_verified": ("app.use(async (c, next) => { const { payload } = await jwtVerify(c.req.header('authorization') ?? '', k); "
                     "c.set('user', payload); await next() })\n", True),
    "set_header": ("app.use(async (c, next) => { c.set('user', c.req.header('x-user')); await next() })\n", False),
    "set_whole_ctx": ("const loadU = (c) => ({ n: c.req.header('x-user') })\n"
                      "app.use(async (c, next) => { c.set('user', loadU(c)); await next() })\n", False),
    "set_guest": ("app.use(async (c, next) => { c.set('user', c.get('user') ?? { id: 'guest' }); await next() })\n", False),
    "set_unreadable_key": ("app.use(async (c, next) => { c.set(c.req.query('k'), 1); await next() })\n", False),
    "set_alias": ("app.use(async (c, next) => { const s = c; s.set('user', c.req.query('u')); await next() })\n", False),
    "set_var_object": ("app.use(async (c, next) => { c.var.user = c.req.header('x'); await next() })\n", False),
}


@pytest.mark.parametrize("name", sorted(_SRC_HONO))
def test_context_state_writes(js_mode, tmp_path_factory, name):
    write, ok = _SRC_HONO[name]
    state, reasons = _src(js_mode, tmp_path_factory, f"h_{name}", {"app.ts": _SRC_HONO_HEAD + write + _SRC_HONO_APP}, hono=True)
    assert (state == "protected") == ok, f"{name}: {state} {reasons}"


def test_koa_style_state_write(js_mode, tmp_path_factory):
    guard = "function requireAuth(ctx, next) { if (!ctx.state.user) { ctx.status = 401; return; } return next(); }\n"
    files = {"app.js": _SRC_HEAD + guard + _SRC_USE, "other.js": "module.exports = async (ctx, next) => { ctx.state.user = ctx.get('x-user'); await next(); };\n"}
    state, reasons = _src(js_mode, tmp_path_factory, "koa_write", files)
    assert state in _NOT_PROTECTED_SET, (state, reasons)


# -- passport strategies are an allowlist ----------------------------------------------

_SRC_PP = _SRC_HEAD + "const passport = require('passport');\n"
# strategy name: the package that registers it
_SRC_CHECKS = {"oauth2": "passport-oauth2", "openidconnect": "passport-openidconnect", "google": "passport-google-oauth20",
              "github": "passport-github2", "facebook": "passport-facebook", "twitter": "passport-twitter",
              "linkedin": "passport-linkedin-oauth2", "microsoft": "passport-microsoft", "azure-ad": "passport-azure-ad",
              "auth0": "passport-auth0", "saml": "passport-saml"}
_SRC_CALLBACK_DECIDES = {"local": "passport-local", "basic": "passport-http", "digest": "passport-http",
                        "bearer": "passport-http-bearer", "ldapauth": "passport-ldapauth",
                        "headerapikey": "passport-headerapikey", "localapikey": "passport-localapikey"}


def _src_named(package, name):
    return (_SRC_PP + f"const S = require('{package}').Strategy;\npassport.use('{name}', new S({{}}, () => {{}}));\n"
            f"app.get('/a', passport.authenticate('{name}', {{ session: false }}), h);\n")


@pytest.mark.parametrize("name", sorted(_SRC_CHECKS))
def test_listed_strategies_are_protective(js_mode, tmp_path_factory, name):
    state, reasons = _src(js_mode, tmp_path_factory, f"pp_{name}", {"app.js": _src_named(_SRC_CHECKS[name], name)})
    assert state == "protected", (state, reasons)


@pytest.mark.parametrize("name", sorted(_SRC_CALLBACK_DECIDES))
def test_strategies_whose_verify_callback_decides_are_unknown(js_mode, tmp_path_factory, name):
    src = _src_named(_SRC_CALLBACK_DECIDES[name], name)
    state, reasons = _src(js_mode, tmp_path_factory, f"ppc_{name}", {"app.js": src})
    assert state == "unknown", (state, reasons)


_SRC_PP_WEAK = {
    "session": "passport.authenticate('session')",
    "session_in_array": "passport.authenticate(['jwt', 'session'])",
    "anonymous": "passport.authenticate('anonymous')",
    "anonymous_in_array": "passport.authenticate(['jwt', 'anonymous'])",
    "unknown_name": "passport.authenticate('mystery')",
    "custom_name": "passport.authenticate('custom')",
    "unreadable_name": "passport.authenticate(process.env.STRATEGY)",
    "no_arguments": "passport.authenticate()",
    "listed_and_unknown": "passport.authenticate(['jwt', 'mystery'])",
    "case_differs": "passport.authenticate('JWT')",
    "options_only": "passport.authenticate({ session: false })",
}


@pytest.mark.parametrize("name", sorted(_SRC_PP_WEAK))
def test_unlisted_or_weak_strategies_are_unknown(js_mode, tmp_path_factory, name):
    src = _SRC_PP + f"app.get('/a', {_SRC_PP_WEAK[name]}, h);\n"
    state, reasons = _src(js_mode, tmp_path_factory, f"ppw_{name}", {"app.js": src})
    assert state in _NOT_PROTECTED_SET, (state, reasons)


def test_koa_passport_is_an_allowlist_too(js_mode, tmp_path_factory):
    for strategy, want in (("jwt", True), ("session", False), ("mystery", False)):
        head = _SRC_PP + _JWT_STRATEGY
        src = head.replace("require('passport')", "require('koa-passport')") + \
            f"app.get('/a', passport.authenticate('{strategy}'), h);\n"
        state, reasons = _src(js_mode, tmp_path_factory, f"koapp_{strategy}", {"app.js": src})
        assert (state == "protected") == want, (strategy, state, reasons)


_SRC_REG = {
    # (registration source in auth.js, strategy used by the route, protected?)
    "package_class_unlisted_name": ("const { Strategy } = require('passport-jwt');\npassport.use('mine', new Strategy({ secretOrKey: 'k', jwtFromRequest: require('passport-jwt').ExtractJwt.fromAuthHeaderAsBearerToken() }, () => {}));\n", "mine", True),
    "package_class_local": ("const LocalStrategy = require('passport-local').Strategy;\npassport.use('staff', new LocalStrategy(() => {}));\n", "staff", False),  # the verify callback decides
    "package_import_form": ("import { Strategy as BearerStrategy } from 'passport-http-bearer';\npassport.use('tok', new BearerStrategy(() => {}));\n", "tok", False),  # the verify callback decides
    "variable_holding_package_instance": ("const { Strategy } = require('passport-jwt');\nconst s = new Strategy({ secretOrKey: 'k', jwtFromRequest: require('passport-jwt').ExtractJwt.fromAuthHeaderAsBearerToken() }, () => {});\npassport.use('mine', s);\n", "mine", True),
    "first_party_class": ("class Mine { authenticate() { this.pass(); } }\npassport.use('mine', new Mine());\n", "mine", False),
    "first_party_class_listed_name": ("class Mine { authenticate() { this.pass(); } }\npassport.use('jwt', new Mine());\n", "jwt", False),
    "first_party_overrides_local": ("class Mine { authenticate() { this.pass(); } }\npassport.use('local', new Mine());\n", "local", False),
    "passport_custom": ("const { Strategy } = require('passport-custom');\npassport.use('mine', new Strategy((req, done) => done(null, {})));\n", "mine", False),
    "passport_custom_listed_name": ("const { Strategy } = require('passport-custom');\npassport.use('jwt', new Strategy((req, done) => done(null, {})));\n", "jwt", False),
    "passport_anonymous": ("const { Strategy } = require('passport-anonymous');\npassport.use('mine', new Strategy());\n", "mine", False),
    "not_a_passport_package": ("const { Strategy } = require('some-strategy');\npassport.use('mine', new Strategy());\n", "mine", False),
    "scoped_look_alike": ("const { Strategy } = require('@evil/passport-jwt');\npassport.use('mine', new Strategy());\n", "mine", False),
    "session_even_if_registered": ("const { Strategy } = require('passport-jwt');\npassport.use('session', new Strategy({}, () => {}));\n", "session", False),
    "dynamic_name_first_party": ("class Mine { authenticate() { this.pass(); } }\npassport.use(process.env.NAME, new Mine());\n", "jwt", False),
    "unnamed_first_party": ("class Mine { constructor() { this.name = 'jwt'; } authenticate() { this.pass(); } }\npassport.use(new Mine());\n", "jwt", False),
    "unnamed_package": ("const { Strategy } = require('passport-jwt');\npassport.use(new Strategy({ secretOrKey: 'k', jwtFromRequest: require('passport-jwt').ExtractJwt.fromAuthHeaderAsBearerToken() }, () => {}));\n", "jwt", True),
    "unresolved_value": ("passport.use('mine', makeStrategy());\n", "mine", False),
    "registration_in_test_file": ("const { Strategy } = require('passport-jwt');\npassport.use(new Strategy({ secretOrKey: 'k', jwtFromRequest: require('passport-jwt').ExtractJwt.fromAuthHeaderAsBearerToken() }, () => {}));\n", "jwt", False),  # a test file can be loaded
}


@pytest.mark.parametrize("name", sorted(_SRC_REG))
def test_registered_strategies(js_mode, tmp_path_factory, name):
    reg, strategy, ok = _SRC_REG[name]
    app_src = _SRC_PP + f"require('./auth');\napp.get('/a', passport.authenticate('{strategy}'), h);\n"
    auth_src = "const passport = require('passport');\n" + reg
    files = {"app.js": app_src, "auth.js": auth_src}
    if name == "registration_in_test_file":
        files["auth.test.js"] = "const passport = require('passport');\nclass Mine {}\npassport.use('jwt', new Mine());\n"
    state, reasons = _src(js_mode, tmp_path_factory, f"reg_{name}", files)
    assert (state == "protected") == ok, f"{name}: {state} {reasons}"


# -- verifier arguments --------------------------------------------------------------------

_SRC_T = "req.headers.authorization"
_SRC_V_PRE = ("const secret = new TextEncoder().encode('s');\n"
             "function getKey(header, cb) { client.getSigningKey(header.kid, (e, key) => cb(null, key.getPublicKey())); }\n"
             "function keyFromRequest(req) { return req.headers['x-key']; }\n")
_SRC_VERIFY = {
    # protected
    "options_allowlist": (f"jwt.verify({_SRC_T}, k, {{ algorithms: ['HS256'], issuer: 'me', audience: 'a', subject: 's', maxAge: '1d', "
                          f"complete: true, jwtid: 'j', nonce: 'n', typ: 'JWT' }}); next();", True),
    "algorithm_singular": (f"jwt.verify({_SRC_T}, k, {{ algorithm: 'HS256' }}); next();", True),
    "token_or_empty_string": (f"jwt.verify({_SRC_T} || '', k); next();", True),
    "token_nullish_empty_string": (f"jwt.verify({_SRC_T} ?? '', k); next();", True),
    "token_local_or_empty": ("const t = req.headers.authorization || ''; jwt.verify(t, k); next();", True),
    "key_resolver_first_party": (f"jwt.verify({_SRC_T}, getKey, {{ algorithms: ['RS256'] }}, (err, d) => {{ if (err) return res.sendStatus(401); next(); }});", False),  # a function as the key is never accepted
    "key_resolver_no_options": (f"jwt.verify({_SRC_T}, getKey, (err, d) => {{ if (err) return res.sendStatus(401); next(); }});", False),  # a function as the key is never accepted
    "key_resolver_literal": (f"jwt.verify({_SRC_T}, (header, cb) => cb(null, k), {{}}, (err, d) => {{ if (err) return res.sendStatus(401); next(); }});", False),  # a function as the key is never accepted
    "key_constant_local": (f"const key = process.env.JWT_SECRET; jwt.verify({_SRC_T}, key); next();", True),
    "key_two_definitions_constant": (f"let key = 'a'; if (process.env.X) {{ key = 'b'; }} jwt.verify({_SRC_T}, key); next();", True),
    # not protected
    "key_local_header": (f"const s = req.headers['x-secret']; jwt.verify({_SRC_T}, s); next();", False),
    "key_local_body_destructured": (f"const {{ secret }} = req.body; jwt.verify({_SRC_T}, secret); next();", False),
    "key_local_concatenated": (f"const sec = req.query.s; const key = sec + 'x'; jwt.verify({_SRC_T}, key); next();", False),
    "key_two_locals_deep": (f"const a = req.query.s; const b = a; const c = b; jwt.verify({_SRC_T}, c); next();", False),
    "key_call_with_request": (f"jwt.verify({_SRC_T}, keyFromRequest(req)); next();", False),
    "key_two_definitions_one_from_request": (f"let key = 'a'; if (process.env.X) {{ key = req.query.k; }} jwt.verify({_SRC_T}, key); next();", False),
    "key_member_of_request_local": (f"const h2 = req.headers; jwt.verify({_SRC_T}, h2['x-key']); next();", False),
    "key_resolver_reads_request": (f"jwt.verify({_SRC_T}, (header, cb) => cb(null, req.headers['x-key']), {{}}, (err, d) => {{ if (err) return res.sendStatus(401); next(); }});", False),
    "clock_tolerance": (f"jwt.verify({_SRC_T}, k, {{ clockTolerance: 99999999 }}); next();", False),
    "ignore_not_before": (f"jwt.verify({_SRC_T}, k, {{ ignoreNotBefore: true }}); next();", False),
    "ignore_expiration_false": (f"jwt.verify({_SRC_T}, k, {{ ignoreExpiration: false }}); next();", False),
    "unknown_option": (f"jwt.verify({_SRC_T}, k, {{ algorithms: ['HS256'], whatever: 1 }}); next();", False),
    "empty_algorithms": (f"jwt.verify({_SRC_T}, k, {{ algorithms: [] }}); next();", False),
    "algorithm_none_singular": (f"jwt.verify({_SRC_T}, k, {{ algorithm: 'none' }}); next();", False),
    "algorithms_none_mixed_case": (f"jwt.verify({_SRC_T}, k, {{ algorithms: ['HS256', 'None'] }}); next();", False),
    "options_spread_unknown_key": (f"const o = {{ clockTolerance: 5 }}; jwt.verify({_SRC_T}, k, {{ ...o, algorithms: ['HS256'] }}); next();", False),
    "jose_clock_tolerance": (f"await jwtVerify({_SRC_T}, secret, {{ clockTolerance: 1e9 }}); next();", False),
    "jose_current_date": (f"await jwtVerify({_SRC_T}, secret, {{ currentDate: new Date(0) }}); next();", False),
    "jose_ok": (f"await jwtVerify({_SRC_T}, secret, {{ issuer: 'me', audience: 'a', algorithms: ['HS256'] }}); next();", True),
    "token_or_constant": (f"jwt.verify({_SRC_T} || 'a.b.c', k); next();", False),
    "token_empty_only": ("jwt.verify('' || '', k); next();", False),
}


def _src_verify_bodies():
    out = {}
    for n, (body, _) in _SRC_VERIFY.items():
        asyn = "async " if "await " in body else ""
        out[n] = _SRC_V_PRE + f"{asyn}function requireAuth(req, res, next) {{ {body} }}\napp.use(requireAuth); app.get('/a', h);\n"
    return out


_SRC_VERIFY_BODIES = _src_verify_bodies()


@pytest.mark.parametrize("name", sorted(_SRC_VERIFY_BODIES))
def test_verifier_arguments(js_mode, tmp_path_factory, name):
    state, reasons = _state_of(js_mode, tmp_path_factory, "r4_verify", _PRE3, "", _SRC_VERIFY_BODIES, name)
    assert (state == "protected") == _SRC_VERIFY[name][1], f"{name}: {state} {reasons}"


# -- secret comparison --------------------------------------------------------------------------

_SRC_CMP = {
    # protected: a credential on the request side, a secret-named variable on the other
    "api_key_header": ("req.headers['x-api-key'] !== process.env.API_KEY", True),
    "authorization_bearer_template": ("req.headers.authorization !== `Bearer ${process.env.API_TOKEN}`", True),
    "req_get": ("req.get('x-api-key') !== process.env.SERVICE_API_KEY", True),
    "req_header_method": ("req.header('X-Auth-Token') !== process.env.AUTH_TOKEN", True),
    "query_token": ("req.query.token !== process.env.WEBHOOK_SECRET", True),
    "body_password": ("req.body.password !== process.env.ADMIN_PASSWORD", True),
    "signature": ("req.headers['x-signature'] !== process.env.SIGNING_SECRET", True),
    "cookie_token": ("req.cookies.authToken !== process.env.SESSION_TOKEN", True),
    "access_key_named": ("req.headers['x-api-key'] !== process.env.ACCESS_KEY", True),
    "aws_access_key_id": ("req.headers['x-api-key'] !== process.env.AWS_ACCESS_KEY_ID", True),
    "private_key_env": ("req.headers['x-api-key'] !== process.env.PRIVATE_KEY", True),
    "passwd_env": ("req.headers['x-token'] !== process.env.DB_PASSWD", True),
    "credential_env": ("req.headers['x-token'] !== process.env.SERVICE_CREDENTIAL", True),
    "via_local": ("key !== process.env.API_KEY", True),
    # not protected: the request side is not a credential
    "hostname": ("req.hostname !== process.env.API_SECRET", False),
    "ip": ("req.ip !== process.env.API_TOKEN", False),
    "url": ("req.url !== process.env.API_KEY", False),
    "host_header": ("req.headers.host !== process.env.API_KEY", False),
    "origin_header": ("req.headers.origin !== process.env.API_TOKEN", False),
    "proto_header": ("req.headers['x-forwarded-proto'] !== process.env.API_SECRET", False),
    "request_id": ("req.headers['x-request-id'] !== process.env.API_KEY", False),
    "query_other": ("req.query.q !== process.env.API_KEY", False),
    "body_name": ("req.body.name !== process.env.API_KEY", False),
    "method": ("req.method !== process.env.API_KEY", False),
    "get_host": ("req.get('host') !== process.env.API_KEY", False),
    "local_of_host": ("host !== process.env.API_KEY", False),
    # not protected: the variable is not a secret
    "env_origin": ("req.headers['x-api-key'] !== process.env.API_ORIGIN", False),
    "env_host": ("req.headers['x-api-key'] !== process.env.API_HOST", False),
    "env_public_key": ("req.headers['x-api-key'] !== process.env.PUBLIC_KEY", False),
    "env_next_public": ("req.headers['x-api-key'] !== process.env.NEXT_PUBLIC_API_KEY", False),
    "env_publishable": ("req.headers['x-api-key'] !== process.env.STRIPE_PUBLISHABLE_KEY", False),
    "env_site_key": ("req.headers['x-api-key'] !== process.env.RECAPTCHA_SITE_KEY", False),
    "env_node_env": ("req.headers['x-api-key'] !== process.env.NODE_ENV", False),
    "env_allowed_origin": ("req.headers['x-token'] !== process.env.ALLOWED_ORIGIN", False),
    "env_public_token": ("req.headers['x-token'] !== process.env.PUBLIC_TOKEN", False),
    "env_signing_region": ("req.headers['x-signature'] !== process.env.SIGNING_REGION", False),
    "literal_only": ("req.headers['x-api-key'] !== 'letmein'", False),
    "config_value": ("req.headers['x-api-key'] !== config.key", False),
    "two_request_values": ("req.headers['x-api-key'] !== req.headers['x-other-key']", False),
}


def _src_cmp_bodies():
    out = {}
    for n, (cond, _) in _SRC_CMP.items():
        pre = ""
        if n == "via_local":
            pre = "const key = req.headers['x-api-key']; "
        if n == "local_of_host":
            pre = "const host = req.headers.host; "
        out[n] = (f"function requireAuth(req, res, next) {{ {pre}if ({cond}) return res.status(401).end(); next(); }}\n"
                  "app.use(requireAuth); app.get('/a', h);\n")
    return out


_SRC_CMP_BODIES = _src_cmp_bodies()


@pytest.mark.parametrize("name", sorted(_SRC_CMP_BODIES))
def test_secret_comparison(js_mode, tmp_path_factory, name):
    state, reasons = _state_of(js_mode, tmp_path_factory, "r4_cmp", _PRE3, "", _SRC_CMP_BODIES, name)
    assert (state == "protected") == _SRC_CMP[name][1], f"{name}: {state} {reasons}"


def test_timing_safe_equal_needs_a_credential_and_a_secret(js_mode, tmp_path_factory):
    tail = "app.use(requireAuth); app.get('/a', h);\n"
    bodies = {
        "ok": ("function requireAuth(req, res, next) { if (!crypto.timingSafeEqual(Buffer.from(req.headers['x-api-key'] || ''), "
               "Buffer.from(process.env.API_KEY || ''))) return res.status(401).end(); next(); }\n" + tail),
        "host": ("function requireAuth(req, res, next) { if (!crypto.timingSafeEqual(Buffer.from(req.headers.host), "
                 "Buffer.from(process.env.API_KEY))) return res.status(401).end(); next(); }\n" + tail),
        "env_not_secret": ("function requireAuth(req, res, next) { if (!crypto.timingSafeEqual(Buffer.from(req.headers['x-api-key']), "
                           "Buffer.from(process.env.API_HOST))) return res.status(401).end(); next(); }\n" + tail),
    }
    got = {n: _state_of(js_mode, tmp_path_factory, "r4_timing", _PRE3, "", bodies, n)[0] for n in bodies}
    assert got["host"] in _NOT_PROTECTED_SET and got["env_not_secret"] in _NOT_PROTECTED_SET, got


def test_hono_credential_header(js_mode, tmp_path_factory):
    app_src = ("import { Hono } from 'hono'\nconst app = new Hono()\n"
               "app.use('*', async (c, next) => { if (c.req.header('x-api-key') !== process.env.API_KEY) return c.json({}, 401); await next() })\n"
               "app.get('/a', (c) => c.json({}))\n")
    state, reasons = _src(js_mode, tmp_path_factory, "hono_cred", {"app.ts": app_src}, hono=True)
    assert state == "protected", (state, reasons)
    state, reasons = _src(js_mode, tmp_path_factory, "hono_nocred", {"app.ts": app_src.replace("x-api-key", "host")}, hono=True)
    assert state in _NOT_PROTECTED_SET, (state, reasons)


# -- smaller proof rules -------------------------------------------------------------------------------

_SRC_GUARD_FN = "function guard(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n"
_SRC_DELEG = {
    "positions_right": ("function requireAuth(req, res, next) { guard(req, res, next); }", True),
    "positions_right_return": ("function requireAuth(req, res, next) { return guard(req, res, next); }", True),
    "fake_first_argument": ("function requireAuth(req, res, next) { guard({}, req, next); }", False),
    "swapped_request_and_response": ("function requireAuth(req, res, next) { guard(res, req, next); }", False),
    "request_in_next_slot": ("function requireAuth(req, res, next) { guard(res, res, req); next(); }", False),
    "next_in_wrong_slot": ("function requireAuth(req, res, next) { guard(req, next, res); }", False),
    "other_request_object": ("function requireAuth(req, res, next) { guard(other, res, next); }", False),
    "literal_without_error_check": ("function requireAuth(req, res, next) { guard(req, res, () => next()); }", False),
    "extra_next_after": ("function requireAuth(req, res, next) { guard(req, res, next); next(); }", False),
    "spread_before_positions": ("function requireAuth(req, res, next) { guard(...[req, res], next); }", False),
}


@pytest.mark.parametrize("name", sorted(_SRC_DELEG))
def test_delegation_positions(js_mode, tmp_path_factory, name):
    bodies = {n: _SRC_GUARD_FN + b + "\napp.use(requireAuth); app.get('/a', h);\n" for n, (b, _) in _SRC_DELEG.items()}
    state, reasons = _state_of(js_mode, tmp_path_factory, "r4_deleg", _PRE3, "", bodies, name)
    assert (state == "protected") == _SRC_DELEG[name][1], f"{name}: {state} {reasons}"


def test_context_delegation_positions(js_mode, tmp_path_factory):
    head = ("import { Hono } from 'hono'\nconst app = new Hono()\n"
            "function cguard(c, next) { if (!c.get('user')) return c.json({}, 401); return next(); }\n")
    tail = "\napp.use('*', mw)\napp.get('/a', (c) => c.json({}))\n"
    ok = head + "const mw = async (c, next) => cguard(c, next)" + tail
    bad_first = head + "const mw = async (c, next) => cguard({ get: () => 1 }, next)" + tail
    bad_next = head + "const mw = async (c, next) => cguard(c, async () => { await next() })" + tail
    assert _src(js_mode, tmp_path_factory, "ctxdeleg_ok", {"app.ts": ok}, hono=True)[0] == "protected"
    assert _src(js_mode, tmp_path_factory, "ctxdeleg_bad1", {"app.ts": bad_first}, hono=True)[0] in _NOT_PROTECTED_SET
    assert _src(js_mode, tmp_path_factory, "ctxdeleg_bad2", {"app.ts": bad_next}, hono=True)[0] in _NOT_PROTECTED_SET


_SRC_ASSIGN = {
    "request_reassigned": "function requireAuth(req, res, next) { req = { user: 1 }; if (!req.user) return res.status(401).end(); next(); }",
    "request_reassigned_later": "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); req = {}; next(); }",
    "request_reassigned_in_closure": "function requireAuth(req, res, next) { const f = () => { req = { user: 1 }; }; f(); if (!req.user) return res.status(401).end(); next(); }",
    "request_destructured_assign": "function requireAuth(req, res, next) { [req] = [{ user: 1 }]; if (!req.user) return res.status(401).end(); next(); }",
    "request_incremented": "function requireAuth(req, res, next) { req++; if (!req.user) return res.status(401).end(); next(); }",
    "next_reassigned": "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next = () => {}; next(); }",
    "next_reassigned_in_closure": "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); const f = () => { next = null; }; f(); next(); }",
    "callback_err_reassigned": f"function requireAuth(req, res, next) {{ jwt.verify({_SRC_T}, k, (err, d) => {{ err = null; if (err) return res.status(401).end(); next(); }}); }}",
    "callback_err_reassigned_in_closure": f"function requireAuth(req, res, next) {{ jwt.verify({_SRC_T}, k, (err, d) => {{ const clear = () => {{ err = null; }}; clear(); if (err) return res.status(401).end(); next(); }}); }}",
    "callback_decoded_reassigned": f"function requireAuth(req, res, next) {{ jwt.verify({_SRC_T}, k, (err, d) => {{ d = {{}}; if (!d) return res.status(401).end(); next(); }}); }}",
    "catch_param_reassigned": f"function requireAuth(req, res, next) {{ try {{ jwt.verify({_SRC_T}, k); }} catch (e) {{ e = undefined; return next(e); }} next(); }}",
    "callback_err_ok": f"function requireAuth(req, res, next) {{ jwt.verify({_SRC_T}, k, (err, d) => {{ if (err) return res.status(401).end(); next(); }}); }}",
    "request_not_reassigned": "function requireAuth(req, res, next) { const other = { user: 1 }; if (!req.user) return res.status(401).end(); next(); }",
}


@pytest.mark.parametrize("name", sorted(_SRC_ASSIGN))
def test_assigned_parameters_lose_their_meaning(js_mode, tmp_path_factory, name):
    bodies = {n: b + "\napp.use(requireAuth); app.get('/a', h);\n" for n, b in _SRC_ASSIGN.items()}
    state, reasons = _state_of(js_mode, tmp_path_factory, "r4_assign", _PRE3, "", bodies, name)
    ok = name in ("callback_err_ok", "request_not_reassigned")
    assert (state == "protected") == ok, f"{name}: {state} {reasons}"


_SRC_NEXT_ERR_PRE = ("const createError = require('http-errors');\nconst httpErrors = require('http-errors');\n"
                    "function handleError(e) { }\nfunction makeError(m) { return new Error(m); }\n")
_SRC_NEXT_ERR = {
    # an error argument is never a pass-through: only the later next() needs the proof
    "new_error": ("if (!req.user) return next(new Error('no')); next();", True),
    "http_errors_default": ("if (!req.user) return next(createError(401)); next();", True),
    "http_errors_member": ("if (!req.user) return next(httpErrors.Unauthorized()); next();", True),
    # what a catch block receives may be undefined (`throw x`, a library that rejects with nothing)
    "catch_parameter": (f"try {{ jwt.verify({_SRC_T}, k); }} catch (e) {{ return next(e); }} next();", False),
    "new_custom_class": ("if (!req.user) return next(new HttpError(401)); next();", True),
    # anything else may be undefined: a pass-through
    "first_party_error_named": (f"try {{ jwt.verify({_SRC_T}, k); }} catch (e) {{ return next(handleError(e)); }} next();", False),
    "name_ends_in_error": (f"try {{ jwt.verify({_SRC_T}, k); }} catch (e) {{ return next(buildError(e)); }} next();", False),
    "first_party_make_error": (f"try {{ jwt.verify({_SRC_T}, k); }} catch (e) {{ return next(makeError('x')); }} next();", False),
    "unrelated_variable": (f"const err = req.query.e; try {{ jwt.verify({_SRC_T}, k); }} catch (e) {{ return next(err); }} next();", False),
    "string_route": (f"try {{ jwt.verify({_SRC_T}, k); }} catch (e) {{ return next('route'); }} next();", False),
}


@pytest.mark.parametrize("name", sorted(_SRC_NEXT_ERR))
def test_next_error_arguments(js_mode, tmp_path_factory, name):
    bodies = {n: _SRC_NEXT_ERR_PRE + f"function requireAuth(req, res, next) {{ {b} }}\napp.use(requireAuth); app.get('/a', h);\n"
              for n, (b, _) in _SRC_NEXT_ERR.items()}
    state, reasons = _state_of(js_mode, tmp_path_factory, "r4_nexterr", _PRE3, "", bodies, name)
    assert (state == "protected") == _SRC_NEXT_ERR[name][1], f"{name}: {state} {reasons}"


_SRC_CATCH_PASS = {
    "thrown_variable": "const nothing = undefined;\nasync function chk() { throw nothing }\n",
    "library_rejects": "const { check: chk } = require('weird-lib');\n",
    "nothing_thrown_in_the_project": "async function chk() { throw new Error('x') }\n",
}


@pytest.mark.parametrize("name", sorted(_SRC_CATCH_PASS))
def test_next_of_a_catch_parameter_is_a_pass_through(js_mode, tmp_path_factory, name):
    mw = (_SRC_CATCH_PASS[name] + "async function requireAuth(req, res, next) { try { await chk(req); "
          f"jwt.verify({_SRC_T}, k); }} catch (e) {{ return next(e); }} next(); }}\n"
          "app.use(requireAuth); app.get('/a', h);\n")
    state, reasons = _src(js_mode, tmp_path_factory, f"catch_{name}", {"app.js": _SRC_HEAD + mw})
    assert state == "unknown", (state, reasons)


_SRC_FLAGS = {
    "authenticated_true": ("req.session.authenticated === true", True),
    "logged_in_true": ("req.session.loggedIn === true", True),
    "is_logged_in_true": ("req.session.isLoggedIn === true", True),
    "is_authenticated_true": ("req.session.isAuthenticated === true", True),
    "authenticated_false_string": ("req.session.authenticated === 'false'", False),
    "authenticated_yes": ("req.session.authenticated === 'yes'", False),
    "logged_in_one": ("req.session.loggedIn === 1", False),
    "logged_in_string_true": ("req.session.loggedIn === 'true'", False),
    "is_logged_in_zero_string": ("req.session.isLoggedIn === '0'", False),
    "user_id_string": ("req.session.userId === 'abc'", True),
    "user_id_false_string": ("req.session.userId === 'false'", False),
    "user_id_zero_string": ("req.session.userId === '0'", False),
    "user_id_null_string": ("req.session.userId === 'null'", False),
    "user_id_undefined_string": ("req.session.userId === 'undefined'", False),
    "user_id_guest": ("req.session.userId === 'guest'", False),
    "user_id_anonymous": ("req.session.userId === 'Anonymous'", False),
    "user_id_public": ("req.session.userId === 'PUBLIC'", False),
    "user_id_false_capital": ("req.session.userId === 'False'", False),
    "role_admin": ("req.user.role === 'admin'", True),
    "role_guest": ("req.user.role === 'guest'", False),
    "role_anonymous": ("req.user.role === 'anonymous'", False),
    "role_public": ("req.user.role === 'public'", False),
    "role_false": ("req.user.active === 'false'", False),
    "level_zero_string": ("req.user.level === '0'", False),
    "role_number": ("req.user.level === 2", True),
    "role_not_guest": ("req.user.role !== 'guest'", False),
    "role_not_admin": ("req.user.role !== 'admin'", False),  # true for any other role, so it proves nothing
    "is_guest_true": ("req.user.isGuest === true", False),
    "is_anonymous_true": ("req.user.isAnonymous === true", False),
    "guest_flag": ("req.user.guest === true", False),
    "is_guest_truthy": ("req.user.isGuest", False),
    "anonymous_truthy": ("req.user.anonymous", False),
    "method_on_user": ("req.user.hasRole('x')", True),
}


def _src_flag_bodies():
    out = {}
    for n, (cond, ok) in _SRC_FLAGS.items():
        # the guard denies unless `cond`, so a proven `cond` has to prove authentication
        out[n] = (f"function requireAuth(req, res, next) {{ if (!({cond})) return res.status(401).end(); next(); }}\n"
                  "app.use(requireAuth); app.get('/a', h);\n")
    return out


_SRC_FLAG_BODIES = _src_flag_bodies()


@pytest.mark.parametrize("name", sorted(_SRC_FLAG_BODIES))
def test_flag_and_guest_comparisons(js_mode, tmp_path_factory, name):
    state, reasons = _state_of(js_mode, tmp_path_factory, "r4_flags", _PRE3, "", _SRC_FLAG_BODIES, name)
    assert (state == "protected") == _SRC_FLAGS[name][1], f"{name}: {state} {reasons}"


_SRC_FLAGS_DENY = {
    # `if (cond) return 401; next()`: next() is reached when `cond` is false
    "deny_not_admin": ("req.user.role !== 'admin'", True),
    "deny_not_guest": ("req.user.role !== 'guest'", False),
    "deny_not_anonymous": ("req.user.role !== 'Anonymous'", False),
    "deny_not_public": ("req.user.role !== 'public'", False),
    "deny_not_zero_string": ("req.user.level !== '0'", False),
    "deny_not_false_string": ("req.user.active !== 'false'", False),
    "deny_not_number": ("req.user.level !== 3", True),
    "deny_authenticated_not_true": ("req.session.authenticated !== true", True),
    "deny_authenticated_not_false_string": ("req.session.authenticated !== 'false'", False),
    "deny_logged_in_loose_not_true": ("req.session.loggedIn != 'yes'", False),
    "deny_is_guest_not_true": ("req.user.isGuest !== true", False),
    "deny_user_id_not_value": ("req.session.userId !== 'abc'", True),
    "deny_user_id_not_guest": ("req.session.userId !== 'guest'", False),
}


def _src_flag_deny_bodies():
    return {n: (f"function requireAuth(req, res, next) {{ if ({cond}) return res.status(401).end(); next(); }}\n"
                "app.use(requireAuth); app.get('/a', h);\n") for n, (cond, _) in _SRC_FLAGS_DENY.items()}


_SRC_FLAG_DENY_BODIES = _src_flag_deny_bodies()


@pytest.mark.parametrize("name", sorted(_SRC_FLAG_DENY_BODIES))
def test_flag_comparisons_that_deny(js_mode, tmp_path_factory, name):
    state, reasons = _state_of(js_mode, tmp_path_factory, "r4_flags_deny", _PRE3, "", _SRC_FLAG_DENY_BODIES, name)
    assert (state == "protected") == _SRC_FLAGS_DENY[name][1], f"{name}: {state} {reasons}"


def test_negated_guest_check_proves_nothing(js_mode, tmp_path_factory):
    tail = "app.use(requireAuth); app.get('/a', h);\n"
    bodies = {
        "not_guest_denies": "function requireAuth(req, res, next) { if (!req.user.isGuest) return res.status(401).end(); next(); }\n" + tail,
        "not_guest_passes": "function requireAuth(req, res, next) { if (!req.user?.isGuest) return next(); res.status(401).end(); }\n" + tail,
        "guest_only_passes": "function requireAuth(req, res, next) { if (req.user.isGuest) return next(); res.status(401).end(); }\n" + tail,
    }
    for n in bodies:
        assert _state_of(js_mode, tmp_path_factory, "r4_guest", _PRE3, "", bodies, n)[0] in _NOT_PROTECTED_SET, n


# -- object members and shared options -----------------------------------------------------------

_SRC_MEMBER_HEAD = (_SRC_HEAD + "function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n"
                   "function noop(req, res, next) { next(); }\n")
_SRC_MEMBER_USE = "app.get('/a', m.auth, h);\n"
_SRC_MEMBERS = {
    # (code that declares and uses `m`, protected?)
    "plain": ("const m = { auth: requireAuth };\n", True),
    "reads_and_member_calls": ("const m = { auth: requireAuth, name: 'x', ping() {} };\nconsole.log(m.name);\nm.ping();\n", True),
    "exported": ("const m = { auth: requireAuth };\nmodule.exports = m;\n", True),
    "spread_into_another_object": ("const m = { auth: requireAuth };\nconst copy = { ...m };\n", True),
    "passed_whole_to_a_library": ("const m = { auth: requireAuth };\nconst _ = require('lodash');\n_.freeze(m);\n", True),
    "member_write": ("const m = { auth: requireAuth };\nif (process.env.X) m.auth = noop;\n", False),
    "computed_write": ("const m = { auth: requireAuth };\nif (process.env.X) m['auth'] = noop;\n", False),
    "write_in_function": ("const m = { auth: requireAuth };\nfunction patch() { m.auth = noop; }\n", False),
    "compound_write": ("const m = { auth: requireAuth };\nm.auth ||= noop;\n", False),
    "alias": ("const m = { auth: requireAuth };\nconst n = m;\nn.auth = noop;\n", False),
    "alias_unused": ("const m = { auth: requireAuth };\nconst n = m;\n", False),
    "delete_member": ("const m = { auth: requireAuth };\ndelete m.auth;\n", False),
    "object_assign_target": ("const m = { auth: requireAuth };\nObject.assign(m, { auth: noop });\n", False),
    "define_property": ("const m = { auth: requireAuth };\nObject.defineProperty(m, 'auth', { value: noop });\n", False),
    "first_party_call": ("const m = { auth: requireAuth };\nfunction mutate(o) { o.auth = noop; }\nmutate(m);\n", False),
    "unresolved_call": ("const m = { auth: requireAuth };\nmystery(m);\n", False),
    "returned_from_function": ("const m = { auth: requireAuth };\nfunction get() { return m; }\nget().auth = noop;\n", False),
    "destructuring_assignment_target": ("const m = { auth: requireAuth };\n({ auth: m.auth } = { auth: noop });\n", False),
    "reassigned": ("let m = { auth: requireAuth };\nif (process.env.X) m = { auth: noop };\n", False),
}


@pytest.mark.parametrize("name", sorted(_SRC_MEMBERS))
def test_object_members_need_an_unchanged_object(js_mode, tmp_path_factory, name):
    code, ok = _SRC_MEMBERS[name]
    state, reasons = _src(js_mode, tmp_path_factory, f"m_{name}", {"app.js": _SRC_MEMBER_HEAD + code + _SRC_MEMBER_USE})
    assert (state == "protected") == ok, f"{name}: {state} {reasons}"


_SRC_LIB_AUTH = ("const requireAuth = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };\n"
                "const noop = (req, res, next) => next();\n")
_SRC_XFILE = {
    # (files, protected?)
    "module_exports_object": ({"lib/m.js": _SRC_LIB_AUTH + "module.exports = { auth: requireAuth, other: noop };\n",
                               "app.js": _SRC_HEAD + "const m = require('./lib/m');\n" + _SRC_MEMBER_USE}, True),
    "module_exports_named_import": ({"lib/m.js": _SRC_LIB_AUTH + "module.exports = { auth: requireAuth };\n",
                                     "app.js": _SRC_HEAD + "const { auth } = require('./lib/m');\napp.get('/a', auth, h);\n"}, True),
    "exports_property_object": ({"lib/m.js": _SRC_LIB_AUTH + "exports.m = { auth: requireAuth };\n",
                                 "app.js": _SRC_HEAD + "const { m } = require('./lib/m');\n" + _SRC_MEMBER_USE}, True),
    "mutated_by_another_file": ({"lib/m.js": _SRC_LIB_AUTH + "const m = { auth: requireAuth };\nmodule.exports = m;\n",
                                 "lib/mut.js": "const m = require('./m');\nm.auth = (req, res, next) => next();\n",
                                 "app.js": _SRC_HEAD + "const m = require('./lib/m');\nrequire('./lib/mut');\n" + _SRC_MEMBER_USE}, False),
    "mutated_by_another_file_named": ({"lib/m.js": _SRC_LIB_AUTH + "exports.m = { auth: requireAuth };\n",
                                       "lib/mut.js": "const { m } = require('./m');\nm.auth = (req, res, next) => next();\n",
                                       "app.js": _SRC_HEAD + "const { m } = require('./lib/m');\nrequire('./lib/mut');\n" + _SRC_MEMBER_USE}, False),
    "mutated_by_another_file_esm": ({"lib/m.js": _SRC_LIB_AUTH.replace("const requireAuth", "export const requireAuth").replace("const noop", "export const noop")
                                     + "export const m = { auth: requireAuth };\n",
                                     "lib/mut.js": "import { m } from './m';\nm.auth = (req, res, next) => next();\n",
                                     "app.js": "import express from 'express';\nimport { m } from './lib/m';\nimport './lib/mut';\nconst app = express();\n"
                                               "const h = (req, res) => res.json({});\n" + _SRC_MEMBER_USE}, False),
    "aliased_by_another_file": ({"lib/m.js": _SRC_LIB_AUTH + "const m = { auth: requireAuth };\nmodule.exports = m;\n",
                                 "lib/mut.js": "const m = require('./m');\nconst n = m;\nn.auth = (req, res, next) => next();\n",
                                 "app.js": _SRC_HEAD + "const m = require('./lib/m');\nrequire('./lib/mut');\n" + _SRC_MEMBER_USE}, False),
    "handed_to_code_in_another_file": ({"lib/m.js": _SRC_LIB_AUTH + "const m = { auth: requireAuth };\nmodule.exports = m;\n",
                                        "lib/mut.js": "const m = require('./m');\nrequire('./patch')(m);\n",
                                        "lib/patch.js": "module.exports = (o) => { o.auth = (req, res, next) => next(); };\n",
                                        "app.js": _SRC_HEAD + "const m = require('./lib/m');\nrequire('./lib/mut');\n" + _SRC_MEMBER_USE}, False),
    "only_read_by_another_file": ({"lib/m.js": _SRC_LIB_AUTH + "const m = { auth: requireAuth };\nmodule.exports = m;\n",
                                   "lib/read.js": "const m = require('./m');\nconsole.log(m.auth);\n",
                                   "app.js": _SRC_HEAD + "const m = require('./lib/m');\nrequire('./lib/read');\n" + _SRC_MEMBER_USE}, True),
}


@pytest.mark.parametrize("name", sorted(_SRC_XFILE))
def test_other_files_that_use_the_object(js_mode, tmp_path_factory, name):
    files, ok = _SRC_XFILE[name]
    state, reasons = _src(js_mode, tmp_path_factory, f"x_{name}", dict(files))
    assert (state == "protected") == ok, f"{name}: {state} {reasons}"


_SRC_OPTS = {
    "same_file_plain": ({"app.js": _SRC_HEAD + "const opts = { algorithms: ['HS256'] };\nfunction requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, opts); next(); }\n"
                         "app.use(requireAuth);\napp.get('/a', h);\n"}, True),
    "m_opts_mut_other_file": ({"lib/opts.js": "exports.opts = { algorithms: ['HS256'] };\n",
                               "lib/mut.js": "const { opts } = require('./opts');\nopts.ignoreExpiration = true;\nopts.algorithms = ['none'];\n",
                               "app.js": _SRC_HEAD + "const { opts } = require('./lib/opts');\nrequire('./lib/mut');\n"
                               "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, opts); next(); }\n"
                               "app.use(requireAuth);\napp.get('/a', h);\n"}, False),
    "mutated_in_importing_file": ({"lib/opts.js": "exports.opts = { algorithms: ['HS256'] };\n",
                                   "app.js": _SRC_HEAD + "const { opts } = require('./lib/opts');\nopts.ignoreExpiration = true;\n"
                                   "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, opts); next(); }\n"
                                   "app.use(requireAuth);\napp.get('/a', h);\n"}, False),
    "imported_and_only_read": ({"lib/opts.js": "exports.opts = { algorithms: ['HS256'] };\n",
                                "app.js": _SRC_HEAD + "const { opts } = require('./lib/opts');\n"
                                "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, opts); next(); }\n"
                                "app.use(requireAuth);\napp.get('/a', h);\n"}, True),
    "imported_module_namespace_mutated": ({"lib/opts.js": "exports.opts = { algorithms: ['HS256'] };\n",
                                           "lib/mut.js": "const o = require('./opts');\no.opts.ignoreExpiration = true;\n",
                                           "app.js": _SRC_HEAD + "const { opts } = require('./lib/opts');\nrequire('./lib/mut');\n"
                                           "function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, k, opts); next(); }\n"
                                           "app.use(requireAuth);\napp.get('/a', h);\n"}, False),
}


@pytest.mark.parametrize("name", sorted(_SRC_OPTS))
def test_shared_option_objects(js_mode, tmp_path_factory, name):
    files, ok = _SRC_OPTS[name]
    state, reasons = _src(js_mode, tmp_path_factory, f"o_{name}", dict(files))
    if js_mode == "degraded" and name == "imported_and_only_read":
        assert state in {"protected", "unknown"}  # the tree-sitter frontend cannot follow this import (unknown is fine)
        return
    assert (state == "protected") == ok, f"{name}: {state} {reasons}"


# -- the two assumption switches (checks/jsengine/assumptions.py) ------------------------------------------

_ASM_HEAD = ("const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
             "const jwt = require('jsonwebtoken');\nconst crypto = require('crypto');\n")
_ASM_USE = "app.use(mw);\napp.get('/a', h);\n"


def _asm_fn(body, pre="", sig="req, res, next"):
    return f"{pre}function mw({sig}) {{ {body} }}\n"


def _asm_verify(key, pre=""):
    return _asm_fn(f"try {{ jwt.verify(req.headers.authorization, {key}) }} catch (e) {{ return res.status(401).end() }} next();",
                   pre)


_NEEDS_STATE = {
    "session_guard": _asm_fn("if (!req.session.userId) return res.status(401).end(); next();"),
    "user_guard": _asm_fn("if (!req.user) return res.status(401).end(); next();"),
    "is_authenticated": _asm_fn("if (!req.isAuthenticated()) return res.status(401).end(); next();"),
    "locals_guard": _asm_fn("if (!res.locals.user) return res.status(401).end(); next();"),
    "literal_compare": _asm_fn("if (req.user.role !== 'admin') return res.status(403).end(); next();"),
    "no_deny_form": _asm_fn("if (req.user) next();"),
    "delegated": ("function inner(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n"
                  "function mw(req, res, next) { inner(req, res, next); }\n"),
    "helper_term": _asm_fn("if (!current(req)) return res.status(401).end(); next();",
                           "function current(req) { return req.user }\n"),
    "ensure_logged_in": "const { ensureLoggedIn } = require('connect-ensure-login');\nconst mw = ensureLoggedIn();\n",
}
_NEEDS_ENV = {
    "verify_env_key": _asm_verify("process.env.JWT_SECRET"),
    "verify_env_template": _asm_verify("`${process.env.JWT_SECRET}`"),
    "verify_env_string": _asm_verify("String(process.env.JWT_SECRET)"),
    "verify_env_concat": _asm_verify("process.env.JWT_SECRET + ''"),
    "verify_env_fallback": _asm_verify("process.env.JWT_SECRET || 'dev-secret'"),
    "verify_env_config": _asm_verify("config.jwtSecret", "const config = { jwtSecret: process.env.JWT_SECRET || 'x' };\n"),
    "jose_env": ("const { jwtVerify } = require('jose');\nasync function mw(req, res, next) { try { await jwtVerify("
                 "req.headers.authorization, new TextEncoder().encode(process.env.JWT_SECRET)) } "
                 "catch (e) { return res.status(401).end() } next(); }\n"),
    "secret_compare": _asm_fn("if (req.headers['x-api-key'] !== process.env.API_KEY) return res.status(401).end(); next();"),
    "secret_compare_no_deny": _asm_fn("if (req.headers['x-api-key'] === process.env.API_KEY) next();"),
    "timing_safe": _asm_fn("if (!crypto.timingSafeEqual(Buffer.from(req.headers['x-api-key']), "
                           "Buffer.from(process.env.API_KEY))) return res.status(401).end(); next();"),
}
_NEEDS_NEITHER = {
    "literal_key": _asm_verify("'literal-secret'"),
    "const_key": _asm_verify("K", "const K = 'literal-secret';\n"),
    "jose_literal": ("const { jwtVerify } = require('jose');\nconst secret = new TextEncoder().encode('s');\n"
                     "async function mw(req, res, next) { try { await jwtVerify(req.headers.authorization, secret) } "
                     "catch (e) { return res.status(401).end() } next(); }\n"),
}


def _asm(monkeypatch, state=False, env=False):
    from checks.jsengine import assumptions

    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", state)
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", env)


def _asm_state(tmp_path, decl):
    auths, _, _ = _run(tmp_path, {"app.js": _ASM_HEAD + decl + _ASM_USE})
    return auths["/a"]["state"], " | ".join(auths["/a"]["reasons"])


def test_assumptions_are_off_by_default():
    from checks.jsengine import assumptions

    assert assumptions.TRUST_SERVER_STATE is False and assumptions.ASSUME_ENV_SECRETS is False


@pytest.mark.parametrize("name", sorted(_NEEDS_STATE))
def test_server_state_results_are_unknown_by_default(tmp_path, js_mode, monkeypatch, name):
    _asm(monkeypatch, env=True)  # the other switch does not help
    state, why = _asm_state(tmp_path, _NEEDS_STATE[name])
    assert state == "unknown", why
    assert "server-set login state" in why


@pytest.mark.parametrize("name", sorted(_NEEDS_STATE))
def test_server_state_results_with_the_state_switch_on(tmp_path, js_mode, monkeypatch, name):
    _asm(monkeypatch, state=True)
    state, why = _asm_state(tmp_path, _NEEDS_STATE[name])
    # a next() call that is only conditional, with no deny, is protective under the switch
    assert state == "protected", why


@pytest.mark.parametrize("name", sorted(_NEEDS_ENV))
def test_env_secret_results_are_unknown_by_default(tmp_path, js_mode, monkeypatch, name):
    _asm(monkeypatch, state=True)
    state, why = _asm_state(tmp_path, _NEEDS_ENV[name])
    assert state == "unknown", why
    assert "process.env secret" in why


@pytest.mark.parametrize("name", sorted(_NEEDS_ENV))
def test_env_secret_results_with_the_env_switch_on(tmp_path, js_mode, monkeypatch, name):
    _asm(monkeypatch, env=True)
    state, why = _asm_state(tmp_path, _NEEDS_ENV[name])
    assert state == "protected", why


@pytest.mark.parametrize("name", sorted(_NEEDS_NEITHER))
def test_literal_keys_need_no_switch(tmp_path, js_mode, name):
    state, why = _asm_state(tmp_path, _NEEDS_NEITHER[name])
    assert state == "protected", why


# -- table middleware: only known options, and never a function --------------------------------------------

_TBL_PRE = ("const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
            "const { expressjwt } = require('express-jwt');\nconst { auth } = require('express-openid-connect');\n"
            "const basicAuth = require('express-basic-auth');\nconst jwks = require('jwks-rsa');\n"
            "const passport = require('passport');\n" + _JWT_STRATEGY)
_TBL_EXPRESS = {
    "jwt_literal": "expressjwt({ secret: 'k', algorithms: ['HS256'], audience: 'a', issuer: 'i', requestProperty: 'auth', credentialsRequired: true })",
    "oidc_default": "auth()",
    "oidc_options": "auth({ authRequired: true, secret: 'x', baseURL: 'http://a', clientID: 'c', issuerBaseURL: 'https://i' })",
    "basic_users": "basicAuth({ users: { admin: 'pw' }, challenge: true, realm: 'r' })",
    "passport_options": "passport.authenticate('jwt', { session: false, failureRedirect: '/login' })",
}
_TBL_EXPRESS_UNKNOWN = {
    "jwt_secret_function": "expressjwt({ secret: (req, token) => req.query.k, algorithms: ['HS256'] })",
    "jwt_secret_library_resolver": "expressjwt({ secret: jwks.expressJwtSecret({ jwksUri: 'https://i' }), algorithms: ['RS256'] })",
    "jwt_secret_empty": "expressjwt({ secret: '', algorithms: ['HS256'] })",
    "jwt_is_revoked": "expressjwt({ secret: 'k', algorithms: ['HS256'], isRevoked: async () => false })",
    "jwt_get_token": "expressjwt({ secret: 'k', algorithms: ['HS256'], getToken: (req) => 'x' })",
    "jwt_alg_none": "expressjwt({ secret: 'k', algorithms: ['none'] })",
    "jwt_unknown_option": "expressjwt({ secret: 'k', algorithms: ['HS256'], clockTolerance: 1e9 })",
    "jwt_value_from_call": "expressjwt({ secret: 'k', algorithms: ['HS256'], audience: pick() })",
    "oidc_auth_not_required": "auth({ authRequired: false })",
    "oidc_hook": "auth({ afterCallback: (req, res, s) => s })",
    "basic_authorizer": "basicAuth({ authorizer: (u, p) => true })",
    "basic_authorizer_name": "basicAuth({ authorizer: allow })",
    "basic_response_function": "basicAuth({ users: { a: 'pw' }, unauthorizedResponse: (req) => 'no' })",
    "basic_spread": "basicAuth({ users: { a: 'pw' }, ...extra })",
    "passport_unknown_option": "passport.authenticate('jwt', { session: false, verify: true })",
    "auth_express_never_rejects": "ExpressAuth({ providers: [] })",
}
_TBL_ENV = {  # protected only with the env switch on
    "jwt_env": "expressjwt({ secret: process.env.JWT_SECRET, algorithms: ['HS256'] })",
    "jwt_env_fallback": "expressjwt({ secret: process.env.JWT_SECRET || 'dev', algorithms: ['HS256'] })",
    "oidc_env": "auth({ secret: process.env.SECRET })",
    "basic_env": "basicAuth({ users: { admin: process.env.ADMIN_PASSWORD } })",
}
_TBL_HONO_PRE = ("import { Hono } from 'hono'\nimport { jwt } from 'hono/jwt'\nimport { jwk } from 'hono/jwk'\n"
                 "import { bearerAuth } from 'hono/bearer-auth'\nimport { basicAuth } from 'hono/basic-auth'\n"
                 "import { clerkMiddleware } from '@hono/clerk-auth'\nconst app = new Hono()\n")
_TBL_HONO = {
    "jwt": "jwt({ secret: 's', alg: 'HS256' })",
    "jwk": "jwk({ jwks_uri: 'https://i/jwks' })",
    "bearer": "bearerAuth({ token: 't', realm: 'r' })",
    "basic": "basicAuth({ username: 'u', password: 'p' })",
    "basic_two_users": "basicAuth({ username: 'u', password: 'p' }, { username: 'v', password: 'q' })",
}
_TBL_HONO_UNKNOWN = {
    "clerk_only_reads_auth": "clerkMiddleware()",
    "bearer_verify": "bearerAuth({ verifyToken: async (t, c) => true })",
    "basic_verify": "basicAuth({ verifyUser: (u, p, c) => true })",
    "basic_second_user_function": "basicAuth({ username: 'u', password: 'p' }, { verifyUser: () => true })",
    "jwk_allow_anon": "jwk({ jwks_uri: 'https://i/jwks', allow_anon: true })",
    "jwk_uri_function": "jwk({ jwks_uri: (c) => c.req.query('u') })",
    "bearer_no_token": "bearerAuth({ token: '' })",
}


def _tbl_bodies(table, hono=False):
    if hono:
        return {n: f"app.use('/a', {e})\napp.get('/a', (c) => c.json({{}}))\n" for n, e in table.items()}
    return {n: f"app.use({e});\napp.get('/a', h);\n" for n, e in table.items()}


@pytest.mark.parametrize("name", sorted({**_TBL_EXPRESS, **_TBL_EXPRESS_UNKNOWN, **_TBL_ENV}))
def test_express_table_options_are_an_allowlist(js_mode, tmp_path_factory, name):
    bodies = _tbl_bodies({**_TBL_EXPRESS, **_TBL_EXPRESS_UNKNOWN, **_TBL_ENV})
    pre = _TBL_PRE + "const { ExpressAuth } = require('@auth/express');\n"
    state, reasons = _state_of(js_mode, tmp_path_factory, "tbl", pre, "", bodies, name)
    assert (state == "protected") == (name in _TBL_EXPRESS), f"{name}: {state} {reasons}"


@pytest.mark.parametrize("name", sorted({**_TBL_HONO, **_TBL_HONO_UNKNOWN}))
def test_hono_table_options_are_an_allowlist(js_mode, tmp_path_factory, name):
    bodies = _tbl_bodies({**_TBL_HONO, **_TBL_HONO_UNKNOWN}, hono=True)
    state, reasons = _state_of(js_mode, tmp_path_factory, "tbl_hono", _TBL_HONO_PRE, "", bodies, name, hono=True)
    assert (state == "protected") == (name in _TBL_HONO), f"{name}: {state} {reasons}"


@pytest.mark.parametrize("name", sorted(_TBL_ENV))
def test_table_secrets_from_the_environment_need_the_env_switch(tmp_path, js_mode, monkeypatch, name):
    _asm(monkeypatch, env=True)
    auths, _, _ = _run(tmp_path, {"app.js": _TBL_PRE + _tbl_bodies(_TBL_ENV)[name]})
    assert auths["/a"]["state"] == "protected", auths["/a"]["reasons"]
    project.reset_cache()
    _asm(monkeypatch)
    model = project.get_model(tmp_path)
    model.cache.clear()
    routes, events = routes_express.discover(model)
    state = auth.resolve(model, routes[0], events)
    assert state.state == "unknown" and any("process.env secret" in r for r in state.reasons), state.reasons


def test_a_library_key_resolver_is_refused_with_the_env_switch_on(tmp_path, js_mode, monkeypatch):
    _asm(monkeypatch, env=True)
    src = ("const { createRemoteJWKSet, jwtVerify } = require('jose');\n"
           "const keys = createRemoteJWKSet(new URL('https://i/jwks'));\n"
           "async function mw(req, res, next) { try { await jwtVerify(req.headers.authorization, keys) } "
           "catch (e) { return res.status(401).end() } next(); }\n")
    assert _asm_state(tmp_path, src)[0] == "unknown"


# -- passport: only strategies whose library checks the credential itself ----------------------------------

_PPS_HEAD = ("const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
             "const passport = require('passport');\nconst { Strategy: JwtStrategy, ExtractJwt } = require('passport-jwt');\n"
             "const GoogleStrategy = require('passport-google-oauth20').Strategy;\n"
             "const LocalStrategy = require('passport-local').Strategy;\n"
             "const BearerStrategy = require('passport-http-bearer').Strategy;\n"
             "const cb = (p, done) => done(null, p);\n"
             "const from = ExtractJwt.fromAuthHeaderAsBearerToken();\n")


def _pps_jwt(options):
    return f"passport.use(new JwtStrategy({options}, cb));\n"


_PPS_JWT_OK = "{ jwtFromRequest: from, secretOrKey: 'k' }"
# name: (registrations, strategy the route asks for, protected)
_PPS = {
    "jwt_literal_key": (_pps_jwt(_PPS_JWT_OK), "jwt", True),
    "jwt_inline_extract": (_pps_jwt("{ jwtFromRequest: ExtractJwt.fromHeader('x'), secretOrKey: 'k', issuer: 'i', "
                                    "audience: 'a', algorithms: ['HS256'], ignoreExpiration: false }"), "jwt", True),
    "google": ("passport.use(new GoogleStrategy({ clientID: 'c', clientSecret: 's', callbackURL: '/cb' }, cb));\n",
               "google", True),
    "google_named": ("passport.use('g', new GoogleStrategy({}, cb));\n", "g", True),
    "google_held_in_a_const": ("const s = new GoogleStrategy({ clientID: 'c' }, cb);\npassport.use(s);\n", "google", True),
    "google_options_from_a_module_object": ("const config = { google: { clientID: process.env.ID } };\n"
                                            "passport.use(new GoogleStrategy(config.google, cb));\n", "google", True),
    "beside_a_local_strategy": (_pps_jwt(_PPS_JWT_OK) + "passport.use(new LocalStrategy({ usernameField: 'e' }, cb));\n"
                                "passport.use(new LocalStrategy(cb));\n", "jwt", True),
    "explicit_name_with_any_options": (_pps_jwt(_PPS_JWT_OK) + "passport.use('g', new GoogleStrategy({ ...pick() }, cb));\n",
                                       "jwt", True),
    "beside_an_unnamed_first_party_class": (_pps_jwt(_PPS_JWT_OK) + "class M {}\npassport.use(new M());\n", "jwt", False),
    "beside_an_unnamed_subclass": (_pps_jwt(_PPS_JWT_OK) + "class M extends JwtStrategy {}\npassport.use(new M({}, cb));\n",
                                   "jwt", False),
    "beside_an_unnamed_unlisted_package": (_pps_jwt(_PPS_JWT_OK) + "const S = require('some-strategy');\n"
                                           "passport.use(new S());\n", "jwt", False),
    "beside_an_exported_instance": (_pps_jwt(_PPS_JWT_OK) + "const s = new GoogleStrategy({}, cb);\npassport.use(s);\n"
                                    "module.exports = { s };\n", "jwt", False),
    "jwt_no_registration": ("", "jwt", False),
    "google_no_registration": ("", "google", False),
    "jwt_key_provider": (_pps_jwt("{ jwtFromRequest: from, secretOrKeyProvider: (req, t, done) => done(null, req.query.k) }"),
                         "jwt", False),
    "jwt_key_and_provider": (_pps_jwt("{ jwtFromRequest: from, secretOrKey: 'k', secretOrKeyProvider: pick }"), "jwt", False),
    "jwt_no_key": (_pps_jwt("{ jwtFromRequest: from }"), "jwt", False),
    "jwt_key_from_request": (_pps_jwt("{ jwtFromRequest: from, secretOrKey: app.locals.k }"), "jwt", False),
    "jwt_env_key": (_pps_jwt("{ jwtFromRequest: from, secretOrKey: process.env.K }"), "jwt", False),
    "jwt_custom_extractor": (_pps_jwt("{ jwtFromRequest: (req) => req.query.t, secretOrKey: 'k' }"), "jwt", False),
    "jwt_no_extractor": (_pps_jwt("{ secretOrKey: 'k' }"), "jwt", False),
    "jwt_ignores_expiry": (_pps_jwt("{ jwtFromRequest: from, secretOrKey: 'k', ignoreExpiration: true }"), "jwt", False),
    "jwt_expiry_unreadable": (_pps_jwt("{ jwtFromRequest: from, secretOrKey: 'k', ignoreExpiration: pick() }"), "jwt", False),
    "jwt_nested_options": (_pps_jwt("{ jwtFromRequest: from, secretOrKey: 'k', jsonWebTokenOptions: { ignoreExpiration: true } }"),
                           "jwt", False),
    "jwt_options_unreadable": ("passport.use(new JwtStrategy(makeOptions(), cb));\n", "jwt", False),
    "local": ("passport.use(new LocalStrategy((u, p, done) => done(null, { id: u })));\n", "local", False),
    "bearer": ("passport.use(new BearerStrategy((t, done) => done(null, {})));\n", "bearer", False),
    "local_under_an_oauth_name": ("passport.use('google', new LocalStrategy((u, p, done) => done(null, {})));\n",
                                  "google", False),
    "one_of_two_registrations_weak": (_pps_jwt(_PPS_JWT_OK) + "passport.use('jwt', new BearerStrategy(cb));\n", "jwt", False),
    "use_bound": (_pps_jwt(_PPS_JWT_OK) + "const use = passport.use.bind(passport);\nuse('jwt', makeAnonymous());\n",
                  "jwt", False),
    "use_aliased": (_pps_jwt(_PPS_JWT_OK) + "const use = passport.use;\n", "jwt", False),
    "use_call": (_pps_jwt(_PPS_JWT_OK) + "passport.use.call(passport, 'jwt', makeAnonymous());\n", "jwt", False),
    "use_apply": (_pps_jwt(_PPS_JWT_OK) + "passport.use.apply(passport, ['jwt', makeAnonymous()]);\n", "jwt", False),
    "use_destructured": (_pps_jwt(_PPS_JWT_OK) + "const { use } = passport;\n", "jwt", False),
    "use_computed": (_pps_jwt(_PPS_JWT_OK) + "passport[process.env.M]('jwt', makeAnonymous());\n", "jwt", False),
    "passport_handed_on": (_pps_jwt(_PPS_JWT_OK) + "require('./setup')(passport);\n", "jwt", False),
}


def _pps_files(name):
    reg, strategy, _ = _PPS[name]
    src = _PPS_HEAD + reg + f"app.get('/a', passport.authenticate('{strategy}', {{ session: false }}), h);\n"
    return {"app.js": src, "setup.js": "module.exports = (p) => { p.use('jwt', makeAnonymous()) };\n"}


@pytest.mark.parametrize("name", sorted(_PPS))
def test_passport_strategies_the_library_checks(js_mode, tmp_path_factory, name):
    state, reasons = _src(js_mode, tmp_path_factory, f"pps_{name}", _pps_files(name))
    assert (state == "protected") == _PPS[name][2], f"{name}: {state} {reasons}"


def test_passport_jwt_env_key_with_the_env_switch_on(js_mode, tmp_path_factory, monkeypatch):
    _asm(monkeypatch, env=True)
    state, reasons = _src(js_mode, tmp_path_factory, "pps_env_on", _pps_files("jwt_env_key"))
    assert state == "protected", (state, reasons)


_PPS_APP = (_PPS_HEAD + _pps_jwt(_PPS_JWT_OK) + "LOAD\n"
            "app.get('/a', passport.authenticate('jwt', { session: false }), h);\n")
# name: (what app.js loads, other files); none of them hides a registration
_PPS_UNHIDDEN = {
    "left_out_but_not_loaded": ("", {"dist/bundle.js": "x = 1;\n", "vendor/lib.js": "x = 1;\n", "a.min.js": "x=1\n"}),
    "json_and_assets": ("require('./config.json'); require('./settings'); require('./logo.svg'); require('./a.css');",
                        {"config.json": "{}", "settings.json": "{}", "vendor/lib.js": "x = 1;\n"}),
    "computed_require_with_nothing_left_out": ("require('./plugins/' + process.env.P);", {}),
    "analysed_file_loaded": ("require('./other');", {"other.js": "module.exports = 1;\n", "vendor/lib.js": "x\n"}),
    "package_loaded": ("require('lodash');", {"vendor/lib.js": "x = 1;\n"}),
    "test_file_registers_a_checked_strategy": ("", {"auth.test.js": (
        "const passport = require('passport');\nconst { Strategy } = require('passport-github2');\n"
        "passport.use(new Strategy({}, () => {}));\n")}),
}


@pytest.mark.parametrize("name", sorted(_PPS_UNHIDDEN))
def test_passport_left_out_files_that_hide_nothing(tmp_path, js_mode, name):
    load, files = _PPS_UNHIDDEN[name]
    auths, _, _ = _run(tmp_path, {"app.js": _PPS_APP.replace("LOAD", load), **files})
    assert auths["/a"]["state"] == "protected", auths["/a"]["reasons"]


def test_passport_type_declaration_import_hides_nothing(tmp_path, js_mode):
    src = ("import express from 'express'\nimport passport from 'passport'\n"
           "import { Strategy as GitHub } from 'passport-github2'\nimport { User } from './types'\n"
           "const app = express()\npassport.use(new GitHub({}, () => {}))\n"
           "app.get('/a', passport.authenticate('github'), (req: any, res: any) => res.json({}))\n")
    files = {"app.ts": src, "types.d.ts": "export interface User { id: string }\n", "vendor/lib.js": "x = 1;\n"}
    auths, _, _ = _run(tmp_path, files)
    assert auths["/a"]["state"] == "protected", auths["/a"]["reasons"]


# name: lines of app.js around the registration that only use what the allowlist names
_PPS_MEMBERS = {
    "session_setup": "app.use(passport.initialize());\napp.use(passport.session());\n",
    "serialisers": ("passport.serializeUser((u, done) => done(null, u.id));\n"
                    "passport.deserializeUser((id, done) => done(null, {}));\n"
                    "passport.transformAuthInfo((i, done) => done(null, i));\n"),
    "authorize": "app.get('/c', passport.authorize('google'), h);\n",
    "inline_require": "app.use(require('passport').initialize());\n",
}


@pytest.mark.parametrize("name", sorted(_PPS_MEMBERS))
def test_passport_listed_members_hide_nothing(tmp_path, js_mode, name):
    src = _PPS_APP.replace("LOAD", _PPS_MEMBERS[name])
    auths, _, _ = _run(tmp_path, {"app.js": src})
    assert auths["/a"]["state"] == "protected", auths["/a"]["reasons"]


def test_passport_exported_and_only_authenticated_with(tmp_path, js_mode):
    setup = ("import passport from 'passport'\nimport { Strategy } from 'passport-github2'\n"
             "passport.use(new Strategy({}, () => {}))\nexport default passport\n")
    app = ("import express from 'express'\nimport passport from './auth.mjs'\nconst app = express()\n"
           "app.use(passport.initialize())\n"
           "app.get('/a', passport.authenticate('github'), (req, res) => res.json({}))\n")
    auths, _, _ = _run(tmp_path, {"app.mjs": app, "auth.mjs": setup})
    assert auths["/a"]["state"] == "protected", auths["/a"]["reasons"]


# -- express-jwt `.unless({ path: [...] })` ---------------------------------------------------------------

_UNL_PRE = ("const express = require('express');\nconst app = express();\nconst r = express.Router();\n"
            "const h = (req, res) => res.json({});\nconst { expressjwt } = require('express-jwt');\n"
            "const mw = expressjwt({ secret: 'k', algorithms: ['HS256'] });\n")


def _unl(options, route="/a", how="use"):
    call = f"mw.unless({options})"
    if how == "use":
        return f"app.use({call});\napp.get('{route}', h);\n"
    if how == "route":
        return f"app.get('{route}', {call}, h);\n"
    return f"app.use({call});\nr.get('{route}', h);\napp.use('/api', r);\n"


# name: (source, route, state)
_UNLESS = {
    "other_path": (_unl("{ path: ['/login'] }"), "/a", "protected"),
    "single_string": (_unl("{ path: '/login' }"), "/a", "protected"),
    "list_variable": ("const open = ['/login', '/health'];\n" + _unl("{ path: open }"), "/a", "unknown"),
    "listed": (_unl("{ path: ['/login', '/a'] }"), "/a", "unprotected"),
    "listed_route_level": (_unl("{ path: ['/a'] }", how="route"), "/a", "unprotected"),
    "other_route_level": (_unl("{ path: ['/b'] }", how="route"), "/a", "protected"),
    "case_variant": (_unl("{ path: ['/A'] }"), "/a", "unknown"),
    "slash_variant": (_unl("{ path: ['/a/'] }"), "/a", "unknown"),
    "parameter_could_match": (_unl("{ path: ['/users/me'] }", "/users/:id"), "/users/:id", "unknown"),
    "parameter_cannot_match": (_unl("{ path: ['/login'] }", "/users/:id"), "/users/:id", "protected"),
    "parameter_after_another_prefix": (_unl("{ path: ['/api/auth/login'] }", "/api/users/:id"),
                                       "/api/users/:id", "protected"),
    "parameter_could_swallow_a_backslash": (_unl("{ path: ['/api/auth/login'] }", "/api/:x"), "/api/:x", "unknown"),
    "parameter_prefix_in_another_case": (_unl("{ path: ['/api/auth/login'] }", "/API/:x"), "/API/:x", "unknown"),
    "parameter_listed_collection": (_unl("{ path: ['/users'] }", "/users/:id"), "/users/:id", "protected"),
    "optional_parameter": (_unl("{ path: ['/users'] }", "/users/:id?"), "/users/:id?", "unknown"),
    "wildcard_could_match": (_unl("{ path: ['/files/x/y'] }", "/files/*"), "/files/*", "unknown"),
    "wildcard_cannot_match": (_unl("{ path: ['/login'] }", "/files/*"), "/files/*", "protected"),
    "mounted_full_path_listed": (_unl("{ path: ['/api/a'] }", how="mounted"), "/api/a", "unprotected"),
    "mounted_local_path_listed": (_unl("{ path: ['/a'] }", how="mounted"), "/api/a", "protected"),
    "regex": (_unl("{ path: [/^\\/pub/] }"), "/a", "unknown"),
    "object_entry": (_unl("{ path: [{ url: '/x', methods: ['GET'] }] }"), "/a", "unknown"),
    "method_key": (_unl("{ path: ['/x'], method: 'OPTIONS' }"), "/a", "unknown"),
    "ext_key": (_unl("{ ext: ['css'] }"), "/a", "unknown"),
    "custom": (_unl("{ custom: (req) => true }"), "/a", "unknown"),
    "original_url_off": (_unl("{ path: ['/x'], useOriginalUrl: false }"), "/a", "unknown"),
    "function_argument": (_unl("(req) => true"), "/a", "unknown"),
    "no_path": (_unl("{}"), "/a", "unknown"),
    "computed_entry": (_unl("{ path: [process.env.OPEN] }"), "/a", "unknown"),
    "called_on_the_call": ("app.use(expressjwt({ secret: 'k' }).unless({ path: ['/login'] }));\napp.get('/a', h);\n",
                           "/a", "protected"),
    "holder_also_used_as_middleware": ("app.get('/b', mw, h);\nr.use(mw);\n" + _unl("{ path: ['/login'] }"),
                                       "/a", "protected"),
    "holder_in_a_middleware_list": ("app.get('/b', [mw], h);\n" + _unl("{ path: ['/login'] }"), "/a", "protected"),
    "holder_method_overwritten": ("mw.unless = () => h;\n" + _unl("{ path: ['/login'] }"), "/a", "unknown"),
    "list_changed": ("const open = ['/x'];\nopen.push('/a');\n" + _unl("{ path: open }"), "/a", "unknown"),
}


@pytest.mark.parametrize("name", sorted(_UNLESS))
def test_unless_with_literal_paths(tmp_path, js_mode, name):
    src, route, want = _UNLESS[name]
    auths, _, _ = _run(tmp_path, {"app.js": _UNL_PRE + src})
    assert auths[route]["state"] == want, auths[route]["reasons"]


def test_unless_on_another_table_middleware(tmp_path, js_mode):
    src = _PPS_HEAD + _pps_jwt(_PPS_JWT_OK) + ("app.use(passport.authenticate('jwt').unless({ path: ['/login'] }));\n"
                                               "app.get('/a', h);\napp.get('/login', h);\n")
    assert _states(tmp_path, {"app.js": src}) == {"/a": "protected", "/login": "unprotected"}


# -- an export that is written again is not the middleware it was ---------------------------------------------

_XW_LIB = ("const jwt = require('jsonwebtoken');\n"
           "function requireAuth(req, res, next) { try { jwt.verify(req.headers.authorization, 'k') } "
           "catch (e) { return res.status(401).end() } next(); }\n"
           "const noop = (req, res, next) => next();\n")
_XW_HEAD = "const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
_XW_MEMBER = "const m = require('./m');\napp.get('/a', m.auth, h);\n"
_XW_WHOLE = "const auth = require('./m');\napp.get('/a', auth, h);\n"
_XW_NAMED = "const { auth } = require('./m');\nrequire('./patch');\napp.get('/a', auth, h);\n"
# name: (lib/m.js after the two functions, app.js after the app, other files, protected)
_XW = {
    "once": ("exports.auth = requireAuth;\n", _XW_MEMBER, {}, True),
    "once_module_exports": ("module.exports = requireAuth;\n", _XW_WHOLE, {}, True),
    "once_object": ("module.exports = { auth: requireAuth };\n", _XW_MEMBER, {}, True),
    "once_next_to_the_es_marker": ("Object.defineProperty(exports, '__esModule', { value: true });\n"
                                   "exports.auth = requireAuth;\n", _XW_MEMBER, {}, True),
    "module_object_given_to_the_framework": ("exports.auth = requireAuth;\n",
                                             "const m = require('./m');\napp.locals.x = 1;\napp.get('/a', m.auth, h);\n", {}, True),
    "conditional_second_write": ("exports.auth = requireAuth;\nif (process.env.DEV) exports.auth = noop;\n",
                                 _XW_MEMBER, {}, False),
    "conditional_module_exports": ("module.exports = requireAuth;\nif (process.env.T) module.exports = noop;\n",
                                   _XW_WHOLE, {}, False),
    "module_exports_member": ("exports.auth = requireAuth;\nmodule.exports.auth = noop;\n", _XW_MEMBER, {}, False),
    "object_then_member": ("module.exports = { auth: requireAuth };\nmodule.exports.auth = noop;\n", _XW_MEMBER, {}, False),
    "written_in_a_function": ("exports.auth = requireAuth;\nexports.disable = () => { exports.auth = noop };\n",
                              _XW_MEMBER, {}, False),
    "this_in_a_method": ("module.exports = { auth: requireAuth, off() { this.auth = noop } };\n", _XW_MEMBER, {}, False),
    "define_property": ("exports.auth = requireAuth;\nObject.defineProperty(exports, 'auth', { value: noop });\n",
                        _XW_MEMBER, {}, False),
    "object_assign_on_exports": ("exports.auth = requireAuth;\nObject.assign(module.exports, require('./o'));\n",
                                 _XW_MEMBER, {}, False),
    "computed_on_exports": ("exports.auth = requireAuth;\nexports[process.env.N] = noop;\n", _XW_MEMBER, {}, False),
    "module_alias": ("exports.auth = requireAuth;\nconst mod = module;\nmod.exports.auth = noop;\n", _XW_MEMBER, {}, False),
    "reflect_set": ("exports.auth = requireAuth;\nReflect.set(exports, 'auth', noop);\n", _XW_MEMBER, {}, False),
    "exports_alias": ("exports.auth = requireAuth;\nconst e = exports;\ne.auth = noop;\n", _XW_MEMBER, {}, False),
    "importer_assigns_the_module_object": ("module.exports = { auth: requireAuth };\n", _XW_NAMED,
                                           {"patch.js": "const m = require('./lib/m');\nObject.assign(m, { auth: (q, s, n) => n() });\n"}, False),
    "importer_writes_a_member": ("exports.auth = requireAuth;\n", _XW_NAMED,
                                 {"patch.js": "const m = require('./lib/m');\nm.auth = (q, s, n) => n();\n"}, False),
    "importer_writes_through_require": ("exports.auth = requireAuth;\n", _XW_NAMED,
                                        {"patch.js": "require('./lib/m').auth = (q, s, n) => n();\n"}, False),
    "importer_computed_write": ("exports.auth = requireAuth;\n", _XW_NAMED,
                                {"patch.js": "const m = require('./lib/m');\nm[process.env.N] = (q, s, n) => n();\n"}, False),
    "importer_hands_it_on": ("exports.auth = requireAuth;\n", _XW_NAMED,
                             {"patch.js": "const m = require('./lib/m');\nrequire('./other')(m);\n"}, False),
}


@pytest.mark.parametrize("name", sorted(_XW))
def test_an_export_with_a_second_write_is_unknown(tmp_path, js_mode, name):
    lib, app, extra, want = _XW[name]
    auths, _, _ = _run(tmp_path, {"lib/m.js": _XW_LIB + lib, "app.js": _XW_HEAD + app.replace("'./", "'./lib/", 1), **extra})
    assert (auths["/a"]["state"] == "protected") == want, auths["/a"]["reasons"]


# -- case-sensitive routing --------------------------------------------------------------------------------

_CS_HEAD = ("const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
            "const { expressjwt } = require('express-jwt');\nconst mw = expressjwt({ secret: 'k', algorithms: ['HS256'] });\n")
_CS_ROUTES = "app.use('/Admin', mw);\napp.get('/admin/a', h);\napp.get('/Admin/b', h);\n"
_CS = {
    "not_set": ("", True),
    "set_false": ("app.set('case sensitive routing', false);\n", True),
    "router_option_false": ("express.Router({ caseSensitive: false });\n", True),
    "set_true": ("app.set('case sensitive routing', true);\n", False),
    "set_from_env": ("app.set('case sensitive routing', process.env.CS);\n", False),
    "setting_name_in_a_variable": ("const cs = 'case sensitive routing';\napp.set(cs, true);\n", False),
    "enable": ("app.enable('case sensitive routing');\n", False),
    "router_option": ("express.Router({ caseSensitive: true });\n", False),
    "router_option_imported": ("const { Router } = require('express');\nRouter({ caseSensitive: true });\n", False),
    "router_options_unreadable": ("express.Router(require('./opts'));\n", False),
    "router_options_spread": ("express.Router({ ...require('./opts') });\n", False),
}


@pytest.mark.parametrize("name", sorted(_CS))
def test_a_prefix_differing_in_case_with_case_sensitive_routing(tmp_path, js_mode, name):
    setting, covered = _CS[name]
    got = _states(tmp_path, {"app.js": _CS_HEAD + setting + _CS_ROUTES})
    assert got["/Admin/b"] == "protected", got
    assert got["/admin/a"] == ("protected" if covered else "unknown"), got


# -- writes the engine does not read, with server state trusted ----------------------------------------------

_HIDDEN_GUARD = ("const mw = (req, res, next) => { if (!req.session.userId) return res.status(401).end(); next(); };\n")
_GUEST = "module.exports = (req, res, next) => { req.session.userId = 'guest'; next(); };\n"
# name: (extra files, protected with server state trusted)
_HIDDEN = {
    "nothing_hidden": ({}, True),
    "test_file_without_a_state_write": ({"spec/helper.js": "const box = {};\nbox.count = 1;\n"}, True),
    "third_party_dir": ({"node_modules/pkg/index.js": _GUEST}, True),
    "spec_dir_write": ({"spec/guest.js": _GUEST}, False),
    "spec_name_write": ({"guest.spec.js": _GUEST}, False),
    "test_dir_assign_call": ({"test/g.js": "module.exports = (req) => Object.assign(req.session, { userId: 1 });\n"}, False),
    "test_dir_unreadable_key": ({"test/g.js": "module.exports = (req, k) => { req.session[k] = 1; };\n"}, False),
    "minified_file": ({"guest.min.js": _GUEST}, False),
    "bundle_file": ({"guest.bundle.js": _GUEST}, False),
    "big_file": ({"big.js": _GUEST + "//" + "x" * 1_000_001 + "\n"}, False),
    "vendor_dir": ({"vendor/guest.js": _GUEST}, False),
    "out_dir": ({"out/guest.js": _GUEST}, False),
}


@pytest.mark.parametrize("name", sorted(_HIDDEN))
def test_writes_in_files_the_engine_does_not_read(tmp_path, js_mode, monkeypatch, name):
    _asm(monkeypatch, state=True)
    extra, want = _HIDDEN[name]
    auths, _, _ = _run(tmp_path, {"app.js": _ASM_HEAD + _HIDDEN_GUARD + _ASM_USE, **extra})
    assert auths["/a"]["state"] == ("protected" if want else "unknown"), auths["/a"]["reasons"]


def test_a_hidden_write_also_stops_a_table_state_reader(tmp_path, js_mode, monkeypatch):
    _asm(monkeypatch, state=True)
    src = ("const express = require('express');\nconst app = express();\nconst h = (req, res) => res.json({});\n"
           "const { ensureLoggedIn } = require('connect-ensure-login');\napp.get('/a', ensureLoggedIn(), h);\n")
    assert _states(tmp_path, {"app.js": src, "vendor/guest.js": _GUEST}) == {"/a": "unknown"}


# -- guards assigned to exports, and guards reached through re-exports --------------------------

_LOGIN_GUARD = ("exports.isAuthenticated = (req, res, next) => {\n"
                "  if (req.isAuthenticated()) return next();\n  res.redirect('/login') }\n")


def _cfg_app(use="cfg.isAuthenticated", head="const cfg = require('./cfg/passport');\n"):
    return _EXP + head + _H + f"app.get('/a', {use}, h);\n"


def test_guard_assigned_to_exports_is_recognised(tmp_path, js_mode, monkeypatch):
    files = {"cfg/passport.js": _LOGIN_GUARD, "app.js": _cfg_app()}
    assert _states(tmp_path, files) == {"/a": "unknown"}  # login state is set by the server
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    project.reset_cache()
    auths, _, _ = _run(tmp_path, files)
    assert auths["/a"]["state"] == "protected"
    assert "isAuthenticated (cfg/passport.js" in str(auths["/a"])


def test_token_guard_assigned_to_exports_is_protected(tmp_path, js_mode):
    guard = ("const jwt = require('jsonwebtoken');\n"
             "exports.isAuthenticated = (req, res, next) => {\n"
             "  try { jwt.verify(req.headers.authorization, 'literal-key') }\n"
             "  catch (e) { return res.status(401).end() }\n  next() }\n")
    assert _states(tmp_path, {"cfg/passport.js": guard, "app.js": _cfg_app()}) == {"/a": "protected"}


_GUARD = ("const jwt = require('jsonwebtoken');\n"
          "export function guard(req, res, next) {\n"
          "  try { jwt.verify(req.headers.authorization, 'literal-key') }\n"
          "  catch (e) { return res.status(401).end() }\n  next() }\n")


@pytest.mark.parametrize("barrel,head,use", [
    ("export * from './guard'\n", "const b = require('./barrel');\n", "b.guard"),
    ("export * as auth from './guard'\n", "const b = require('./barrel');\n", "b.auth.guard"),
    ("export { guard as check } from './guard'\n", "const { check } = require('./barrel');\n", "check"),
])
def test_guard_through_a_barrel_is_protected(tmp_path, js_mode, barrel, head, use):
    files = {"guard.js": _GUARD, "barrel.js": barrel, "app.js": _cfg_app(use, head)}
    assert _states(tmp_path, files) == {"/a": "protected"}


def test_default_export_guard_factory_is_protected(tmp_path, js_mode):
    mw = ("const { expressjwt } = require('express-jwt');\n"
          "export default expressjwt({ secret: 'k', algorithms: ['HS256'] })\n")
    files = {"mw.js": mw, "app.js": _cfg_app("mw", "const mw = require('./mw');\n")}
    assert _states(tmp_path, files) == {"/a": "protected"}


@pytest.mark.parametrize("writer", [
    None,
    "import { opts } from './barrel'\nopts.credentialsRequired = false\n",
    "import * as all from './barrel'\nall.opts.credentialsRequired = false\n",
])
def test_options_changed_through_a_barrel_are_unknown(tmp_path, js_mode, writer):
    files = {"opts.js": "export const opts = { secret: 'k', algorithms: ['HS256'] }\n",
             "barrel.js": "export * from './opts'\n",
             "app.js": _EXP + "const { expressjwt } = require('express-jwt');\n"
                              "import { opts } from './barrel';\n" + _H
                              + "app.get('/a', expressjwt(opts), h);\n"}
    if writer:
        files["w.js"] = writer
    assert _states(tmp_path, files) == {"/a": "unknown" if writer else "protected"}


def test_unless_of_a_reexported_middleware_is_unknown(tmp_path, js_mode):
    mw = ("const { expressjwt } = require('express-jwt');\n"
          "export const mw = expressjwt({ secret: 'k', algorithms: ['HS256'] })\n")
    files = {"mw.js": mw, "barrel.js": "export * from './mw'\n",
             "app.js": _EXP + "const b = require('./barrel');\n" + _H
                       + "app.get('/a', b.mw.unless({ path: ['/x'] }), h);\n"}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("barrel", ["export * as pp from 'passport'\n", "export { default as pp } from 'passport'\n"])
def test_reexported_passport_object_is_not_followed(tmp_path, js_mode, barrel):
    app = _EXP + _JWT_STRATEGY + _H + "app.get('/a', require('passport').authenticate('jwt', { session: false }), h);\n"
    assert _states(tmp_path, {"app.js": app}) == {"/a": "protected"}
    project.reset_cache()
    assert _states(tmp_path, {"app.js": app, "barrel.js": barrel}) == {"/a": "unknown"}


def test_reexport_of_a_left_out_file_counts_as_unread_source(tmp_path, js_mode):
    app = _EXP + _JWT_STRATEGY + _H + "app.get('/a', require('passport').authenticate('jwt', { session: false }), h);\n"
    files = {"app.js": app, "barrel.js": "export * from './dist/x'\n", "dist/x.js": "export const a = 1\n"}
    assert _states(tmp_path, files) == {"/a": "unknown"}


# -- values handed on through barrels, `export *`, default exports and JSX --------------------------------

_GUARD_HAND = ("const jwt = require('jsonwebtoken');\nfunction need(req, res, next) {\n"
          "  try { jwt.verify(req.headers.authorization, 'k') }\n"
          "  catch (e) { return res.status(401).end() }\n  next() }\n")
_OPEN = "(q, r, n) => n()"
_ESM = "import express from 'express';\nconst app = express();\nconst h = (q, r) => r.json({});\n"


def _app(imports, use):
    return f"{_ESM}{imports}app.get('/a', {use}, h);\n"


_DEF_OBJ = _GUARD_HAND + "export default { auth: need };\n"
_CJS_OBJ = _GUARD_HAND + "module.exports = { auth: need };\n"
_NAMED_OBJ = _GUARD_HAND + "export const g = { auth: need };\n"
_DEF_OPTS = "export default { secret: 'k', algorithms: ['HS256'] };\n"

# (barrel file, writer file, statement of the writer that changes the object it imported as `o`)
_HAND_ONS = {
    "export_clause": ({"b.js": "import o from './x';\nexport { o };\n"}, "import { o } from './b';\n", "o"),
    "export_default": ({"b.js": "import o from './x';\nexport default o;\n"}, "import o from './b';\n", "o"),
    "export_default_obj": ({"b.js": "import o from './x';\nexport default { o };\n"},
                           "import b from './b';\n", "b.o"),
    "export_default_deeper": ({"b.js": "import o from './x';\nexport default { k: [{ o }] };\n"},
                              "import b from './b';\n", "b.k[0].o"),
    "cast": ({"b.ts": "import o from './x';\nexport default o as any;\n"}, "import o from './b';\n", "o"),
    "exports_member": ({"b.js": "import o from './x';\nexports.o = o;\n"}, "const { o } = require('./b');\n", "o"),
    "module_exports": ({"b.js": "import o from './x';\nmodule.exports = o;\n"}, "const o = require('./b');\n", "o"),
    "two_hops": ({"b.js": "import o from './x';\nexport { o };\n", "c.js": "export * from './b';\n"},
                 "import { o } from './c';\n", "o"),
    "renamed_twice": ({"b.js": "import o from './x';\nexport { o as p };\n",
                       "c.js": "import { p } from './b';\nexport { p as q };\n"}, "import { q } from './c';\n", "q"),
    "cjs_barrel": ({"b.js": "module.exports = require('./x');\n"}, "const o = require('./b');\n", "o"),
    "cjs_member": ({"b.js": "exports.o = require('./x');\n"}, "const b = require('./b');\n", "b.o"),
    "inline_require": ({}, "", "require('./x')"),
}


def _hand_on(name, prop, value):
    barrel, imports, target = _HAND_ONS[name]
    return {**barrel, "w.js": f"{imports}{target}.{prop} = {value};\n"}


@pytest.mark.parametrize("how", list(_HAND_ONS))
@pytest.mark.parametrize("obj", ["esm_default", "cjs"])
def test_exported_object_changed_through_a_hand_on_is_unknown(tmp_path, js_mode, how, obj):
    files = {"x.js": _DEF_OBJ if obj == "esm_default" else _CJS_OBJ,
             "app.js": _app("import g from './x';\n", "g.auth"), **_hand_on(how, "auth", _OPEN)}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("how", list(_HAND_ONS))
def test_options_object_changed_through_a_hand_on_is_unknown(tmp_path, js_mode, how):
    files = {"x.js": _DEF_OPTS,
             "app.js": _app("import { expressjwt } from 'express-jwt';\nimport opts from './x';\n",
                            "expressjwt(opts)"),
             **_hand_on(how, "credentialsRequired", "false")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("barrel", [
    {"b.js": "import o from './x';\nexport { o };\n"},
    {"b.js": "import o from './x';\nexport default { o };\n", "w.js": "import b from './b';\nb.other = 1;\n"},
    {"b.js": "module.exports = require('./x');\n", "w.js": "const o = require('./b');\no.auth;\n"},
    {"b.js": "import o from './x';\nexports.o = o;\n", "w.js": "const { o } = require('./b');\no.auth;\n"},
])
def test_object_handed_on_but_not_changed_stays_protected(tmp_path, js_mode, barrel):
    files = {"x.js": _DEF_OBJ, "app.js": _app("import g from './x';\n", "g.auth"), **barrel}
    assert _states(tmp_path, files) == {"/a": "protected"}


@pytest.mark.parametrize("files", [
    {"x.js": _GUARD_HAND + "const g = { auth: need };\nexport default { g };\nexport { g };\n",
     "w.js": f"import b from './x';\nb.g.auth = {_OPEN};\n"},
    {"x.js": _GUARD_HAND + "const g = { auth: need };\nexport default { k: { g } };\nexport { g };\n",
     "w.js": f"import b from './x';\nb.k.g.auth = {_OPEN};\n"},
    {"x.js": _NAMED_OBJ, "b.js": "import * as n from './x';\nexport { n };\n",
     "w.js": f"import {{ n }} from './b';\nn.g.auth = {_OPEN};\n"},
    {"x.js": _NAMED_OBJ, "b.js": "import * as n from './x';\nexport default { n };\n",
     "w.js": f"import b from './b';\nb.n.g.auth = {_OPEN};\n"},
    {"x.js": _NAMED_OBJ, "b.js": "import { g } from './x';\nexport default g;\n",
     "w.js": f"import o from './b';\no.auth = {_OPEN};\n"},
    {"x.js": _NAMED_OBJ, "w.js": f"require('./x').g.auth = {_OPEN};\n"},
])
def test_nested_or_namespace_object_changed_elsewhere_is_unknown(tmp_path, js_mode, files):
    files = {**files, "app.js": _app("import { g } from './x';\n", "g.auth")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("writer_of", ["x", "c"])
def test_function_export_written_through_a_commonjs_barrel_is_unknown(tmp_path, js_mode, writer_of):
    files = {"x.js": _GUARD_HAND + "exports.auth = need;\n", "c.js": "module.exports = require('./x');\n",
             "b.js": "export * from './x';\n", "w.js": f"const x = require('./{writer_of}');\nx.auth = {_OPEN};\n",
             "app.js": _app("import { auth } from './b';\n", "auth")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


_X_AUTH = _GUARD_HAND + "export { need as auth };\n"


@pytest.mark.parametrize("barrel,others", [
    ("export * from './y';\nexport * from './x';\n", {"y.js": f"function d() {{ exports.auth = {_OPEN}; }}\nd();\n"}),
    ("export * from './x';\nexport * from './y';\n", {"y.js": f"function d() {{ exports.auth = {_OPEN}; }}\nd();\n"}),
    ("export * from './x';\nfunction d() { exports.auth = " + _OPEN + "; }\nd();\n", {}),
    ("export * from './dist/o';\nexport * from './x';\n", {"dist/o.js": f"exports.auth = {_OPEN};\n"}),
    ("export * from './nowhere';\nexport * from './x';\n", {}),
    ("export * from './x';\nexport * from './nowhere';\n", {}),
    ("export * from 'some-pkg';\nexport * from './x';\n", {}),
    ("export * from './y';\nexport * from './x';\n", {"y.js": "export * from 'some-pkg';\n"}),
], ids=["written_in_fn_first", "written_in_fn_last", "written_in_barrel", "left_out", "missing_first",
        "missing_last", "package_first", "package_nested_first"])
def test_export_star_hit_with_an_unread_source_is_unknown(tmp_path, js_mode, barrel, others):
    files = {"x.js": _X_AUTH, "b.js": barrel, **others, "app.js": _app("import { auth } from './b';\n", "auth")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("barrel,others", [
    ("export * from './x';\nexport * from 'some-pkg';\n", {}),
    ("export * from './types';\nexport * from './x';\n", {"types.d.ts": "export type T = string;\n"}),
    ("export * from './other';\nexport * from './x';\n", {"other.js": "exports.zz = 1;\n"}),
], ids=["package_after", "declarations_only", "other_names"])
def test_export_star_hit_stays_protected(tmp_path, js_mode, barrel, others):
    files = {"x.js": _X_AUTH, "b.js": barrel, **others, "app.js": _app("import { auth } from './b';\n", "auth")}
    assert _states(tmp_path, files) == {"/a": "protected"}


_ANON_HAND = _GUARD_HAND.replace("function need(", "export default function (")
_NAMED_DEF = _GUARD_HAND.replace("function need(", "export default function need(")


@pytest.mark.parametrize("x", [
    _GUARD_HAND + "export default ((n) => n)(need);\n", _ANON_HAND, _NAMED_DEF,
    _ANON_HAND.replace("export default function (req, res, next)", "export default (req, res, next) =>"),
    _GUARD_HAND + "export default need;\n",
], ids=["call", "anonymous", "named", "arrow", "identifier"])
@pytest.mark.parametrize("write", [f"module.exports = {_OPEN};\n", f"exports.default = {_OPEN};\n",
                                   f"if (process.env.DEV) module.exports = {_OPEN};\n"],
                         ids=["whole", "member", "conditional"])
def test_default_export_beside_a_commonjs_write_is_unknown(tmp_path, js_mode, x, write):
    files = {"x.js": x + write, "app.js": _app("import a from './x';\n", "a")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("x", [_NAMED_DEF, _GUARD_HAND + "export default need;\nmodule.exports = need;\n"])
def test_default_export_without_a_different_write_stays_protected(tmp_path, js_mode, x):
    files = {"x.js": x, "app.js": _app("import a from './x';\n", "a")}
    assert _states(tmp_path, files) == {"/a": "protected"}


_JWT_HAND = "import { expressjwt } from 'express-jwt';\n"


def _jsx_app(body, imports=_JWT_HAND):
    return {"app.jsx": f"{_ESM}{imports}{body}app.get('/b', h);\n"}


@pytest.mark.parametrize("use", [
    "expressjwt({ secret: <a/>, algorithms: ['HS256'] })",
    "expressjwt(<a/>)",
    "expressjwt({ secret: 'k', algorithms: <a/> })",
    "expressjwt({ secret: 'k', algorithms: <A>{'HS256'}</A> })",
    "expressjwt({ secret: 'k', algorithms: ['HS256'] }).unless({ path: <a/> })",
    "expressjwt({ secret: 'k', algorithms: ['HS256'] }).unless({ path: [<a/>] })",
    "expressjwt({ secret: 'k', algorithms: ['HS256'] }).unless({ method: <a/> })",
    "<a/>", "<a>{need}</a>", "<need/>",
])
def test_jsx_in_a_middleware_position_is_never_protective(tmp_path, js_mode, use):
    states = _states(tmp_path, _jsx_app(f"app.get('/a', {use}, h);\n"))
    assert states["/a"] != "protected" and states["/b"] == "unprotected", states


@pytest.mark.parametrize("body", [
    "app.use(<a/>);\napp.get('/a', h);\n",
    "app.use(<a>{'/x'}</a>, (q, r, n) => n());\napp.get('/a', h);\n",
    "app.get(<a>{'/x'}</a>, h);\napp.get(<a/>, h);\napp.get('/a', h);\n",
    "import cors from 'cors';\napp.use(cors({ origin: <a/> }));\napp.use(cors({ origin: [<a>{/x/}</a>] }));\n"
    "app.get('/a', h);\n",
])
def test_jsx_elsewhere_loses_no_route(tmp_path, js_mode, body):
    states = _states(tmp_path, _jsx_app(body))
    assert states["/b"] != "protected" and states["/a"] != "protected", states


@pytest.mark.parametrize("key", ["<a/>", "'k', { algorithms: <a/> }"])
def test_jsx_in_a_verifier_option_is_not_accepted(tmp_path, js_mode, key):
    files = {"app.jsx": _app(_GUARD_HAND.replace("'k'", key), "need")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("reexport", [
    "export { Strategy } from 'passport'\n",
    "export { Strategy as S, Passport } from 'passport'\n",
])
def test_reexporting_a_named_passport_export_keeps_strategies_readable(tmp_path, js_mode, reexport):
    files = {"p.js": reexport, "app.js": _app(_PASSPORT_JWT, "passport.authenticate('jwt', { session: false })")}
    assert _states(tmp_path, files) == {"/a": "protected"}


@pytest.mark.parametrize("reexport", [
    "export { default } from 'passport'\n", "export * from 'passport'\n", "export * as p from 'passport'\n",
    "export { default as p } from 'passport'\n",
])
def test_reexporting_the_passport_object_is_unknown(tmp_path, js_mode, reexport):
    files = {"p.js": reexport, "app.js": _app(_PASSPORT_JWT, "passport.authenticate('jwt', { session: false })")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


_PASSPORT_JWT = ("import passport from 'passport';\nimport { Strategy, ExtractJwt } from 'passport-jwt';\n"
                 "passport.use(new Strategy({ secretOrKey: 'k', jwtFromRequest: "
                 "ExtractJwt.fromAuthHeaderAsBearerToken() }, (p, done) => done(null, p)));\n")


def test_barrel_lookups_grow_with_the_names_asked_not_with_leaves_times_importers(tmp_path, js_mode, monkeypatch):
    from checks.jsengine import exportwrites
    n, asked = 40, 4
    files = {f"b{i}.js": f"export const v{i} = (q, r) => r.json(1);\n" for i in range(n)}
    files["index.js"] = "".join(f"export * from './b{i}';\n" for i in range(n))
    for k in range(n):
        files[f"u{k}.js"] = f"import {{ v{k} }} from './index';\nv{k}();\n"
    files["app.js"] = (_ESM + "import * as b from './index';\n"
                       + "".join(f"app.get('/{i}', b.v{i}, h);\n" for i in range(asked)))
    seen = []
    real = exportwrites._rewritten_here
    monkeypatch.setattr(exportwrites, "_rewritten_here", lambda *a: seen.append(a[1:]) or real(*a))
    assert len(_states(tmp_path, files)) == asked
    assert 0 < len(seen) <= 4 * asked, len(seen)  # the barrel and the leaf that has the name, not all leaves


@pytest.mark.parametrize("barrel", ["export type { auth } from './x';\n", "export { type auth } from './x';\n",
                                    "import { auth } from './x';\nexport type { auth };\n"],
                         ids=["statement", "specifier", "local"])
def test_a_type_only_export_hides_no_value(tmp_path, js_mode, barrel):
    files = {"x.ts": _X_AUTH, "y.ts": f"export const auth = {_OPEN};\n", "b.ts": barrel + "export * from './y';\n",
             "app.ts": _app("import { auth } from './b';\n", "auth")}
    assert _states(tmp_path, files) == {"/a": "unprotected"}


@pytest.mark.parametrize("files", [
    {"w.js": f"async function f() {{ const m = await import('./x'); m.default.auth = {_OPEN}; }}\nf();\n"},
    {"b.js": f"import o from './x';\nfunction p(z) {{ z.auth = {_OPEN} }}\np(o);\n"},
    {"b.js": "const o = require('./x');\nexports[process.env.K] = o;\n",
     "w.js": f"require('./b').k.auth = {_OPEN};\n"},
    {"b.js": "module.exports = require('./x');\n", "c.js": "module.exports = require('./b');\n",
     "w.js": f"require('./c').default.auth = {_OPEN};\n"},
], ids=["dynamic_import", "barrel_hands_to_own_code", "computed_export", "two_commonjs_barrels"])
def test_exported_object_reached_indirectly_is_unknown(tmp_path, js_mode, files):
    files = {"x.js": _DEF_OBJ, "app.js": _app("import g from './x';\n", "g.auth"), **files}
    assert _states(tmp_path, files) == {"/a": "unknown"}


def test_a_commonjs_index_of_middleware_stays_protected(tmp_path, js_mode):
    files = {"m.js": _GUARD_HAND + "module.exports = need;\n", "i.js": "module.exports = { auth: require('./m') };\n",
             "app.js": _app("const mw = require('./i');\n", "mw.auth")}
    assert _states(tmp_path, files) == {"/a": "protected"}


_JWT_DEF = "export default { secret: 'k', algorithms: ['HS256'] };\n"
_JWT_APP = _app("import { expressjwt } from 'express-jwt';\nimport './m';\nimport d from './x';\n", "expressjwt(d)")


@pytest.mark.parametrize("writer", [
    "const n = require('./x');\nconst z = n.default;\nz.secret = '';\n",
    "const n = require('./x');\nObject.assign(n.default, { secret: '' });\n",
    "const n = require('./x');\nfunction f(o) { o.secret = '' }\nf(n.default);\n",
    "const n = require('./x');\nconst z = n['default'];\nz.secret = '';\n",
    "const n = require('./x');\nn.default.secret = '';\n",
    "import * as n from './x';\nconst z = n.default;\nz.secret = '';\n",
    "import * as n from './x';\nfunction f(o) { o.secret = '' }\nf(n.default);\n",
    "import * as n from './x';\nconst z = n;\nz.default.secret = '';\n",
    "import * as n from './x';\nconst { default: z } = n;\nz.secret = '';\n",
    "const n = require('./x');\nconst { default: z } = n;\nz.secret = '';\n",
    "const { default: { secret } } = require('./x');\n",
    "const { ...rest } = require('./x');\nrest.default.secret = '';\n",
], ids=["alias", "assign", "call", "string_key", "write", "ns_alias", "ns_call", "ns_self_alias", "ns_destructured",
        "destructured", "nested_pattern", "rest_pattern"])
def test_default_export_changed_through_dot_default_is_unknown(tmp_path, js_mode, writer):
    assert _states(tmp_path, {"x.js": _JWT_DEF, "m.js": writer, "app.js": _JWT_APP}) == {"/a": "unknown"}


@pytest.mark.parametrize("reader", [
    "import d from './x';\nimport { expressjwt } from 'express-jwt';\nexpressjwt(d);\n",
    "const n = require('./x');\nconsole.log(n.default.secret);\n",
    "import * as n from './x';\nimport { expressjwt } from 'express-jwt';\nexpressjwt(n.default);\n",
    "const { default: z } = require('./x');\nconsole.log(z.secret);\n",
], ids=["library_call", "member_read", "ns_library_call", "destructured_read"])
def test_reading_the_default_export_stays_protected(tmp_path, js_mode, reader):
    assert _states(tmp_path, {"x.js": _JWT_DEF, "m.js": reader, "app.js": _JWT_APP}) == {"/a": "protected"}


@pytest.mark.parametrize("barrel", [
    "import * as y from './y';\nexport import auth = y.auth;\nexport * from './x';\n",
    "export import auth = require('./y');\nexport * from './x';\n",
    "export * from './z';\nexport * from './x';\n",
], ids=["member", "require", "star_target"])
def test_export_import_equals_hides_the_same_name_from_export_star(tmp_path, js_mode, barrel):
    files = {"x.ts": _X_AUTH, "y.ts": f"export const auth = {_OPEN};\n",
             "z.ts": "import * as y from './y';\nexport import auth = y.auth;\n", "b.ts": barrel,
             "app.ts": _app("import { auth } from './b';\n", "auth")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("barrel", [
    f"const type = {_OPEN};\nexport {{ type, type as \\u0061uth }};\n",
    f"export const \\u0061uth = {_OPEN};\n",
    f"export const \\u{{61}}uth = {_OPEN};\n",
    f"export function \\u0061uth(q, r, n) {{ n() }}\n",
    f"const o = {_OPEN};\nexport {{ o as \\u0061uth }};\n",
], ids=["type_clause", "const", "braces", "function", "alias"])
def test_an_escaped_export_name_wins_over_export_star(tmp_path, js_mode, barrel):
    files = {"x.ts": _X_AUTH, "b.ts": barrel + "export * from './x';\n",
             "app.ts": _app("import { auth } from './b';\n", "auth")}
    assert _states(tmp_path, files) != {"/a": "protected"}


def test_escaped_names_read_the_same_on_both_frontends(tmp_path, js_mode):
    _w(tmp_path, {"a.js": "import { \\u0062 as c } from './b';\nexports.\\u0064 = c.\\u0065;\n",
                  "b.js": "export const \\u0062 = 1;\n"})
    ir = project.get_model(tmp_path).ir
    assert [n["imported"] for i in ir["a.js"].imports for n in i.names] == ["b"]
    assert [x.name for x in ir["a.js"].exports] == ["d"]
    assert [x.name for x in ir["b.js"].exports] == ["b"]


def test_an_escaped_guard_name_is_still_protected(tmp_path, js_mode):
    files = {"x.js": _GUARD_HAND + "export const \\u0061uth = need;\n",
             "app.js": _app("import { auth } from './x';\n", "auth")}
    assert _states(tmp_path, files) == {"/a": "protected"}


def test_an_undecodable_name_makes_the_module_unreadable(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    project.reset_cache()
    files = {"x.js": _X_AUTH, "b.js": f"export const \\u{{110000}} = {_OPEN};\nexport * from './x';\n",
             "app.js": _app("import { auth } from './b';\n", "auth")}
    assert _states(tmp_path, files) == {"/a": "unknown"}
    project.reset_cache()


_PICK_M = _GUARD_HAND + "module.exports = { auth: need };\n"
_PICK_X = _GUARD_HAND + "exports.auth = need;\n"
_INL = "module.exports = { auth: require('./auth').auth };\n"
_VAR = "const a = require('./auth');\nmodule.exports = { auth: a.auth };\n"


def _picked(index, source=_PICK_M, use="const { auth } = require('./mw');\n", expr="auth", **more):
    return {"mw/index.js": index, "mw/auth.js": source, "app.js": _app(use, expr), **more}


@pytest.mark.parametrize("files", [
    _picked(_INL), _picked(_INL, use="const mw = require('./mw');\n", expr="mw.auth"),
    _picked(_INL, _PICK_X), _picked("exports.auth = require('./auth').auth;\n"),
    _picked("module.exports = require('./auth').auth;\n", use="const auth = require('./mw');\n"),
    _picked(_VAR), _picked("const a = require('./auth');\nexports.auth = a.auth;\n"),
    _picked(_VAR, use="const mw = require('./mw');\n", expr="mw.auth"),
    _picked(_VAR, _GUARD_HAND + "const g = (q, r, n) => need(q, r, n);\nmodule.exports = { auth: g };\n"),
], ids=["inline", "inline_namespace", "inline_exports_dot", "exports", "whole", "bound", "bound_exports",
        "bound_namespace", "arrow_name"])
def test_a_picked_middleware_resolves(tmp_path, js_mode, files):
    assert _states(tmp_path, files) == {"/a": "protected"}


@pytest.mark.parametrize("writer", [
    f"const a = require('./mw/auth');\na.auth = {_OPEN};\n",
    f"const mw = require('./mw');\nmw.auth = {_OPEN};\n",
    "const a = require('./mw/auth');\nrequire('./own')(a);\n",
    f"const mw = require('./mw');\nmw.auth.unless = {_OPEN};\n",
    f"const {{ auth }} = require('./mw');\nauth.unless = {_OPEN};\n",
    f"const mw = require('./mw');\nconst f = mw.auth;\nf.unless = {_OPEN};\n",
    f"const mw = require('./mw');\nfunction p(f) {{ f.unless = {_OPEN} }}\np(mw.auth);\n",
], ids=["source_write", "picked_write", "source_handed_on", "member_of_function", "member_of_binding", "alias",
        "own_code"])
def test_a_picked_middleware_that_can_change_is_unknown(tmp_path, js_mode, writer):
    files = _picked(_VAR, use="require('./w');\nconst mw = require('./mw');\n", expr="mw.auth",
                    **{"w.js": writer, "own.js": f"module.exports = (o) => {{ o.auth = {_OPEN} }};\n"})
    before = dict(files, **{"mw/index.js": "module.exports = require('./auth');\n"}) if "a.auth =" in writer else files
    assert _states(tmp_path, before) != {"/a": "protected"}
    assert _states(tmp_path / "picked", files) != {"/a": "protected"}


def test_a_picked_nested_object_is_still_followed(tmp_path, js_mode):
    files = {"x.js": "export const g = { o: { secret: 'k', algorithms: ['HS256'] } };\n",
             "b.js": "import { g } from './x';\nexport default { o: g.o };\n",
             "m.js": "import b from './b';\nb.o.secret = '';\n",
             "app.js": _app("import { expressjwt } from 'express-jwt';\nimport './m';\nimport { g } from './x';\n",
                            "expressjwt(g.o)")}
    assert _states(tmp_path, files) == {"/a": "unknown"}


_DEEP = 2000


def _nest(opening, closing, inside):
    """`inside` wrapped _DEEP times, a line each, so that the file does not look minified."""
    return (opening + "\n") * _DEEP + inside + ("\n" + closing) * _DEEP


_DEEP_HEAD = "const express = require('express');\nconst app = express();\nconst h = (q, r) => r.json({});\n"


@pytest.mark.parametrize("deep", [
    "const deep = " + _nest("[", "]", "f()") + ";\n",
    "const deep = " + _nest("<a>", "</a>", "{f()}") + ";\n",
    "const deep = " + _nest("{a:", "}", "f()") + ";\n",
    "const deep = a" + "\n.b()" * _DEEP + ";\n",
    "if (a) {}" + "\nelse if (a) {}" * _DEEP + "\n",
], ids=["arrays", "jsx", "objects", "chain", "else_if"])
def test_deep_nesting_loses_no_route(tmp_path, js_mode, deep):
    files = {"m.js": _GUARD_HAND + "module.exports = need;\n",
             "deep.jsx": _DEEP_HEAD + deep + "app.get('/deep', h);\n",
             "app.js": _app("import need from './m';\n", "need")}
    got, findings, routes = _run(tmp_path, files)
    assert {p: a["state"] for p, a in got.items()} == {"/a": "protected", "/deep": "unprotected"}
    # the file beside the deep one is analysed as usual
    model = project.get_model(tmp_path)
    assert not project.is_review(model, "app.js") or js_mode == "degraded"
    assert [f.file for f in findings] == ["deep.jsx"]


@pytest.mark.parametrize("deep", [
    "function g(q, r, n) { jwt.verify(q.t, " + _nest("[", "]", "1") + "); n() }\napp.get('/deep', g, h);\n",
    "function g(q, r, n) {\n" + _nest("if (q) {", "}", "jwt.verify(q.t, 'k');") + "\nn() }\napp.get('/deep', g, h);\n",
    "app.get('/deep', " + _nest("[", "]", "h") + ", h);\n",
], ids=["inside_the_guard", "nested_blocks", "middleware_list"])
def test_code_too_deep_to_evaluate_is_unknown_with_a_note(tmp_path, js_mode, deep):
    files = {"m.js": _GUARD_HAND + "module.exports = need;\n",
             "deep.js": _DEEP_HEAD + "const jwt = require('jsonwebtoken');\n" + deep,
             "app.js": _app("import need from './m';\n", "need")}
    assert _states(tmp_path, files) == {"/a": "protected", "/deep": "unknown"}
    assert any("nested too deeply to evaluate" in n for n in project.get_model(tmp_path).notes)


def test_a_registration_too_deep_to_lower_is_still_listed(tmp_path, js_mode):
    files = {"m.js": _GUARD_HAND + "module.exports = need;\n",
             "deep.js": _DEEP_HEAD + "app.get('/deep', " + ("[\n" * 4000) + "h" + ("\n]" * 4000) + ", h);\n",
             "app.js": _app("import need from './m';\n", "need")}
    assert _states(tmp_path, files) == {"/a": "protected", "/deep": "unknown"}
    assert any("nested too deeply" in n for n in project.get_model(tmp_path).notes)


# -- changes made where the engine did not look: class fields, parameter defaults, a `require` of the file's own

_SET_A = f"a.auth = {_OPEN}"
_OTHER_WRITERS = {
    "static_field": "class K { static z = (%s) }\n" % _SET_A,
    "instance_field": "class K { z = (%s) }\nnew K();\n" % _SET_A,
    "field_holds_it": "class K { m = a; off() { this.m.auth = %s } }\nnew K().off();\n" % _OPEN,
    "default_write": "function f(z = (%s)) {}\nf();\n" % _SET_A,
    "default_holds_it": "function f(z = a) { z.auth = %s }\nf();\n" % _OPEN,
    "pattern_default": "function f({ z = a } = {}) { z.auth = %s }\nf();\n" % _OPEN,
}
_HOLDERS = {"members": _GUARD_HAND + "exports.auth = need;\n",
            "object": _GUARD_HAND + "const o = { auth: need };\nmodule.exports = o;\n"}


def _guarded_by_a(writer, holder):
    return {"a.js": holder, "m.js": writer,
            "app.js": "const express = require('express');\nconst app = express();\nconst h = (q, r) => r.json({});\n"
                      "require('./m');\nconst a = require('./a');\napp.get('/a', a.auth, h);\n"}


@pytest.mark.parametrize("holder", list(_HOLDERS), ids=list(_HOLDERS))
@pytest.mark.parametrize("writer", list(_OTHER_WRITERS), ids=list(_OTHER_WRITERS))
def test_a_change_from_a_field_or_a_parameter_default_is_seen(tmp_path, js_mode, writer, holder):
    files = _guarded_by_a("const a = require('./a');\n" + _OTHER_WRITERS[writer], _HOLDERS[holder])
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("holder", list(_HOLDERS), ids=list(_HOLDERS))
def test_a_change_through_a_declared_require_is_seen(tmp_path, js_mode, holder):
    writer = ("import { createRequire } from 'node:module';\nconst require = createRequire(import.meta.url);\n"
              "const a = require('./a');\n%s;\n" % _SET_A)
    assert _states(tmp_path, _guarded_by_a(writer, _HOLDERS[holder])) == {"/a": "unknown"}


@pytest.mark.parametrize("reader", [
    "class K { z = a.auth }\n", "function f(z = a.auth) {}\n", "function f({ z = a.auth } = {}) {}\n",
], ids=["field", "default", "pattern_default"])
def test_reading_a_member_in_a_field_or_default_is_no_change(tmp_path, js_mode, reader):
    files = _guarded_by_a("const a = require('./a');\n" + reader, _HOLDERS["object"])
    assert _states(tmp_path, files) == {"/a": "protected"}


@pytest.mark.parametrize("writer", [
    "class K { z = (auth = %s) }\nnew K();\n" % _OPEN,
    "class K { static z = (auth = %s) }\n" % _OPEN,
    "function f(z = (auth = %s)) {}\nf();\n" % _OPEN,
    "function f({ z = (auth = %s) } = {}) {}\nf();\n" % _OPEN,
], ids=["field", "static_field", "default", "pattern_default"])
def test_a_reassignment_in_a_field_or_default_is_one(tmp_path, js_mode, writer):
    src = _DEEP_HEAD + _GUARD_HAND + "let auth = need;\n" + writer + "app.get('/a', auth, h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unknown"}


# -- code too deep to read ---------------------------------------------------------------------------

_SHAPES = {"if": ("if (q) {", "}"), "blocks": ("{", "}"), "objects": ("({a:", "})"), "arrays": ("[", "]"),
           "jsx": ("<a>{", "}</a>"), "calls": ("f(", ")"), "arrow": ("(() =>", ")"),
           "functions": ("(function () {", "})();")}


def _hidden(shape, inside):
    """`inside`, too deep to be read."""
    if shape == "chain":
        return "const d = z(" + inside + ")" + "\n.b()" * _DEEP + ";\n"
    opening, closing = _SHAPES[shape]
    if shape in ("if", "blocks", "functions"):
        return _nest(opening, closing, inside) + ";\n"
    return "const d = " + _nest(opening, closing, "(" + inside + ")") + ";\n"


_ALL_SHAPES = [*_SHAPES, "chain"]
_APP_A = "const express = require('express');\nconst app = express();\nconst h = (q, r) => r.json({});\n"
_EXPORTS_OBJ = _GUARD_HAND + "module.exports = { auth: need };\n"


@pytest.mark.parametrize("shape", _ALL_SHAPES)
def test_a_write_too_deep_to_read_in_another_file_leaves_no_proof(tmp_path, js_mode, shape):
    files = {"g.js": _EXPORTS_OBJ, "mut.js": "const g = require('./g');\n" + _hidden(shape, "g.auth = " + _OPEN),
             "app.js": _APP_A + "require('./mut');\nconst g = require('./g');\napp.get('/a', g.auth, h);\n"}
    assert _states(tmp_path, files) == {"/a": "unknown"}


@pytest.mark.parametrize("shape", _ALL_SHAPES)
@pytest.mark.parametrize("holder, target, use", [
    ("const m = { auth: need };\n", "m.auth", "m.auth"), ("let auth = need;\n", "auth", "auth"),
], ids=["object", "variable"])
def test_a_write_too_deep_to_read_in_the_same_file_leaves_no_proof(tmp_path, js_mode, shape, holder, target, use):
    src = _APP_A + _GUARD_HAND + holder + _hidden(shape, f"{target} = {_OPEN}") + f"app.get('/a', {use}, h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unknown"}


@pytest.mark.parametrize("app, extra", [
    (_APP_A + "const g = require('./g');\napp.get('/a', g.auth, h);\n", {"g.js": _GUARD_HAND + "exports.auth = need;\n"}),
    (_APP_A + _GUARD_HAND + "app.get('/a', need, h);\n" + "%DEEP%", {}),
    (_APP_A + "const jwt = require('jsonwebtoken');\nconst { check } = require('./c');\n"
     "function need(req, res, next) {\n  try { check(req) } catch (e) { return res.status(401).end() }\n  next() }\n"
     "app.get('/a', need, h);\n",
     {"c.js": "const jwt = require('jsonwebtoken');\nexports.check = (req) => jwt.verify(req.headers.authorization, 'k');\n"}),
    (_APP_A + "const passport = require('passport');\n" + _JWT_STRATEGY + "app.get('/a', passport.authenticate('jwt'), h);\n", {}),
    (_APP_A + "const { expressjwt } = require('express-jwt');\nconst o = require('./o');\napp.get('/a', expressjwt(o), h);\n",
     {"o.js": "module.exports = { secret: 'k', algorithms: ['HS256'] };\n"}),
], ids=["export", "own_guard", "helper", "passport", "options"])
def test_what_a_hidden_write_could_change_is_unknown(tmp_path, js_mode, app, extra):
    plain = dict(extra, **{"app.js": app.replace("%DEEP%", "")})
    assert _states(tmp_path / "plain", plain) == {"/a": "protected"}
    deep = _hidden("if", "1")
    hidden = dict(plain, **({"app.js": app.replace("%DEEP%", deep)} if "%DEEP%" in app else {"deep.js": deep}))
    assert _states(tmp_path / "hidden", hidden) == {"/a": "unknown"}
    assert any("nested too deeply" in n for n in project.get_model(tmp_path / "hidden").notes)


def test_a_use_in_code_too_deep_to_read_is_not_proven_to_run(tmp_path, js_mode):
    src = _APP_A + _GUARD_HAND + _hidden("if", "app.use(need)") + "app.get('/a', h);\n"
    assert _states(tmp_path, {"app.js": src}) != {"/a": "protected"}


# -- a computed key or a spread after a member ---------------------------------------------------------

@pytest.mark.parametrize("after", ["[process.env.K]: (q, r, n) => n()", "['au' + 'th']: (q, r, n) => n()",
                                   "['auth']: (q, r, n) => n()", "...require('./other')"],
                         ids=["computed", "expression", "literal_same_name", "spread"])
@pytest.mark.parametrize("form", ["const", "module_exports", "destructured", "export_default"])
def test_a_key_that_may_replace_a_member_leaves_it_unknown(tmp_path, js_mode, after, form):
    obj = "{ auth: need, %s }" % after
    files = {"other.js": "module.exports = {};\n"}
    if form == "const":
        files["app.js"] = _APP_A + _GUARD_HAND + f"const m = {obj};\napp.get('/a', m.auth, h);\n"
    elif form == "export_default":
        files["g.js"] = _GUARD_HAND + f"export default {obj};\n"
        files["app.js"] = _app("import g from './g';\n", "g.auth")
    else:
        files["g.js"] = _GUARD_HAND + f"module.exports = {obj};\n"
        bind = "const { auth } = require('./g');\n" if form == "destructured" else "const g = require('./g');\n"
        files["app.js"] = _APP_A + bind + f"app.get('/a', {'auth' if form == 'destructured' else 'g.auth'}, h);\n"
    # a literal computed key of the same name is that member: the open function it holds, where it is read
    got = _states(tmp_path, files)["/a"]
    assert got == "unknown" or (after.startswith("['auth']") and got == "unprotected")


@pytest.mark.parametrize("obj", [
    "{ [process.env.K]: 1, auth: need }", "{ auth: need, ['other']: 1 }", "{ auth: need, [`x`]: 1, y: 2 }",
    "{ ['auth']: need }",
], ids=["computed_before", "other_literal", "other_template", "literal_key"])
def test_a_key_that_cannot_replace_a_member_leaves_it(tmp_path, js_mode, obj):
    files = {"g.js": _GUARD_HAND + f"module.exports = {obj};\n",
             "app.js": _APP_A + "const g = require('./g');\napp.get('/a', g.auth, h);\n"}
    assert _states(tmp_path / "exported", files) == {"/a": "protected"}
    src = _APP_A + _GUARD_HAND + f"const m = {obj};\napp.get('/a', m.auth, h);\n"
    assert _states(tmp_path / "local", {"app.js": src}) == {"/a": "protected"}


def test_a_file_too_deep_to_read_hides_no_route_and_no_finding(tmp_path, js_mode):
    """What a hidden write could change is unknown for proof only: routes, mounts and the report of a
    check that never denies are read as written."""
    files = {
        "r.js": "const { Router } = require('express');\nconst r = Router();\n"
                "r.get('/x', (q, s) => s.json({}));\nmodule.exports = { api: r };\n",
        "app.js": _APP_A + "const { api } = require('./r');\nfunction requireAuth(q, r, n) { n() }\n"
                  "app.use('/api', api);\napp.get('/a', requireAuth, h);\n",
        "deep.js": _APP_A + _hidden("if", "1") + "app.get('/d', h);\n",
    }
    got, findings, _ = _run(tmp_path, files)
    assert set(got) == {"/api/x", "/a", "/d"}
    assert [f.file for f in findings if f.check_id == "JS-AUTHZ-002"] == ["app.js"]


# -- library properties, lists, factories and the pluggable resolvers ----------------------------------

_APP_H = "const express = require('express');\nconst app = express();\nconst h = (q, r) => r.json({});\n"


@pytest.mark.parametrize("use", [
    "guard", "(req, res, next) => guard(req, res, next)", "guard()",
], ids=["prop", "wrapped", "called"])
def test_prop_middleware_is_unknown(tmp_path, js_mode, use):
    src = _APP_H + "const createAuth = require('some-auth');\nconst { guard } = createAuth();\n" \
        + f"app.get('/a', {use}, h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unknown"}


def test_an_unbound_verifier_read_off_an_instance_proves_nothing(tmp_path, js_mode):
    head = _APP_H + "const { getAuth } = require('firebase-admin/auth');\n"
    guard = ("async function need(req, res, next) {\n  try { await %s(req.headers.authorization) }\n"
             "  catch (e) { return res.status(401).end() }\n  next() }\napp.get('/a', need, h);\n")
    direct = head + "const auth = getAuth();\n" + guard % "auth.verifyIdToken"
    assert _states(tmp_path / "direct", {"app.js": direct}) == {"/a": "protected"}
    loose = head + "const { verifyIdToken } = getAuth();\n" + guard % "verifyIdToken"
    assert _states(tmp_path / "loose", {"app.js": loose}) == {"/a": "unknown"}


@pytest.mark.parametrize("use, state", [
    ("app.use([cors, requireAuth]);\n", "protected"), ("app.use([cors]);\n", "unprotected"),
    ("app.use(requireAuth.bind(null));\n", "protected"), ("app.use(requireAuth.bind(this));\n", "protected"),
    ("app.use(requireAuth.bind(null, fake));\n", "unknown"), ("app.use(fns[process.env.K]);\n", "unknown"),
])
def test_middleware_forms(tmp_path, js_mode, use, state):
    src = _APP_H + _GUARD_HAND + "const requireAuth = need;\nfunction cors(q, r, n) { n() }\n" \
        "const fns = { a: need };\nconst fake = {};\n" + use + "app.get('/a', h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": state}


def test_hono_create_middleware_is_the_function_it_is_given(tmp_path, js_mode):
    src = ("import { Hono } from 'hono'\nimport { createMiddleware } from 'hono/factory'\n"
           "import jwt from 'jsonwebtoken'\nconst app = new Hono()\n"
           "const need = createMiddleware(async (c, next) => {\n"
           "  try { jwt.verify(c.req.header('authorization'), 'k') } catch (e) { return c.json({}, 401) }\n"
           "  await next()\n})\nconst idle = createMiddleware(async (c, next) => { await next() })\n"
           "app.get('/a', need, (c) => c.json({}))\napp.get('/b', idle, (c) => c.json({}))\n")
    assert _states(tmp_path, {"app.ts": src}, hono=True) == {"/a": "protected", "/b": "unprotected"}


def test_check_takes_the_framework_resolvers(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _APP_H + "app.get('/a', h);\napp.get('/b', h);\napp.get('/c', h);\n"})
    model = project.get_model(tmp_path)
    routes, _ = routes_express.discover(model)
    routes[0].explicit_access = "PermitAll"
    routes[1].meta["auth_severity"] = "high"

    def resolve(model, route, context):
        assert context == "mine"
        state = "protected" if route.path == "/c" else "unprotected"
        return auth.record(route, auth.AuthState(state, "by hand", ["because"]), [state])

    def never(model, context):
        return [("app.js", 2, "requireAuth", "app.js#f9")]

    found = rules_auth.check(model, routes, "mine", resolve=resolve, never=never)
    assert [(f.check_id, f.line, f.severity) for f in found] == [("JS-AUTHZ-001", 5, "high"),
                                                                ("JS-AUTHZ-002", 2, "high")]
    assert routes[2].auth_decorators == ["protected"]
    assert routes[2].meta["auth"] == {"state": "protected", "source": "by hand", "reasons": ["because"]}
    assert [n for n in model.notes if "Known gaps" in n] and len(model.notes) == 1


# -- Koa ------------------------------------------------------------------------

_KOA = ("const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\n"
        "const router = new Router();\nconst h = (ctx) => { ctx.body = {} };\n")
_KJWT = "const jwt = require('koa-jwt');\n"
_KGUARD = "const auth = jwt({ secret: 'k3y' });\n"
_VERIFY = "const jsonwebtoken = require('jsonwebtoken');\n"


def _koa(tmp_path, src, files=None):
    _w(tmp_path, {"app.js": src, **(files or {})})
    project.reset_cache()
    model = project.get_model(tmp_path)
    routes, events = routes_koa.discover(model)
    findings = rules_auth.check(model, routes, events)
    return {r.path: r.meta["auth"]["state"] for r in routes}, findings


def _koa_each(tmp_path, cases):
    """{name: (source after the preamble, expected states)}"""
    got = {name: _koa(tmp_path / name, _KOA + code)[0] for name, (code, _) in cases.items()}
    assert got == {name: want for name, (_, want) in cases.items()}


_MOUNT = "app.use(router.routes());\n"


def test_koa_use_before_and_after_routes(tmp_path, js_mode):
    _koa_each(tmp_path, {
        "before": (_KJWT + _KGUARD + "app.use(auth);\nrouter.get('/x', h);\n" + _MOUNT, {"/x": "protected"}),
        "after": (_KJWT + _KGUARD + "router.get('/x', h);\n" + _MOUNT + "app.use(auth);\n", {"/x": "unprotected"}),
        "route_level": (_KJWT + _KGUARD + "router.get('/x', auth, h);\n" + _MOUNT, {"/x": "protected"}),
        "router_after": (_KJWT + _KGUARD + "router.get('/x', h);\nrouter.use(auth);\nrouter.get('/y', h);\n" + _MOUNT,
                         {"/x": "unprotected", "/y": "protected"}),
        "other_router": (_KJWT + _KGUARD + "const p = new Router();\np.use(auth);\np.get('/p', h);\napp.use(p.routes());\n"
                         "router.get('/x', h);\n" + _MOUNT, {"/p": "protected", "/x": "unprotected"}),
        "second_argument": (_KJWT + _KGUARD + "router.get('/x', h);\napp.use(require('koa-logger')(), auth);\n" + _MOUNT,
                            {"/x": "unprotected"}),
        "two_mounts": (_KJWT + _KGUARD + "router.get('/x', h);\n" + _MOUNT + "app.use(auth);\n" + _MOUNT,
                       {"/x": "unknown"}),
    })


def test_koa_router_level_use_with_path(tmp_path, js_mode):
    routes = "router.get('/admin/a', h);\nrouter.get('/public', h);\n" + _MOUNT
    _koa_each(tmp_path, {
        "path": (_KJWT + _KGUARD + "router.use('/admin', auth);\n" + routes,
                 {"/admin/a": "protected", "/public": "unprotected"}),
        "other_case": (_KJWT + _KGUARD + "router.use('/Admin', auth);\n" + routes,
                       {"/admin/a": "protected", "/public": "unprotected"}),
        "root_path": (_KJWT + _KGUARD + "router.use('/', auth);\nrouter.get('/', h);\n" + routes,
                      {"/": "protected", "/admin/a": "unknown", "/public": "unknown"}),
        "prefixed": (_KJWT + _KGUARD + "router.use('/admin', auth);\nrouter.prefix('/api');\n" + routes,
                     {"/api/admin/a": "protected", "/api/public": "unprotected"}),
    })


def test_koa_case_sensitive_router(tmp_path, js_mode):
    src = _KOA.replace("const router = new Router();", "const router = new Router({ sensitive: V });")
    body = _KJWT + _KGUARD + "router.use('/Admin', auth);\nrouter.get('/admin/a', h);\n" + _MOUNT
    for v, want in (("true", "unknown"), ("opt", "unknown"), ("false", "protected")):
        assert _koa(tmp_path / v, src.replace("V", v) + body)[0] == {"/admin/a": want}, v


def test_koa_exclusive_and_host_routers(tmp_path, js_mode):
    def src(opts):
        return (_KOA.replace("const router = new Router();", f"const router = new Router({opts});") + _KJWT + _KGUARD)
    for name, opts, mw, want in (
            ("exclusive", "{ exclusive: true }", "router.use(auth);\n", "unknown"),
            ("exclusive_app", "{ exclusive: true }", "app.use(auth);\n", "protected"),
            ("not_exclusive", "{ exclusive: false }", "router.use(auth);\n", "protected"),
            ("host", "{ host: 'a.example' }", "router.use(auth);\n", "protected")):
        got = _koa(tmp_path / name, src(opts) + mw + "router.get('/x', h);\n" + _MOUNT)[0]
        assert got == {"/x": want}, name


def test_koa_copy_on_mount(tmp_path, js_mode):
    pre = _KJWT + _KGUARD + "const p = new Router();\n"
    end = "app.use(p.routes());\n"
    _koa_each(tmp_path, {
        "child_before": (pre + "router.use(auth);\nrouter.get('/x', h);\np.use('/p', router.routes());\n" + end,
                         {"/p/x": "protected"}),
        "child_later": (pre + "router.get('/x', h);\np.use('/p', router.routes());\nrouter.use(auth);\n" + end,
                        {"/p/x": "unprotected"}),
        "route_later": (pre + "p.use(auth);\np.use('/p', router.routes());\nrouter.get('/x', h);\n" + end,
                        {"/p/x": "unknown"}),
        "parent_before": (pre + "router.get('/x', h);\np.use(auth);\np.use(router.routes());\n" + end,
                          {"/x": "protected"}),
        "parent_after": (pre + "router.get('/x', h);\np.use(router.routes());\np.use(auth);\n" + end,
                         {"/x": "unprotected"}),
        "same_call": (pre + "router.get('/x', h);\np.use(auth, router.routes());\n" + end, {"/x": "protected"}),
        "same_call_after": (pre + "router.get('/x', h);\np.use(router.routes(), auth);\n" + end,
                            {"/x": "unprotected"}),
    })


def test_koa_copy_across_files(tmp_path, js_mode):
    child = ("const Router = require('@koa/router');\nconst jwt = require('koa-jwt');\n"
             "const c = new Router();\nc.use(jwt({ secret: 'k' }));\nc.get('/x', (ctx) => {});\nmodule.exports = c;\n")
    src = _KOA + "const c = require('./c');\nrouter.use('/p', c.routes());\n" + _MOUNT
    assert _koa(tmp_path / "a", src, {"c.js": child})[0] == {"/p/x": "protected"}
    late = "const c = require('./c');\nconst jwt = require('koa-jwt');\nc.use(jwt({ secret: 'k' }));\n"
    plain = child.replace("c.use(jwt({ secret: 'k' }));\n", "")
    src = _KOA + "const c = require('./c');\nrouter.use('/p', c.routes());\nrequire('./late');\n" + _MOUNT
    assert _koa(tmp_path / "b", src, {"c.js": plain, "late.js": late})[0] == {"/p/x": "unknown"}


def test_koa_mount_case(tmp_path, js_mode):
    pre = "const mount = require('koa-mount');\n" + _KJWT + _KGUARD
    routes = "router.get('/admin/x', h);\nrouter.get('/b', h);\n" + _MOUNT
    _koa_each(tmp_path, {
        "in_front": (pre + "app.use(mount('/admin', auth));\n" + routes, {"/admin/x": "unknown", "/b": "unprotected"}),
        "mount_all": (pre + "app.use(mount(auth));\n" + routes, {"/admin/x": "protected", "/b": "protected"}),
        "mount_root": (pre + "app.use(mount('/', auth));\n" + routes, {"/admin/x": "protected", "/b": "protected"}),
        "same_prefix": (pre + "app.use(mount('/admin', auth));\nrouter.get('/x', h);\n"
                        "app.use(mount('/admin', router.routes()));\n", {"/admin/x": "protected"}),
        "other_prefix": (pre + "app.use(mount('/admin', auth));\nrouter.get('/x', h);\n"
                         "app.use(mount('/Admin', router.routes()));\n", {"/Admin/x": "unknown"}),
        "sub_app": (pre + "const sub = new Koa();\nsub.use(auth);\nrouter.get('/x', h);\nsub.use(router.routes());\n"
                    "app.use(mount('/s', sub));\n", {"/s/x": "protected"}),
    })
    sensitive = _KOA.replace("new Router();", "new Router({ sensitive: true });")
    assert _koa(tmp_path / "s", sensitive + pre + "app.use(mount('/admin', auth));\n" + routes)[0]["/admin/x"] == "protected"


def test_koa_jwt_protects_and_passthrough_is_unknown(tmp_path, js_mode):
    def case(options, after=""):
        return (_KJWT + f"app.use(jwt({options}));\n" + after + "router.get('/x', h);\n" + _MOUNT)
    want = lambda s: {"/x": s}  # noqa: E731
    _koa_each(tmp_path, {
        "plain": (case("{ secret: 'k' }"), want("protected")),
        "passthrough_false": (case("{ secret: 'k', passthrough: false }"), want("protected")),
        "passthrough": (case("{ secret: 'k', passthrough: true }"), want("unknown")),
        "passthrough_var": (case("{ secret: 'k', passthrough: isDev }"), want("unknown")),
        "no_secret": (case("{ algorithms: ['HS256'] }"), want("unknown")),
        "no_options": (case(""), want("unknown")),
        "secret_function": (case("{ secret: (header) => find(header) }"), want("unknown")),
        "get_token": (case("{ secret: 'k', getToken: (ctx) => ctx.query.t }"), want("unknown")),
        "is_revoked": (case("{ secret: 'k', isRevoked: check }"), want("unknown")),
        "state_secret": (case("{ secret: 'k' }", "app.use(async (ctx, next) => { ctx.state.secret = 'x'; "
                                                  "await next() });\n"), want("unknown")),
        "state_object": (case("{ secret: 'k' }", "const o = (ctx) => { Object.assign(ctx.state, extra) };\n"),
                         want("unknown")),
    })


def test_koa_jwt_env_secret_needs_the_switch(tmp_path, js_mode, monkeypatch):
    src = _KOA + _KJWT + "app.use(jwt({ secret: process.env.JWT_SECRET }));\nrouter.get('/x', h);\n" + _MOUNT
    assert _koa(tmp_path / "off", src)[0] == {"/x": "unknown"}
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", True)
    assert _koa(tmp_path / "on", src)[0] == {"/x": "protected"}


def test_koa_jwt_unless_is_unknown(tmp_path, js_mode):
    for name, mw in (("inline", "app.use(jwt({ secret: 'k' }).unless({ path: ['/login'] }));\n"),
                     ("var", _KGUARD + "app.use(auth.unless({ path: [/^\\/public/] }));\n")):
        src = _KOA + _KJWT + mw + "router.get('/x', h);\nrouter.get('/login', h);\n" + _MOUNT
        assert _koa(tmp_path / name, src)[0] == {"/x": "unknown", "/login": "unknown"}, name


def test_koa_passport_and_basic_auth(tmp_path, js_mode):
    passport = "const passport = require('koa-passport');\n" + _JWT_STRATEGY
    basic = "const basic = require('koa-basic-auth');\n"
    tail = "router.get('/x', h);\n" + _MOUNT
    _koa_each(tmp_path, {
        "strategy": (passport + "app.use(passport.initialize());\napp.use(passport.authenticate('jwt', "
                     "{ session: false }));\n" + tail, {"/x": "protected"}),
        "callback": (passport + "app.use((ctx, next) => passport.authenticate('jwt', (err, user) => next())"
                     "(ctx, next));\n" + tail, {"/x": "unknown"}),
        "callback_direct": (passport + "app.use(passport.authenticate('jwt', (err, user) => {}));\n" + tail,
                            {"/x": "unknown"}),
        "basic": (basic + "app.use(basic({ name: 'a', pass: 'b' }));\n" + tail, {"/x": "protected"}),
        "basic_no_pass": (basic + "app.use(basic({ name: 'a' }));\n" + tail, {"/x": "unknown"}),
        "basic_from_call": (basic + "app.use(basic(load()));\n" + tail, {"/x": "unknown"}),
    })


def test_koa_allowed_methods_is_not_auth(tmp_path, js_mode):
    mws = ["router.allowedMethods()", "require('koa-session')(app)", "require('koa-bodyparser')()",
           "require('@koa/cors')()", "require('koa-helmet')()", "require('koa-static')('public')",
           "require('koa-logger')()", "require('koa-compress')()", "require('koa-ratelimit')({})",
           "require('koa-body').koaBody()", "require('@koa/bodyparser').bodyParser()",
           "require('koa-passport').session()"]
    src = _KOA + "router.get('/x', h);\n" + "".join(f"app.use({m});\n" for m in mws) + _MOUNT
    assert _koa(tmp_path, src)[0] == {"/x": "unprotected"}


def _guarded(mw, extra=""):
    return _VERIFY + extra + f"app.use({mw});\nrouter.get('/x', h);\n" + _MOUNT


_TOKEN = "ctx.headers.authorization"


def test_koa_ctx_throw_assert_and_status(tmp_path, js_mode):
    verify = f"jsonwebtoken.verify({_TOKEN}, 'k')"
    ok, unknown = {"/x": "protected"}, {"/x": "unknown"}

    def mw(body, sig="ctx, next"):
        return _guarded(f"async ({sig}) => {{ {body} }}")
    _koa_each(tmp_path, {
        "try_throw": (mw(f"try {{ {verify} }} catch (e) {{ ctx.throw(401) }} await next()"), ok),
        "try_assert": (mw(f"let ok; try {{ {verify} }} catch (e) {{ ctx.assert(false, 401) }} await next()"), unknown),
        "try_status_return": (mw(f"try {{ {verify} }} catch (e) {{ ctx.status = 401; return }} await next()"), ok),
        "status_no_return": (mw(f"if (!ctx.headers.authorization) {{ ctx.status = 401 }} await next()"), unknown),
        "throw_unrelated_condition": (mw("if (!ctx.headers.authorization) ctx.throw(401); await next()"), unknown),
        "catch_continues": (mw(f"try {{ {verify} }} catch (e) {{ ctx.status = 401 }} await next()"), unknown),
        "throw_swallowed": (mw(f"try {{ if (!ctx.q) ctx.throw(401) }} catch (e) {{}} await next()"), unknown),
        "next_first": (mw(f"await next(); {verify}"), unknown),
    })


def test_koa_throw_and_assert_prove_state(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    ok, unknown = {"/x": "protected"}, {"/x": "unknown"}

    def mw(body, sig="ctx, next", pre=""):
        return _guarded(f"async ({sig}) => {{ {body} }}", pre)
    _koa_each(tmp_path, {
        "throw": (mw("if (!ctx.state.user) ctx.throw(401); await next()"), ok),
        "assert": (mw("ctx.assert(ctx.state.user, 401); await next()"), ok),
        "or": (mw("ctx.state.user || ctx.throw(403); return next()"), ok),
        "and": (mw("!ctx.state.user && ctx.throw(403); return next()"), ok),
        "return_throw": (mw("if (!ctx.state.user) return ctx.throw(401); return next()"), ok),
        "other_name": (mw("if (!c.state.user) c.throw(401); await next()", "c, go"), unknown),
        "other_object": (mw("if (!ctx.state.user) other.throw(401); await next()"), {"/x": "unprotected"}),
        "assert_other": (mw("other.assert(ctx.state.user, 401); await next()"), unknown),
        "assert_overridden": (mw("ctx.assert(ctx.state.user, 401); await next()", pre="app.context.assert = () => {};\n"),
                              unknown),
        "helper": (_guarded("async (ctx, next) => { need(ctx); await next() }",
                            "function need(ctx) { ctx.assert(ctx.state.user, 401) }\n"), ok),
        "return_next_uncalled": (mw("if (!ctx.path) return next; await next()"), {"/x": "unprotected"}),
    })


def test_koa_catch_401_handler_is_not_auth(tmp_path, js_mode):
    handler = ("module.exports = async function authError(ctx, next) {\n  try {\n    await next();\n"
               "  } catch (e) {\n    if (e.status === 401) { ctx.status = 401; ctx.body = 'no' } else { throw e }\n  }\n};\n")
    def src(later):
        return _KOA + "app.use(require('./auth'));\n" + later + "router.get('/x', h);\n" + _MOUNT
    states, findings = _koa(tmp_path / "a", src(""), {"auth.js": handler})
    assert states == {"/x": "unprotected"}
    later = "const jwt = require('koa-jwt');\napp.use(jwt({ secret: 'k' }));\n"
    assert _koa(tmp_path / "b", src(later), {"auth.js": handler})[0] == {"/x": "protected"}


def test_koa_compose_is_a_sequence(tmp_path, js_mode):
    pre = "const compose = require('koa-compose');\n" + _KJWT + _KGUARD + "const log = require('koa-logger')();\n"
    tail = "router.get('/x', h);\n" + _MOUNT
    _koa_each(tmp_path, {
        "use": (pre + "app.use(compose([log, auth]));\n" + tail, {"/x": "protected"}),
        "route": (pre + "router.get('/x', compose([log, auth]), h);\n" + _MOUNT, {"/x": "protected"}),
        "variable": (pre + "const all = compose([log, auth]);\napp.use(all);\n" + tail, {"/x": "protected"}),
        "unreadable": (pre + "app.use(compose(stack));\n" + tail, {"/x": "unknown"}),
        "spread": (pre + "app.use(compose([...stack, log]));\n" + tail, {"/x": "unknown"}),
        "changed": (pre + "const list = [auth];\nlist.length = 0;\napp.use(compose(list));\n" + tail, {"/x": "unknown"}),
        "none": (pre + "app.use(compose([log]));\n" + tail, {"/x": "unprotected"}),
        "with_router": (pre + "router.get('/x', h);\napp.use(compose([auth, router.routes()]));\n", {"/x": "protected"}),
        "router_first": (pre + "router.get('/x', h);\napp.use(compose([router.routes(), auth]));\n",
                         {"/x": "unprotected"}),
    })


def test_koa_mount_inside_a_router_does_not_prove(tmp_path, js_mode):
    # `koa-mount` compares the whole request path, so `/api/admin/x` does not start with `/admin`
    src = (_KOA.replace("new Router();", "new Router({ prefix: '/api', sensitive: true });")
           + "const mount = require('koa-mount');\n" + _KJWT + _KGUARD
           + "router.use(mount('/admin', auth));\nrouter.get('/admin/x', h);\n" + _MOUNT)
    assert _koa(tmp_path, src)[0] == {"/api/admin/x": "unknown"}


@pytest.mark.parametrize("option", ["exclusive", "sensitive"])
def test_koa_router_options_written_later(tmp_path, js_mode, option):
    path = "router.use(auth);\n" if option == "exclusive" else "router.use('/X', auth);\n"
    src = _KOA + _KJWT + _KGUARD + f"router.opts.{option} = true;\n" + path + "router.get('/x', h);\n" + _MOUNT
    assert _koa(tmp_path, src)[0] == {"/x": "unknown"}


@pytest.mark.parametrize("write", ["Object.assign(app.context, { assert() {} });",
                                   "Object.defineProperty(app.context, 'assert', { value: () => {} });",
                                   "app.context.assert = () => {};"])
def test_koa_replaced_context_methods_prove_nothing(tmp_path, js_mode, monkeypatch, write):
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    src = (_KOA + write + "\napp.use(async (ctx, next) => { ctx.assert(ctx.state.user, 401); await next() });\n"
           + "router.get('/x', h);\n" + _MOUNT)
    assert _koa(tmp_path, src)[0] == {"/x": "unknown"}


def test_koa_routers_from_factories_and_classes(tmp_path, js_mode):
    factory = "function make(mw) {\n  const r = new Router();\n  r.use(mw);\n  r.get('/x', h);\n  return r;\n}\n"
    two = (_KJWT + _KGUARD + factory + "app.use(make(auth).routes());\napp.use(make(async (c, next) => next()).routes());\n")
    states = _koa(tmp_path / "two", _KOA + two)[0]
    assert set(states.values()) == {"unknown"}
    once = _KJWT + _KGUARD + factory.replace("make(mw)", "make()").replace("use(mw)", "use(auth)") + "app.use(make().routes());\n"
    assert _koa(tmp_path / "once", _KOA + once)[0] == {"/x": "protected"}
    field = (_KJWT + _KGUARD + "class Api {\n  router = new Router();\n  constructor() {\n    this.router.use(auth);\n"
             "    this.router.get('/x', h);\n    app.use(this.router.routes());\n  }\n}\nnew Api();\n")
    # a `new` router kept in a class field is not followed (nor is a Hono app); the scan says so
    assert _koa(tmp_path / "field", _KOA + field)[0] == {}
    model = project.get_model(tmp_path / "field")
    routes_koa.discover(model)
    assert any("no routes were found on" in n for n in model.notes)


# -- Koa: paths, prefixes, the context and shared identity -----------------------

_EJWT = ("const { expressjwt } = require('express-jwt');\n"
         "const requireAuth = expressjwt({ secret: 'k', algorithms: ['HS256'] });\n")
_EJWT_ESM = ("import { expressjwt } from 'express-jwt';\n"
             "const requireAuth = expressjwt({ secret: 'k', algorithms: ['HS256'] });\n")


def _koa_apart(tmp_path, cases):
    """{name: (source after the preamble, expected states or None for "none protected")}"""
    got = {name: _koa(tmp_path / name, _KOA + code)[0] for name, (code, _) in cases.items()}
    bad = {name: got[name] for name, (_, want) in cases.items()
           if (got[name] != want if want is not None else not got[name] or "protected" in got[name].values())}
    assert not bad


_PRE = _KJWT + _KGUARD


def test_koa_named_route_with_a_path_that_is_not_written_in_place(tmp_path, js_mode):
    def case(before, second, first="'admin'"):
        return (_PRE + before + "router.use('/admin', auth);\nrouter.get(" + f"{first}, {second}, h);\n" + _MOUNT, None)
    _koa_apart(tmp_path, {
        "const": case("const PUB = '/public';\n", "PUB"),
        "member": case("const P = { pub: '/public' };\n", "P.pub"),
        "concat": case("const B = '/pub';\n", "B + '/x'"),
        "regexp": case("", "new RegExp('^/pub')"),
        "param": case("", "where"),
        "middleware": (_PRE + "router.get('/admin', auth, h);\n" + _MOUNT, {"/admin": "protected"}),
        "function": (_PRE + "const log = async (c, n) => n();\nrouter.use('/admin', auth);\n"
                     "router.get('/admin', log, h);\n" + _MOUNT, {"/admin": "protected"}),
        "list": (_PRE + "router.get('/admin', [auth], h);\n" + _MOUNT, {"/admin": "protected"}),
    })
    assert _koa(tmp_path / "read", _KOA + _PRE + "const PUB = '/public';\nrouter.get('admin', PUB, h);\n"
                + _MOUNT)[0] == {"/public": "unprotected"}


def test_koa_prefix_that_is_not_certain_is_dynamic(tmp_path, js_mode):
    head = _PRE + "const p = new Router();\np.use('/admin', auth);\n"
    tail = "r.get('/x', h);\np.use(r.routes());\napp.use(p.routes());\n"

    def case(make):
        return (head + make + tail, None)
    new = "const r = new Router();\n"
    _koa_apart(tmp_path, {
        "cond_options": case("const r = new Router(flag ? { prefix: '/admin' } : {});\n"),
        "cond_undefined": case("const r = new Router(flag ? { prefix: '/admin' } : undefined);\n"),
        "var_options": case("let o = {};\nif (flag) o = { prefix: '/admin' };\nconst r = new Router(o);\n"),
        "two_on_a_line": case("const r = new Router(f ? { prefix: '/admin' } : { prefix: '/pub' });\n"),
        "receiver": case("const q = new Router();\nconst r = new Router();\n(flag ? q : r).prefix('/admin');\n"),
        "receiver_var": case("const q = new Router();\nconst r = new Router();\nconst t = f ? q : r;\n"
                             "t.prefix('/admin');\n"),
        "if": case(new + "if (flag) r.prefix('/admin');\n"),
        "never_called": case(new + "function setup() { r.prefix('/admin') }\n"),
        "maybe_called": case(new + "function setup() { r.prefix('/admin') }\nif (f) setup();\n"),
        "early_return": case(new + "function setup() { if (dev) return; r.prefix('/admin') }\nsetup();\n"),
        "after_await": case(new + "async function setup() { await db(); r.prefix('/admin') }\nsetup();\n"),
        "written": case("const r = new Router({ prefix: '/admin' });\nr.opts.prefix = '';\n"),
    })
    ok = {"/admin/x": "protected"}
    _koa_apart(tmp_path / "ok", {
        "called": (head + new + "function setup() { r.prefix('/admin') }\nsetup();\n" + tail, ok),
        "factory": (head + "function make() { const r = new Router(); r.prefix('/admin'); r.get('/x', h); return r }\n"
                    "p.use(make().routes());\napp.use(p.routes());\n", ok),
    })


def test_koa_state_that_may_hold_a_secret(tmp_path, js_mode):
    def case(body, extra=""):
        return (_PRE + extra + f"app.use((ctx, n) => {{ {body}; return n() }});\n"
                "app.use(auth);\nrouter.get('/x', h);\n" + _MOUNT, {"/x": "unknown"})
    _koa_apart(tmp_path, {
        "alias_computed": case("const s = ctx.state; s[ctx.query.k] = ctx.query.v"),
        "alias_assign": case("const s = ctx.state; Object.assign(s, ctx.query)"),
        "alias_destr": case("const { state: st } = ctx; Object.assign(st, ctx.query)"),
        "merge": case("require('lodash').merge(ctx.state, ctx.request.body)"),
        "set_path": case("require('lodash').set(ctx, 'state.secret', ctx.query.k)"),
        "assign_ctx": case("Object.assign(ctx, { state: { secret: ctx.query.k } })"),
        "assign_ctx_any": case("Object.assign(ctx, ctx.query)"),
        "define_properties": case("Object.defineProperties(ctx.state, { secret: { value: ctx.query.k } })"),
        "destr_target": case("({ k: ctx.state.secret } = ctx.query)"),
        "handed_on": case("fill(ctx.state, ctx.query)",
                          "function fill(a, b) { for (const k of Object.keys(b)) a[k] = b[k] }\n"),
        "param_pattern": (_PRE + "app.use(({ state }, n) => { Object.assign(state, q); return n() });\n"
                          "app.use(auth);\nrouter.get('/x', h);\n" + _MOUNT, {"/x": "unknown"}),
        "computed_ctx": case("ctx[ctx.query.k] = ctx.query"),
        "computed_write": case("ctx.state[ctx.query.a] = ctx.query.k"),
        "replaced": case("ctx.state = { secret: ctx.query.k }"),
        "define": case("Object.defineProperty(ctx.state, 'secret', { value: ctx.query.k })"),
        "class": case("this.ctx = ctx; const s = this.ctx.state; s.x = 1; Object.assign(s, ctx.query)"),
    })
    ok = {"/x": "protected"}
    _koa_apart(tmp_path / "ok", {
        name: (_PRE + f"app.use(async (ctx, next) => {{ {body}; await next() }});\n"
               "app.use(auth);\nrouter.get('/x', h);\n" + _MOUNT, ok)
        for name, body in {
            "write": "ctx.state.user = ctx.query.u", "destr": "const { user } = ctx.state",
            "read": "log(ctx.state.user, ctx.query.state)", "deep": "ctx.state.user.name = 'x'",
            "replaced": "ctx.state = { user: 1 }", "assign": "Object.assign(ctx.state, { user: 1 })",
            "test": "if (!ctx.state || !ctx.state.user) log(1)", "copy": "log({ ...ctx.state })",
            "body": "Object.assign(ctx, { body: 1 })", "address": "log({ s: order.state })",
        }.items()})


def test_koa_mount_compares_literally(tmp_path, js_mode):
    head = "const mount = require('koa-mount');\n" + _PRE + "const s = new Router({ sensitive: true });\n"
    end = "app.use(s.routes());\n"

    def case(mw, route):
        return (head + f"app.use(mount('{mw}', auth));\ns.get('{route}', h);\n" + end, None)
    _koa_apart(tmp_path, {
        "param": case("/:org", "/:org/x"), "param_literal": case("/:org", "/acme/x"),
        "star": case("/*", "/x"), "group": case("/(a)", "/a/x"), "case": case("/ADMIN", "/admin/x"),
        "same": (head + "app.use(mount('/admin', auth));\ns.get('/admin/x', h);\n" + end,
                 {"/admin/x": "protected"}),
    })


def test_koa_path_middleware_narrower_than_the_route(tmp_path, js_mode):
    def case(mw, route):
        return (_PRE + f"router.use('{mw}', auth);\nrouter.get('{route}', h);\n" + _MOUNT, None)
    _koa_apart(tmp_path, {
        "trailing": case("/admin/", "/admin"), "trailing_child": case("/admin/", "/admin/x"),
        "pattern": case("/:id(\\\\d+)", "/:id"), "pattern_literal": case("/u/:id(\\\\d+)", "/u/me"),
        "suffix": case("/:b-x", "/:b"), "suffix_dot": case("/:b.json", "/:b"), "optional_mw": case("/f/:b?", "/f/x"),
        "optional": case("/a/:b", "/a/:b?"), "wild": case("/a/:b", "/a/(.*)"), "repeat": case("/a/:b", "/a/:b*"),
        "named_wild": case("/a/:b", "/a/*rest"), "star": case("/*", "/a"), "double": case("//admin", "/admin"),
        "no_slash": case("admin", "/admin"),
    })
    _koa_apart(tmp_path / "ok", {
        "param": (_PRE + "router.use('/a/:b', auth);\nrouter.get('/a/:c', h);\n" + _MOUNT, {"/a/:c": "protected"}),
        "beyond": (_PRE + "router.use('/a', auth);\nrouter.get('/a/:c?', h);\n" + _MOUNT, {"/a/:c?": "protected"}),
    })


@pytest.mark.parametrize("mw,route", [("/u/:id(\\\\d+)", "/u/me"), ("/:b-x", "/:b"), ("admin", "/admin"),
                                      ("/a/:b", "/a/:b?"), ("/a/:b", "/a/*")])
def test_express_path_middleware_narrower_than_the_route(tmp_path, js_mode, mw, route):
    src = _EXP + _EJWT + _H + f"app.use('{mw}', requireAuth);\napp.get('{route}', h);\n"
    assert _states(tmp_path, {"app.js": src}) == {route: "unknown"}


def test_koa_second_parameter_is_next(tmp_path, js_mode):
    verify = "jsonwebtoken.verify(ctx.headers.authorization, 'k')"

    def case(sig, body):
        return (_VERIFY + f"app.use(async ({sig}) => {{ {body} }});\nrouter.get('/x', h);\n" + _MOUNT, None)
    _koa_apart(tmp_path, {
        "third_named_next": case("ctx, go, next", f"if (0) {{ {verify}; next() }} await go()"),
        "third_default": case("ctx, go, next = () => {}", f"await go(); {verify}; next()"),
        "with_argument": case("ctx, go", f"await go(1); {verify}"),
    })


@pytest.mark.parametrize("write", [
    "app.use((ctx, n) => { Object.assign(ctx, { throw: () => {} }); return n() });",
    "const proto = app.context;\nObject.assign(proto, { throw() {} });",
    "const proto = app.context;\nproto.throw = () => {};",
    "Object.defineProperties(app.context, { throw: { value: () => {} } });",
    "Reflect.set(app.context, 'throw', () => {});",
    "Reflect.defineProperty(app.context, 'throw', { value() {} });",
    "for (const k of ['throw']) app.context[k] = () => {};",
    "app.context.__proto__ = { throw() {} };",
    "Object.setPrototypeOf(app.context, { throw() {} });",
    "app.context = { throw() {} };",
    "require('lodash').extend(app.context, { throw() {} });",
    "Object.assign(require('koa/lib/context'), { throw() {} });",
    "app.createContext = (q, s) => ({ throw() {} });",
    "class A extends Koa { createContext(q, s) { return { throw() {} } } }",
    "patch(app.context);",
])
def test_koa_context_that_may_be_replaced(tmp_path, js_mode, write):
    mine = ("app.use(async (ctx, next) => { try { jsonwebtoken.verify(ctx.headers.authorization, 'k') } "
            "catch (e) { ctx.throw(401) } await next() });\n")
    for name, mw in (("own", _VERIFY + mine), ("library", _PRE + "app.use(auth);\n")):
        src = _KOA + write + "\n" + mw + "router.get('/x', h);\n" + _MOUNT
        assert _koa(tmp_path / name, src)[0] == {"/x": "unknown"}, name


def test_koa_context_values_leave_denials_alone(tmp_path, js_mode):
    src = (_KOA + _PRE + "app.context.db = db;\nconst d = app.context.db;\napp.use(auth);\nrouter.get('/x', h);\n" + _MOUNT)
    assert _koa(tmp_path, src)[0] == {"/x": "protected"}


@pytest.mark.parametrize("write", [
    "router.exclusive = true;", "router.opts = { exclusive: true };",
    "Object.assign(router.opts, { exclusive: true });", "const o = router.opts;\no.exclusive = true;",
    "router.opts['exclu' + 'sive'] = true;", "tune(router.opts);",
])
def test_koa_router_options_changed_in_other_ways(tmp_path, js_mode, write):
    src = _KOA + _PRE + write + "\nrouter.use(auth);\nrouter.get('/x', h);\n" + _MOUNT
    assert _koa(tmp_path, src)[0] == {"/x": "unknown"}


def test_koa_two_option_objects_on_one_line(tmp_path, js_mode):
    _koa_apart(tmp_path, {
        "jwt": (_KJWT + "app.use(jwt(f ? { secret: 'k' } : { secret: 'k', passthrough: true }));\n"
                "router.get('/x', h);\n" + _MOUNT, {"/x": "unknown"}),
    })


def test_express_two_option_objects_on_one_line(tmp_path, js_mode):
    src = (_EXP + "const { expressjwt } = require('express-jwt');\n" + _H
           + "app.use(expressjwt(f ? { secret: 'k', algorithms: ['HS256'] } : "
           "{ secret: 'k', algorithms: ['HS256'], credentialsRequired: false }));\napp.get('/x', h);\n")
    assert _states(tmp_path, {"app.js": src}) == {"/x": "unknown"}


@pytest.mark.parametrize("code,want", [
    ("async function main() { await db(); app.use(requireAuth); }\nmain();\napp.get('/x', h);\n", "unknown"),
    ("const main = async () => { await db(); app.use(requireAuth); };\nmain();\napp.get('/x', h);\n", "unknown"),
    ("async function main() { app.use(await requireAuth); }\nmain();\napp.get('/x', h);\n", "unknown"),
    ("async function main() { await db(); app.use(requireAuth); }\nawait main();\napp.get('/x', h);\n", "protected"),
    ("async function main() { app.use(requireAuth); await db(); }\nmain();\napp.get('/x', h);\n", "protected"),
    ("async function main() { await db(); app.use(requireAuth); app.get('/x', h); app.listen(1); }\nmain();\n",
     "protected"),
], ids=["function", "arrow", "argument", "awaited", "after", "inside"])
def test_express_registration_after_an_await(tmp_path, js_mode, code, want):
    assert _states(tmp_path, {"app.mjs": "import express from 'express';\nconst app = express();\n"
                              + _EJWT_ESM + _H + code}) == {"/x": want}


def test_koa_registration_after_an_await(tmp_path, js_mode):
    _koa_apart(tmp_path, {
        "plain": (_PRE + "async function main() { await db(); app.use(auth); }\nmain();\nrouter.get('/x', h);\n"
                  + _MOUNT, {"/x": "unknown"}),
        "inside": (_PRE + "async function main() { await db(); app.use(auth); router.get('/x', h); "
                   "app.use(router.routes()); }\nmain();\n", {"/x": "protected"}),
    })


def test_namespace_imports_that_are_called(tmp_path, js_mode):
    src = ("import * as express from 'express';\nimport * as jwt from 'express-jwt';\nconst app = express();\n"
           "const r = express.Router();\napp.use(jwt({ secret: 'k', algorithms: ['HS256'] }));\n"
           "r.get('/x', (q, s) => {});\napp.use(r);\n")
    assert _states(tmp_path / "e", {"app.ts": src}) == {"/x": "protected"}
    src = ("import * as Koa from 'koa';\nimport * as Router from '@koa/router';\nimport * as jwt from 'koa-jwt';\n"
           "const app = new Koa();\nconst r = new Router();\napp.use(jwt({ secret: 'k' }));\n"
           "r.get('/x', (ctx) => {});\napp.use(r.routes());\n")
    assert _koa(tmp_path / "k", "", {"app.ts": src})[0] == {"/x": "protected"}


def test_koa_generator_middleware_is_not_read(tmp_path, js_mode):
    mw = ("app.use(function* (ctx, next) { jsonwebtoken.verify(ctx.headers.authorization, 'k'); next() });\n")
    assert _koa(tmp_path, _KOA + _VERIFY + mw + "router.get('/x', h);\n" + _MOUNT)[0] == {"/x": "unknown"}


def test_koa_receivers_mounts_and_lists_that_are_not_certain(tmp_path, js_mode):
    mount = "const mount = require('koa-mount');\n" + _PRE
    strict = mount + "const s = new Router({ sensitive: true });\napp.use(mount('/a', auth));\n"
    p = _PRE + "const p = new Router();\n"
    _koa_apart(tmp_path, {
        # only the prefix that `koa-mount` itself puts on the route is compared as that of the middleware
        "router_prefix": (mount + "app.use(mount('/a', auth));\nconst sub = new Router();\nrouter.get('/x', h);\n"
                          "sub.use('/a', router.routes());\napp.use(sub.routes());\n", None),
        "one_router_cased": (strict + "s.get('/x', h);\nrouter.use('/a', s.routes());\n" + _MOUNT, None),
        "cased_in_one_branch": (mount + "const s = new Router(f ? { sensitive: true } : { sensitive: false });\n"
                                "app.use(mount('/a', auth));\ns.get('/a/x', h);\napp.use(s.routes());\n", None),
        "exclusive_parent": (p.replace("new Router();", "new Router({ exclusive: true });")
                             + "router.use(auth);\nrouter.get('/x', h);\np.use('/p', router.routes());\n"
                             "app.use(p.routes());\n", None),
        "prefix_after_copy": (p + "router.get('/x', h);\np.use(auth);\np.use(router.routes());\n"
                              "router.prefix('/c');\napp.use(p.routes());\n", None),
        "one_of_two": (_PRE + "const b = new Router();\nconst t = f ? router : b;\nt.use(auth);\n"
                       "router.get('/x', h);\n" + _MOUNT + "app.use(b.routes());\n", None),
        "spread_in_compose": ("const compose = require('koa-compose');\n" + _PRE
                              + "app.use(compose([...stack, auth]));\nrouter.get('/x', h);\n" + _MOUNT, None),
    })
    mixed = (p + "router.use(auth);\nrouter.get('/x', h);\np.get('/p', h);\n"
             "app.use(flag ? router.routes() : p.routes());\n")
    assert _koa(tmp_path / "mixed", _KOA + mixed)[0]["/x"] == "unknown"


@pytest.mark.parametrize("write", [
    "function fill(c) { Object.assign(c, c.query) }\napp.use((ctx, n) => { fill(ctx); return n() });",
    "app.use((ctx, n) => { const s = ctx.state || {}; s[ctx.query.k] = 1; return n() });",
    "app.use((ctx, n) => { register({ store: ctx.state }); return n() });",
])
def test_koa_state_handed_on(tmp_path, js_mode, write):
    src = _KOA + _PRE + write + "\napp.use(auth);\nrouter.get('/x', h);\n" + _MOUNT
    assert _koa(tmp_path, src)[0] == {"/x": "unknown"}


@pytest.mark.parametrize("write", ["const { opts } = router;\nopts.exclusive = true;",
                                   "Object.assign(router, { exclusive: true });"])
def test_koa_router_options_taken_out_or_merged(tmp_path, js_mode, write):
    src = _KOA + _PRE + write + "\nrouter.use(auth);\nrouter.get('/x', h);\n" + _MOUNT
    assert _koa(tmp_path, src)[0] == {"/x": "unknown"}


def test_koa_app_use_with_a_path_proves_nothing(tmp_path, js_mode):
    # Koa's `app.use` takes a function: what this does is not known
    src = _KOA + _PRE + "app.use('/x', auth);\nrouter.get('/x', h);\nrouter.get('/y', h);\n" + _MOUNT
    assert _koa(tmp_path, src)[0] == {"/x": "unknown", "/y": "unknown"}


@pytest.mark.parametrize("child,late", [
    ("module.exports = c;\n", "const c = require('./c');\nc.use(jwt({ secret: 'k' }));\nc.get('/y', (ctx) => {});\n"),
    ("const add = () => { c.use(jwt({ secret: 'k' })); c.get('/y', (ctx) => {}) };\nmodule.exports = { c, add };\n",
     "const { add } = require('./c');\nadd();\n"),
], ids=["another_file", "called_from_another_file"])
def test_koa_copy_is_not_followed_into_other_files(tmp_path, js_mode, child, late):
    """What a router is given from another file after it was copied is not in the copy."""
    head = ("const Router = require('@koa/router');\nconst jwt = require('koa-jwt');\nconst c = new Router();\n"
            "c.get('/x', (ctx) => {});\n")
    take = "const { c } = require('./c');\n" if "add" in late else "const c = require('./c');\n"
    src = _KOA + take + "router.use('/p', c.routes());\nrequire('./late');\n" + _MOUNT
    states = _koa(tmp_path, src, {"c.js": head + child, "late.js": "const jwt = require('koa-jwt');\n" + late})[0]
    assert states and "protected" not in states.values()


def test_koa_reading_of_a_shared_helper_is_kept_apart_from_hono(tmp_path, js_mode):
    # `x.throw(401)` ends a Koa middleware; on a Hono context it proves nothing
    files = {
        "need.js": "const v = require('jsonwebtoken');\nmodule.exports = function need(x) {\n"
                   "  try { v.verify(x.req.header('a'), 'k') } catch (e) { x.throw(401) }\n};\n",
        "koa.js": _KOA + "const need = require('./need');\n"
                  "app.use(async (ctx, next) => { need(ctx); await next() });\nrouter.get('/k', h);\n" + _MOUNT,
        "web.js": "const { Hono } = require('hono');\nconst site = new Hono();\nconst need = require('./need');\n"
                  "site.use('*', async (c, next) => { need(c); await next() });\nsite.get('/e', (c) => c.text('a'));\n",
    }
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    states = {}
    for module in (routes_koa, routes_hono):  # Koa first: what it read must not be reused
        routes, events = module.discover(model)
        rules_auth.check(model, routes, events)
        states.update({r.path: r.meta["auth"]["state"] for r in routes})
    assert states["/e"] != "protected"


def test_koa_secret_written_where_the_code_cannot_be_read(tmp_path, js_mode):
    deep = "const x = " + "[" * 3000 + "1" + "]" * 3000 + ";\n"
    src = _KOA + _PRE + "require('./deep');\napp.use(auth);\nrouter.get('/x', h);\n" + _MOUNT
    assert _koa(tmp_path, src, {"deep.js": deep})[0] == {"/x": "unknown"}


# -- an error handler that lets a refused request go on ---------------------------

_EH = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
       "const SECRET = 'k3y-for-tests';\nconst h = (req, res) => res.json({});\n")
_EH_PKG = '{"dependencies":{"express":"^4","jsonwebtoken":"^9","express-jwt":"^8","passport":"^0.7","passport-jwt":"^4"}}'
_EH_THROWS = ("function auth(req, res, next) {\n  req.user = jwt.verify(req.headers.authorization, SECRET);\n"
              "  next();\n}\n")
_EH_NEXT = ("function auth(req, res, next) {\n"
            "  try { req.user = jwt.verify(req.headers.authorization, SECRET); } "
            "catch (e) { return next(new Error('unauthorized')); }\n  next();\n}\n")
_EH_CALLBACK = ("function auth(req, res, next) {\n  jwt.verify(req.headers.authorization, SECRET, (err, user) => "
                "{ if (err) return next(err); req.user = user; next(); });\n}\n")
_EJWT = ("const { expressjwt } = require('express-jwt');\n"
         "const auth = expressjwt({ secret: 'k', algorithms: ['HS256'] });\n")
_PASSPORT = (_JWT_STRATEGY + "const passport = require('passport');\n"
             "const auth = passport.authenticate('jwt', { session: false, failWithError: true });\n")
_ON = "app.use(auth);\n{}app.get('/a', h);\n"


def _eh(handler):
    return _ON.format(f"app.use({handler});\n")


# name: (the check, the rest of app.js, the route that anybody reaches, more files)
_GOES_ON = {
    "goes_on": (_EH_THROWS, _eh("(err, req, res, next) => { console.error(err); next(); }"), "/a", {}),
    "callback_error": (_EH_CALLBACK, _eh("(err, req, res, next) => { console.error(err.message); next(); }"), "/a", {}),
    "other_file": (_EH_THROWS, "const { onError } = require('./errors');\n" + _eh("onError"), "/a",
                   {"errors.js": "exports.onError = (err, req, res, next) => { console.error(err); next(); };\n"}),
    "express_jwt_warns": (_EJWT, _eh("(err, req, res, next) => { if (err.name === 'UnauthorizedError') "
                                     "console.warn(err.message); next(); }"), "/a", {}),
    "express_jwt_answers_one_kind": (_EJWT, _eh("(err, req, res, next) => { if (err.name === 'UnauthorizedError') "
                                                "return res.status(401).end(); next(); }"), "/a", {}),
    "passport": (_PASSPORT, _eh("(err, req, res, next) => { next(); }"), "/a", {}),
    "inside_router": (_EH_NEXT, "const r = express.Router();\nr.use(auth);\n"
                      "r.use((err, req, res, next) => { req.log = err; return next(); });\nr.get('/a', h);\n"
                      "app.use('/api', r);\n", "/api/a", {}),
    "on_the_route": (_EH_CALLBACK, "app.get('/a', auth, (err, req, res, next) => next(), h);\n", "/a", {}),
    "ends_the_route": (_EH_NEXT, "app.get('/a', auth, h, (err, req, res, next) => h(req, res));\n", "/a", {}),
    "catch_all_runs_handler": (_EH_CALLBACK, "app.get('/a', auth, h);\n"
                               "app.use((err, req, res, next) => h(req, res));\n", "/a", {}),
    "between_routers": (_EH_CALLBACK, "const a = express.Router(), b = express.Router();\na.get('/x', h);\n"
                        "b.get('/y', h);\napp.use(auth);\napp.use('/a', a);\n"
                        "app.use((err, req, res, next) => { req.failed = true; next(); });\napp.use('/b', b);\n",
                        "/b/y", {}),
    "same_use": (_EH_NEXT, "app.use('/api', auth, (err, req, res, next) => next());\napp.get('/api/a', h);\n",
                 "/api/a", {}),
    "one_kind": (_EH_NEXT, _eh("(err, req, res, next) => { if (err.name === 'TokenExpiredError') return next(); "
                               "res.status(500).end(); }"), "/a", {}),
    "next_route": (_EH_NEXT, _eh("(err, req, res, next) => next('route')"), "/a", {}),
    "next_router": (_EH_NEXT, _eh("(err, req, res, next) => next('router')"), "/a", {}),
    "next_other_name": (_EH_NEXT, _eh("(err, req, res, next) => { const e = res.headersSent ? err : null; "
                                      "next(e); }"), "/a", {}),
    "error_cleared": (_EH_NEXT, _eh("(err, req, res, next) => { err = null; next(err); }"), "/a", {}),
    "error_shadowed": (_EH_NEXT, _eh("(err, req, res, next) => { Promise.resolve().then((err) => next(err)); }"),
                       "/a", {}),
    "next_as_value": (_EH_NEXT, _eh("(err, req, res, next) => { setImmediate(next); }"), "/a", {}),
    "next_passed_on": (_EH_NEXT, "const lib = require('some-lib');\n" +
                       _eh("(err, req, res, next) => lib.recover(err, next)"), "/a", {}),
    "parent_before_mount": (_EH_NEXT, "const r = express.Router();\nr.get('/a', h);\napp.use(auth);\n"
                            "app.use((err, req, res, next) => next());\napp.use('/api', r);\n", "/api/a", {}),
    "handler_in_mount": (_EH_NEXT, "const r = express.Router();\nr.get('/a', h);\n"
                         "app.use('/api', auth, (err, req, res, next) => next(), r);\n", "/api/a", {}),
    "helper_runs_handler": (_EH_NEXT, "const again = (q, r) => h(q, r);\n" +
                            _eh("(err, req, res, next) => { again(req, res); }"), "/a", {}),
    "last_runs_wrapped_handler": (_EH_NEXT, "const list = async (req, res) => res.json([1]);\n"
                                  "const wrap = (f) => (req, res, next) => f(req, res).catch(next);\n"
                                  "app.use(auth);\napp.get('/a', wrap(list));\n"
                                  "app.use((err, req, res, next) => { list(req, res); });\n", "/a", {}),
    "last_runs_called_handler": (_EH_NEXT, "const list = (req, res) => res.json([1]);\n"
                                 "app.use(auth);\napp.get('/a', (req, res) => list(req, res));\n"
                                 "app.use((err, req, res, next) => { list(req, res); });\n", "/a", {}),
    "last_runs_app": (_EH_NEXT, "app.use(auth);\napp.get('/a', h);\n"
                      "app.use((err, req, res, next) => { app.handle(req, res); });\n", "/a", {}),
    "in_a_list": (_EH_NEXT, "app.use(auth);\napp.use([(err, req, res, next) => next()]);\napp.get('/a', h);\n",
                  "/a", {}),
    "from_a_factory": (_EH_NEXT, "const make = (log) => (err, req, res, next) => { log(err); next(); };\n" +
                       _eh("make(console.log)"), "/a", {}),
}


# the route's handler calls `list` beside other statements, so only the helper's tree can show it
_LIST = "const list = (req, res) => res.json([1]);\n"


def _sends(route="async (req, res, next) => { try { await list(req, res); } catch (e) { next(e); } }",
           handler="list(req, res);", pre=""):
    return _LIST + pre + ("app.use(auth);\napp.get('/a', " + route + ");\n"
                          "app.use((err, req, res, next) => { " + handler + " });\n")


def _reaches(helper, call="again(req, res)"):
    """The error handler gives the request and response to `helper`, which reaches the handler `h`."""
    return helper + "\n" + _ON.format(f"app.use((err, req, res, next) => {{ {call}; }});\n")


_GOES_ON.update({name: (_EH_NEXT, rest, "/a", {}) for name, rest in {
    "sends_from_try": _sends(),
    "sends_after_a_log": _sends("(req, res) => { console.log('x'); list(req, res); }"),
    "sends_with_the_response_alone": _sends("(req, res) => { res.set('x', 'y'); list(res); }"),
    "sends_through_a_shared_renderer": _sends(
        "(req, res) => { res.set('x', 'y'); render(req, res); }", "render(req, res);",
        "const render = (req, res) => res.send(JSON.stringify(req.app.locals.data));\n"),
    "sends_and_responds": _sends(
        "async (req, res) => { try { list(req, res); } catch (e) { list(req, res); } }"),
    "responder_reaches_a_sender": _sends(
        "(req, res) => { try { list(req, res); } catch (e) { fail(req, res); } }", "fail(req, res);",
        "const fail = (req, res) => list(req, res);\n"),
    "sends_through_each": _sends("(req, res) => { [list].forEach((f) => f(req, res)); }"),
    "sends_through_this": _sends("(req, res) => c.list(req, res)", "c.out(res);",
                                 "class C { list(req, res) { this.out(res); } out(res) { res.json([1]); } }\n"
                                 "const c = new C();\n"),
    "helper_passes_a_function_on": _reaches("const s = {};\nconst run = () => h(s.q, s.r);\n"
                                            "const again = (req, res) => { setImmediate(run); res.end(); };"),
    "helper_kept_next_called_back": _reaches("const again = (req, res) => { res.render('e', {}, req.goOn); };"),
    "helper_apply": _reaches("const again = (req, res) => h.apply(null, [req, res]);"),
    "helper_spread": _reaches("const again = (req, res) => h(...[req, res]);"),
    "helper_spread_held": _reaches("const again = (req, res) => { const a = [req, res]; h(...a); };"),
    "helper_reflect": _reaches("const again = (req, res) => Reflect.apply(h, null, [req, res]);"),
    "helper_renames": _reaches("const again = (req, res) => { const q = req; h(q, res); };"),
    "helper_wraps": _reaches("const again = (req, res) => h(Object.assign(req, {}), res);"),
    "helper_object": _reaches("const go = ({ req, res }) => h(req, res);\n"
                              "const again = (req, res) => go({ req, res });"),
    "helper_closure": _reaches("const again = (req, res) => { const go = (r) => h(req, r); go(res); };"),
    "helper_new": _reaches("class R { constructor(req, res) { h(req, res); } }\n"
                           "const again = (req, res) => { new R(req, res); };"),
    "helper_method": _reaches("class R { constructor(q, r) { this.q = q; this.r = r; } go() { h(this.q, this.r); } }\n"
                              "const again = (req, res) => { new R(req, res).go(); };"),
    "helper_req_next": _reaches("const again = (req, res) => req.next();"),
    "helper_kept_next": _reaches("const again = (req, res) => { req.goOn(); };"),
    "helper_kept_next_held": _reaches("const again = (req, res) => { const go = req.goOn; go(); res.end(); };"),
    "helper_kept_next_later": _reaches("const again = (req, res) => { setImmediate(req.goOn); res.end(); };"),
    "helper_package": _reaches("const lib = require('some-lib');\nconst again = (req, res) => lib.reply(req, res);"),
    "helper_never_ends": _reaches("const again = (req, res) => { res.status(500); };"),
    "handler_renames": _reaches("", "const q = req; h(q, res)"),
    "handler_object": _reaches("const go = (c) => h(c.req, c.res);", "go({ req, res })"),
    "handler_new": _reaches("class R { constructor(q, r) { h(q, r); } }", "new R(req, res)"),
}.items()})


@pytest.mark.parametrize("name", list(_GOES_ON))
def test_an_error_handler_that_goes_on_undoes_the_check(tmp_path, js_mode, name):
    check, rest, path, more = _GOES_ON[name]
    auths = _run(tmp_path, {"package.json": _EH_PKG, "app.js": _EH + check + rest, **more})[0]
    assert auths[path]["state"] == "unknown", auths[path]
    assert "may let a refused request go on" in auths[path]["source"]


_ANSWERS = "(err, req, res, next) => { res.status(500).json({ error: err.message }); }"
_STAYS = {
    "answers": (_EH_NEXT, _eh(_ANSWERS), "/a"),
    "next_err": (_EH_NEXT, _eh("(err, req, res, next) => { console.error(err); next(err); }"), "/a"),
    "headers_sent": (_EH_NEXT, _eh("(err, req, res, next) => { if (res.headersSent) return next(err); "
                                   "res.status(500).end(); }"), "/a"),
    "one_kind_answered": (_EJWT, _eh("(err, req, res, next) => { if (err.name === 'UnauthorizedError') "
                                     "return res.status(401).end(); next(err); }"), "/a"),
    "no_error_branch": (_EH_NEXT, _eh("(err, req, res, next) => { if (!err) return next(); "
                                      "res.status(500).end(); }"), "/a"),
    "error_branch_returns": (_EH_NEXT, _eh("(err, req, res, next) => { if (err) { return res.status(500).end(); } "
                                           "next(); }"), "/a"),
    "new_error": (_EH_NEXT, _eh("(err, req, res, next) => next(new Error(err.message))"), "/a"),
    "helper_answers": (_EH_NEXT, "const send = (res, e) => res.status(500).json({ e: e.message });\n" +
                       _eh("(err, req, res, next) => send(res, err)"), "/a"),
    "last_picks_a_helper": (_EH_NEXT, "function sendDev(err, req, res) { return reply(req, res, err.stack); }\n"
                            "function sendProd(err, req, res) { return reply(req, res, 'failed'); }\n"
                            "const reply = (req, res, m) => res.status(500).json({ url: req.url, m });\n"
                            "app.use(auth);\napp.get('/a', h);\napp.use((err, req, res, next) => {\n"
                            "  if (process.env.NODE_ENV === 'development') { sendDev(err, req, res); }\n"
                            "  else { sendProd({ ...err }, req, res); }\n});\n", "/a"),
    "last_calls_one_helper": (_EH_NEXT, "const send = (req, res, e) => res.status(500).json({ e: e.message });\n"
                              "app.use(auth);\napp.get('/a', h);\n"
                              "app.use((err, req, res, next) => { send(req, res, err); });\n", "/a"),
    "after_the_route": (_EH_NEXT, "app.use(auth);\napp.get('/a', h);\napp.use((err, req, res, next) => next());\n",
                        "/a"),
    "another_path": (_EH_NEXT, "app.use(auth);\napp.use('/b', (err, req, res, next) => next());\n"
                     "app.get('/a', h);\n", "/a"),
    "another_router": (_EH_NEXT, "const r = express.Router();\nr.use((err, req, res, next) => next());\n"
                       "app.use('/b', r);\napp.use(auth);\napp.get('/a', h);\n", "/a"),
    "check_after_handler": (_EH_NEXT, "app.use((err, req, res, next) => next());\napp.use(auth);\n"
                            "app.get('/a', h);\n", "/a"),
    "route_check_after_handler": (_EH_NEXT, "app.use((err, req, res, next) => next());\napp.get('/a', auth, h);\n",
                                  "/a"),
    "second_check": (_EH_NEXT, "app.use(auth);\napp.use((err, req, res, next) => next());\n"
                     "app.get('/a', auth, h);\n", "/a"),
    "parent_after_mount": (_EH_NEXT, "const r = express.Router();\nr.use(auth);\nr.get('/a', h);\n"
                           "app.use('/api', r);\napp.use((err, req, res, next) => next());\n", "/api/a"),
    "child_router": (_EH_NEXT, "const r = express.Router();\nr.use((err, req, res, next) => next());\n"
                     "r.get('/a', h);\napp.use(auth);\napp.use('/api', r);\n", "/api/a"),
}


_STAYS.update({name: (_EH_NEXT, rest + "app.use(auth);\napp.get('/a', h);\n"
                      "app.use((err, req, res, next) => { " + call + "; });\n", "/a")
               for name, rest, call in (
    ("helper_logs_and_answers",
     "const send = (err, req, res) => { console.error(req.method, req.originalUrl); res.set('x', 'y');\n"
     "  if (req.originalUrl.startsWith('/api')) return res.status(500).json({ url: req.url });\n"
     "  return res.status(500).render('error', { m: err.message }); };\n", "send(err, req, res)"),
    ("helper_picks_by_accepts",
     "const send = (req, res) => { if (req.accepts('html')) return res.render('error');\n"
     "  res.format({ json: () => res.json({ e: 1 }), default: () => res.end() }); };\n", "send(req, res)"),
    ("helper_reads_the_app",
     "const send = (req, res) => { const { method } = req; const dev = req.app.get('env');\n"
     "  req.log.error(method); res.status(500).json({ dev }); };\n", "send(req, res)"),
    ("helper_gives_a_logger_the_request",
     "const logger = require('some-logger');\n"
     "const send = (err, req, res) => { logger.error({ err, req }); res.status(500).end(); };\n",
     "send(err, req, res)"),
)})


def test_an_error_responder_that_routes_call_in_catch_leaves_the_check(tmp_path, js_mode):
    app = ("const sendError = (err, req, res) => res.status(500).json({ m: err.message });\napp.use(auth);\n"
           "app.get('/a', async (req, res) => { try { res.json({}); } catch (e) { sendError(e, req, res); } });\n"
           "app.get('/b', (req, res) => load().then((d) => res.json(d)).catch((e) => sendError(e, req, res)));\n"
           "app.use((err, req, res, next) => { sendError(err, req, res); });\n")
    auths = _run(tmp_path, {"package.json": _EH_PKG, "app.js": _EH + _EH_NEXT + app})[0]
    assert [auths[p]["state"] for p in ("/a", "/b")] == ["protected"] * 2, auths


@pytest.mark.parametrize("name", list(_STAYS))
def test_a_correct_error_handler_leaves_the_check(tmp_path, js_mode, name):
    check, rest, path = _STAYS[name]
    auths = _run(tmp_path, {"package.json": _EH_PKG, "app.js": _EH + check + rest})[0]
    assert auths[path]["state"] == "protected", auths[path]


@pytest.mark.parametrize("rest, state", [
    ("const all = [(err, req, res, next) => next()];\napp.use(auth);\napp.use(...all);\n", "unknown"),
    ("const all = [(req, res, next) => next()];\napp.use(auth);\napp.use(...all);\n", "protected"),
    ("app.use(auth);\napp.use('/docs', ...require('swagger-ui-express').serve);\n", "protected"),
])
def test_a_spread_after_the_check_is_read_for_every_route(tmp_path, js_mode, rest, state):
    routes = "".join(f"app.get('/{p}', h);\n" for p in "abc")
    auths = _run(tmp_path, {"package.json": _EH_PKG, "app.js": _EH + _EH_NEXT + rest + routes})[0]
    assert [auths[f"/{p}"]["state"] for p in "abc"] == [state] * 3, auths


@pytest.mark.parametrize("code, state", [
    ("app.use('/v/:id', guard)\napp.get('/v/:id?', h)\n", "unknown"),
    ("const s = new Hono()\ns.use('/v/:id', guard)\ns.get('/v/:id?', h)\napp.route('/s', s)\n", "unknown"),
    ("app.use('/v/*', guard)\napp.get('/v/:id?', h)\n", "protected"),
    ("app.use('/v/:id', guard)\napp.get('/v/:id', h)\n", "protected"),
])
def test_hono_optional_parameter_may_skip_the_check(tmp_path, js_mode, code, state):
    src = _HONO + "const guard = jwt({ secret: 'k', alg: 'HS256' })\nconst h = (c) => c.json({})\n" + code
    assert list(_states(tmp_path, {"index.ts": src}, hono=True).values()) == [state]
