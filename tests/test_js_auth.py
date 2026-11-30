"""Three-state auth resolution and JS-AUTHZ-001/002; every test runs on both frontends (js_mode)."""
from pathlib import Path

from checks.jsengine import auth, project, routes_express, routes_hono, rules_auth
from core.allowlist import apply_allowlist
from core.models import ScanResult

_EXP = "const express = require('express');\nconst app = express();\n"
_AUTHFN = ("function requireAuth(req, res, next) {\n"
           "  if (!req.headers.authorization) { return res.status(401).json({ error: 'no' }) }\n"
           "  next()\n}\n")
_H = "const h = (req, res) => res.json({});\n"
_HONO = "import { Hono } from 'hono'\nimport { jwt } from 'hono/jwt'\nconst app = new Hono()\n"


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
    auths, _, routes = _run(tmp_path, {"app.js": _EXP + "const passport = require('passport');\n" + _H +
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


def test_method_origin_middleware_is_unknown(tmp_path, js_mode):
    src = _EXP + "const { expressjwt: jwt } = require('express-jwt');\n" + _H + \
        "app.use(jwt({ secret: 's' }).unless({ path: ['/a'] }));\napp.get('/a', h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unknown"}


def test_dynamic_path_with_prefixed_auth_is_unknown(tmp_path, js_mode):
    src = _EXP + _AUTHFN + _H + "app.use('/admin', requireAuth);\napp.get(somePath, h);\n"
    assert list(_states(tmp_path, {"app.js": src}).values()) == ["unknown"]


def test_unmounted_router_is_unknown_unless_route_level_auth(tmp_path, js_mode):
    src = ("const { Router } = require('express');\nconst passport = require('passport');\n" + _H +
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


def test_classify_tables_and_first_party(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _EXP + _AUTHFN + "const cors = require('cors');\n" + _H +
                  "app.use(cors(), requireAuth);\napp.get('/a', h);\n"})
    model = project.get_model(tmp_path)
    _, events = routes_express.discover(model)
    use = next(e for evs in events.values() for e in evs if e.kind == "use")
    assert [auth.classify(model, use.file, a, use.fn)[0] for a in use.args] == ["not_auth", "protective"]


# -- fix round 1: regression probes (never protected unless provable) ----------------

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
                        "app.use(mw);\napp.get('/a',h);\n", {"unprotected"}),
    "after_return": ("function mw(req,res,next){ next(); return; res.status(403).end() }\n"
                     "app.use(mw);\napp.get('/a',h);\n", {"unprotected"}),
    "on_finish_403": ("function log(req,res,next){ res.on('finish',()=>{ res.status(403) }); next() }\n"
                      "app.use(log);\napp.get('/a',h);\n", {"unprotected"}),
    "validate_next_err": ("function validate(req,res,next){ if(!req.body.x) return next(new Error('bad')); next() }\n"
                          "app.use(validate);\napp.get('/a',h);\n", {"unprotected"}),
    "async_handler_catch": ("const wrap = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(err => next(err));\n"
                            "app.use(wrap(async (req,res,next)=>{ next() }));\napp.get('/a',h);\n", _NOT_PROTECTED),
    # delegation only when invoked at body level and always denying
    "optional_passport": ("const passport=require('passport');\nfunction optionalAuth(req,res,next){ "
                          "passport.authenticate('jwt',{session:false},(e,u)=>{req.user=u; next()})(req,res,next) }\n"
                          "app.use(optionalAuth);\napp.get('/a',h);\n", {"unknown"}),
    "dead_delegate": ("function denyAuth(res){ res.status(403).end() }\nfunction mw(req,res,next){ if (false) denyAuth(res); next() }\n"
                      "app.use(mw);\napp.get('/a',h);\n", {"unprotected"}),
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


def test_callback_deny_of_table_auth_call_counts(tmp_path, js_mode):
    src = _EXP + _H + ("const passport=require('passport');\nfunction guardAuth(req,res,next){ "
                       "passport.authenticate('jwt',{session:false},(e,u)=>{ if(!u) return res.status(401).end(); next() })"
                       "(req,res,next) }\napp.use(guardAuth);\napp.get('/a',h);\n")
    assert _states(tmp_path, {"app.js": src}) == {"/a": "protected"}


def test_next_error_counts_only_for_auth_named_middleware(tmp_path, js_mode):
    src = _EXP + _H + ("function checkToken(req,res,next){ if(!req.token) return next(new Error('no')); next() }\n"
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


# -- fix round 2: a deny in a middleware not named like auth is not proof -------------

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
        assert "not named like auth" in " ".join(auths["/a"]["reasons"]), name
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
_PASSPORT = "const passport = require('passport');\n"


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
        "/a": "unprotected"}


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
    assert [auth.classify(model, use.file, a, use.fn)[0] for a in use.args] == ["never_denies", "never_denies"]


def test_second_param_called_without_arguments_is_next(tmp_path, js_mode):
    mw = "const authGate = async (c, go) => { await go(); return c.json({}, 401) }\n"
    st = _states(tmp_path, {"app.ts": "import { Hono } from 'hono'\nconst app = new Hono()\n" + mw +
                            "app.use('*', authGate)\napp.get('/a', (c) => c.json({}))\n"}, hono=True)
    assert st == {"/a": "unknown"}


def test_next_error_is_not_a_pass_through(tmp_path, js_mode):
    mw = "function requireAuth(req, res, next) { next(new Error('x')); res.status(401).end() }\n"
    assert _states(tmp_path, {"app.js": _EXP + _H + mw + "app.use(requireAuth);\napp.get('/a', h);\n"}) == {
        "/a": "protected"}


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
    "sync_first_party": "function verifyUser(r) { if (!r.u) throw new Error('x') }\nfunction requireAuth(req, res, next) { try { "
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
    "throws": "async function verifyToken(r) { if (!r.t) throw new Error('x') }\n",
    "jwt_inside": "const jwt = require('jsonwebtoken');\nasync function verifyToken(r) { jwt.verify(r.t, k) }\n",
    "nested": "async function verifyToken(r) { verifyIt(r) }\nfunction verifyIt(r) { verifyDeep(r) }\n"
              "function verifyDeep(r) { throw new Error('x') }\n",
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
    good["getUser_throws"] = {"app.js": _EXP + _H + "function getUser(r) { throw new Error('x') }\n" +
                              _TRY_FMT.format(x="getUser(req)") + _USE_GATE}
    assert _each(tmp_path, good) == {n: {"/a": "protected"} for n in good}


# -- fix round 1: only understood uses of `next` and understood verifications are trusted ----

import pytest  # noqa: E402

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
    "and": f"req.user && next(); {_D};",
    "or": f"!req.user || next(); {_D};",
    "ternary_null": f"req.a ? next() : null; {_D};",
    "ternary_deny": f"req.user ? next() : {_D};",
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


# -- fix round 2: next(<arg>), finally, switch, delegation, arguments, conditions ------------

_R2_PRE = "const passport = require('passport');\nfunction noop() {}\n"
_DR = f"return {_D}"


def _r2_state(tmp_path, body, sig="req, res, next", pre="", mode=""):
    return _mw_state(tmp_path, f"{_R2_PRE}{pre}{mode}function requireAuth({sig}) {{ {body} }}")


_R2_UNKNOWN = {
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
    "verify_in_loop": f"try {{ jwt.verify(req.token, k); for (const x of [1]) next(); }} catch (e) {{ {_D} }}",
    "verify_then_if_next": f"try {{ jwt.verify(req.token, k); if (req.x) next(); }} catch (e) {{ {_D} }}",
    "conditional_deny_only": f"if (req.query.strict) {_DR}; next();",
}


@pytest.mark.parametrize("name", sorted(_R2_UNKNOWN))
def test_round2_shapes_are_unknown(tmp_path, js_mode, name):
    body = _R2_UNKNOWN[name]
    sig = "req, res" if name.startswith("arguments") else "req, res, next"
    assert _r2_state(tmp_path, body, sig) == "unknown", name


_R2_NOT_PROTECTED = {
    "next_undefined": "next(undefined)",
    "next_null": "next(null)",
    "next_spread": "next(...[])",
    "next_verify_result": "return next(jwt.verify(req.token, k))",
    "next_variable": "const e = req.err; next(e)",
    "finally_deny": f"try {{ next(); }} finally {{ {_D}; }}",
    "finally_deny_verify": f"try {{ jwt.verify(req.token, k); next(); }} finally {{ {_D}; }}",
    "factory_not_called": "passport.authenticate('jwt'); next();",
    "factory_assigned": "const a = passport.authenticate('jwt'); next();",
}


@pytest.mark.parametrize("name", sorted(_R2_NOT_PROTECTED))
def test_round2_shapes_are_not_protected(tmp_path, js_mode, name):
    assert _r2_state(tmp_path, _R2_NOT_PROTECTED[name]) in _NOT_PROTECTED, name


def test_rest_and_destructured_next_position_are_unknown(tmp_path, js_mode):
    cases = {
        "rest": ("req, ...rest", f"const n = rest[0]; n(); {_D};"),
        "destructured": ("req, res, { a }", f"if (!req.user) {_DR}; a();"),
    }
    for name, (sig, body) in cases.items():
        assert _r2_state(tmp_path / name, body, sig) == "unknown", name


def test_next_with_an_error_construction_or_the_catch_parameter_still_denies(tmp_path, js_mode):
    cases = {
        "new_error": "if (!req.user) return next(new Error('x')); next();",
        "named_error": "if (!req.user) return next(new HttpError(401)); next();",
        "error_call": "if (!req.user) return next(createError(401)); next();",
        "http_errors": "if (!req.user) return next(httpErrors.Unauthorized()); next();",
        "catch_param": "try { jwt.verify(req.token, k); next(); } catch (e) { next(e); }",
    }
    for name, body in cases.items():
        assert _r2_state(tmp_path / name, body) == "protected", name


_R2_PROTECTED = {
    "is_authenticated": "if (req.isAuthenticated()) return next(); res.redirect('/login');",
    "no_user": f"if (!req.user) {_DR}; next();",
    "token_try": (f"const token = req.headers.authorization; if (!token) {_DR}; "
                  f"try {{ jwt.verify(token, k); next(); }} catch (e) {{ return res.status(403).end(); }}"),
    "header": f"const header = req.headers.authorization; if (!header) {_DR}; next();",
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
    "and_deny": f"!req.user && {_D}; next();",
    "or_deny": f"req.user || {_D}; next();",
    "deny_else": f"if (req.user) {{ return next(); }} else {{ {_D}; }}",
}


@pytest.mark.parametrize("name", sorted(_R2_PROTECTED))
def test_round2_understood_shapes_stay_protected(tmp_path, js_mode, name):
    assert _r2_state(tmp_path, _R2_PROTECTED[name]) == "protected", name


def test_hono_payload_check_stays_protected(tmp_path, js_mode):
    mw = ("const authJwt = async (c, next) => { const p = c.get('jwtPayload'); "
          "if (!p) return c.json({}, 401); await next() }\n")
    st = _states(tmp_path, {"app.ts": "import { Hono } from 'hono'\nconst app = new Hono()\n" + mw +
                            "app.use('*', authJwt)\napp.get('/a', (c) => c.json({}))\n"}, hono=True)
    assert st == {"/a": "protected"}
