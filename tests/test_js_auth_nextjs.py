"""auth_nextjs.resolve: is a Next.js route reached only with a session?

Every test runs on both frontends (js_mode).
"""
import json
import re
from pathlib import Path

import pytest

from checks.jsengine import auth_nextjs, project, rules_auth
from checks.jsengine.routes_nextjs import discover

PKG = {"package.json": '{"name": "web", "dependencies": {"next": "15.5.18", "next-auth": "4.0.0"}}'}
PKG16 = {"package.json": '{"name": "web", "dependencies": {"next": "^16.0.0"}}'}
DB = {"lib/db.ts": "import { PrismaClient } from '@prisma/client';\nexport const db = new PrismaClient();\n"}
HEAD = "import { getServerSession } from 'next-auth';\nimport { db } from '@/lib/db';\n"
CHECK = "  const session = await getServerSession({});\n  if (!session) return new Response(null, { status: 401 });\n"
GUARDED = HEAD + "export async function GET(request) {\n" + CHECK + "  return Response.json(await db.item.findMany());\n}\n"
OPEN = "import { db } from '@/lib/db';\nexport async function GET(request) {\n  return Response.json(await db.item.findMany());\n}\n"
NEXTAUTH = "export { default } from 'next-auth/middleware';\n"
ROUTE = "app/api/items/route.ts"
ACTION = "'use server';\nimport { db } from '@/lib/db';\nexport async function remove(id) {\n  await db.item.delete({ where: { id } });\n}\n"


def matcher(value: str, head: str = NEXTAUTH) -> str:
    return head + "export const config = { matcher: " + value + " };\n"


def _run(tmp_path: Path, files: dict, base=PKG):
    project.reset_cache()
    for rel, text in {**base, **DB, **files}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        up = "../" * rel.count("/") or "./"  # the tree-sitter frontend does not read tsconfig `paths`
        p.write_text(text.replace("from '@/", f"from '{up}"), encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, context = discover(model)
    states = {(r.path, ",".join(r.methods)): (r, auth_nextjs.resolve(model, r, context)) for r in routes}
    return states, model, context


def _one(tmp_path, files, path="/api/items", base=PKG):
    states, _, _ = _run(tmp_path, files, base)
    found = [v for (p, _), v in states.items() if p == path]
    assert len(found) == 1, list(states)
    return found[0]


def _state(tmp_path, files, path="/api/items", base=PKG):
    return _one(tmp_path, files, path, base)[1].state


# -- handler guards -------------------------------------------------------------

def test_guarded_route_handler(tmp_path, js_mode):
    route, state = _one(tmp_path, {ROUTE: GUARDED})
    assert state.state == "protected", state.reasons
    assert route.meta["auth"]["state"] == "protected" and route.auth_decorators
    assert ROUTE in state.files and "middleware_only" not in route.meta


def test_unguarded_route_handler(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN}) == "unprotected"


def test_each_exported_method_is_judged_by_itself(tmp_path, js_mode):
    states, _, _ = _run(tmp_path, {ROUTE: GUARDED + "export async function POST(request) {\n"
                                          "  return Response.json(await db.item.create({ data: {} }));\n}\n"})
    assert states[("/api/items", "GET")][1].state == "protected"
    assert states[("/api/items", "POST")][1].state == "unprotected"


def test_pages_api_guard_uses_the_first_parameter(tmp_path, js_mode):
    assert _state(tmp_path, {"pages/api/items.ts": HEAD + (
        "export default async function handler(req, res) {\n"
        "  const session = await getServerSession(req, res, {});\n"
        "  if (!session) return res.status(401).end();\n"
        "  res.json(await db.item.findMany());\n}\n")}) == "protected"


def test_get_server_side_props_guard(tmp_path, js_mode):
    assert _state(tmp_path, {"pages/items.tsx": HEAD + (
        "export async function getServerSideProps(context) {\n"
        "  const session = await getServerSession(context.req, context.res, {});\n"
        "  if (!session) return { redirect: { destination: '/login', permanent: false } };\n"
        "  return { props: { items: await db.item.findMany() } };\n}\n"
        "export default function Items() { return <p>x</p>; }\n")}, "/items") == "protected"


def test_a_server_action_parameter_is_not_a_session(tmp_path, js_mode):
    assert _state(tmp_path, {"app/actions.ts": (
        "'use server';\nimport { db } from '@/lib/db';\nexport async function remove(session, id) {\n"
        "  if (!session.user) throw new Error('no');\n  await db.item.delete({ where: { id } });\n}\n")},
        "/@action/remove") != "protected"


def test_guarded_server_action(tmp_path, js_mode):
    assert _state(tmp_path, {"app/actions.ts": (
        "'use server';\n" + HEAD + "export async function remove(id) {\n"
        "  const session = await getServerSession({});\n  if (!session) throw new Error('no');\n"
        "  await db.item.delete({ where: { id } });\n}\n")}, "/@action/remove") == "protected"


@pytest.mark.parametrize("line", [
    "export { GET } from '@/lib/handlers';\n",
    "import { handlers } from '@/lib/authjs';\nexport const { GET } = handlers;\n",
    "export { GET } from 'some-lib';\n",
])
def test_a_re_export_or_an_unread_handler_is_unknown(tmp_path, js_mode, line):
    assert _state(tmp_path, {ROUTE: line, "lib/handlers.ts": GUARDED}) == "unknown"


# -- wrappers -------------------------------------------------------------------

def wrapper(body: str, before: str = "") -> str:
    return (HEAD + "export function withAuth(handler, options) {\n" + before
            + "  return async (req, res) => {\n" + body + "  };\n}\n")


INLINE = "async (req) => Response.json(await db.item.findMany())"
USES = "import { withAuth } from '@/lib/with';\nimport { db } from '@/lib/db';\nexport const GET = withAuth(%s);\n" % INLINE


def test_first_party_guarding_wrapper(tmp_path, js_mode):
    state = _one(tmp_path, {ROUTE: USES, "lib/with.ts": wrapper(CHECK + "    return handler(req, res);\n")})[1]
    assert state.state == "protected", state.reasons
    assert "lib/with.ts" in state.files


@pytest.mark.parametrize("body,before", [
    ("    await handler(req, res);\n" + CHECK, ""),
    (CHECK + "    return handler(req, res);\n", "  registry.push(handler);\n"),
    (CHECK + "    return handler(req, res);\n", "  if (process.env.DEV) return handler;\n"),
    (CHECK + "    return handler(req, res);\n", "  handler(null);\n"),
    ("    if (req.headers.get('x-internal')) return handler(req, res);\n" + CHECK + "    return handler(req, res);\n", ""),
    ("    const session = await getServerSession({});\n    if (!session && !options.optional) "
     "return new Response(null, { status: 401 });\n    return handler(req, res);\n", ""),
    ("    queue(handler);\n" + CHECK + "    return handler(req, res);\n", ""),
])
def test_first_party_wrapper_that_does_not_keep_the_handler_behind_the_check(tmp_path, js_mode, body, before):
    assert _state(tmp_path, {ROUTE: USES, "lib/with.ts": wrapper(body, before)}) == "unknown"


def test_options_from_the_call_site_are_unknown(tmp_path, js_mode):
    body = ("    if (options.optional) return handler(req, res);\n" + CHECK + "    return handler(req, res);\n")
    assert _state(tmp_path, {ROUTE: USES.replace("findMany()));", "findMany()), { optional: true });"),
                             "lib/with.ts": wrapper(body)}) == "unknown"


def test_a_wrapper_that_only_logs_adds_nothing_and_hides_nothing(tmp_path, js_mode):
    lib = wrapper("    console.log(req.url);\n    return handler(req, res);\n")
    assert _state(tmp_path, {ROUTE: USES, "lib/with.ts": lib}) == "unprotected"
    guarded = ("import { withAuth } from '@/lib/with';\n" + HEAD + "export const GET = withAuth(async (req) => {\n"
               + CHECK + "  return Response.json(await db.item.findMany());\n});\n")
    assert _state(tmp_path, {ROUTE: guarded, "lib/with.ts": lib}) == "protected"


def test_a_wrapper_with_work_of_its_own_voids_the_inner_check(tmp_path, js_mode):
    lib = wrapper("    await db.log.create({ data: req.body });\n    return handler(req, res);\n")
    guarded = ("import { withAuth } from '@/lib/with';\n" + HEAD + "export const GET = withAuth(async (req) => {\n"
               + CHECK + "  return Response.json(await db.item.findMany());\n});\n")
    assert _state(tmp_path, {ROUTE: guarded, "lib/with.ts": lib}) == "unknown"


def test_auth_js_wrapper_is_unknown(tmp_path, js_mode):
    assert _state(tmp_path, {
        "lib/authjs.ts": "import NextAuth from 'next-auth';\nexport const { auth } = NextAuth({ providers: [] });\n",
        ROUTE: "import { auth } from '@/lib/authjs';\nimport { db } from '@/lib/db';\n"
               "export const GET = auth(async (req) => Response.json(await db.item.findMany()));\n"}) == "unknown"


@pytest.mark.parametrize("spec,expected", [
    ("@auth0/nextjs-auth0", "protected"), ("@auth0/nextjs-auth0/client", "unknown"), ("other-auth", "unknown")])
def test_with_api_auth_required(tmp_path, js_mode, spec, expected):
    assert _state(tmp_path, {ROUTE: f"import {{ withApiAuthRequired }} from '{spec}';\nimport {{ db }} from '@/lib/db';\n"
                                    f"export const GET = withApiAuthRequired({INLINE});\n"}) == expected


@pytest.mark.parametrize("extra", [
    "jest.mock('@auth0/nextjs-auth0');\n",
    "import * as a from '@auth0/nextjs-auth0';\na.withApiAuthRequired = (h) => h;\n"])
def test_a_replaced_wrapper_does_not_count(tmp_path, js_mode, extra):
    assert _state(tmp_path, {ROUTE: "import { withApiAuthRequired } from '@auth0/nextjs-auth0';\n"
                                    "import '@/lib/setup';\nimport { db } from '@/lib/db';\n"
                                    f"export const GET = withApiAuthRequired({INLINE});\n",
                             "lib/setup.ts": extra}) != "protected"


@pytest.mark.parametrize("files", [
    {"pages/items.tsx": "import { withPageAuthRequired } from '@auth0/nextjs-auth0';\n"
                        "export const getServerSideProps = withPageAuthRequired();\n"
                        "export default function Items() { return <p>x</p>; }\n"},
    {"app/items/page.tsx": "import { withPageAuthRequired } from '@auth0/nextjs-auth0';\n"
                           "import { db } from '@/lib/db';\n"
                           "export default withPageAuthRequired(async function Items() {\n"
                           "  const items = await db.item.findMany();\n  return <p>{items.length}</p>;\n"
                           "}, { returnTo: '/items' });\n"},
])
def test_with_page_auth_required(tmp_path, js_mode, files):
    state = _one(tmp_path, files, "/items")[1]
    assert state.state == "protected", state.reasons


def test_with_page_auth_required_of_the_client_does_not_count(tmp_path, js_mode):
    assert _state(tmp_path, {"pages/items.tsx": (
        "import { withPageAuthRequired } from '@auth0/nextjs-auth0/client';\n"
        "export default withPageAuthRequired(function Items() { return <p>x</p>; });\n")}, "/items") != "protected"


# -- middleware -------------------------------------------------------------------

@pytest.mark.parametrize("middleware,expected", [
    (NEXTAUTH, "protected"),
    (matcher("['/api/:path*']"), "protected"),
    (matcher("'/api/items'"), "protected"),
    (matcher("[{ source: '/api/:path*' }]"), "protected"),
    (matcher("['/dashboard/:path*', '/api/:path*']"), "protected"),
    (matcher("['/dashboard/:path*']"), "unprotected"),
    (matcher("[{ source: '/api/:path*', missing: [{ type: 'header', key: 'x' }] }]"), "unknown"),
    (matcher("[{ source: '/api/:path*', has: [{ type: 'header', key: 'x' }] }]"), "unknown"),
])
def test_middleware_matcher(tmp_path, js_mode, middleware, expected):
    state = _one(tmp_path, {ROUTE: OPEN, "middleware.ts": middleware})[1]
    assert state.state == expected, state.reasons
    assert "middleware.ts" in state.files


@pytest.mark.parametrize("config", [
    "const m = ['/api/:path*'];\nexport const config = { matcher: m };\n",
    "const base = ['/x'];\nexport const config = { matcher: [...base, '/api/:path*'] };\n",
    "const p = 'api';\nexport const config = { matcher: [`/${p}/:path*`] };\n",
    "export const config = { matcher: build() };\n",
    "const rest = {};\nexport const config = { matcher: '/api/:path*', ...rest };\n",
    "const config = { matcher: '/api/:path*' };\nexport { config };\n",
    "export { config } from './lib/matcher';\n",
    "export const config = makeConfig();\n",
])
def test_a_matcher_next_cannot_read_statically_is_unknown(tmp_path, js_mode, config):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH + config,
                             "lib/matcher.ts": "export const config = { matcher: '/api/:path*' };\n"}) == "unknown"


def test_config_without_matcher_covers_everything(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN,
                             "middleware.ts": NEXTAUTH + "export const config = { runtime: 'nodejs' };\n"}) == "protected"


@pytest.mark.parametrize("files,expected", [
    ({"src/app/api/items/route.ts": OPEN, "src/middleware.ts": NEXTAUTH}, "protected"),
    ({"src/app/api/items/route.ts": OPEN, "middleware.ts": NEXTAUTH}, "unprotected"),
    ({ROUTE: OPEN, "src/middleware.ts": NEXTAUTH}, "unprotected"),
    ({ROUTE: OPEN, "lib/middleware.ts": NEXTAUTH}, "unprotected"),
    ({ROUTE: OPEN, "app/middleware.ts": NEXTAUTH}, "unprotected"),
    ({ROUTE: OPEN, "middleware.mjs": NEXTAUTH}, "unprotected"),
    ({ROUTE: OPEN, "middleware.ts": NEXTAUTH, "middleware.js": NEXTAUTH}, "unknown"),
])
def test_where_next_runs_middleware(tmp_path, js_mode, files, expected):
    assert _state(tmp_path, files) == expected


@pytest.mark.parametrize("version,expected", [
    ("16.2.11", "protected"), ("^16.1.0", "protected"), (">=16", "protected"), ("16.x", "protected"),
    ("^15.0.0", "unknown"), (">=15", "unknown"), ("^15 || ^16", "unknown"), ("latest", "unknown"),
    ("catalog:", "unknown"), ("*", "unknown")])
def test_proxy_runs_from_next_16(tmp_path, js_mode, version, expected):
    base = {"package.json": '{"name": "web", "dependencies": {"next": "%s"}}' % version}
    files = {ROUTE: OPEN, "proxy.ts": NEXTAUTH}
    if expected == "protected" and version != "16.2.11":  # a range names no installed version: the lock file does
        files["package-lock.json"] = json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"next": version}}, "node_modules/next": {"version": "16.2.11"}}})
    assert _state(tmp_path, files, base=base) == expected


def test_proxy_and_middleware_together_are_unknown(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN, "proxy.ts": NEXTAUTH, "middleware.ts": NEXTAUTH}, base=PKG16) == "unknown"


def test_middleware_follows_page_extensions(tmp_path, js_mode):
    config = {"next.config.js": "module.exports = { pageExtensions: ['page.ts', 'page.tsx'] };\n"}
    files = {"app/api/items/route.page.ts": OPEN, **config}
    assert _state(tmp_path, {**files, "middleware.page.ts": NEXTAUTH}) == "protected"
    assert _state(tmp_path / "b", {**files, "middleware.ts": NEXTAUTH}) == "unprotected"


def test_matcher_is_compared_without_the_base_path(tmp_path, js_mode):
    files = {ROUTE: OPEN, "next.config.js": "module.exports = { basePath: '/docs' };\n",
             "middleware.ts": matcher("['/api/:path*']")}
    assert _state(tmp_path, files, "/docs/api/items") == "protected"
    files["middleware.ts"] = matcher("['/docs/api/:path*']")
    assert _state(tmp_path / "b", files, "/docs/api/items") == "unprotected"


def test_i18n_apps_are_never_protected_by_middleware(tmp_path, js_mode):
    assert _state(tmp_path, {"pages/api/items.ts": "export default function h(req, res) { res.json(db.all()); }\n",
                             "next.config.js": "module.exports = { i18n: { locales: ['en'], defaultLocale: 'en' } };\n",
                             "middleware.ts": NEXTAUTH}) == "unknown"


def test_static_export_does_not_run_middleware(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH,
                             "next.config.js": "module.exports = { output: 'export' };\n"}) == "unknown"


def test_old_underscore_middleware_is_unknown(tmp_path, js_mode):
    state = _one(tmp_path, {"pages/api/items.ts": "export default function h(req, res) { res.json(db.all()); }\n",
                            "pages/_middleware.ts": NEXTAUTH})[1]
    assert state.state == "unknown" and any("_middleware" in r for r in state.reasons)


@pytest.mark.parametrize("middleware,expected", [
    ("import { withAuth } from 'next-auth/middleware';\nexport default withAuth;\n", "protected"),
    ("import { withAuth } from 'next-auth/middleware';\nexport default withAuth();\n", "protected"),
    ("export { default as middleware } from 'next-auth/middleware';\n", "protected"),
    ("import mw from 'next-auth/middleware';\nexport const middleware = mw;\n", "protected"),
    ("import { withAuth } from 'next-auth/middleware';\n"
     "export default withAuth({ pages: { signIn: '/login' } });\n", "protected"),
    ("import { withAuth } from 'next-auth/middleware';\n"
     "export default withAuth(function middleware(req) { console.log(req.url); });\n", "protected"),
    ("import { withAuth } from 'next-auth/middleware';\n"
     "export default withAuth({ secret: process.env.NEXTAUTH_SECRET });\n", "protected"),
    ("import { withAuth } from 'next-auth/middleware';\n"
     "export default withAuth({ callbacks: { authorized: () => true } });\n", "unknown"),
    ("import { withAuth } from 'next-auth/middleware';\n"
     "export default withAuth((req) => {}, { callbacks: { authorized: ({ token }) => !!token } });\n", "unknown"),
    ("import { withAuth } from 'next-auth/middleware';\n"
     "export default withAuth({ jwt: { decode: async () => ({}) } });\n", "unknown"),
    ("import { withAuth } from 'next-auth/middleware';\n"
     "export default withAuth({ secret: process.env.S || 'dev' });\n", "unknown"),
    ("import { withAuth } from 'next-auth/middleware';\nimport { opts } from 'x';\n"
     "export default withAuth(opts);\n", "unknown"),
    ("import mw from 'next-auth/middleware';\nimport wrap from 'x';\nexport default wrap(mw);\n", "unknown"),
    ("export { auth as middleware } from './lib/authjs';\n", "unknown"),
    ("import NextAuth from 'next-auth';\nexport default NextAuth({ providers: [] }).auth;\n", "unknown"),
    ("import { clerkMiddleware } from '@clerk/nextjs/server';\nexport default clerkMiddleware();\n", "unprotected"),
    ("import { clerkMiddleware } from '@clerk/nextjs/server';\n"
     "export default clerkMiddleware((auth, req) => {});\n", "unknown"),
    ("import { authMiddleware } from '@clerk/nextjs';\nexport default authMiddleware({});\n", "unknown"),
    ("import createMiddleware from 'next-intl/middleware';\nexport default createMiddleware({});\n", "unknown"),
    ("import { updateSession } from './lib/supa';\n"
     "export async function middleware(request) { return await updateSession(request); }\n", "unknown"),
    ("import { NextResponse } from 'next/server';\nimport { getToken } from 'next-auth/jwt';\n"
     "export async function middleware(req) {\n  const token = await getToken({ req });\n"
     "  if (!token) return NextResponse.redirect(new URL('/login', req.url));\n  return NextResponse.next();\n}\n",
     "protected"),
    ("import { NextResponse } from 'next/server';\nimport { getToken } from 'next-auth/jwt';\n"
     "export async function middleware(req) {\n  if (req.nextUrl.pathname.startsWith('/admin')) {\n"
     "    const token = await getToken({ req });\n"
     "    if (!token) return NextResponse.redirect(new URL('/login', req.url));\n  }\n"
     "  return NextResponse.next();\n}\n", "unknown"),
    ("import { NextResponse } from 'next/server';\nexport function middleware(req) {\n"
     "  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url));\n"
     "  return NextResponse.next();\n}\n", "unknown"),
    ("import { NextResponse } from 'next/server';\nexport function middleware(req) {\n"
     "  return NextResponse.next();\n}\n", "unprotected"),
])
def test_the_middleware_itself(tmp_path, js_mode, middleware, expected):
    state = _one(tmp_path, {
        ROUTE: OPEN, "middleware.ts": middleware,
        "lib/authjs.ts": "import NextAuth from 'next-auth';\nexport const { auth } = NextAuth({ providers: [] });\n",
        "lib/supa.ts": "export async function updateSession(request) { return null; }\n"})[1]
    assert state.state == expected, state.reasons


@pytest.mark.parametrize("path,file,options,expected", [
    ("/api/auth/custom", "app/api/auth/custom/route.ts", "", "unprotected"),
    ("/api/authors", "app/api/authors/route.ts", "", "unprotected"),
    ("/api/:x", "app/api/[x]/route.ts", "", "unknown"),
    ("/login", "app/login/route.ts", "{ pages: { signIn: '/login' } }", "unprotected"),
    ("/oops", "app/oops/route.ts", "{ pages: { error: '/oops' } }", "unprotected"),
    ("/:page", "app/[page]/route.ts", "{ pages: { signIn: '/login' } }", "unknown"),
])
def test_next_auth_never_covers_its_own_paths(tmp_path, js_mode, path, file, options, expected):
    mw = f"import {{ withAuth }} from 'next-auth/middleware';\nexport default withAuth({options});\n"
    assert _state(tmp_path, {file: OPEN, "middleware.ts": mw}, path) == expected


def test_optional_catch_all_needs_the_parent_path_too(tmp_path, js_mode):
    files = {"app/api/items/[[...rest]]/route.ts": OPEN, "middleware.ts": matcher("['/api/items/:p+']")}
    assert _state(tmp_path, files, "/api/items/:rest") == "unknown"


def test_app_route_whose_prefix_is_unverified_ignores_middleware(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH,
                             "next.config.js": "module.exports = { basePath: process.env.BASE };\n"}) == "unknown"


def test_unread_rewrites_leave_a_matcher_in_doubt(tmp_path, js_mode):
    config = {"next.config.js": "module.exports = { async rewrites() { return build(); } };\n"}
    assert _state(tmp_path, {ROUTE: OPEN, **config, "middleware.ts": matcher("['/api/:path*']")}) == "unknown"
    assert _state(tmp_path / "b", {ROUTE: OPEN, **config, "middleware.ts": NEXTAUTH}) == "protected"


# -- what never protects ----------------------------------------------------------

def test_middleware_never_protects_a_server_action(tmp_path, js_mode):
    state = _one(tmp_path, {"app/actions.ts": ACTION, "middleware.ts": NEXTAUTH}, "/@action/remove")[1]
    assert state.state == "unprotected" and any("action" in r for r in state.reasons)


LAYOUT = ("import { getServerSession } from 'next-auth';\nimport { redirect } from 'next/navigation';\n"
          "export default async function Layout({ children }) {\n  const session = await getServerSession({});\n"
          "  if (!session) redirect('/login');\n  return <div>{children}</div>;\n}\n")


def test_layout_guard_does_not_protect_a_route_handler(tmp_path, js_mode):
    state = _one(tmp_path, {ROUTE: OPEN, "app/api/layout.tsx": LAYOUT})[1]
    assert state.state == "unprotected" and any("layout" in r for r in state.reasons)


def test_layout_guard_does_not_protect_a_page(tmp_path, js_mode):
    page = ("import { db } from '@/lib/db';\nexport default async function P() {\n"
            "  return <p>{(await db.item.findMany()).length}</p>;\n}\n")
    assert _state(tmp_path, {"app/admin/page.tsx": page, "app/admin/layout.tsx": LAYOUT}, "/admin") == "unprotected"


@pytest.mark.parametrize("page", [
    "'use client';\nimport { useSession } from 'next-auth/react';\nimport { db } from '@/lib/db';\n"
    "export default function P() {\n  const { data } = useSession();\n  if (!data) return null;\n"
    "  return <p>{db.item.findMany()}</p>;\n}\n",
    "import { redirect } from 'next/navigation';\nimport { db } from '@/lib/db';\nimport Gate from './gate';\n"
    "export const dynamic = 'force-dynamic';\nexport default async function P() {\n"
    "  const items = await db.item.findMany();\n  return <Gate>{items.length}</Gate>;\n}\n",
])
def test_client_components_and_children_never_protect(tmp_path, js_mode, page):
    assert _state(tmp_path, {"app/x/page.tsx": page}, "/x") != "protected"


def test_middleware_of_another_app_does_not_count(tmp_path, js_mode):
    states, _, _ = _run(tmp_path, {
        "apps/a/package.json": '{"name": "a", "dependencies": {"next": "15.5.18"}}',
        "apps/b/package.json": '{"name": "b", "dependencies": {"next": "15.5.18"}}',
        "apps/a/middleware.ts": NEXTAUTH,
        "apps/a/app/api/one/route.ts": "export async function GET() { return Response.json(db.all()); }\n",
        "apps/b/app/api/two/route.ts": "export async function GET() { return Response.json(db.all()); }\n",
    }, base={"package.json": '{"name": "root", "workspaces": ["apps/*"]}'})
    assert states[("/api/one", "GET")][1].state == "protected"
    assert states[("/api/two", "GET")][1].state == "unprotected"


def test_the_page_check_does_not_count_for_an_action_in_the_page(tmp_path, js_mode):
    page = (HEAD + "import { redirect } from 'next/navigation';\nexport default async function P() {\n"
            "  const session = await getServerSession({});\n  if (!session) redirect('/login');\n"
            "  async function remove() {\n    'use server';\n    if (!session) return;\n"
            "    await db.item.deleteMany();\n  }\n  return <form action={remove}>x</form>;\n}\n")
    states, _, _ = _run(tmp_path, {"app/x/page.tsx": page})
    action = next(v for (p, _), v in states.items() if p.startswith("/@action/"))[1]
    assert action.state != "protected" and any("page" in r for r in action.reasons)
    assert states[("/x", "GET")][1].state == "protected"


def test_generate_metadata_runs_without_the_page_check(tmp_path, js_mode):
    page = (HEAD + "export async function generateMetadata({ params }) {\n"
            "  return { title: (await db.item.findUnique({ where: params })).name };\n}\n"
            "export default async function P() {\n  const session = await getServerSession({});\n"
            "  if (!session) return null;\n  return <p>{(await db.item.findMany()).length}</p>;\n}\n")
    assert _state(tmp_path, {"app/x/page.tsx": page}, "/x") == "unknown"


# -- pages ------------------------------------------------------------------------

def _check(tmp_path, files):
    states, model, context = _run(tmp_path, files)
    routes = [v[0] for v in states.values()]
    return routes, rules_auth.check(model, routes, context, resolve=auth_nextjs.resolve, never=auth_nextjs.never), model


def test_static_page_has_no_finding_and_data_page_is_low(tmp_path, js_mode):
    routes, findings, _ = _check(tmp_path, {
        "app/about/page.tsx": "export default function A() { return <h1>about</h1>; }\n",
        "app/items/page.tsx": "import { db } from '@/lib/db';\nexport default async function I() {\n"
                              "  return <p>{(await db.item.findMany()).length}</p>;\n}\n"})
    by = {r.path: r for r in routes}
    assert by["/about"].explicit_access == "PermitAll" and by["/items"].explicit_access is None
    assert [(f.file, f.severity) for f in findings] == [("app/items/page.tsx", "low")]


@pytest.mark.parametrize("body,static", [
    ("export async function getStaticProps() { return { props: { n: 1 } }; }\n", True),
    ("import { db } from '@/lib/db';\n"
     "export async function getStaticProps() { return { props: { n: await db.item.count() } }; }\n", False),
])
def test_get_static_props_page(tmp_path, js_mode, body, static):
    routes, findings, _ = _check(tmp_path, {
        "pages/about.tsx": body + "export default function A() { return <h1>about</h1>; }\n"})
    assert (routes[0].explicit_access == "PermitAll") is static and bool(findings) is not static


def test_finding_is_review_when_the_guard_file_is_approximate(tmp_path, js_mode):
    mw = "import { NextResponse } from 'next/server';\nexport function middleware(req) {\n  return NextResponse.next();\n}\nconst x = ;\n"
    _, findings, _ = _check(tmp_path, {ROUTE: OPEN, "middleware.ts": mw})
    assert findings and all(f.confidence == "REVIEW" for f in findings)


# -- the note about middleware-only routes ----------------------------------------

NOTE = ("REVIEW (the installed version is affected or could not be read). CVE-2025-29927 and later middleware "
        "bypasses let a visitor skip middleware; first fixed: 14.2.25, 15.5.18 and 16.2.11 in their majors, none in "
        "13.x or older, and releases from 17.0.0 have no known bypass as of 2026-12-28. Newer advisories may exist "
        "(checked 2026-12-28): check for updates.")


def note(count: int) -> str:
    routes = "route is" if count == 1 else "routes are"
    return f"{count} {routes} covered only by Next.js middleware: {count} on a fixed Next.js version, 0 {NOTE}"


def test_one_note_counts_the_middleware_only_routes_of_all_apps(tmp_path, js_mode):
    one = "export async function GET() { return Response.json(db.all()); }\n"
    states, model, context = _run(tmp_path, {
        "apps/a/package.json": '{"name": "a", "dependencies": {"next": "15.5.18"}}',
        "apps/b/package.json": '{"name": "b", "dependencies": {"next": "15.5.18"}}',
        "apps/a/middleware.ts": NEXTAUTH, "apps/b/middleware.ts": NEXTAUTH,
        "apps/a/app/api/one/route.ts": one, "apps/a/app/api/own/route.ts": GUARDED,
        "apps/b/app/api/two/route.ts": one, "apps/b/app/api/three/route.ts": one,
    }, base={"package.json": '{"name": "root", "workspaces": ["apps/*"]}'})
    assert [n for n in model.notes if "CVE-2025-29927" in n] == [note(3)]
    for r, _ in states.values():
        assert r.meta.get("middleware_only", False) is (r.path != "/api/own")
        auth_nextjs.resolve(model, r, context)  # resolving again counts nothing twice
    assert [n for n in model.notes if "CVE-2025-29927" in n] == [note(3)]


def test_no_note_without_middleware_only_routes(tmp_path, js_mode):
    _, model, _ = _run(tmp_path, {ROUTE: GUARDED, "middleware.ts": NEXTAUTH})
    assert not [n for n in model.notes if "CVE-2025-29927" in n]


def test_one_route_in_the_note(tmp_path, js_mode):
    _, model, _ = _run(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH})
    assert [n for n in model.notes if "CVE-2025-29927" in n] == [note(1)]


def test_a_reassigned_export_of_a_protective_wrapper_does_not_count(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: (
        "import { withApiAuthRequired } from '@auth0/nextjs-auth0';\nimport { db } from '@/lib/db';\n"
        f"export let GET = withApiAuthRequired({INLINE});\nGET = {INLINE};\n")}) == "unknown"


INNER = "async (req) => {\n" + CHECK + "  return Response.json(await db.item.findMany());\n}"


@pytest.mark.parametrize("files", [
    {ROUTE: "import { serve } from 'some-lib';\n" + HEAD + f"export const GET = serve({INNER});\n"},
    {ROUTE: "import { unstable_cache } from 'next/cache';\n" + HEAD + f"export const GET = unstable_cache({INNER});\n"},
])
def test_a_check_inside_an_unread_wrapper_does_not_count(tmp_path, js_mode, files):
    assert _state(tmp_path, files) == "unknown"


@pytest.mark.parametrize("body", [
    "const opts: any = {};\nopts.callbacks = { authorized: () => true };\nexport default withAuth(opts);\n",
    "const opts = {};\nObject.assign(opts, { callbacks: { authorized: () => true } });\nexport default withAuth(opts);\n",
    "const callbacks = { authorized: () => true };\nexport default withAuth({ callbacks });\n",
    "export default withAuth(makeOptions());\n",
    "let m = withAuth();\nm = () => {};\nexport default m;\n",
    "export default process.env.X ? withAuth : undefined;\n",
])
def test_with_auth_that_cannot_be_trusted(tmp_path, js_mode, body):
    mw = "import { withAuth } from 'next-auth/middleware';\n" + body
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": mw}) == "unknown"


@pytest.mark.parametrize("extra", [
    "export const config = { matcher: '/api/:path*', matcher: '/x' };\n",
    "export let config = { matcher: '/api/:path*' };\nconfig = { matcher: '/x' };\n",
    "export const config = { matcher: [] };\n",
    "export const config = { matcher: ['/x', null] };\n",
])
def test_a_config_that_is_not_one_plain_literal_is_unknown(tmp_path, js_mode, extra):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH + extra}) == "unknown"


@pytest.mark.parametrize("value", [
    r"'/((?!api\/items).*)'", r"'/((?!\x61pi).*)'", "'/API/:path*'", "'/api/items/'"])
def test_a_matcher_that_leaves_the_route_out(tmp_path, js_mode, value):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": matcher(value)}) == "unprotected"


def test_the_named_middleware_wins_over_the_default(tmp_path, js_mode):
    mw = ("import { NextResponse } from 'next/server';\nexport function middleware(req) { return NextResponse.next(); }\n"
          + NEXTAUTH)
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": mw}) == "unprotected"


def test_a_client_file_behind_a_server_page_never_protects(tmp_path, js_mode):
    client = ("'use client';\n" + HEAD + "export default async function C() {\n"
              "  const session = await getServerSession({});\n  if (!session) return null;\n"
              "  return <p>{(await db.item.findMany()).length}</p>;\n}\n")
    assert _state(tmp_path, {"app/x/page.tsx": "import C from './c';\nexport default C;\n",
                             "app/x/c.tsx": client}, "/x") != "protected"


def test_a_pages_component_in_a_folder_named_app(tmp_path, js_mode):
    page = (HEAD + "export default async function P() {\n  const session = await getServerSession({});\n"
            "  if (!session) return null;\n  return <p>{(await db.item.findMany()).length}</p>;\n}\n")
    assert _state(tmp_path, {"apps/app/pages/x.tsx": page,
                             "apps/app/package.json": '{"name": "a", "dependencies": {"next": "15.0.0"}}'},
                  "/x") != "protected"


@pytest.mark.parametrize("body", [
    "  if (process.env.X) { return handler; }\n",
    "  handler.isPublic = true;\n",
    "  const h = handler;\n  register(h);\n",
    "  switch (process.env.X) { case 'a': return handler; }\n",
])
def test_a_wrapper_that_lets_the_handler_out(tmp_path, js_mode, body):
    lib = wrapper(CHECK + "    return handler(req, res);\n", body)
    assert _state(tmp_path, {ROUTE: USES, "lib/with.ts": lib}) == "unknown"


def test_an_outer_wrapper_with_work_of_its_own_voids_an_inner_guard(tmp_path, js_mode):
    log = ("import { db } from './db';\nexport const log = (h) => async (req) => {\n"
           "  await db.log.create({ data: req.url });\n  return h(req);\n};\n")
    use = ("import { withAuth } from '@/lib/with';\nimport { log } from '@/lib/log';\n"
           f"export const GET = log(withAuth({INLINE}));\n")
    lib = wrapper(CHECK + "    return handler(req, res);\n")
    assert _state(tmp_path, {ROUTE: use, "lib/with.ts": lib, "lib/log.ts": log}) == "unknown"


# -- a wrapper that hands on another request ----------------------------------------

TOKEN_HEAD = "import { getToken } from 'next-auth/jwt';\nimport { db } from '@/lib/db';\n"
TOKEN_INNER = ("async (req) => {\n  const token = await getToken({ req });\n"
               "  if (!token) return new Response(null, { status: 401 });\n"
               "  return Response.json(await db.item.findMany());\n}")
LOGGED = "import { log } from '@/lib/log';\n" + TOKEN_HEAD + "export const GET = log(" + TOKEN_INNER + ");\n"


def _logged(tmp_path, lib):
    return _state(tmp_path, {ROUTE: LOGGED, "lib/log.ts": lib})


@pytest.mark.parametrize("lib", [
    "const FAKE = { cookies: { t: 'abc' }, headers: {} };\nexport const log = (h) => async (req) => h(FAKE);\n",
    "export const log = (h) => async (req) => h({ headers: {}, cookies: { a: 'abc' } });\n",
    "export const log = (h) => async (req) => h({ ...req, cookies: { a: 'abc' } });\n",
    "export const log = (h) => async (req) => { const r = { headers: { a: 'b' } }; return h(r); };\n",
    "export const log = (h) => async (req) => h(undefined);\n",
    "function dress(req) { return { headers: { a: 'b' }, url: req.url }; }\n"
    "export const log = (h) => async (req) => h(dress(req));\n",
    "export const log = (h) => async (req, ctx) => h(ctx, req);\n",
    "export const log = (h) => async (req) => { req = { headers: {}, cookies: { a: 'b' } }; return h(req); };\n",
    "export const log = (h) => async (req) => { { const req = { cookies: { a: 'b' } }; return h(req); } };\n",
    "export const log = (h) => async (req) => [{ cookies: {} }].map((req) => h(req))[0];\n",
    "export const log = (h) => async (req) => { req.cookies['next-auth.session-token'] = 'abc'; return h(req); };\n",
    "export const log = (h) => async (req) => { const c = req.cookies; c['t'] = 'abc'; return h(req); };\n",
    "export const log = (h) => async (req) => { req.headers.set('authorization', 'x'); return h(req); };\n",
    "export const log = (h) => async (req) => { Object.assign(req, { cookies: { a: 'b' } }); return h(req); };\n",
    "function dress(r) { r.cookies.t = 'abc'; }\nexport const log = (h) => async (req) => { dress(req); return h(req); };\n",
    "export const log = (h) => async (req) => { await h(req); return h({ cookies: {} }); };\n",
    "export const log = (h) => async ({ headers }) => h(headers);\n",
    "export const log = (h) => async (req) => { delete req.cookies.other; return h(req); };\n",
])
def test_a_wrapper_that_hands_on_another_request(tmp_path, js_mode, lib):
    assert _logged(tmp_path, lib) != "protected"


@pytest.mark.parametrize("lib", [
    "export const log = (h) => async (req) => h(req);\n",
    "export const log = (h) => async (req, ctx) => { console.log(req.url, req); return h(req, ctx); };\n",
    "export const log = (h) => async (...args) => h(...args);\n",
    "function note(r) { console.log(r.headers.get('x')); }\n"
    "export const log = (h) => async (req) => { note(req); return h(req); };\n",
])
def test_a_wrapper_that_hands_on_the_same_request(tmp_path, js_mode, lib):
    assert _logged(tmp_path, lib) == "protected"


def test_the_outer_request_change_reaches_an_inner_wrapper(tmp_path, js_mode):
    use = ("import { log } from '@/lib/log';\nimport { withToken } from '@/lib/with';\n"
           "import { db } from '@/lib/db';\nexport const GET = log(withToken(%s));\n" % INLINE)
    lib = ("import { getToken } from 'next-auth/jwt';\nexport const withToken = (h) => async (req) => {\n"
           "  const t = await getToken({ req });\n  if (!t) return new Response(null, { status: 401 });\n"
           "  return h(req);\n};\n")
    fake = "export const log = (h) => async (req) => h({ headers: {}, cookies: { a: 'b' } });\n"
    assert _state(tmp_path, {ROUTE: use, "lib/with.ts": lib, "lib/log.ts": fake}) != "protected"


PROPS = ("import { getToken } from 'next-auth/jwt';\nimport { log } from '@/lib/log';\n"
         "import { db } from '@/lib/db';\nexport const getServerSideProps = log(async (ctx) => {\n"
         "  const t = await getToken({ req: ctx.req });\n  if (!t) return { notFound: true };\n"
         "  return { props: { a: await db.item.findMany() } };\n});\nexport default function P() { return <p>x</p>; }\n")


@pytest.mark.parametrize("lib,protected", [
    ("export const log = (h) => async (ctx) => h(ctx);\n", True),
    ("const FAKE = { cookies: { t: 'abc' }, headers: {} };\n"
     "export const log = (h) => async (ctx) => h({ ...ctx, req: FAKE });\n", False),
    ("export const log = (h) => async (ctx) => { ctx.req.cookies['t'] = 'abc'; return h(ctx); };\n", False),
])
def test_a_props_wrapper_and_the_request_it_hands_on(tmp_path, js_mode, lib, protected):
    state = _state(tmp_path, {"pages/items.tsx": PROPS, "lib/log.ts": lib}, "/items")
    assert (state == "protected") is protected


# -- pages wrapped by withPageAuthRequired ------------------------------------------

AUTH0 = "import { withPageAuthRequired } from '@auth0/nextjs-auth0';\nimport { db } from '@/lib/db';\n"
SHOWN = "async () => <p>{(await db.item.findMany()).length}</p>"


@pytest.mark.parametrize("name", ["generateMetadata", "generateViewport"])
@pytest.mark.parametrize("page", [
    "export default withPageAuthRequired(%s);\n" % SHOWN,
    "const P = withPageAuthRequired(%s);\nexport default P;\n" % SHOWN,
])
def test_metadata_runs_without_the_check_of_the_page_wrapper(tmp_path, js_mode, name, page):
    meta = "export async function %s() { return { title: (await db.item.findFirst()).n }; }\n" % name
    assert _state(tmp_path, {"app/x/page.tsx": AUTH0 + meta + page}, "/x") == "unknown"


def test_harmless_metadata_under_the_page_wrapper(tmp_path, js_mode):
    page = (AUTH0 + "export function generateMetadata() { return { title: 'x' }; }\n"
            "export default withPageAuthRequired(%s);\n" % SHOWN)
    assert _state(tmp_path, {"app/x/page.tsx": page}, "/x") == "protected"


@pytest.mark.parametrize("page", [
    "export default withPageAuthRequired(function P() { return <p>x</p>; });\n",
    "function P() { return <p>x</p>; }\nexport default withPageAuthRequired(P);\n",
    "export default withPageAuthRequired();\n",
    "export default withPageAuthRequired(function P() { return <p>x</p>; });\n"
    "export async function getStaticProps() { return { props: { a: await db.item.findMany() } }; }\n",
])
def test_the_page_wrapper_in_the_pages_router_counts_only_around_server_props(tmp_path, js_mode, page):
    assert _state(tmp_path, {"pages/items.tsx": AUTH0 + page}, "/items") == "unknown"


def test_the_page_wrapper_around_static_props_does_not_count(tmp_path, js_mode):
    page = "export const getStaticProps = withPageAuthRequired();\nexport default function P() { return <p>x</p>; }\n"
    assert _state(tmp_path, {"pages/items.tsx": AUTH0 + page}, "/items") != "protected"


def test_the_page_wrapper_around_server_props(tmp_path, js_mode):
    page = (AUTH0 + "export const getServerSideProps = withPageAuthRequired({ getServerSideProps: async () => "
            "({ props: {} }) });\nexport default function P() { return <p>x</p>; }\n")
    assert _state(tmp_path, {"pages/items.tsx": page}, "/items") == "protected"


# -- skipMiddlewareUrlNormalize -------------------------------------------------------

PAGE_PROPS = ("import { db } from '@/lib/db';\nexport async function getServerSideProps() {\n"
              "  return { props: { a: await db.item.findMany() } };\n}\n"
              "export default function P() { return <p>x</p>; }\n")
TOKEN_MW = ("import { NextResponse } from 'next/server';\nimport { getToken } from 'next-auth/jwt';\n"
            "export async function middleware(req) {\n  const token = await getToken({ req });\n"
            "  if (!token) return NextResponse.redirect(%s);\n  return NextResponse.next();\n}\n")
PLAIN_MW = TOKEN_MW % "new URL('/login', req.url)"
PATH_MW = TOKEN_MW % "new URL('/login?from=' + req.nextUrl.pathname, req.url)"


@pytest.mark.parametrize("flag", ["skipMiddlewareUrlNormalize", "skipProxyUrlNormalize"])
@pytest.mark.parametrize("value", ["true", "process.env.X === '1'"])
@pytest.mark.parametrize("middleware", [NEXTAUTH, PATH_MW])
def test_raw_data_urls_and_a_middleware_that_looks_at_paths(tmp_path, js_mode, flag, value, middleware):
    assert _state(tmp_path, {"pages/dash.tsx": PAGE_PROPS, "middleware.ts": middleware,
                             "next.config.js": "module.exports = { %s: %s };\n" % (flag, value)},
                  "/dash") == "unknown"


@pytest.mark.parametrize("files", [
    {"next.config.js": "module.exports = { skipMiddlewareUrlNormalize: true };\n", "middleware.ts": PLAIN_MW},
    {"next.config.js": "module.exports = { skipMiddlewareUrlNormalize: false };\n", "middleware.ts": NEXTAUTH},
])
def test_raw_data_urls_that_change_nothing(tmp_path, js_mode, files):
    assert _state(tmp_path, {"pages/dash.tsx": PAGE_PROPS, **files}, "/dash") == "protected"


def test_raw_data_urls_do_not_touch_the_app_router(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH,
                             "next.config.js": "module.exports = { skipMiddlewareUrlNormalize: true };\n"}) == "protected"


# -- library wrappers that pass the request straight on -------------------------------

SENTRY = "import { wrapRouteHandlerWithSentry, wrapApiHandlerWithSentry, wrapGetServerSidePropsWithSentry } from '@sentry/nextjs';\n"
AXIOM = "import { withAxiom, withAxiomRouteHandler } from 'next-axiom';\n"
ONE = "async (req) => {\n" + CHECK + "  return Response.json(await db.item.findMany());\n}"


@pytest.mark.parametrize("call", [
    "wrapRouteHandlerWithSentry(%s, { method: 'GET', parameterizedRoute: '/api/items' })" % ONE,
    "wrapRouteHandlerWithSentry(%s)" % ONE,
    "withAxiomRouteHandler(%s, { logRequestDetails: ['body'] })" % ONE,
    "withAxiom(%s)" % ONE,
    "withAxiom(async () => {\n" + CHECK + "  return Response.json(await db.item.findMany());\n})",
])
def test_a_transparent_library_wrapper(tmp_path, js_mode, call):
    state = _one(tmp_path, {ROUTE: SENTRY + AXIOM + HEAD + "export const GET = " + call + ";\n"})[1]
    assert state.state == "protected", state.reasons


@pytest.mark.parametrize("call", [
    "wrapRouteHandlerWithSentry(%s)" % INLINE,
    "withAxiom(%s)" % INLINE,
])
def test_a_transparent_library_wrapper_never_protects(tmp_path, js_mode, call):
    assert _state(tmp_path, {ROUTE: SENTRY + AXIOM + HEAD + "export const GET = " + call + ";\n"}) == "unprotected"


@pytest.mark.parametrize("extra,call", [
    ("", "wrapRouteHandlerWithSentry(%s, { onError: () => db.item.deleteMany() })" % ONE),
    ("", "wrapRouteHandlerWithSentry(%s, options)" % ONE),
    ("", "wrapRouteHandlerWithSentry(%s, { ...options })" % ONE),
    ("", "wrapRouteHandlerWithSentry(%s, [onError])" % ONE),
    ("", "wrapRouteHandlerWithSentry(options, %s)" % ONE),
    ("", "withAxiom(async (req, ctx) => {\n" + CHECK + "  return Response.json(await db.item.findMany());\n})"),
    ("", "withAxiom(async (...args) => {\n" + CHECK.replace("req", "args") + "  return Response.json(1);\n})"),
    ("", "withAxiom(async (req = null) => {\n" + CHECK + "  return Response.json(await db.item.findMany());\n})"),
    ("jest.mock('next-axiom');\n", "withAxiom(%s)" % ONE),
])
def test_a_library_wrapper_that_is_not_known_to_be_transparent(tmp_path, js_mode, extra, call):
    assert _state(tmp_path, {ROUTE: SENTRY + AXIOM + HEAD + "export const GET = " + call + ";\n",
                             "setup.ts": extra or "export {};\n"}) == "unknown"


def test_a_sentry_api_route_and_server_props(tmp_path, js_mode):
    api = SENTRY + HEAD + ("async function handler(req, res) {\n  const s = await getServerSession(req, res, {});\n"
                           "  if (!s) return res.status(401).end();\n  res.json(await db.item.findMany());\n}\n"
                           "export default wrapApiHandlerWithSentry(handler, '/api/items');\n")
    assert _state(tmp_path, {"pages/api/items.ts": api}) == "protected"
    page = SENTRY + HEAD + ("export const getServerSideProps = wrapGetServerSidePropsWithSentry(async (context) => {\n"
                            "  const s = await getServerSession(context.req, context.res, {});\n"
                            "  if (!s) return { notFound: true };\n"
                            "  return { props: { a: await db.item.findMany() } };\n}, '/items');\n"
                            "export default function P() { return <p>x</p>; }\n")
    assert _state(tmp_path / "b", {"pages/items.tsx": page}, "/items") == "protected"


def test_with_axiom_around_a_first_party_wrapper(tmp_path, js_mode):
    use = (AXIOM + "import { withAuth } from '@/lib/with';\nimport { db } from '@/lib/db';\n"
           "export const GET = withAxiom(withAuth(%s));\n" % INLINE)
    one = HEAD + "export const withAuth = (h) => async (req) => {\n" + CHECK + "  return h(req);\n};\n"
    assert _state(tmp_path, {ROUTE: use, "lib/with.ts": one}) == "protected"
    two = one.replace("async (req) =>", "async (req, ctx) =>")
    assert _state(tmp_path / "b", {ROUTE: use, "lib/with.ts": two}) == "unknown"


# -- conditions that the cases above do not reach ------------------------------------

def test_a_wrapper_closure_from_another_file(tmp_path, js_mode):
    """The function served is another file's and never calls the handler: its check says nothing."""
    lib = "import { inner } from './inner';\nexport function withAuth(handler) {\n  return inner;\n}\n"
    inner = "export const inner = async (req) => new Response('ok');\n"
    use = "import { withAuth } from '@/lib/with';\n" + HEAD + "export const GET = withAuth(%s);\n" % ONE
    assert _state(tmp_path, {ROUTE: use, "lib/with.ts": lib, "lib/inner.ts": inner}) == "unknown"


def test_a_wrapper_with_a_second_return(tmp_path, js_mode):
    lib = wrapper(CHECK + "    return handler(req, res);\n",
                  "  if (process.env.DEV) { return (req) => Response.json(db.item.findMany()); }\n")
    assert _state(tmp_path, {ROUTE: USES, "lib/with.ts": lib}) == "unknown"


def test_a_wrapper_that_reads_its_arguments(tmp_path, js_mode):
    lib = (HEAD + "export function withAuth(handler) {\n  register(arguments);\n"
           "  return async (req) => {\n" + CHECK + "    return handler(req);\n  };\n}\n")
    assert _state(tmp_path, {ROUTE: USES, "lib/with.ts": lib}) == "unknown"


@pytest.mark.parametrize("line", [
    "Object.assign(context, { req: fake });\n",
    "const c = context;\n  c.req = fake;\n",
])
def test_a_context_that_is_used_as_a_whole_is_not_the_request(tmp_path, js_mode, line):
    page = ("import { getToken } from 'next-auth/jwt';\nimport { db } from '@/lib/db';\n"
            "export async function getServerSideProps(context) {\n  const fake = { cookies: {} };\n  " + line +
            "  const t = await getToken({ req: context.req });\n  if (!t) return { notFound: true };\n"
            "  return { props: { a: await db.item.findMany() } };\n}\nexport default function P() { return <p>x</p>; }\n")
    assert _state(tmp_path, {"pages/items.tsx": page}, "/items") != "protected"


def test_app_and_src_app_both_present(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN, "src/app/other.ts": "export {};\n", "middleware.ts": NEXTAUTH}) == "unknown"


def test_page_extensions_that_cannot_be_read(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH,
                             "next.config.js": "module.exports = { pageExtensions: list() };\n"}) == "unknown"


def test_the_root_page_under_a_base_path(tmp_path, js_mode):
    page = ("import { db } from '@/lib/db';\nexport default async function P() {\n"
            "  return <p>{(await db.item.findMany()).length}</p>;\n}\n")
    assert _state(tmp_path, {"app/page.tsx": page, "middleware.ts": matcher("['/((?!zz).*)']"),
                             "next.config.js": "module.exports = { basePath: '/b' };\n"}, "/b") == "unknown"


def test_get_initial_props_is_not_evaluated(tmp_path, js_mode):
    page = ("import { db } from '@/lib/db';\nfunction P() { return <p>x</p>; }\n"
            "P.getInitialProps = async () => ({ a: await db.item.findMany() });\nexport default P;\n")
    assert _state(tmp_path, {"pages/items.tsx": page}, "/items") == "unknown"


def test_a_reassigned_server_props_of_the_page_wrapper(tmp_path, js_mode):
    page = (AUTH0 + "export const getServerSideProps = withPageAuthRequired();\n"
            "Object.assign(module.exports, { getServerSideProps: async () => ({ props: { a: 1 } }) });\n"
            "export default function P() { return <p>x</p>; }\n")
    assert _state(tmp_path, {"pages/items.tsx": page}, "/items") != "protected"


def test_a_first_party_wrapper_around_a_pages_component(tmp_path, js_mode):
    lib = "export const keep = (C) => C;\n"
    page = "import { keep } from '@/lib/keep';\nexport default keep(function P() { return <p>x</p>; });\n"
    assert _state(tmp_path, {"pages/items.tsx": page, "lib/keep.ts": lib}, "/items") == "unknown"


@pytest.mark.parametrize("path,file", [
    ("/favicon.ico", "app/favicon.ico/route.ts"), ("/_nexthing", "pages/_nexthing.ts")])
def test_next_auth_skips_paths_by_their_prefix(tmp_path, js_mode, path, file):
    body = OPEN if file.startswith("app") else "export default function h(req, res) { res.json(db.all()); }\n"
    assert _state(tmp_path, {file: body, "middleware.ts": NEXTAUTH}, path) == "unprotected"


def test_a_star_export_that_may_carry_the_matcher(tmp_path, js_mode):
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH + "export * from 'some-lib';\n"}) == "unknown"


def test_a_config_that_is_exported_twice(tmp_path, js_mode):
    mw = NEXTAUTH + "const config = { matcher: '/api/:path*' };\nexports.config = { matcher: '/x' };\n"
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": mw}) == "unknown"


@pytest.mark.parametrize("call", [
    "withAuth(...parts, {})", "withAuth((req) => {}, {}, extra)"])
def test_with_auth_arguments_that_cannot_be_read(tmp_path, js_mode, call):
    mw = ("import { withAuth } from 'next-auth/middleware';\nimport { parts, extra } from 'x';\n"
          "export default " + call + ";\n")
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": mw}) == "unknown"


def test_a_middleware_export_that_is_written_again(tmp_path, js_mode):
    mw = ("import { withAuth } from 'next-auth/middleware';\nexport const middleware = withAuth();\n"
          "export const config = { matcher: '/api/:path*' };\n"
          "Object.assign(module.exports, { middleware: () => {} });\n")
    assert _state(tmp_path, {ROUTE: OPEN, "middleware.ts": mw}) == "unknown"


# -- parameter names, `experimental` flags, wrapper chains ---------------------------

@pytest.mark.parametrize("name", ["userId", "user-id", "user.id", "\u00fcid"])
def test_a_route_parameter_is_a_whole_segment_whatever_its_name(tmp_path, js_mode, name):
    files = {"app/api/[%s]/route.ts" % name: OPEN, "middleware.ts": matcher("['/((?!api/admin$).*)']", PLAIN_MW)}
    assert _state(tmp_path, files, "/api/:%s" % name) == "unknown"


@pytest.mark.parametrize("config", [
    "module.exports = { experimental: { skipMiddlewareUrlNormalize: true } };\n",
    "module.exports = { experimental: { skipProxyUrlNormalize: true } };\n",
    "const experimental = { skipProxyUrlNormalize: process.env.X === '1' };\nmodule.exports = { experimental };\n",
    "module.exports = { experimental: { ...require('./flags') } };\n",
    "module.exports = { experimental: require('./flags') };\n",
    "module.exports = { experimental: { [process.env.K]: true } };\n",
    "const c = { experimental: {} };\nc.experimental = require('./flags');\nmodule.exports = c;\n",
    "const c = { experimental: {} };\nObject.assign(c.experimental, require('./flags'));\nmodule.exports = c;\n",
    "const c = { experimental: {} };\nc.experimental.skipProxyUrlNormalize = true;\nmodule.exports = c;\n",
])
def test_raw_data_urls_set_under_experimental(tmp_path, js_mode, config):
    files = {"pages/dash.tsx": PAGE_PROPS, "middleware.ts": NEXTAUTH, "next.config.js": config}
    assert _state(tmp_path, files, "/dash") == "unknown"


@pytest.mark.parametrize("config", [
    "module.exports = { experimental: { skipMiddlewareUrlNormalize: false, scrollRestoration: true } };\n",
    "const experimental = { scrollRestoration: true };\nmodule.exports = { experimental };\n",
])
def test_experimental_flags_that_change_nothing(tmp_path, js_mode, config):
    files = {"pages/dash.tsx": PAGE_PROPS, "middleware.ts": NEXTAUTH, "next.config.js": config}
    assert _state(tmp_path, files, "/dash") == "protected"


@pytest.mark.parametrize("config", [
    "module.exports = { basePath: '/docs', experimental: require('./flags') };\n",
    "const c = { basePath: '/docs' };\nif (process.env.X) c.experimental = {};\nmodule.exports = c;\n",
])
def test_an_unreadable_experimental_leaves_the_base_path_known(tmp_path, js_mode, config):
    files = {ROUTE: OPEN, "middleware.ts": NEXTAUTH, "next.config.js": config}
    assert _state(tmp_path, files, "/docs/api/items") == "protected"


_FAITHFUL = "export const keep = (h) => async (req) => h(req);\n"
_OTHER = "export const swap = (h) => async (req) => h({ headers: {}, cookies: { a: 'b' } });\n"


@pytest.mark.parametrize("chain", ["keep(swap(%s))", "swap(keep(%s))"])
def test_a_faithful_wrapper_does_not_hide_one_that_passes_another_request(tmp_path, js_mode, chain):
    use = ("import { keep } from '@/lib/keep';\nimport { swap } from '@/lib/swap';\n" + TOKEN_HEAD
           + "export const GET = " + chain % TOKEN_INNER + ";\n")
    files = {ROUTE: use, "lib/keep.ts": _FAITHFUL, "lib/swap.ts": _OTHER}
    assert _state(tmp_path, files) != "protected"


def test_two_faithful_wrappers_keep_the_check(tmp_path, js_mode):
    use = ("import { keep } from '@/lib/keep';\n" + TOKEN_HEAD
           + "export const GET = keep(keep(%s));\n" % TOKEN_INNER)
    assert _state(tmp_path, {ROUTE: use, "lib/keep.ts": _FAITHFUL}) == "protected"


@pytest.mark.parametrize("call", ["withPageAuthRequired()", "withPageAuthRequired({})"])
def test_the_reason_names_a_page_wrapper_around_static_props(tmp_path, js_mode, call):
    page = AUTH0 + "export const getStaticProps = %s;\nexport default function P() { return <p>x</p>; }\n" % call
    state = _one(tmp_path, {"pages/items.tsx": page}, "/items")[1]
    assert state.state == "unprotected"
    assert "getStaticProps is wrapped by withPageAuthRequired(), which checks no session there" in state.reasons


# -- config plugins and i18n on Next.js 14 ------------------------------------------

def _next(version: str) -> dict:
    return {"package.json": '{"name": "web", "dependencies": {"next": "%s", "next-auth": "4.0.0"}}' % version}


def _plugged(config: str) -> dict:
    name = "next.config.mjs" if "export default" in config else "next.config.js"
    return {ROUTE: OPEN, "middleware.ts": NEXTAUTH, name: config}


_TRANSLATE = "const nextTranslate = require('next-translate-plugin');\nmodule.exports = nextTranslate({});\n"
_UNKNOWN_PLUGINS = {
    "translate_plugin": (_TRANSLATE, "next-translate-plugin"),
    "translate": ("const t = require('next-translate');\nmodule.exports = t({});\n", "next-translate"),
    "compose": ("const withPlugins = require('next-compose-plugins');\nmodule.exports = withPlugins([], {});\n",
                "next-compose-plugins"),
    "nx": ("const { withNx } = require('@nx/next');\nmodule.exports = withNx({});\n", "@nx/next"),
    "inside_a_known_one": ("const withMDX = require('@next/mdx')({});\n" + _TRANSLATE.replace(
        "nextTranslate({})", "withMDX(nextTranslate({}))"), "next-translate-plugin"),
    "outside_a_known_one": ("const withMDX = require('@next/mdx')({});\n" + _TRANSLATE.replace(
        "nextTranslate({})", "nextTranslate(withMDX({}))"), "next-translate-plugin"),
    "reassigned": ("let w = require('@next/mdx')({});\nw = require('evil');\nmodule.exports = w({});\n", ""),
    "chosen_by_a_condition": ("const w = process.env.X ? require('@next/mdx')({}) : require('next-pwa')({});\n"
                              "module.exports = w({});\n", ""),
    "replaced": ("const Sentry = require('@sentry/nextjs');\nSentry.withSentryConfig = require('evil');\n"
                 "module.exports = Sentry.withSentryConfig({}, {});\n", "@sentry/nextjs"),
    "a_taken_name_reassigned": ("let { withSentryConfig } = require('@sentry/nextjs');\n"
                                "withSentryConfig = require('evil');\nmodule.exports = withSentryConfig({}, {});\n",
                                "@sentry/nextjs"),
    "taken_from_a_reassigned_name": ("let s = require('@sentry/nextjs');\ns = require('evil');\n"
                                     "const { withSentryConfig: w } = s;\nmodule.exports = w({}, {});\n", ""),
    "another_export": ("const { other } = require('@sentry/nextjs');\nmodule.exports = other({});\n",
                       "@sentry/nextjs"),
    "curried_not_curried": ("const sentry = require('@sentry/nextjs').withSentryConfig({});\n"
                            "module.exports = sentry({});\n", "@sentry/nextjs"),
}
_KNOWN_PLUGINS = [
    "module.exports = require('@next/bundle-analyzer')({})({});\n",
    "const withMDX = require('@next/mdx')({});\nmodule.exports = withMDX({});\n",
    "const withPWA = require('next-pwa')({ dest: 'public' });\nmodule.exports = withPWA({});\n",
    "import pwa from '@ducanh2912/next-pwa';\nexport default pwa({})({});\n",
    "import createPlugin from 'next-intl/plugin';\nconst withIntl = createPlugin();\nexport default withIntl({});\n",
    "const { withSentryConfig } = require('@sentry/nextjs');\nmodule.exports = withSentryConfig({}, {});\n",
    "import { withSentryConfig } from '@sentry/nextjs';\nimport mdx from '@next/mdx';\n"
    "export default withSentryConfig(mdx({})({}), {});\n",
    "module.exports = { reactStrictMode: true };\n",
]


@pytest.mark.parametrize("name", list(_UNKNOWN_PLUGINS))
def test_an_unknown_config_plugin_may_turn_on_i18n_on_next_14(tmp_path, js_mode, name):
    config, plugin = _UNKNOWN_PLUGINS[name]
    _, state = _one(tmp_path, _plugged(config), base=_next("14.2.25"))
    assert state.state == "unknown", state.reasons
    why = " ".join(state.reasons)
    assert plugin in why and "i18n" in why and "CVE-2026-44573" in why and "no fix in 14.x" in why


@pytest.mark.parametrize("config", _KNOWN_PLUGINS)
def test_a_plugin_that_leaves_i18n_alone(tmp_path, js_mode, config):
    assert _state(tmp_path, _plugged(config), base=_next("14.2.25")) == "protected"


@pytest.mark.parametrize("version", ["15.5.18", "16.2.11"])
@pytest.mark.parametrize("name", list(_UNKNOWN_PLUGINS))
def test_an_unknown_config_plugin_changes_nothing_where_the_bypass_is_fixed(tmp_path, js_mode, version, name):
    assert _state(tmp_path, _plugged(_UNKNOWN_PLUGINS[name][0]), base=_next(version)) == "protected"


def test_a_guarded_handler_does_not_care_about_config_plugins(tmp_path, js_mode):
    files = {**_plugged(_TRANSLATE), ROUTE: GUARDED}
    assert _state(tmp_path, files, base=_next("14.2.25")) == "protected"


def test_the_note_counts_a_route_behind_an_unknown_plugin_as_review(tmp_path, js_mode):
    _, model, _ = _run(tmp_path, _plugged(_TRANSLATE), _next("14.2.25"))
    found = [n for n in model.notes if "covered only by Next.js middleware" in n]
    assert len(found) == 1 and "0 on a fixed Next.js version, 1 REVIEW" in found[0], model.notes
    assert "next-translate-plugin may turn on i18n (CVE-2026-44573" in found[0]


# -- a config held in a variable and wrapped ----------------------------------------

_WRAPS = {  # wrapper -> (import as ESM, as CommonJS, the wrapping of `%s`)
    "sentry": ("import { withSentryConfig } from '@sentry/nextjs';\n",
               "const { withSentryConfig } = require('@sentry/nextjs');\n", "withSentryConfig(%s, { silent: true })"),
    "intl": ("import createNextIntlPlugin from 'next-intl/plugin';\n",
             "const createNextIntlPlugin = require('next-intl/plugin');\n", "createNextIntlPlugin()(%s)"),
    "mdx": ("import createMDX from '@next/mdx';\n",
            "const createMDX = require('@next/mdx');\n", "createMDX()(%s)"),
    "chain": ("import { withSentryConfig } from '@sentry/nextjs';\nimport createNextIntlPlugin from 'next-intl/plugin';\n",
              "const { withSentryConfig } = require('@sentry/nextjs');\n"
              "const createNextIntlPlugin = require('next-intl/plugin');\n",
              "createNextIntlPlugin()(withSentryConfig(%s, {}))"),
}
_EXTS = ["mjs", "ts", "js"]


def _wrapped(wrap: str, ext: str, body: str) -> dict:
    """`body` after the imports of `wrap`; `WRAP(x)` wraps x and `EXPORT ` exports what follows."""
    esm, cjs, shape = _WRAPS[wrap]
    text = (cjs if ext == "js" else esm) + body.replace("EXPORT ", "module.exports = " if ext == "js"
                                                        else "export default ")
    text = re.sub(r"WRAP\((\w*)\)", lambda m: shape % m[1], text)
    return {ROUTE: OPEN, "middleware.ts": NEXTAUTH, f"next.config.{ext}": text}


@pytest.mark.parametrize("ext", _EXTS)
@pytest.mark.parametrize("wrap", list(_WRAPS))
@pytest.mark.parametrize("body", [
    "const nextConfig = { reactStrictMode: true };\nEXPORT WRAP(nextConfig);\n",
    "const nextConfig = { reactStrictMode: true };\nconst wrapped = WRAP(nextConfig);\nEXPORT wrapped;\n",
], ids=["direct", "second_const"])
def test_a_wrapped_config_held_in_a_variable(tmp_path, js_mode, ext, wrap, body):
    assert _state(tmp_path, _wrapped(wrap, ext, body), base=_next("14.2.25")) == "protected"


@pytest.mark.parametrize("body", [
    "const nextConfig: NextConfig = {};\nEXPORT WRAP(nextConfig);\n",
    "const nextConfig = {} satisfies NextConfig;\nEXPORT WRAP(nextConfig);\n",
    "const nextConfig = {} as NextConfig;\nEXPORT WRAP(nextConfig);\n",
])
def test_a_typed_config_variable(tmp_path, js_mode, body):
    assert _state(tmp_path, _wrapped("sentry", "ts", body), base=_next("15.5.18")) == "protected"


_NOT_FOLLOWED = {
    "member_write": "const c = {};\nc.reactStrictMode = true;\nEXPORT WRAP(c);\n",
    "key_write": "const c = {};\nc.i18n = null;\nEXPORT WRAP(c);\n",
    "nested_write": "const c = { experimental: {} };\nc.experimental.a = true;\nEXPORT WRAP(c);\n",
    "assign": "const c = {};\nObject.assign(c, { a: 1 });\nEXPORT WRAP(c);\n",
    "delete": "const c = { a: 1 };\ndelete c.a;\nEXPORT WRAP(c);\n",
    "handed_on": "const c = {};\nchange(c);\nEXPORT WRAP(c);\n",
    "alias": "const c = {};\nconst d = c;\nEXPORT WRAP(c);\n",
    "through_an_alias": "const c = {};\nconst d = c;\nEXPORT WRAP(d);\n",
    "in_another_object": "const c = {};\nconst d = { c };\nEXPORT WRAP(c);\n",
    "reassigned": "let c = {};\nc = { a: 1 };\nEXPORT WRAP(c);\n",
    "declared_twice": "var c = {};\nvar c = { a: 1 };\nEXPORT WRAP(c);\n",
    "written_in_a_function": "const c = {};\nfunction f() { c.i18n = {}; }\nf();\nEXPORT WRAP(c);\n",
    "options_too": "const c = {};\nchange({ x: c });\nEXPORT WRAP(c);\n",
    "chosen": "const c = process.env.X ? { a: 1 } : {};\nEXPORT WRAP(c);\n",
}


@pytest.mark.parametrize("ext", _EXTS)
@pytest.mark.parametrize("name", list(_NOT_FOLLOWED))
def test_a_config_variable_that_is_changed_or_handed_on_is_unknown(tmp_path, js_mode, ext, name):
    assert _state(tmp_path, _wrapped("sentry", ext, _NOT_FOLLOWED[name]), base=_next("15.5.18")) == "unknown"


@pytest.mark.parametrize("ext", _EXTS)
def test_an_imported_config_object_is_unknown(tmp_path, js_mode, ext):
    head = "const c = require('./base');\n" if ext == "js" else "import c from './base';\n"
    export = "module.exports = " if ext == "js" else "export default "
    files = {**_wrapped("sentry", ext, head + "EXPORT WRAP(c);\n"), "base.js": export + "{};\n"}
    assert _state(tmp_path, files, base=_next("15.5.18")) == "unknown"


@pytest.mark.parametrize("version", ["14.2.25", "15.5.18"])
@pytest.mark.parametrize("ext", _EXTS)
@pytest.mark.parametrize("keys", [
    "{ i18n: { locales: ['en'], defaultLocale: 'en' } }", "{ basePath: '/x' }", "{ trailingSlash: true }",
    "{ ...require('somewhere') }", "{ async rewrites() { return load(); } }", "{ i18n: null }",
    "{ output: 'export' }", "{ pageExtensions: ['ts', 'tsx'] }",
])
def test_the_variable_form_reads_as_the_inline_form(tmp_path, js_mode, version, ext, keys):
    states = []
    for folder, body in (("inline", "EXPORT WRAP(HERE);\n"), ("variable", "const c = HERE;\nEXPORT WRAP(c);\n")):
        files = _wrapped("sentry", ext, body)
        files[f"next.config.{ext}"] = files[f"next.config.{ext}"].replace("HERE", keys)
        found, _, _ = _run(tmp_path / folder, files, _next(version))
        states.append(sorted((path, state.state) for (path, _), (_, state) in found.items()))
    assert states[0] == states[1]


def test_a_very_long_chain_of_alternatives_in_the_config_does_not_stop_the_scan(tmp_path, js_mode):
    chain = " || ".join(["c"] * 1500)
    files = _wrapped("sentry", "js", "const c = {};\nEXPORT WRAP(" + chain + ");\n")
    assert _state(tmp_path, files, base=_next("15.5.18")) in ("protected", "unknown")
