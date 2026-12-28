"""auth_nextjs.resolve: is a Next.js route reached only with a session?

Every test runs on both frontends (js_mode).
"""
from pathlib import Path

import pytest

from checks.jsengine import auth_nextjs, project, rules_auth
from checks.jsengine.routes_nextjs import discover

PKG = {"package.json": '{"name": "web", "dependencies": {"next": "15.3.0", "next-auth": "4.0.0"}}'}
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
    assert _state(tmp_path, {ROUTE: USES.replace(");\n", ", { optional: true });\n") if False else
                             USES.replace("findMany()));", "findMany()), { optional: true });"),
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
    ("16.0.0", "protected"), ("^16.1.0", "protected"), (">=16", "protected"), ("16.x", "protected"),
    ("^15.0.0", "unknown"), (">=15", "unknown"), ("^15 || ^16", "unknown"), ("latest", "unknown"),
    ("catalog:", "unknown"), ("*", "unknown")])
def test_proxy_runs_from_next_16(tmp_path, js_mode, version, expected):
    base = {"package.json": '{"name": "web", "dependencies": {"next": "%s"}}' % version}
    assert _state(tmp_path, {ROUTE: OPEN, "proxy.ts": NEXTAUTH}, base=base) == expected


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
        "apps/a/package.json": '{"name": "a", "dependencies": {"next": "15.3.0"}}',
        "apps/b/package.json": '{"name": "b", "dependencies": {"next": "15.3.0"}}',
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

NOTE = ("protected only because of Next.js middleware. On some Next.js versions a visitor can skip middleware "
        "(CVE-2025-29927): 12.0.0 up to 12.3.5, 13.0.0 up to 13.5.9, 14.0.0 up to 14.2.25 and 15.0.0 up to 15.2.3, "
        "fixed in those last versions; 11.x has no fix listed. Check your Next.js version.")


def test_one_note_counts_the_middleware_only_routes_of_all_apps(tmp_path, js_mode):
    one = "export async function GET() { return Response.json(db.all()); }\n"
    states, model, context = _run(tmp_path, {
        "apps/a/package.json": '{"name": "a", "dependencies": {"next": "15.3.0"}}',
        "apps/b/package.json": '{"name": "b", "dependencies": {"next": "15.3.0"}}',
        "apps/a/middleware.ts": NEXTAUTH, "apps/b/middleware.ts": NEXTAUTH,
        "apps/a/app/api/one/route.ts": one, "apps/a/app/api/own/route.ts": GUARDED,
        "apps/b/app/api/two/route.ts": one, "apps/b/app/api/three/route.ts": one,
    }, base={"package.json": '{"name": "root", "workspaces": ["apps/*"]}'})
    assert [n for n in model.notes if "CVE-2025-29927" in n] == ["3 routes count as " + NOTE]
    for r, _ in states.values():
        assert r.meta.get("middleware_only", False) is (r.path != "/api/own")
        auth_nextjs.resolve(model, r, context)  # resolving again counts nothing twice
    assert [n for n in model.notes if "CVE-2025-29927" in n] == ["3 routes count as " + NOTE]


def test_no_note_without_middleware_only_routes(tmp_path, js_mode):
    _, model, _ = _run(tmp_path, {ROUTE: GUARDED, "middleware.ts": NEXTAUTH})
    assert not [n for n in model.notes if "CVE-2025-29927" in n]


def test_one_route_in_the_note(tmp_path, js_mode):
    _, model, _ = _run(tmp_path, {ROUTE: OPEN, "middleware.ts": NEXTAUTH})
    assert [n for n in model.notes if "CVE-2025-29927" in n] == ["1 route counts as " + NOTE]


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
