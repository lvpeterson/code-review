"""next_matcher.covers: may a Next.js middleware matcher be relied on for a route path?"""
import time

import pytest

from checks.jsengine.next_matcher import covers

# written as the pattern is after JavaScript has read the string literal
NOT_API = "/((?!api|_next/static|favicon.ico).*)"
NO_DOT = r"/((?!.*\..*).*)"


@pytest.mark.parametrize("matcher,path,catch_all,expected", [
    ("/dashboard/:path*", "/dashboard", False, "yes"),
    ("/dashboard/:path*", "/dashboard/x", False, "yes"),
    ("/dashboard/:path*", "/dash", False, "no"),
    ("/dashboard/:path*", "/dashboard/:id", False, "yes"),
    ("/dashboard/:path*", "/dashboard/:slug", True, "yes"),
    ("/dashboard/:path*", "/dashboards", False, "no"),
    ("/api/:path+", "/api", False, "no"),
    ("/api/:path+", "/api/x", False, "yes"),
    ("/api/:name", "/api/x", False, "yes"),
    ("/api/:name", "/api/x/y", False, "no"),
    ("/api/:name?", "/api", False, "yes"),
    ("/api/:name", "/api/:slug", True, "maybe"),
    (NOT_API, "/settings", False, "yes"),
    (NOT_API, "/api/x", False, "no"),
    (NOT_API, "/posts/:id", False, "yes"),
    (NOT_API, "/:slug", False, "maybe"),
    (NOT_API, "/", False, "yes"),
    (NO_DOT, "/api/users/:id", False, "maybe"),
    (NO_DOT, "/settings", False, "yes"),
    (r"/((?!_next/static|.*\.(?:svg|png|jpg)$).*)", "/posts/:id", False, "maybe"),
    (r"/((?!_next/static|.*\.(?:svg|png|jpg)$).*)", "/posts", False, "yes"),
    ("/((?!login).*)", "/users/:id", False, "yes"),
    ("/((?!login).*)", "/:id", False, "maybe"),
    ("/((?!users/admin).*)", "/users/:id", False, "maybe"),
    ("/((?!.*public).*)", "/files/:id", False, "maybe"),
    ("/((?!.*-draft).*)", "/posts/:id", False, "maybe"),
    ("/((?!posts/.*/edit).*)", "/posts/:id/edit", False, "no"),
    ("/((?!a/b).*)", "/:x/:y", False, "maybe"),
    ("/((?![A-Z]).*)", "/:id", False, "maybe"),
    ("/users/((?!zed).*)", "/users/:id", False, "maybe"),
    (r"/users/([a-y0-9._]+)", "/users/:id", False, "maybe"),
    (r"/users/:id(\d+)", "/users/:id", False, "no"),
    ("/(en|fr)/dashboard", "/en/dashboard", False, "yes"),
    ("/(en|fr)/dashboard", "/:lang/dashboard", False, "maybe"),
    ("/(dashboard|account)/:path*", "/dashboard/:id", False, "yes"),
    ("/", "/", False, "yes"),
    ("/", "/about", False, "no"),
    ("/about", "/about", False, "yes"),
    ("/About", "/about", False, "no"),
    ("/a.b", "/axb", False, "no"),
    ("/(.*)", "/api/users/:id", False, "yes"),
    ("/:path*", "/api/:rest", True, "yes"),
    # not read
    ("/api/{:x}?", "/api", False, "maybe"),
    ("/api*", "/api", False, "maybe"),
    ("/([)", "/a", False, "maybe"),
    ("/(a(b))", "/ab", False, "maybe"),
    ("api/:path*", "/api", False, "maybe"),
    ("", "/", False, "maybe"),
    ("/(?<n>a)", "/a", False, "maybe"),
])
def test_covers(matcher, path, catch_all, expected):
    assert covers(matcher, path, catch_all) == expected


@pytest.mark.parametrize("matcher", [
    "/((?:a+)+)b", "/((?:.*)*)x", "/" + "(.*)" * 30, "/((?:x|xx)*)y", "/" + "a" * 5000])
def test_a_hostile_pattern_does_not_hang(matcher):
    start = time.time()
    assert covers(matcher, "/" + "x" * 60, False) == "maybe"
    assert time.time() - start < 2
