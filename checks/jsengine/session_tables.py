"""Library calls that in-handler guards are built from (guards.py).

Keys are npm symbols. A PATH is the tuple of property names below a getter's result; `()` is the value
itself. A path proves a session when its truthiness (or that of anything below it) means one exists.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Getter:
    paths: tuple  # paths that prove a session
    nulls: tuple = ()  # paths that are exactly `null` without one, so `=== null` fails closed
    is_async: bool = True  # an un-awaited result never counts
    awaited_null: bool = False  # `=== null` counts only for an awaited result
    note: str = ""  # said when only the value itself is tested and that proves nothing


_SESSION = Getter(((), ("user",)), ((),))
_SERVER_SESSION = _SESSION
# next-auth v5: a broken configuration makes `auth()` return an error object, which is truthy
_AUTH_JS = Getter((("user",),), note="a broken configuration can make auth() return an error object, "
                  "so only its `user` proves a session")
_AUTH0 = Getter(((), ("user",)))  # may be `undefined`

GETTERS: dict[str, Getter] = {
    "npm:next-auth#getServerSession": _SERVER_SESSION,
    "npm:next-auth/next#getServerSession": _SERVER_SESSION,
    "npm:@auth0/nextjs-auth0#getSession": _AUTH0,
    "npm:next-auth/jwt#getToken": Getter(((),), ((),)),
    "npm:@clerk/nextjs/server#currentUser": Getter(((),), ((),)),
    # the result object is always truthy; `auth()` is synchronous in older versions, and a property
    # read from a promise is undefined, which denies
    "npm:@clerk/nextjs/server#auth": Getter((("userId",), ("isAuthenticated",)), (("userId",),), is_async=False,
                                            awaited_null=True),
    "npm:@clerk/nextjs/server#getAuth": Getter((("userId",), ("isAuthenticated",)), is_async=False),
}

# (symbol that creates the instance, dotted method on it)
METHOD_GETTERS: dict[tuple[str, str], Getter] = {
    ("npm:next-auth#default", "auth"): _AUTH_JS,
    ("npm:@auth0/nextjs-auth0/server#Auth0Client", "getSession"): Getter(((), ("user",)), ((),)),
    ("npm:@supabase/ssr#createServerClient", "auth.getClaims"): Getter((("data", "claims"),)),
    ("npm:better-auth#betterAuth", "api.getSession"): _SESSION,
    ("npm:@supabase/ssr#createServerClient", "auth.getUser"): Getter((("data", "user"),), (("data", "user"),)),
    ("npm:lucia#Lucia", "validateSession"): Getter((("user",), ("session",)), (("user",), ("session",))),
}
# calls that only build a client or an instance
FACTORIES = frozenset({"npm:next-auth#default", "npm:better-auth#betterAuth", "npm:@supabase/ssr#createServerClient",
                       "npm:lucia#Lucia", "npm:@auth0/nextjs-auth0/server#Auth0Client"})

SELF_DENYING = frozenset({"npm:@clerk/nextjs/server#auth.protect"})

TERMINATORS = frozenset({
    "npm:next/navigation#redirect", "npm:next/navigation#permanentRedirect", "npm:next/navigation#notFound",
    "npm:next/navigation#unauthorized", "npm:next/navigation#forbidden",
})

# (symbol whose result carries it, method): sends the visitor to sign in and hands out nothing
SIGN_IN_REDIRECTS = frozenset({("npm:@clerk/nextjs/server#auth", "redirectToSignIn")})

REACT_CACHE = "npm:react#cache"  # `cache(fn)` runs `fn`: it is `fn` for getters and helpers

HARMLESS = frozenset({"npm:next/headers#headers", "npm:next/headers#cookies", "npm:next/headers#draftMode"})
NEXT_RESPONSE = "npm:next/server#NextResponse"  # every member is harmless
