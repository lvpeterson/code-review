"""Static tables of the Ruby engine. This plan holds the route-related ones
(Devise's routes per module, gem apps commonly mounted in Rails routes);
later plans add theirs."""
from __future__ import annotations

import re

# Devise module -> (verb, path_suffix, controller_suffix, action). A path
# suffix of "" is the Devise scope root (`/users`). Routes follow Devise's
# `devise_for` expansion with default path names; `sign_out` is DELETE (the
# Devise default).
DEVISE_ROUTES: dict[str, list[tuple[str, str, str, str]]] = {
    "database_authenticatable": [
        ("GET", "/sign_in", "sessions", "new"),
        ("POST", "/sign_in", "sessions", "create"),
        ("DELETE", "/sign_out", "sessions", "destroy"),
    ],
    "registerable": [
        ("GET", "/cancel", "registrations", "cancel"),
        ("GET", "/sign_up", "registrations", "new"),
        ("GET", "/edit", "registrations", "edit"),
        ("PATCH", "", "registrations", "update"),
        ("PUT", "", "registrations", "update"),
        ("DELETE", "", "registrations", "destroy"),
        ("POST", "", "registrations", "create"),
    ],
    "recoverable": [
        ("GET", "/password/new", "passwords", "new"),
        ("GET", "/password/edit", "passwords", "edit"),
        ("PATCH", "/password", "passwords", "update"),
        ("PUT", "/password", "passwords", "update"),
        ("POST", "/password", "passwords", "create"),
    ],
    "confirmable": [
        ("GET", "/confirmation/new", "confirmations", "new"),
        ("GET", "/confirmation", "confirmations", "show"),
        ("POST", "/confirmation", "confirmations", "create"),
    ],
    "lockable": [
        ("GET", "/unlock/new", "unlocks", "new"),
        ("GET", "/unlock", "unlocks", "show"),
        ("POST", "/unlock", "unlocks", "create"),
    ],
    "omniauthable": [
        ("GET", "/auth/:provider", "omniauth_callbacks", "passthru"),
        ("POST", "/auth/:provider", "omniauth_callbacks", "passthru"),
        ("GET", "/auth/:provider/callback", "omniauth_callbacks", ":provider"),
        ("POST", "/auth/:provider/callback", "omniauth_callbacks", ":provider"),
    ],
}

DEFAULT_DEVISE_MODULES = ("database_authenticatable", "registerable", "recoverable")

# Gem apps mounted into routes. `admin`: the mounted UI is an administration
# surface; `dev_only`: meant for development, never for production.
KNOWN_MOUNTED_APPS: dict[str, dict] = {
    "Sidekiq::Web": {"admin": True, "dev_only": False},
    "Resque::Server": {"admin": True, "dev_only": False},
    "RailsAdmin::Engine": {"admin": True, "dev_only": False},
    "Flipper::UI": {"admin": True, "dev_only": False},
    "GraphiQL::Rails::Engine": {"admin": False, "dev_only": True},
    "LetterOpenerWeb::Engine": {"admin": False, "dev_only": True},
    "PgHero::Engine": {"admin": True, "dev_only": False},
    "Blazer::Engine": {"admin": True, "dev_only": False},
    "MissionControl::Jobs::Engine": {"admin": True, "dev_only": False},
    "Coverband::Reporters::Web": {"admin": True, "dev_only": False},
}


# -- Authentication / authorization tables (deny classifier) ----------------
# A receiver-less call to one of these is treated as a deny statement, unless
# the project defines a method of that name (the project definition is then
# classified from its body instead, so a no-op override is never trusted).
KNOWN_AUTHENTICATORS: set[str] = {
    "authenticate_user!",
    "authenticate!",
    "http_basic_authenticate_with",
    "authenticate_or_request_with_http_basic",
    "authenticate_or_request_with_http_token",
    "authenticate_or_request_with_http_digest",
    "doorkeeper_authorize!",
    "require_authentication",
    "require_login",
    "login_required",
}
# Devise's per-scope helpers: authenticate_admin!, authenticate_api_user!, ...
AUTHENTICATE_SCOPE_RE = re.compile(r"^authenticate_[a-z_]+!$")

# Authorization helpers: they may deny but do not establish authentication, so
# a call to one is never a deny statement (it makes a verdict unknown).
KNOWN_AUTHORIZERS: set[str] = {
    "authorize",
    "authorize!",
    "policy_scope",
    "authorized_scope",
    "load_and_authorize_resource",
    "authorize_resource",
}

# Rack middleware that rejects unauthenticated requests. OmniAuth::Builder is
# deliberately absent: it starts login flows, it does not deny. Warden::Manager
# is absent too: it only runs strategies and never rejects a request by itself.
KNOWN_AUTH_MIDDLEWARE: set[str] = {
    "Rack::Auth::Basic",
    "Rack::Auth::Digest::MD5",
    "Rack::JWT::Auth",
}

DENY_STATUSES = {401, 403, "unauthorized", "forbidden"}

# Receiver-less call names that are not treated as possibly denying when they
# do not resolve to a project method (and are not deny forms: `render` and
# `head` with a deny status are handled before this table).
KNOWN_NON_DENYING: set[str] = {
    "puts", "print", "p", "pp", "logger", "sleep", "require", "require_relative",
    "params", "session", "cookies", "request", "response", "flash", "headers",
    "env", "settings", "helpers", "warden",
    "t", "translate", "l", "localize", "format", "sprintf",
    "render", "head", "respond_to", "respond_with", "status", "body",
    "content_type", "cache_control", "etag", "last_modified", "expires_in",
    "expires_now", "send_data", "send_file", "attachment", "mime_type",
    "set_cookie", "delete_cookie", "url_for", "link_to",
    "yield", "block_given?", "lambda", "proc", "loop", "binding", "rand",
    "Integer", "Float", "String", "Array", "Hash", "Rational",
    "instance_variable_get", "instance_variable_set",
}
# Name shapes that are also non-denying: setters (`x=`), route helpers.
NON_DENYING_SUFFIXES = ("_path", "_url")

# Calls that dispatch on a computed name; a non-literal name is unknown.
DYNAMIC_DISPATCH = {"send", "public_send", "__send__", "eval", "instance_eval",
                    "class_eval", "module_eval", "instance_exec", "class_exec"}

# Names that denote "the signed-in identity" (value tests) and boolean
# "is signed in" predicates. `current_tenant` / `current_page?` and friends are
# deliberately not identity tests.
USER_VALUE_RE = re.compile(
    r"^current_(?:user|admin|account|member|customer|employee|staff|operator|identity)$")
SIGNED_IN_PRED_RE = re.compile(r"^(?:[a-z_]+_)?(?:signed_in|logged_in|authenticated)\?$")
# Exact session keys that hold the signed-in identity (string or symbol).
SESSION_USER_KEYS = {"user_id", "uid", "userid", "current_user_id", "account_id",
                     "member_id", "admin_id", "user", "current_user", "warden.user.user.key"}
# Receiver-less / receiver calls that establish an identity (taint a later guard).
IDENTITY_SETTERS = {"sign_in", "sign_in_as", "sign_in_and_redirect", "login", "log_in", "login_as",
                    "set_user", "set_current_user", "current_user=", "user=", "bypass_sign_in"}
# Instance variables that hold the identity.
IDENTITY_IVARS = {"@user", "@admin", "@account", "@member", "@customer", "@employee"}

# Receiver calls that mutate state or dispatch dynamically: never trusted
# before an absence guard.
MUTATING_CALLS = {"merge", "store", "update", "replace", "delete", "clear", "[]=", "instance_variable_set",
                  "send", "public_send", "__send__", "method", "define_method", "tap", "instance_eval",
                  "instance_exec", "class_eval", "eval", "push", "concat", "<<", "insert", "unshift"}
# The only calls trusted on `session` / `warden` before an absence guard.
SESSION_READS = {"[]", "fetch", "key?", "has_key?", "include?", "user", "authenticated?"}

# Prefix allowlist (statements trusted before an absence guard).
PURE_METHODS = {"to_s", "to_i", "to_sym", "presence", "present?", "blank?", "nil?", "empty?", "strip",
                "downcase", "upcase", "==", "!=", "[]", "fetch", "dig", "size", "length", "include?",
                "start_with?", "end_with?"}
PURE_ROOTS = {"params", "request", "session", "cookies", "headers", "env", "flash"}
REQUEST_READS = {"headers", "env", "params", "cookies", "host", "path", "url", "fullpath", "method", "ip",
                 "remote_ip", "user_agent", "referer", "referrer", "format", "content_type", "authorization",
                 "original_url", "query_parameters", "request_parameters", "get?", "post?", "put?", "patch?",
                 "delete?", "head?", "xhr?", "ssl?"}
LOG_LEVELS = {"debug", "info", "warn", "error", "fatal", "tagged"}

# Lookup keys whose value only a legitimate holder can supply (exact names; digests are
# compared after hashing, so a client cannot supply one and `*_digest` is NOT accepted).
SECRET_LOOKUP_KEYS = {"token", "api_token", "auth_token", "access_token", "authentication_token",
                      "api_key", "remember_token", "reset_password_token", "confirmation_token"}


# -- Callback rule: what counts as "auth-like" text ----------------------------
# An unresolved callback is only assumed not to authenticate when none of its text contains one of these
# words (case-insensitive substring). The text is also tested with underscores removed, so `sign_in` and
# `log_in` match `signin` and `login`.
AUTH_LIKE_WORDS: tuple[str, ...] = (
    "auth", "authorization", "authentication", "login", "logon", "signin", "session", "user", "current_user",
    "policy", "permission", "role", "admin", "staff", "access", "acl", "token", "jwt", "oauth", "oidc",
    "identity", "claim", "security", "guard", "require", "verify", "check_",
)
# Past-tense forms of listed words (signin, login). They are only matched against the text with underscores
# removed, so `signed_in`, `logged_in` and `ensure_logged_in` count as auth-like. Kept apart on purpose so the
# approved list above stays recognisable.
AUTH_LIKE_PAST_FORMS: tuple[str, ...] = ("signedin", "loggedin")


def auth_like(text: str) -> bool:
    """True when `text` contains an auth-like word (see AUTH_LIKE_WORDS), with or without underscores."""
    low = text.lower()
    flat = low.replace("_", "")
    return (any(w in low for w in AUTH_LIKE_WORDS)
            or any(w in flat for w in AUTH_LIKE_WORDS + AUTH_LIKE_PAST_FORMS))
