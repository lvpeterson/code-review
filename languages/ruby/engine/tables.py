"""Static tables of the Ruby engine. This plan holds the route-related ones
(Devise's routes per module, gem apps commonly mounted in Rails routes);
later plans add theirs."""
from __future__ import annotations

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
