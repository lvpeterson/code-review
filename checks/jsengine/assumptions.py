"""Two things the engine cannot verify from the code. Both are off: a result that depends on either is
`unknown`, with a reason that says so.

TRUST_SERVER_STATE  login state on the request (`req.user`, `req.session.userId`, `c.get('user')`,
                    `req.isAuthenticated()`, ...) is set only by trustworthy server code. With it on,
                    such state proves authentication unless the project visibly writes it from
                    something else (writes.py); not every way of writing it is seen.
ASSUME_ENV_SECRETS  a `process.env` variable used as a signing key or compared with a credential is
                    set. Unset, it is `undefined`, and a coerced or defaulted value is a known string.
"""
from __future__ import annotations

TRUST_SERVER_STATE = False
ASSUME_ENV_SECRETS = False

STATE_REASON = "the result depends on trusting server-set login state, which the user has not confirmed"
ENV_REASON = "the result depends on assuming a process.env secret is set, which the user has not confirmed"


def server_state_trusted() -> bool:
    return TRUST_SERVER_STATE


def env_secrets_assumed() -> bool:
    return ASSUME_ENV_SECRETS
