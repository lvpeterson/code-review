import hashlib
import logging
import random

log = logging.getLogger(__name__)


def password_digest(password):
    return hashlib.md5(password.encode()).hexdigest()


def reset_token():
    return str(random.randint(100000, 999999))


def record_attempt(email, password):
    log.info("sign-in attempt %s %s", email, password)
