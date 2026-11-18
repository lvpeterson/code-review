"""Python language package.

Importing this subpackage triggers registration of every framework
analyzer below via their @register decorators.
"""
from . import detector  # noqa: F401
from . import flask_analyzer  # noqa: F401
from . import fastapi_analyzer  # noqa: F401
from . import django_analyzer  # noqa: F401
from . import lambda_analyzer  # noqa: F401
from . import generic_analyzer  # noqa: F401


def postprocess(results: list) -> list:
    """Cross-analyzer pass over the Python scan results: one taint finding per sink."""
    from checks.py.merge import postprocess as _merge
    return _merge(results)
