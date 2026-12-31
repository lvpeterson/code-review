"""JavaScript/TypeScript language package. Importing this triggers analyzer registration."""
from . import detector  # noqa: F401
from . import analyzers  # noqa: F401
from .analyzers import postprocess  # noqa: F401
