"""Java language package. Importing this triggers analyzer registration."""
from . import detector  # noqa: F401
from . import engine_analyzers  # noqa: F401
from . import spring_analyzer  # noqa: F401
from . import spring_combined  # noqa: F401
from .spring_combined import postprocess  # noqa: F401  (the enumerator looks for it)
