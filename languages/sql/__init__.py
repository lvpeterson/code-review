"""SQL language package. Importing this triggers analyzer registration."""
from . import detector  # noqa: F401
from . import plsql_analyzer  # noqa: F401
from . import tsql_analyzer  # noqa: F401
from . import ords_analyzer  # noqa: F401
from . import coverage_analyzer  # noqa: F401
