"""PHP language package. Importing it registers the analyzer."""
from . import detector  # noqa: F401
from . import analyzers  # noqa: F401


def postprocess(results: list) -> list:
    """Adds a SCAN-FAIL-001 result for each part of the PHP scan that ended in an error."""
    return results + [failed for r in results if hasattr(r, "failed_parts") for failed in r.failed_parts.results()]
