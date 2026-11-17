import json
import subprocess

import pytest

pytestmark = pytest.mark.needs_go


def test_probe_reports_schema_and_go_version(go_helper):
    out = subprocess.run([go_helper, "probe"], capture_output=True, text=True, check=True).stdout
    doc = json.loads(out)
    assert doc["schema_version"] == 1 and doc["ok"] is True
    assert doc["go_version"].startswith("go1.")
