"""go-ir `facts`: hermetic package loading, functions and unresolved modules."""
import json
import shutil
from pathlib import Path

import jsonschema
import pytest

from languages.go import helper

pytestmark = pytest.mark.needs_go

SCHEMA = json.loads(
    (Path(__file__).resolve().parent.parent / "languages" / "go" / "data" / "facts.schema.json")
    .read_text(encoding="utf-8")
)


def _outcome(go_helper, degraded_dirs=None):
    return helper.PreflightOutcome(binary=Path(go_helper), go=shutil.which("go"),
                                   degraded_dirs=degraded_dirs or [], reason=None)


def _facts(go_helper, target, degraded_dirs=None):
    return helper.run_facts(_outcome(go_helper, degraded_dirs), target)


def test_facts_doc_validates_and_lists_functions(go_helper, apps):
    doc = _facts(go_helper, apps / "gin")
    jsonschema.validate(doc, SCHEMA)
    assert doc["producer"] == "go-ir" and any(f["name"] == "getOrder" for f in doc["functions"])


def test_unresolved_modules_reported(go_helper, apps):
    assert _facts(go_helper, apps / "nodeps")["unresolved_modules"] == ["github.com/gin-gonic/gin"]


def test_broken_file_is_a_diagnostic_not_a_crash(go_helper, apps):
    doc = _facts(go_helper, apps / "broken")
    jsonschema.validate(doc, SCHEMA)
    assert any("bad.go" in d for d in doc["diagnostics"])
    assert any(f["name"] == "main" for f in doc["functions"])


def test_helper_never_touches_network(go_helper, apps, tmp_path, monkeypatch):
    # An empty module cache and no proxy: nothing can be fetched, and nodeps
    # must still complete with the import reported as unresolved.
    modcache = tmp_path / "modcache"
    modcache.mkdir()
    real = helper.hermetic_env

    def fake_env(base, gocache, host, use_workspace, vendored):
        env = real(base, gocache, host, use_workspace, vendored)
        env["GOMODCACHE"] = str(modcache)
        return env

    monkeypatch.setattr(helper, "hermetic_env", fake_env)
    doc = _facts(go_helper, apps / "nodeps")
    assert doc["unresolved_modules"] == ["github.com/gin-gonic/gin"]
    assert list(modcache.iterdir()) == []


def test_function_file_paths_are_relative_with_forward_slashes(go_helper, apps):
    doc = _facts(go_helper, apps / "grpcsvc")
    files = {f["file"] for f in doc["functions"]}
    assert "orders/orders.go" in files and "main.go" in files
    assert all(not Path(f).is_absolute() and "\\" not in f for f in files)


def test_skip_dirs_are_left_out(go_helper, apps):
    doc = _facts(go_helper, apps / "grpcsvc", degraded_dirs=["orders"])
    assert all(not f["file"].startswith("orders/") for f in doc["functions"])


def test_vendor_functions_are_not_listed(go_helper, apps):
    doc = _facts(go_helper, apps / "gin")
    assert all(not f["file"].startswith("vendor/") for f in doc["functions"])
    assert all("gin-gonic" not in f["id"] for f in doc["functions"])
    assert doc["unresolved_modules"] == []


def test_non_dotted_import_is_unresolved(go_helper, apps):
    assert _facts(go_helper, apps / "nodots")["unresolved_modules"] == ["corp/lib"]


def test_failed_load_is_noted_and_requires_are_unresolved(go_helper, apps):
    doc = _facts(go_helper, apps / "newergo")
    jsonschema.validate(doc, SCHEMA)
    assert doc["notes"] == ["load-failed ."]
    assert doc["unresolved_modules"] == ["github.com/acme/lib"]
    assert any(d.startswith("load failed: .: ") for d in doc["diagnostics"])


def test_workspace_load_failure_is_per_module(go_helper, apps):
    doc = _facts(go_helper, apps / "wsfail")
    assert doc["notes"] == ["load-failed new"]
    assert any(f["name"] == "Fine" for f in doc["functions"])


def test_root_without_go_mod_is_noted(go_helper, apps, tmp_path):
    doc = _facts(go_helper, apps / "nogomod")
    assert doc["notes"] == ["load-failed ."]
    assert "load failed: .: no go.mod under root" in doc["diagnostics"]
    empty = _facts(go_helper, tmp_path)
    assert empty["notes"] == [] and empty["diagnostics"] == []
