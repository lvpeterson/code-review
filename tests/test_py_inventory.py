import owasp_inventory as inv

def test_module_key_top_level_and_package():
    assert inv.module_key("checks/auth.py") == "auth"
    assert inv.module_key("checks/py/parse.py") == "py.parse"

def test_import_key():
    assert inv.import_key("checks.auth") == "auth"
    assert inv.import_key("checks.py.parse") == "py.parse"
    assert inv.import_key("checks.py") == "py"
    assert inv.import_key("core.models") is None
