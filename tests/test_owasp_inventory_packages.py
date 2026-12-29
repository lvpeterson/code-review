import owasp_inventory as inv


def test_module_key_for_package_and_flat_modules():
    assert inv.module_key("checks/javaengine/rules_auth.py") == "javaengine.rules_auth"
    assert inv.module_key("checks/auth.py") == "auth"
    assert inv.import_key("checks.javaengine.rules_auth") == "javaengine.rules_auth"
    assert inv.import_key("languages.java.detector") is None


def test_package_ids_resolve_to_importing_family(monkeypatch):
    # Synthetic scan: a package file emitting an id, imported from languages/java.
    id_sites = {"JAVA-AUTHZ-001": {("checks/javaengine/rules_auth.py", "check")}}
    imports = {"languages/java/engine_analyzers.py": {"javaengine.rules_auth"},
               "checks/javaengine/rules_auth.py": {"javaengine.findings"}}
    names = {"languages/java/engine_analyzers.py": {"check"},
             "checks/javaengine/rules_auth.py": set()}
    monkeypatch.setattr(inv, "_scan", lambda: (id_sites, imports, names))
    assert inv.families_of("JAVA-AUTHZ-001") == {"java"}


def test_existing_flat_attribution_unchanged():
    # SCA-001 is emitted from checks/sca.py, imported only by main.py.
    assert inv.families_of("SCA-001") == {"sca"}
