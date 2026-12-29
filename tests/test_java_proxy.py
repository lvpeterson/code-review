from javaengine_util import write_tree, fresh_model
from checks.javaengine import rules_auth


def _find(tmp_path, src):
    write_tree(tmp_path, {"src/main/java/com/x/S.java": src})
    return rules_auth.check_self_invocation(fresh_model(tmp_path))


def test_bare_self_invocation_bypasses_transactional(tmp_path):
    fs = _find(tmp_path, "package com.x; class S { void a() { b(); } @Transactional void b() {} }")
    assert [(f.check_id, f.severity, f.line) for f in fs] == [("JAVA-AUTHZ-005", "medium", 1)]


def test_this_qualified_self_invocation_bypasses_preauthorize(tmp_path):
    fs = _find(tmp_path, 'package com.x; class S {\n void a() { this.b(); }\n @PreAuthorize("hasRole(\'A\')") void b() {} }')
    assert fs[0].severity == "high" and fs[0].line == 2


def test_call_from_a_different_class_is_not_flagged(tmp_path):
    fs = _find(tmp_path, "package com.x; class S { @Transactional void b() {} } class T { S s; void a() { s.b(); } }")
    assert fs == []


def test_call_inside_lambda_counts(tmp_path):
    fs = _find(tmp_path, "package com.x; class S { void a() { list.forEach(x -> b()); } @Secured(\"R\") void b() {} }")
    assert len(fs) == 1 and fs[0].severity == "high"


def test_injected_self_reference_is_not_flagged(tmp_path):
    fs = _find(tmp_path, "package com.x; class S { S self; void a() { self.b(); } @Transactional void b() {} }")
    assert fs == []


def test_inherited_annotated_method_is_flagged(tmp_path):
    fs = _find(tmp_path, "package com.x; class B { @Async void b() {} } class S extends B { void a() { b(); } }")
    assert [(f.severity, f.line) for f in fs] == [("medium", 1)]


def test_unannotated_target_is_not_flagged(tmp_path):
    assert _find(tmp_path, "package com.x; class S { void a() { b(); } void b() {} }") == []


def test_static_target_is_not_flagged(tmp_path):
    assert _find(tmp_path, "package com.x; class S { void a() { b(); } @Transactional static void b() {} }") == []


def test_super_call_is_not_flagged(tmp_path):
    fs = _find(tmp_path, "package com.x; class B { @Async void b() {} } class S extends B { void a() { super.b(); } }")
    assert fs == []
