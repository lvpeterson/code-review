# Task 5 report: tree-sitter degraded frontend

## Implemented
`checks/jsengine/frontend_ts.py`: `lower_files(model, rels) -> dict[str, FileIR]` (all `approx=True`). Mirrors
`tools/ts-ir/src/lower.mjs`: same Stmt/Expr kinds, fids in pre-order (f0 = module body), anonymous fn assigned to
a variable takes its name, constructors have name null (as the helper), `<static>` blocks listed in Class.methods,
namespace/enum/with/defaults lowered per controller rulings, JSX and other unlowered syntax -> `unknown`,
tree-sitter ERROR regions -> `unknown` (plus children lowered), never dropping the rest of the file.
Symbols: lexical scopes (var hoisting, let/const/function/class/import/param/catch); imports per ruling
(npm:<spec>#<imported>, workspace exact/subpath/not-in-files, relative resolution in SOURCE_EXTS order, `.js`->`.ts`
swap, `index.*`); first-party targets via the target file's exports (`export const/function/default`,
`export {x}`, `module.exports = x`, `exports.x = ...`). Lines: split on \n, \r\n, \r, U+2028, U+2029; utf-8-sig then cp1252.
Recursion limit raised to 8000 during lowering; RecursionError falls back to a one-unknown body.

## Tests (tests/test_js_frontend_ts.py)
Four-snippet parity, workspace rules, CRLF+BOM vs helper (requires_node), cp1252, line terminators, unlowered syntax,
constructs-not-dropped, local syms and fids, structural parity with the helper on a mixed snippet (requires_node).
TDD: RED was the module not existing (ImportError on first run, not captured verbatim); first GREEN iteration had 2 real
failures (keyword token `function` counted as a function node; ERROR child of a declarator not surfaced), both fixed.
GREEN: `python -m pytest tests/test_js_frontend_ts.py tests/test_js_helper_ir.py tests/test_js_ir.py tests/test_js_project.py -q` -> 36 passed.
Full suite: `python -m pytest -q` -> 1253 passed in 372.76s.

## Concerns / deviations
- Brief's `test_unlowered_syntax_is_unknown_not_dropped` says a `with` body yields `unknown`; the controller ruling says `with`
  -> block [expr(obj), ...body]. I followed the ruling: the test asserts `with` is lowered and a syntax-error region yields `unknown`.
- Helper quirk not mirrored: it gives top-level `module`/`exports` identifiers a decl sym, and null syms for CJS require of
  first-party files; the frontend follows the brief (points at the exported declaration).
- Decorator-argument functions get fids before the decorated method (helper numbers the method first); edge case.
- File is 1519 lines (wc -l, fix round 2); no restructuring done.

## Fix round 1
Changes in checks/jsengine/frontend_ts.py:
1. `lower_class`: unrecognised or ERROR members become a `<error>` field (init = unknown of the member, plus each child of an ERROR lowered as its own `<error>` field); only known body-less signatures and `;` are skipped.
2. `s_switch_statement`: a non-clause child of the switch body becomes a case with test null and an unknown body; ERROR children of a case/default are appended via `nested_errors`.
3. `export = expr()` now lowers any non-identifier expression as `expr`; field decorators are read from the `public_field_definition` itself (plus preceding siblings); method decorators likewise; computed member keys (`[mk()]() {}`) are emitted as a `<computed>` field whose init is the key expression.
4. `stmts()` catches RecursionError per statement and emits unknown for just that statement, so function bodies and top level both survive deep chains (file-level fallback kept as last resort).
Tests added: class-body errors/computed keys/field decorators, switch-body errors, `export =`, deep 5000-link chain followed by `foo()` (stays a `call`).
Command: `python -m pytest tests/test_js_frontend_ts.py tests/test_js_helper_ir.py -q` -> 29 passed.

## Fix round 2
Changes in checks/jsengine/frontend_ts.py (wc -l now 1519):
- Structural safety net (`_safety_net`, run in `_lower_one`): every call_expression/new_expression in the tree (tagged templates excluded) is keyed (line, last callee name) and compared with the calls in the lowered IR (functions, params, decorators, classes); each shortfall node is lowered normally (unknown on any exception incl. RecursionError) and appended as an expr to the innermost lowered enclosing function (via ancestors; module body otherwise). Nodes nested in a net-lowered node are not re-lowered (keeps deep chains linear).
- Textual net (`_textual_net`) for shapes where no call node exists (name and parens split across method_signature/ERROR/enum_body): within contiguous erroneous top-level statements, any `name(` with no IR call becomes a `call` whose single arg is an unknown holding the following text.
- Targeted: template substitutions lower all children; enum_body non-member children become unknown (+ lowered children); class signatures are no longer skipped when the class has an error; field-definition ERROR children surfaced; stray switch error region uses test = unknown, not null (null means default).
Deviations: calls inside JSX are now surfaced by the net (previously only unknown); the deep-chain statement is an unknown (net appends one more unknown for the outer call), so tests assert the following foo() exists, not that it is last.
Tests added: four residual probes yield marker calls; stray switch error is not a default case; function-body deep chain keeps foo(); net adds nothing on a well-formed fixture (IR with vs without net identical via _lower_one(safety_net=False)).
Command: python -m pytest tests/test_js_frontend_ts.py tests/test_js_helper_ir.py -q -> 36 passed.

## Fix round 3
Cause: when recovery fails, the file root itself is an ERROR whose children are flat tokens, and the clean head of a statement (`foo`, `outer(`) sat in siblings that were not erroneous, so `_textual_net` never scanned them.
Changes in checks/jsengine/frontend_ts.py (wc -l now 1534):
- `_textual_net`: scan runs now include the neighbours of every erroneous top-level node; if the root is itself ERROR the whole file is one run. Member form is kept (`app.get` -> member(obj=name app, prop get)).
- Attribution is by byte range (new `_File.fn_ranges`, innermost lowered function containing the match offset, offsets computed incrementally), not line overlap.
- Keyword callees (if, for, while, switch, catch, function, return, with) are skipped by the structural net, and error-recovery decorators whose callee is such a keyword are dropped, so the spurious `if` call is gone.
Tests added: outer/foo heads keep their callee, `app.get` yields member app.get, error calls attach by byte range (not to a function sharing the line), no `if` call.
Command: python -m pytest tests/test_js_frontend_ts.py tests/test_js_helper_ir.py -q -> 41 passed.

## Fix round 4
Changes in checks/jsengine/frontend_ts.py:
1. `_textual_net` skips a `name(` match whose byte offset lies inside an error-free top-level declaration node (`*_declaration`, export/import statement), and any match directly preceded by `function`, `class`, `get`, `set`, `async` or `static` (`_DECL_HEAD`). Clean expression statements/tokens stay scannable because, when the root is ERROR, the head of an unfinished call (`outer(`, `app.get(`) sits in such clean siblings (verified by tree dump).
2. `_count_calls` also counts decorator entries (dicts with callee/args/line and no `k`); their argument calls were already reached by traversal. The net no longer re-adds decorators as stray expr calls.
3. Decorator keyword filter uses `_KEYWORD_CALLEES`, so `@constructor()` is kept.
Tests added: three spurious-call probes (g, m, g) yield no such call; identity fixture extended with class/field/method decorators (with-net IR == without-net IR); `@constructor()` kept.
Commands: `python -m pytest tests/test_js_frontend_ts.py tests/test_js_helper_ir.py -q` -> 45 passed. Full suite: see below.
Full suite: python -m pytest -q -> 1273 passed in 325.57s.
