# JavaScript plan 3: following request data

Design: `docs/superpowers/specs/2026-11-17-javascript-design.md`, sections Taint, Rule catalog and Testing.

## Rules for every piece

- A finding is **certain** only when every step is proven: a request source in a handler of a recognised route, each
  assignment, call and return resolved to one definition, a sink resolved by its package symbol (never by a method name
  alone), and no check or conversion on the way whose effect is unknown. Anything else that may be a problem is REVIEW,
  and the text names the step that could not be followed. The degraded frontend gives REVIEW only.
- A trace that stops (dynamic call, unknown package, budget) leaves REVIEW, never silence. A call with no model passes
  the taint of its receiver and arguments on.
- A value is clean for one sink kind only, by a sanitizer that fits that kind (`encodeURIComponent` does not clean SQL).
- `dangerous_sinks.py` loses a detector only in the piece that replaces it, and a test shows that every line the old
  detector reported in its own test cases is still reported.
- Nothing from the target runs, and no network. Tests first, on both frontends. One independent review per piece with one
  question (does a real problem go quiet, or is something called certain that is not?), at most two fix rounds.
- Before hand-over, each piece is tried on real apps: every certain finding and a sample of the REVIEW ones is checked by
  hand, and the shares are reported.

## Pieces, each merged alone

1. **Flow engine and injection.** Sources, propagation, function summaries; `JS-INJ-001` SQL, `-002` NoSQL, `-003` command,
   `-004` code, `-005` template, `-007` XPath/LDAP. Replaces the command detector.
2. **Places and addresses.** `JS-PATH-001` (with zip slip), `JS-SSRF-001`, `JS-REDIR-001`, `JS-INJ-006` headers.
   Replaces the last three detectors, so `dangerous_sinks.py` goes.
3. **Output and logs.** `JS-XSS-001`, `JS-XSS-002`, `JS-LOG-001`.
4. **Objects and parsers.** `JS-PROTO-001`, `JS-RES-004` regex, `JS-DESER-001`, `JS-XXE-001`.
5. **Records.** `JS-AUTHZ-004` ownership, `-005` mass assignment, `-006` exposure. Access control: reviewed by the
   stronger model.

## Files and the contract between them

- `checks/jsengine/taint_tables.py`: data only. `SOURCES`, `SINKS`, `SANITIZERS`, `MODELS`.
  `Sink(symbol, args, kind, rule, when)`: `symbol` is a `npm:<spec>#<export>` or `node:` origin with an optional member
  path, `args` the positions that must not hold request data, `when` an optional test on the call's options
  (`shell: true`). `Sanitizer(symbol, kinds)`. `Model(symbol, passes)`: which arguments reach the result.
- `checks/jsengine/taint.py`: the solver. `flows(model, routes, sinks) -> list[Flow]`, cached on the model.
  `Flow(sink, file, line, source, steps, certain, doubts)`: `steps` are `(file, line, text)`, `doubts` the reasons it is
  not certain. A sink reached by a value that is neither constant nor traced gives a `Flow` with `source=None`.
- `checks/jsengine/rules_injection.py` and later `rules_places.py`, `rules_output.py`, `rules_objects.py`,
  `rules_records.py`: turn flows into findings through `findings.js_finding`; no flow logic.
- A budget per project bounds the work; what is not done is an analysis gap in the report.
