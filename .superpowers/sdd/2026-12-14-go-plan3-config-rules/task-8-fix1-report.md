# Task 8 fix round 1 -- report

Base 1dd1554. RED run (new tests, before the fix): 15 failed (7 of the new tests already passed or are xfail by design).
GREEN: tests/test_go_rules_config.py 124 passed, 1 skipped, 2 xfailed. Windows go/owasp suites: 3321 passed, 128 skipped, 2 xfailed.

| Item | Test | RED -> GREEN | Change |
|---|---|---|---|
| F1 | test_res003_default_client_is_reported_even_when_the_module_builds_a_client_with_a_timeout[False/True] (helper facts, degraded) | 2 fail -> pass | `_default_client_lines`: source-text scan for `<alias>.DefaultClient` in non-test files importing net/http; REVIEW low at that line, independent of `safe_modules`; a Client call fact on the same line is not reported twice. |
| F2 | test_cfg006_a_server_with_insecure_credentials_is_reported_like_no_creds | fail -> pass | `_creds_state`: `grpc.Creds(insecure.NewCredentials())` is not a credential. |
| F3 | test_cfg006_a_client_with_an_opts_spread_and_no_credential_option_is_review (Dial/NewClient/DialContext x const/variable target) + the not-reported companion | 6 fail -> pass | spread with no `With(Transport)Credentials`/`WithPerRPC` visible and no insecure option: REVIEW medium (loopback/unix target skipped). |
| F4 | test_cfg004_a_server_without_an_address_listens_on_all_interfaces[no Addr, empty Addr] | 1 fail (empty Addr already passed) -> pass | Server composites are grouped; no `Addr` is treated as public. |
| F5 | test_cfg003_a_server_literal_built_in_one_file_and_started_in_another_is_review; test_cfg003_a_handler_that_is_an_unresolved_variable_is_review_and_a_typed_one_is_not_reported | 2 fail -> pass | `_default_mux_listeners` also returns modules with an unresolved listener (handler is a plain identifier with no known type, or a started Server with no Server composite in the starting file); the import is REVIEW medium then. |
| F6 | test_cfg001_a_commented_gin_mode_release_does_not_hide_the_finding (4 shapes) + real-line companion | 3 fail (yaml shape already passed) -> pass | `_no_comments` blanks `#` lines before the GIN_MODE regex. |
| F7 | test_res001_a_zero_value_server_started_without_a_read_timeout_is_medium | xfail(strict) | PARKED, see below. |

Fixture change: tests/fixtures/go/facts/watch_config.json p2 and p12 handler `mux` gained `type: "*net/http.ServeMux"`, because an
untyped bare-identifier handler is now unresolved (F5). README known-gaps text updated for CFG-001/003/004/006 and RES-003.

F7 parked: `var srv http.Server` and `srv := new(http.Server)` produce only the `Server.ListenAndServe` call fact. Both producers emit
composite facts only for literals and field assignments, so there is no fact for the declaration. Needs a producer fact (a composite
with an origin such as "zero"/"new" for the declaration). A REVIEW on every started Server with no composite was not added: it would
flag servers built in other files or passed as parameters.

Notes: F5 treats a typed variable handler as resolved custom (a typed alias of DefaultServeMux would still be missed); in a degraded run
variable handlers carry no type, so pprof with such a listener is REVIEW there. No go_tables.json change, no producer change.

Go unit tests: tools/go-ir ./internal/tables TestWatchMatchingFollowsThePythonReader fails ([github.com/golang-jwt/jwt/v5 Parser Parse] matched). go_tables.json and tools/go-ir are untouched by this round, so it predates it.

## F7 follow-up (rule-only)
F7 is no longer parked. GO-RES-001 now reports REVIEW medium on a `Server.ListenAndServe/ListenAndServeTLS/Serve/ServeTLS` call
in a file with no `net/http` `Server` composite fact. The call fact carries no receiver variable name, so the match is per file, not
per var. Tests: test_res001_a_server_started_without_a_visible_literal_is_review (4 methods x 2 decls x helper/degraded = 16, was
xfail) and the negative test_res001_a_started_server_whose_literal_has_a_read_header_timeout_is_not_reported. Windows go/owasp: 3338
passed, 128 skipped. Docker python files: 237 passed (Go unit tests not rerun; the earlier internal/tables failure is unchanged).
README updated.
