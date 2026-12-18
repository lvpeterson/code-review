# Part C noise fix B -- report

Scope: languages/go/rules_config.py, rules_errors.py, their tests, README known gaps. No producer changes.

RED/GREEN (tests written first, run against unchanged rules):
- B1/B2/B3 (config): 8 RED (param server with constructor, param server with no construction, receiver field server,
  TLS-start vs plain in one file, param server plain-served, one finding per construction, config read timeout on a server,
  client call next to a configured-timeout client). Then GREEN.
- B4/B5/B6 (errors): 19 RED (blank-assigned bcrypt, logout paths, 400-only login handler, Has/Is/Can/Should calls, id-like
  last tokens, key-literal attr calls). Then GREEN.
- Already GREEN before the fix (kept as guards): zero constant timeout stays a finding, non-zero constant safe, bare
  bcrypt call definite, `log.Printf("pw=%s", password)` definite, local zero-value server still reported.

Changes:
- B1/B2: `_is_param_group` (assignments only, root of the var is a parameter or receiver of the function or closure).
  Such a group is not a construction: skipped when the module has an `http.Server` literal, else REVIEW low. GO-CFG-004
  now matches the started variable (ListenAndServeTLS / ServeTLS never plain) and skips param groups built elsewhere.
- B3: a variable or config timeout is REVIEW low ("check its default is non-zero"); a configured-timeout client counts
  for its module so `Client.Do` calls are not reported a second time.
- B4: `_ = bcrypt.CompareHashAndPassword(...)` is REVIEW low; bare call stays medium definite.
- B5: logout/signout/logoff/signoff in path or handler name is not a login; a `denies` login handler needs a 401/403
  (or no 400 evidence when the status is not visible, e.g. denial through a helper).
- B6: exempt last tokens extended; bool-returning / Has/Is/Can/Should calls are not secrets; `slog.String("token", e.Token)`
  style attr calls and key/value pairs with a secret key and a non-secret or field value are REVIEW low.

Judgement calls:
- B6(c) example has a secret word in the field name too; any attr-constructor call with a field/expression value is
  REVIEW low, a plain identifier with a secret name stays definite.
- B5: a `denies` handler with no visible status keeps being reported (fixture login.go:29 `deny(c)`), unless 400 is seen.
- Existing tests updated: server.go:16 now REVIEW low; logs.go:16 key/value pair now REVIEW low.
- Docker (helper run): config, errors, parity 324 passed. Helper expectation config_errors main.go:28 changed to REVIEW (the B4 case).
