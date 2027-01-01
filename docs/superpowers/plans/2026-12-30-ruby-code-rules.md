# Ruby code rules that need no request flow (plan 3b)

Spec: `docs/superpowers/specs/2026-11-17-ruby-design.md` (Rule catalog). Certain means what plan 3a says, applied to code.

Never read by any rule: test, spec, seed, `db/`, `vendor/`, generator templates, generated files, `config/environments/{development,test}.rb`
and branches that `Rails.env` rules out in production. Every other doubt is REVIEW. No finding holds a secret's value.

| Rule | Certain | REVIEW | Never reported |
|---|---|---|---|
| XXE-001 | Nokogiri / LibXML parse call with `NOENT` | `DTDLOAD`; `default_substitute_entities = true`; raised REXML limits; `NOENT` outside a parse call | options that clear the flag; `noent` on nodes |
| CRY-001 | bare MD5 / SHA1 / unsalted SHA2 of a password written to or compared with a record's password / digest attribute | other password or token hashing | BCrypt pre-hash; two digests compared; digest of an already hashed column; cache keys, ETags, checksums, gravatar, HMAC |
| CRY-002 | -- | DES, RC4, RC2, ECB, 3DES, literal or missing IV | HMAC, AES-GCM with `random_iv` |
| CRY-003 | -- | `rand` / `sample` for a token, code, password or salt | jitter, samples, colours, test data |
| AUTH-002 | -- | request value or method parameter compared (`==`, `!=`, `eql?`, `casecmp?`) with a secret by name (attribute, constant, setting, ENV or credentials, also inside interpolation or `+`); a secret-named request value against a literal of 8+ characters; a plain `password` column | constants without a secret name, short literals, ids, public and site keys, cookie names, BCrypt `==`, verified values |
| AUTH-004 | -- | unverified or `none` decode; algorithm from the token. The text says where a verified decode was seen | a peek whose token is verified in the same method on every path; a missing `algorithm:` |
| AUTH-005 | -- | user id written into the session with no unconditional reset in the method, callback or helper | Devise and other libraries that renew; reset in a callback of the action |
| ERR-001 | -- | dropped error around a check call, `nil` / `false` answers in a callback included | parsing, cleanup, finders outside callbacks answering nil / false |
| ERR-002 | -- | broad or unrecognised rescue, `rescue_from`, Sinatra `error` sends the exception or its text | validation and project-defined errors; text given only outside production |
| ERR-003 | -- | a callback, `authorize*`, predicate or validation method goes on after it raises | rescue that renders, redirects, raises or ends in a call that refuses by name, status or body |
| ERR-004 | -- | `rescue_from StandardError` / `Exception` with a success status | error statuses, re-raise |
| INT-001 | -- | third-party script or stylesheet tag in `.rb` without `integrity` | own host; unversioned vendor loaders |
| INT-002 | `VERIFY_NONE` / `verify: false` on a Net::HTTP, Faraday, HTTParty, RestClient, Excon, Redis, OpenSSL client | unknown receiver; other libraries | server verify modes; development only |
| INT-003 | -- | webhook route where nothing compares or verifies the request (followed into methods); a check that cannot be read is named | OAuth callbacks; authenticated routes; library login callbacks |
| LOG-002 | -- | `params`, `request.headers`, `request.env` or a secret-sounding value written to the log | ids, lengths, presence |
| LOG-004 | -- | one finding listing auth failure handlers that do not log | handlers that log or report |
| MASS-001 | unfiltered parameters reaching a record write (direct, one local, one `*_params`, `expose`), and nothing that runs first can change `params` | not proven to reach a record; a filter callback or `params` override that may change `params`; privilege key in `permit` | `slice` / `only` of them; privilege keys in admin-only controllers |
| MASS-002 | -- | a whole model rendered as JSON while its table has secret columns, unless its own JSON is proven to leave them out | `only:`, serializers, own JSON that filters the secret columns |
| RES-001 | -- | an index action returns a whole table | limit, pagination, a date window with a lower bound, current user's rows, `first` / `take` of that list, small fixed tables |
| RES-004 | -- | one finding per client class listing outbound calls without a timeout | calls with a timeout |

Only XXE-001, CRY-001, INT-002 and MASS-001 are ever certain. Certain also means unconditional: no condition, guard
clause, rescue, uncalled method or Sinatra `configure` of another environment on the way. Code under `configure
:development` / `:test` is not read.

Where: INT-003 and RES-001 go with their route's framework result; everything else goes to `config`.
